package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"nelan/internal/atrust"
	"nelan/internal/store"
)

func (s *Service) preserveSessionWithoutSIDLocked(profile store.Profile, raw []byte) []byte {
	if len(raw) == 0 && profile.Remember && s.secrets != nil {
		raw, _ = s.secrets.Get(profile.ID + ".session")
	}
	stripped := stripSessionBytes(raw)
	if profile.Remember && s.secrets != nil && len(stripped) > 0 {
		if err := s.secrets.Set(profile.ID+".session", stripped); err != nil {
			s.logs.Addf(LogWarn, "接入点「%s」保存设备会话信息失败：%v", profile.Name, err)
		}
	}
	return stripped
}

type sessionHealth interface {
	CheckSession(context.Context) error
}

func (s *Service) monitorSession(ctx context.Context, profile store.Profile, current *connection, session sessionHealth) {
	interval := s.healthCheckInterval()
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		wake := s.settingsWakeChan()
		select {
		case <-ctx.Done():
			return
		case <-wake:
			nextInterval := s.healthCheckInterval()
			if nextInterval != interval {
				interval = nextInterval
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(interval)
			}
			continue
		case <-timer.C:
		}
		check, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := session.CheckSession(check)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, atrust.ErrSessionExpired) || errors.Is(err, atrust.ErrSessionRotated) {
			s.replaceSession(profile, current, errors.Is(err, atrust.ErrSessionRotated))
			return
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				s.logs.Addf(LogWarn, "接入点「%s」健康检查超时", profile.Name)
			} else {
				s.logs.Addf(LogWarn, "接入点「%s」健康检查失败：%v", profile.Name, err)
			}
		}
		interval = s.healthCheckInterval()
		timer.Reset(interval)
	}
}

func (s *Service) replaceSession(profile store.Profile, current *connection, rotated bool) {
	s.mu.Lock()
	if s.closed || s.connections[profile.ID] != current {
		s.mu.Unlock()
		return
	}
	if idx := s.profileIndex(profile.ID); idx >= 0 {
		profile = s.config.Profiles[idx]
	}
	if current.cancel != nil {
		current.cancel()
	}
	oldSession := current.session
	autoReconnect := s.config.Settings.IsAutoReconnect()
	savedPassphrase := current.passphrase
	if savedPassphrase == "" && profile.Remember && s.secrets != nil {
		if val, err := s.secrets.Get(profile.ID + ".password"); err == nil {
			savedPassphrase = string(val)
		}
	}
	if rotated {
		s.logs.Addf(LogInfo, "接入点「%s」会话已续期轮换", profile.Name)
	} else {
		s.logs.Addf(LogWarn, "接入点「%s」会话已过期", profile.Name)
	}

	if !autoReconnect {
		var nextResume []byte
		if rotated {
			nextResume = slices.Clone(current.resume)
		} else {
			nextResume = s.preserveSessionWithoutSIDLocked(profile, current.resume)
		}
		next := &connection{
			status:     Offline,
			problem:    "连接已断开（自动重连已关闭）",
			resources:  current.resources,
			passphrase: current.passphrase,
			resume:     nextResume,
		}
		s.connections[profile.ID] = next
		s.rebuildLocked()
		s.mu.Unlock()
		if oldSession != nil {
			_ = oldSession.Close()
		}
		s.logs.Addf(LogWarn, "接入点「%s」连接已断开（自动重连已关闭）", profile.Name)
		s.notify(NotifyEvent{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Title:       "nelan 连接已断开",
			Body:        fmt.Sprintf("接入点「%s」连接已断开（自动重连已关闭）。", profile.Name),
			NeedsAuth:   false,
		})
		return
	}

	var preservedResume []byte
	if rotated && len(current.resume) != 0 {
		renewCtx, renewCancel := context.WithCancel(context.Background())
		renewConn := &connection{
			status:     Connecting,
			problem:    "正在续期",
			resources:  current.resources,
			passphrase: savedPassphrase,
			resume:     current.resume,
			cancel:     renewCancel,
		}
		s.connections[profile.ID] = renewConn
		s.rebuildLocked()
		s.mu.Unlock()
		if oldSession != nil {
			_ = oldSession.Close()
			oldSession = nil
		}
		s.logs.Addf(LogInfo, "接入点「%s」正在自动续期会话", profile.Name)
		if ok, _ := s.attemptLogin(renewCtx, profile, renewConn, false, true, true); ok {
			return
		}
		s.mu.Lock()
		aborted := s.closed || s.connections[profile.ID] != renewConn || renewCtx.Err() != nil
		renewCancel()
		if aborted {
			s.mu.Unlock()
			return
		}
		preservedResume = s.preserveSessionWithoutSIDLocked(profile, renewConn.resume)
		s.logs.Addf(LogWarn, "接入点「%s」会话续期失败，尝试自动重新登录", profile.Name)
	} else {
		preservedResume = s.preserveSessionWithoutSIDLocked(profile, current.resume)
	}

	method := profile.Method
	if method == "" {
		method = "auth/psw"
	}
	// 仅通知模式下，短信验证码登录的重连会主动触发网关 sendSms 发送短信，
	// 因此跳过自动重新登录，仅通知用户手动重连（会话续期不发送短信，仍会尝试）。
	if method == "auth/smsCheckCode" && s.config.Settings.IsAutoReconnectSmsNotifyOnly() {
		next := &connection{
			status:    Offline,
			problem:   "连接已断开，重连需要短信验证码，请手动重新登录",
			resources: current.resources,
			resume:    preservedResume,
		}
		s.connections[profile.ID] = next
		s.rebuildLocked()
		s.mu.Unlock()
		if oldSession != nil {
			_ = oldSession.Close()
		}
		s.logs.Addf(LogWarn, "接入点「%s」已跳过自动重连：仅通知模式不自动发送短信验证码", profile.Name)
		s.notify(NotifyEvent{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Title:       "nelan 需要重新登录",
			Body:        fmt.Sprintf("接入点「%s」连接已断开，重连需要短信验证码，请手动重新登录。", profile.Name),
			NeedsAuth:   true,
		})
		return
	}
	if method == "auth/psw" && savedPassphrase == "" {
		next := &connection{
			status:    Offline,
			problem:   "连接已断开，未保存密码，需要手动重新登录",
			resources: current.resources,
			resume:    preservedResume,
		}
		s.connections[profile.ID] = next
		s.rebuildLocked()
		s.mu.Unlock()
		if oldSession != nil {
			_ = oldSession.Close()
		}
		s.logs.Addf(LogWarn, "接入点「%s」无法自动重连：未保存密码，需要手动重新登录", profile.Name)
		s.notify(NotifyEvent{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Title:       "nelan 需要重新登录",
			Body:        fmt.Sprintf("接入点「%s」连接已断开，需要手动重新登录。", profile.Name),
			NeedsAuth:   true,
		})
		return
	}

	reloginCtx, reloginCancel := context.WithCancel(context.Background())
	reloginConn := &connection{
		status:     Connecting,
		problem:    "正在自动重连",
		resources:  current.resources,
		passphrase: savedPassphrase,
		resume:     preservedResume,
		cancel:     reloginCancel,
	}
	s.connections[profile.ID] = reloginConn
	s.rebuildLocked()
	s.mu.Unlock()
	if oldSession != nil {
		_ = oldSession.Close()
	}
	s.logs.Addf(LogInfo, "接入点「%s」正在自动重新登录", profile.Name)
	ok, asked := s.attemptLogin(reloginCtx, profile, reloginConn, true, false, true)
	if ok {
		return
	}
	s.mu.Lock()
	active := !s.closed && s.connections[profile.ID] == reloginConn && reloginCtx.Err() == nil
	if active && reloginConn.problem == "" {
		reloginConn.problem = "连接已断开，需要手动重新登录"
		s.signalLocked()
	}
	s.mu.Unlock()
	if active && !asked {
		s.logs.Addf(LogWarn, "接入点「%s」自动重连失败，需要手动重新登录", profile.Name)
		s.notify(NotifyEvent{
			ProfileID:   profile.ID,
			ProfileName: profile.Name,
			Title:       "nelan 需要重新登录",
			Body:        fmt.Sprintf("接入点「%s」连接已断开，需要手动重新登录。", profile.Name),
			NeedsAuth:   true,
		})
	}
}
