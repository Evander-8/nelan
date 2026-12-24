package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"nelan/internal/store"
	"nelan/internal/vpn"
)

func (s *Service) preserveSessionWithoutSIDLocked(profile store.Profile, raw []byte) []byte {
	if len(raw) == 0 && profile.Remember && s.secrets != nil {
		raw, _ = s.secrets.Get(profile.ID + ".session")
	}
	stripped := stripSessionBytes(raw)
	if profile.Remember && s.secrets != nil && !bytes.Equal(stripped, raw) {
		var err error
		if len(stripped) == 0 {
			err = s.secrets.Delete(profile.ID + ".session")
		} else {
			err = s.secrets.Set(profile.ID+".session", stripped)
		}
		if err != nil {
			s.logs.Addf(LogWarn, "接入点「%s」保存设备会话信息失败：%v", profile.Name, err)
		}
	}
	return stripped
}

type sessionHealth interface {
	CheckSession(context.Context) error
}

const healthCheckRetryDelay = time.Minute

// nextHealthCheckDelay bounds retries after a transient failure so a single
// timeout does not postpone keepalive for the entire configured interval.
func nextHealthCheckDelay(interval time.Duration, retry bool) time.Duration {
	if retry && interval > healthCheckRetryDelay {
		return healthCheckRetryDelay
	}
	return interval
}

func (s *Service) monitorSession(ctx context.Context, profile store.Profile, current *connection, session sessionHealth) {
	s.monitorSessionWithInterval(ctx, profile, current, session, s.healthCheckInterval)
}

func (s *Service) monitorSessionWithInterval(ctx context.Context, profile store.Profile, current *connection, session sessionHealth, intervalFunc func() time.Duration) {
	interval := intervalFunc()
	retry := false
	timer := time.NewTimer(nextHealthCheckDelay(interval, retry))
	defer timer.Stop()
	for {
		wake := s.settingsWakeChan()
		select {
		case <-ctx.Done():
			return
		case <-wake:
			nextInterval := intervalFunc()
			if nextInterval != interval {
				interval = nextInterval
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(nextHealthCheckDelay(interval, retry))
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
		if errors.Is(err, vpn.ErrSessionExpired) {
			s.replaceSession(profile, current, false)
			return
		}
		if errors.Is(err, vpn.ErrSessionRotated) {
			// Refresh already installed the new SID for subsequent tunnel dials.
			// Existing TCP streams do not need to be disconnected or reauthenticated.
			s.mu.Lock()
			current.rotated = true
			s.mu.Unlock()
			if err != vpn.ErrSessionRotated {
				s.logs.Addf(LogWarn, "接入点「%s」会话已续期，保存新会话失败", profile.Name)
			}
			err = nil
		}
		retry = err != nil
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				s.logs.Addf(LogWarn, "接入点「%s」健康检查超时", profile.Name)
			} else {
				s.logs.Addf(LogWarn, "接入点「%s」健康检查失败：%s", profile.Name, vpn.ErrorDetail(err))
			}
		}
		interval = intervalFunc()
		timer.Reset(nextHealthCheckDelay(interval, retry))
	}
}

func (s *Service) replaceSession(profile store.Profile, current *connection, tryResume bool) {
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
	if tryResume {
		s.logs.Addf(LogWarn, "接入点「%s」隧道拒绝了续期后的会话", profile.Name)
	} else {
		s.logs.Addf(LogWarn, "接入点「%s」会话已过期", profile.Name)
	}

	if !autoReconnect {
		next := &connection{
			status:     Offline,
			problem:    "连接已断开（自动重连已关闭）",
			resources:  current.resources,
			passphrase: current.passphrase,
			resume:     s.preserveSessionWithoutSIDLocked(profile, current.resume),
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
	if tryResume && len(current.resume) != 0 {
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
	active := !s.closed && s.connections[profile.ID] == reloginConn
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

func (s *Service) handleSessionExpired(id string, current *connection) {
	s.mu.Lock()
	if s.closed || s.connections[id] != current || current.expiring {
		s.mu.Unlock()
		return
	}
	index := s.profileIndex(id)
	if index < 0 {
		s.mu.Unlock()
		return
	}
	current.expiring = true
	profile := s.config.Profiles[index]
	tryResume := current.rotated
	s.workers.Go(func() {
		s.replaceSession(profile, current, tryResume)
	})
	s.mu.Unlock()
}
