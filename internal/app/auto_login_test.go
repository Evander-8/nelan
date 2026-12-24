package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/egoist/mygo"

	"nelan/internal/store"
	"nelan/internal/vpn"
)

type loginTestVault struct {
	*maxSizedBaseSecrets
	failGet             string
	failSet, failDelete bool
	passwordReads       atomic.Int32
}

func (v *loginTestVault) Get(key string) ([]byte, error) {
	if key == "a.password" {
		v.passwordReads.Add(1)
	}
	if v.failGet == key {
		return nil, errors.New("private vault detail")
	}
	return v.maxSizedBaseSecrets.Get(key)
}

func TestReconnectReadsPasswordOnlyForFullLogin(t *testing.T) {
	for _, tc := range []struct {
		name        string
		auto        bool
		resume      bool
		wantReads   int32
		wantProblem string
	}{
		{"disabled", false, false, 0, "自动重连已关闭"},
		{"resume only", true, true, 0, ""},
		{"full login", true, false, 1, "无法读取已保存的密码"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault := &loginTestVault{maxSizedBaseSecrets: newMaxSizedBaseSecrets(mygo.MaxSecretSize), failGet: "a.password"}
			s, err := Open(filepath.Join(t.TempDir(), "config.json"), vault, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
				if !tc.resume || !settings.ResumeOnly || settings.Password != "" {
					t.Error("unexpected credentials sent during recovery")
				}
				return &snapshotSession{}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			settings := s.Settings()
			settings.AutoReconnect = store.BoolPtr(tc.auto)
			if err := s.UpdateSettings(settings); err != nil {
				t.Fatal(err)
			}
			p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Username: "alice", Remember: true}
			if err := s.SaveProfile(p); err != nil {
				t.Fatal(err)
			}
			current := &connection{status: Online, session: &snapshotSession{}, resume: makeClientAuthJSON(t, "dev", "rotated", "trust", 0)}
			s.connections[p.ID] = current
			s.replaceSession(p, current, tc.resume)
			state := s.State().Profiles[0]
			if (state.Status == Online) != tc.resume || vault.passwordReads.Load() != tc.wantReads ||
				!strings.Contains(state.Problem, tc.wantProblem) || strings.Contains(state.Problem+s.Logs().FormatAll(), "private vault detail") {
				t.Fatalf("status=%s, problem=%q, reads=%d", state.Status, state.Problem, vault.passwordReads.Load())
			}
		})
	}
}

func (v *loginTestVault) Set(key string, value []byte) error {
	if v.failSet && key == "a.password" {
		return errors.New("private vault detail")
	}
	return v.maxSizedBaseSecrets.Set(key, value)
}

func (v *loginTestVault) Delete(key string) error {
	if v.failDelete && key == "a.password" {
		return errors.New("private vault detail")
	}
	return v.maxSizedBaseSecrets.Delete(key)
}

func TestManualPasswordCanRecoverAnUnreadableSession(t *testing.T) {
	vault := &loginTestVault{maxSizedBaseSecrets: newMaxSizedBaseSecrets(mygo.MaxSecretSize)}
	var calls atomic.Int32
	s, err := Open(filepath.Join(t.TempDir(), "config.json"), vault, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		calls.Add(1)
		if settings.Password != "entered" || len(settings.Resume) != 0 || settings.ResumeOnly {
			t.Error("did not use the explicitly entered password")
		}
		return &snapshotSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Username: "alice", Remember: true}
	if err := s.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	vault.failGet = "a.password"
	if found, err := s.PasswordAvailable(p.ID); found || err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("locked vault password lookup: %t, %v", found, err)
	}
	vault.failGet = "a.session"
	if err := s.Connect(p.ID, "entered"); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, s, p.ID, Online)
	logs := s.Logs().FormatAll()
	if calls.Load() != 1 || !strings.Contains(logs, "可能需要重新验证设备") || strings.Contains(logs, "private vault detail") {
		t.Fatalf("calls = %d, unexpected diagnostics", calls.Load())
	}
}

func TestAutoLoginAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, unreadable, problem string
		noPassword, session, expired        bool
	}{
		{name: "aTrust"},
		{name: "EasyConnect", protocol: store.ProtocolEasyConnect},
		{name: "locked password", unreadable: "password", problem: "无法读取已保存的密码"},
		{name: "locked session", unreadable: "session", problem: "无法读取已保存的会话"},
		{name: "locked SPA", unreadable: "spa", problem: "无法读取已保存的安全码"},
		{name: "no password", noPassword: true, problem: "未找到已保存的密码"},
		{name: "session only", noPassword: true, session: true},
		{name: "expired without password", noPassword: true, session: true, expired: true, problem: "登录会话已过期"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vault := &loginTestVault{maxSizedBaseSecrets: newMaxSizedBaseSecrets(mygo.MaxSecretSize)}
			path := filepath.Join(t.TempDir(), "config.json")
			first, err := Open(path, vault, nil)
			if err != nil {
				t.Fatal(err)
			}
			p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Protocol: tc.protocol, Username: "alice", AutoLogin: true, Remember: true}
			const password = " test opaque 中文 "
			input := password
			if tc.noPassword {
				input = ""
			}
			if err := first.SaveProfileWithCredentials(p, input, "", false); err != nil {
				t.Fatal(err)
			}
			first.Close()
			if tc.session {
				if err := vault.Set("a.session", makeClientAuthJSON(t, "dev", "saved", "trust", 0)); err != nil {
					t.Fatal(err)
				}
			}
			vault.failGet = "a." + tc.unreadable
			var calls atomic.Int32
			s, err := Open(path, vault, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
				calls.Add(1)
				if settings.Password != input || settings.ResumeOnly != tc.session {
					t.Error("wrong credentials or resume mode")
				}
				if tc.expired {
					return nil, vpn.ErrSessionExpired
				}
				return &snapshotSession{}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.StartAutoLogin()
			want, attempts := Online, int32(1)
			if tc.problem != "" {
				want = Offline
				if !tc.expired {
					attempts = 0
				}
			}
			waitProfileStatus(t, s, p.ID, want)
			got := s.State().Profiles[0]
			if calls.Load() != attempts || !strings.Contains(got.Problem, tc.problem) {
				t.Fatalf("calls = %d, problem = %q", calls.Load(), got.Problem)
			}
			exported, err := s.ExportConfigJSON()
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"private vault detail", password} {
				if strings.Contains(got.Problem+s.Logs().FormatAll()+string(exported), secret) {
					t.Fatal("exposed credential data")
				}
			}
		})
	}
}

func TestEnablingRememberPersistsUnusedPasswordOnlyForSameIdentity(t *testing.T) {
	for _, identityChanged := range []bool{false, true} {
		vault := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
		path := filepath.Join(t.TempDir(), "config.json")
		s, err := Open(path, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Username: "alice"}
		if err := s.SaveProfileWithCredentials(p, "unused", "", false); err != nil {
			t.Fatal(err)
		}
		if !s.HasSavedPassword(p.ID) {
			t.Fatal("in-memory password not available to the form")
		}
		if _, err := vault.Get("a.password"); !errors.Is(err, mygo.ErrSecretNotFound) {
			t.Fatal("password saved without consent")
		}
		p.Remember, p.AutoLogin = true, true
		if identityChanged {
			p.Username = "bob"
		}
		err = s.SaveProfile(p)
		s.Close()
		if identityChanged {
			if err == nil || !strings.Contains(err.Error(), "重新输入密码") {
				t.Fatalf("allowed auto-login under changed identity: %v", err)
			}
			if _, err := vault.Get("a.password"); !errors.Is(err, mygo.ErrSecretNotFound) {
				t.Fatal("password assigned to a new account")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if value, err := vault.Get("a.password"); err != nil || string(value) != "unused" {
			t.Fatal("explicit remember opt-in did not survive closing the app")
		}
	}
}

func TestProfileSavePasswordFailureDoesNotPublishChanges(t *testing.T) {
	vault := &loginTestVault{maxSizedBaseSecrets: newMaxSizedBaseSecrets(mygo.MaxSecretSize)}
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := Open(path, vault, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := store.Profile{ID: "a", Name: "Office", Gateway: "vpn.example.org", Username: "alice", Remember: true, AutoLogin: true}
	if err := s.SaveProfileWithCredentials(p, "old", "", false); err != nil {
		t.Fatal(err)
	}
	p.Username = "different"
	if err := s.SaveProfile(p); err == nil || !strings.Contains(err.Error(), "重新输入密码") {
		t.Fatalf("lost credentials silently: %v", err)
	}
	vault.failSet = true
	if err := s.SaveProfileWithCredentials(p, "replacement", "", false); err == nil || !strings.Contains(err.Error(), "无法保存密码") || strings.Contains(err.Error(), "private") {
		t.Fatalf("save result: %v", err)
	}
	cfg, err := store.Load(path)
	if err != nil || cfg.Profiles[0].Username != "alice" || s.State().Profiles[0].Username != "alice" {
		t.Fatal("failed save changed identity")
	}
	if pw, err := vault.Get("a.password"); err != nil || string(pw) != "old" {
		t.Fatal("old credential lost")
	}
}

func TestDeviceApprovalWarnsWhenVaultCannotKeepIdentity(t *testing.T) {
	vault := newMaxSizedBaseSecrets(4)
	s, err := Open(filepath.Join(t.TempDir(), "config.json"), vault,
		func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
			_ = settings.Save([]byte(`{"deviceId":"temporary-device"}`))
			return nil, vpn.ErrDeviceApprovalPending
		})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Username: "alice"}
	if err := s.SaveProfileWithPassword(p, "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, s, p.ID, Offline)
	state := s.State().Profiles[0]
	if !state.AwaitingApproval || !strings.Contains(state.Problem, "仅保留在本次运行中") || strings.Contains(s.Logs().FormatAll(), "temporary-device") {
		t.Fatalf("pending approval should explain failed persistence without revealing device data: %s", state.Problem)
	}
}

func TestPasswordChangeFailureCannotReuseOldPassword(t *testing.T) {
	for _, blockedDelete := range []bool{false, true} {
		vault := &loginTestVault{maxSizedBaseSecrets: newMaxSizedBaseSecrets(mygo.MaxSecretSize)}
		path := filepath.Join(t.TempDir(), "config.json")
		s, err := Open(path, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", AutoLogin: true, Remember: true}
		if err := s.SaveProfileWithPassword(p, "old"); err != nil {
			t.Fatal(err)
		}
		vault.failSet, vault.failDelete = true, blockedDelete
		s.SetPasswordChanger(func(context.Context, vpn.Settings, vpn.PasswordChangeRequest, func(context.Context, vpn.Challenge) (vpn.Answer, error)) error {
			return nil
		})
		if err := s.ChangePassword(t.Context(), "a", "", "new"); err == nil || !strings.Contains(err.Error(), "网关密码已修改") {
			t.Fatalf("change result: %v", err)
		}
		s.Close()
		cfg, err := store.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vault.Get("a.password"); !errors.Is(err, mygo.ErrSecretNotFound) && cfg.Profiles[0].AutoLogin {
			t.Fatal("stale password still available for auto-login")
		}
	}
}
