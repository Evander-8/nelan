package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/mythologyli/zju-connect/client/atrust/auth"

	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type maxSizedBaseSecrets struct {
	mu      sync.Mutex
	data    map[string][]byte
	maxSize int
}

func newMaxSizedBaseSecrets(maxSize int) *maxSizedBaseSecrets {
	return &maxSizedBaseSecrets{
		data:    make(map[string][]byte),
		maxSize: maxSize,
	}
}

func (m *maxSizedBaseSecrets) Get(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	val, ok := m.data[key]
	if !ok {
		return nil, mygo.ErrSecretNotFound
	}
	return append([]byte(nil), val...), nil
}

func (m *maxSizedBaseSecrets) Set(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.maxSize > 0 && len(value) > m.maxSize {
		return fmt.Errorf("mygo: secret %q has %d bytes, more than MaxSecretSize (%d)", key, len(value), m.maxSize)
	}
	m.data[key] = append([]byte(nil), value...)
	return nil
}

func (m *maxSizedBaseSecrets) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

type snapshotSession struct {
	mu         sync.Mutex
	clientData []byte
	closed     bool
}

func (s *snapshotSession) Resources() []routing.Resource { return nil }
func (s *snapshotSession) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}
func (s *snapshotSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}
func (s *snapshotSession) ClientData() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.clientData), nil
}
func (s *snapshotSession) setClientData(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientData = slices.Clone(data)
}

func makeClientAuthJSON(t *testing.T, deviceID, sid, trustVal string, extraPad int) []byte {
	t.Helper()
	cookies := []auth.Cookie{
		{Host: "vpn.example.org", Scheme: "https", Name: "trust_cookie", Value: trustVal},
	}
	if sid != "" {
		cookies = append(cookies, auth.Cookie{Host: "vpn.example.org", Scheme: "https", Name: "sid", Value: sid})
	}
	if extraPad > 0 {
		cookies = append(cookies, auth.Cookie{Host: "vpn.example.org", Scheme: "https", Name: "pad", Value: strings.Repeat("x", extraPad)})
	}
	data, err := json.Marshal(auth.ClientAuthData{
		DeviceID:          deviceID,
		MACAddresses:      []string{"02:aa:bb:cc:dd:ee"},
		ServerVersionInfo: json.RawMessage(`{"code":0,"data":{"options":{"tun0rtt":{"enable":true}}}}`),
		Cookies:           cookies,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func waitProfileStatus(t *testing.T, s *Service, id string, want Status) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		for _, p := range s.State().Profiles {
			if p.ID == id && p.Status == want {
				return
			}
		}
		select {
		case <-s.Changes():
		case <-deadline:
			t.Fatalf("timed out waiting for profile %s status %s, got %+v", id, want, s.State().Profiles)
		}
	}
}

func TestOversizedSessionPersistsAcrossRestartWithSecretStore(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	vaultDir := filepath.Join(dir, "secrets")
	secrets := store.NewSecretStore(base, vaultDir)

	largeSession := makeClientAuthJSON(t, "dev-persisted", "sid-live-1", "trust-ok", mygo.MaxSecretSize+400)
	if len(largeSession) <= mygo.MaxSecretSize {
		t.Fatalf("expected test session > %d bytes, got %d", mygo.MaxSecretSize, len(largeSession))
	}

	// First run: log in and persist oversized session without any credential store warning.
	svc1, err := Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		if err := settings.Save(largeSession); err != nil {
			return nil, err
		}
		return &snapshotSession{clientData: largeSession}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc1.SaveProfileWithPassword(store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := svc1.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc1, "p1", Online)

	if prob := svc1.State().Profiles[0].Problem; prob != "" {
		t.Fatalf("unexpected problem warning on oversized session save: %q", prob)
	}
	for _, entry := range svc1.Logs().Entries() {
		if strings.Contains(entry.Message, "保存会话失败") {
			t.Fatalf("unexpected secret save warning log: %+v", entry)
		}
	}
	svc1.Close()

	// Second run: reopen with a fresh SecretStore over the same base and vault dir.
	secrets2 := store.NewSecretStore(base, vaultDir)
	var seenResume []byte
	svc2, err := Open(cfgPath, secrets2, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		seenResume = slices.Clone(settings.Resume)
		return &snapshotSession{clientData: settings.Resume}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()

	if err := svc2.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc2, "p1", Online)

	if string(seenResume) != string(largeSession) {
		t.Fatalf("restarted Connect did not receive full saved session with sid intact")
	}
}

func TestConnectWithPassphrasePreservesDeviceIDAndStripsSID(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))

	saved := makeClientAuthJSON(t, "dev-keep", "sid-old", "trust-abc", 0)
	if err := secrets.Set("p1.session", saved); err != nil {
		t.Fatal(err)
	}

	var seenSettings vpn.Settings
	svc, err := Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		seenSettings = settings
		return &snapshotSession{clientData: saved}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	if err := svc.SaveProfile(store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.Connect("p1", "manual-pass"); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "p1", Online)

	if seenSettings.Password != "manual-pass" {
		t.Fatalf("password = %q, want manual-pass", seenSettings.Password)
	}
	var got auth.ClientAuthData
	if err := json.Unmarshal(seenSettings.Resume, &got); err != nil {
		t.Fatalf("resume unmarshal failed: %v (raw=%q)", err, seenSettings.Resume)
	}
	if got.DeviceID != "dev-keep" || len(got.MACAddresses) != 1 || got.MACAddresses[0] != "02:aa:bb:cc:dd:ee" {
		t.Fatalf("device identity lost: %+v", got)
	}
	for _, c := range got.Cookies {
		if c.Name == "sid" {
			t.Fatalf("expected sid stripped on passphrase Connect, still found %+v", c)
		}
	}
	if len(got.Cookies) == 0 || got.Cookies[0].Name != "trust_cookie" {
		t.Fatalf("expected trust cookies preserved, got %+v", got.Cookies)
	}
}

func TestFailedFreshLoginCannotResumeOldSIDAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))
	saved := makeClientAuthJSON(t, "device-a", "obsolete-sid", "trusted-device", mygo.MaxSecretSize)
	if err := secrets.Set("a.session", saved); err != nil {
		t.Fatal(err)
	}
	svc, err := Open(path, secrets, func(_ context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return nil, errors.New("login rejected")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfile(store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Remember: true}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("a", "manual-password"); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "a", Offline)
	svc.Close()

	reopened := store.NewSecretStore(base, filepath.Join(dir, "secrets"))
	got, err := reopened.Get("a.session")
	if err != nil || !slices.Equal(got, stripSessionBytes(saved)) {
		t.Fatalf("fresh login left an obsolete SID or lost the device identity after restart: %v", err)
	}
}

func TestSessionExpiredPreservesDeviceIDWhileClearingSID(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))

	initial := makeClientAuthJSON(t, "dev-expired-test", "sid-expired", "trust-xyz", 0)
	var reloginResume []byte
	var calls atomic.Int32
	svc, err := Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		if calls.Add(1) == 1 {
			reloginResume = slices.Clone(settings.Resume)
			return &snapshotSession{clientData: settings.Resume}, nil
		}
		return nil, errors.New("unexpected call")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	profile := store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}
	if err := svc.SaveProfileWithPassword(profile, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set("p1.session", initial); err != nil {
		t.Fatal(err)
	}

	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: &healthTestSession{}, cancel: cancel, resume: initial, passphrase: "pw"}
	svc.connections["p1"] = current

	svc.replaceSession(profile, current, false)

	// Verify relogin received DeviceID & trust cookie without expired sid.
	var got auth.ClientAuthData
	if err := json.Unmarshal(reloginResume, &got); err != nil {
		t.Fatalf("relogin resume invalid: %v (%q)", err, reloginResume)
	}
	if got.DeviceID != "dev-expired-test" {
		t.Fatalf("DeviceID = %q, want dev-expired-test", got.DeviceID)
	}
	for _, c := range got.Cookies {
		if c.Name == "sid" {
			t.Fatalf("expired sid should be stripped on relogin: %+v", c)
		}
	}

	// Verify AutoReconnect=false also keeps DeviceID in secrets without sid.
	s := svc.Settings()
	s.AutoReconnect = store.BoolPtr(false)
	if err := svc.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set("p1.session", initial); err != nil {
		t.Fatal(err)
	}
	_, cancel2 := context.WithCancel(context.Background())
	current2 := &connection{status: Online, session: &healthTestSession{}, cancel: cancel2, resume: initial, passphrase: "pw"}
	svc.connections["p1"] = current2
	svc.replaceSession(profile, current2, false)

	stored, err := secrets.Get("p1.session")
	if err != nil {
		t.Fatalf("expected .session preserved in secrets on ErrSessionExpired: %v", err)
	}
	var storedData auth.ClientAuthData
	if err := json.Unmarshal(stored, &storedData); err != nil {
		t.Fatal(err)
	}
	if storedData.DeviceID != "dev-expired-test" {
		t.Fatalf("stored DeviceID = %q, want dev-expired-test", storedData.DeviceID)
	}
	for _, c := range storedData.Cookies {
		if c.Name == "sid" {
			t.Fatalf("stored session still contains expired sid: %+v", c)
		}
	}
}

func TestSaveProfileWithPasswordKeepsSessionWhenIdentityUnchanged(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))
	svc, err := Open(filepath.Join(dir, "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	profile := store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}
	if err := svc.SaveProfileWithPassword(profile, "pw1"); err != nil {
		t.Fatal(err)
	}
	savedSession := makeClientAuthJSON(t, "dev-stay", "sid-stay", "trust-stay", 0)
	if err := secrets.Set("p1.session", savedSession); err != nil {
		t.Fatal(err)
	}

	// Updating password and display name only must keep .session.
	profile.Name = "Campus 2"
	profile.AutoLogin = true
	if err := svc.SaveProfileWithPassword(profile, "pw2"); err != nil {
		t.Fatal(err)
	}
	got, err := secrets.Get("p1.session")
	if err != nil || string(got) != string(savedSession) {
		t.Fatalf("expected .session preserved on password/name edit, got err=%v val=%q", err, got)
	}

	// Changing username (identity field) must wipe .session.
	profile.Username = "bob"
	if err := svc.SaveProfileWithPassword(profile, "pw2"); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Get("p1.session"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("expected .session cleared when identity changed, got err=%v", err)
	}
}

func TestDisconnectAndCloseSnapshotAndForgetSemantics(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))

	initial := makeClientAuthJSON(t, "dev-snap", "sid-1", "trust-1", 0)
	updated := makeClientAuthJSON(t, "dev-snap", "sid-2-refreshed", "trust-2", mygo.MaxSecretSize+200)
	liveSess := &snapshotSession{clientData: initial}

	svc, err := Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		_ = settings.Save(initial)
		return liveSess, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	profile := store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}
	if err := svc.SaveProfileWithPassword(profile, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "p1", Online)

	// Simulate cookie refresh on live session, then Disconnect(false) -> snapshots latest ClientData.
	liveSess.setClientData(updated)
	if err := svc.Disconnect("p1", false); err != nil {
		t.Fatal(err)
	}
	got, err := secrets.Get("p1.session")
	if err != nil || string(got) != string(updated) {
		t.Fatalf("Disconnect(false) did not persist latest session snapshot: err=%v len=%d", err, len(got))
	}

	// Reconnect, update cookies again, then Close() -> snapshots latest ClientData before closing.
	updated2 := makeClientAuthJSON(t, "dev-snap", "sid-3-close", "trust-3", mygo.MaxSecretSize+300)
	liveSess2 := &snapshotSession{clientData: updated2}
	svc.connect = func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return liveSess2, nil
	}
	if err := svc.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "p1", Online)
	svc.Close()

	got2, err := secrets.Get("p1.session")
	if err != nil || string(got2) != string(updated2) {
		t.Fatalf("Close() did not persist latest session snapshot: err=%v len=%d", err, len(got2))
	}

	// Reopen and Disconnect(true) -> wipes .session and .password completely.
	svc2, err := Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return &snapshotSession{clientData: settings.Resume}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()
	if err := svc2.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc2, "p1", Online)
	if err := svc2.Disconnect("p1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Get("p1.session"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("Disconnect(true) did not wipe .session: err=%v", err)
	}
	if _, err := secrets.Get("p1.password"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("Disconnect(true) did not wipe .password: err=%v", err)
	}
}

func TestConnectErrorPreservesDeviceIdentityAndRememberFalseStaysInMemory(t *testing.T) {
	base := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	dir := t.TempDir()
	secrets := store.NewSecretStore(base, filepath.Join(dir, "secrets"))

	saved := makeClientAuthJSON(t, "dev-err", "sid-dead", "trust-err", 0)
	if err := secrets.Set("p1.session", saved); err != nil {
		t.Fatal(err)
	}

	svc, err := Open(filepath.Join(dir, "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return nil, errors.New("aTrust 登录失败")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	if err := svc.SaveProfileWithPassword(store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true,
	}, "pw"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "p1", Offline)

	got, err := secrets.Get("p1.session")
	if err != nil {
		t.Fatalf("expected .session preserved on connect error: %v", err)
	}
	if strings.Contains(string(got), "sid-dead") {
		t.Fatalf("expected failed sid stripped on connect error: %s", got)
	}
	if !strings.Contains(string(got), "dev-err") || !strings.Contains(string(got), "trust-err") {
		t.Fatalf("expected device_id and trust cookie preserved on connect error: %s", got)
	}

	// Remember == false must never write session or password to secrets.
	svc2, err := Open(filepath.Join(dir, "config2.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		data := makeClientAuthJSON(t, "dev-ephemeral", "sid-ephemeral", "trust-ephemeral", 0)
		_ = settings.Save(data)
		return &snapshotSession{clientData: data}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()

	if err := svc2.SaveProfile(store.Profile{
		ID: "p2", Name: "Ephemeral", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "bob", Remember: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc2.Connect("p2", "secret-ephemeral"); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc2, "p2", Online)
	if _, err := secrets.Get("p2.session"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("Remember=false leaked .session to secrets: %v", err)
	}
	if _, err := secrets.Get("p2.password"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("Remember=false leaked .password to secrets: %v", err)
	}
}

func TestPasswordChangeAfterRestartPreservesDeviceAndClearsSID(t *testing.T) {
	secrets := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Remember: true}
	if err := svc.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	saved := makeClientAuthJSON(t, "device-a", "expired-sid", "trust-a", 0)
	if err := secrets.Set("a.session", saved); err != nil {
		t.Fatal(err)
	}
	svc.SetPasswordChanger(func(_ context.Context, settings vpn.Settings, _ vpn.PasswordChangeRequest, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) error {
		if !strings.Contains(string(settings.Resume), "device-a") {
			t.Error("change password lost saved device identity")
		}
		return nil
	})
	if err := svc.ChangePassword(t.Context(), p.ID, "old", "new"); err != nil {
		t.Fatal(err)
	}
	got, err := secrets.Get("a.session")
	if err != nil || !slices.Equal(got, stripSessionBytes(saved)) {
		t.Fatalf("persisted session still contains the old SID or lost device trust: %v", err)
	}
}

func TestFailedChangeDoesNotCacheUnverifiedPassword(t *testing.T) {
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfile(store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	svc.SetPasswordChanger(func(context.Context, vpn.Settings, vpn.PasswordChangeRequest, func(context.Context, vpn.Challenge) (vpn.Answer, error)) error {
		return errors.New("rejected")
	})
	if err := svc.ChangePassword(t.Context(), "a", "incorrect", "new"); err == nil || svc.HasSavedPassword("a") {
		t.Fatal("failed change must not turn unverified input into a saved password")
	}
}

func TestLoginErrorRedactedInProfileAndLogs(t *testing.T) {
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return nil, errors.New("GET https://vpn.example.org/callback?ticket=private-value: EOF")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfile(store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "a", Offline)
	for _, got := range []string{svc.State().Profiles[0].Problem, svc.Logs().FormatAll()} {
		if strings.Contains(got, "private-value") || !strings.Contains(got, "EOF") {
			t.Fatal("profile and logs should retain the failure reason without the callback ticket")
		}
	}
}

func TestLatePasswordChangeCannotRestoreDeletedCredentials(t *testing.T) {
	secrets := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	callback := make(chan func(string), 1)
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(ctx context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		callback <- settings.OnPasswordChanged
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfileWithPassword(store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org"}, "old"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	changed := <-callback
	if err := svc.Disconnect("a", true); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteProfile("a"); err != nil {
		t.Fatal(err)
	}
	changed("late")
	if _, err := secrets.Get("a.password"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatal("a stale login callback restored deleted credentials")
	}
}

func TestForcedPasswordChangeSurvivesLoginCompletion(t *testing.T) {
	secrets := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		settings.OnPasswordChanged("new")
		return &snapshotSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.SaveProfileWithPassword(store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org"}, "old"); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set("a.session", []byte(`{"cookies":[{"name":"sid","value":"outdated"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "a", Online)
	if pw, err := secrets.Get("a.password"); err != nil || string(pw) != "new" {
		t.Fatal("login completion overwrote the new password")
	}
	if _, err := secrets.Get("a.session"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatal("SID-only cookie survived password change")
	}
}

func TestForcedAccountRenamePersistsForNextLogin(t *testing.T) {
	secrets := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	path := filepath.Join(t.TempDir(), "config.json")
	svc, err := Open(path, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		if err := settings.OnAccountRenamed("renamed", "replacement-password"); err != nil {
			return nil, err
		}
		return &snapshotSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	p := store.Profile{ID: "a", Name: "Campus", Gateway: "vpn.example.org", Username: "original", Remember: true}
	if err := svc.SaveProfileWithPassword(p, "old"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, svc, "a", Online)
	if svc.State().Profiles[0].Username != "renamed" {
		t.Fatal("the renamed username was not reflected in the current profile")
	}
	if data, err := svc.ExportConfigJSON(); err != nil || strings.Contains(string(data), "replacement-password") {
		t.Fatal("the new password should not be in exported settings")
	}
	svc.Close()

	reopened, err := Open(path, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		if settings.Username != "renamed" || settings.Password != "replacement-password" {
			return nil, errors.New("stale credentials after restart")
		}
		return &snapshotSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.Connect("a", ""); err != nil {
		t.Fatal(err)
	}
	waitProfileStatus(t, reopened, "a", Online)
}

func TestFailedConfigCommitRestoresProfileSecrets(t *testing.T) {
	secrets := newMaxSizedBaseSecrets(mygo.MaxSecretSize)
	svc, err := Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	p := store.Profile{ID: "a", Name: "Campus", Gateway: "https://vpn.example.org", Remember: true}
	const code = "fc14116030915409"
	if err := svc.SaveProfileWithCredentials(p, "saved", code, false); err != nil {
		t.Fatal(err)
	}
	if err := secrets.Set("a.session", []byte("saved-session")); err != nil {
		t.Fatal(err)
	}
	svc.path = t.TempDir() // A file cannot replace a directory.
	changed := p
	changed.Gateway = "https://other.example.org"
	if err := svc.SaveProfileWithCredentials(changed, "", "another-code", false); err == nil {
		t.Fatal("expected config save failure")
	}
	if err := svc.DeleteProfile(p.ID); err == nil {
		t.Fatal("expected config delete failure")
	}
	if got := svc.State().Profiles[0].Gateway; got != p.Gateway || !svc.HasSavedPassword(p.ID) {
		t.Fatal("failed save changed the in-memory profile")
	}
	for key, want := range map[string]string{"a.password": "saved", "a.session": "saved-session", "a.spa": code} {
		if got, err := secrets.Get(key); err != nil || string(got) != want {
			t.Errorf("%s was lost on failed config update", key)
		}
	}
}
