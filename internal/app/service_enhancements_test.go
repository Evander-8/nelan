package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"golang.org/x/net/proxy"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type memorySecrets struct {
	mu   sync.Mutex
	data map[string][]byte
	fail bool
}

func newMemorySecrets() *memorySecrets {
	return &memorySecrets{data: make(map[string][]byte)}
}

func (m *memorySecrets) Get(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return nil, errors.New("secrets unavailable")
	}
	val, ok := m.data[key]
	if !ok {
		return nil, mygo.ErrSecretNotFound
	}
	return append([]byte(nil), val...), nil
}

func (m *memorySecrets) Set(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("secrets unavailable")
	}
	m.data[key] = append([]byte(nil), value...)
	return nil
}

func (m *memorySecrets) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func TestProfileRejectsUnusableIDBeforeAccessingSecrets(t *testing.T) {
	secrets := newMemorySecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	secrets.fail = true
	for _, id := range []string{" ", "a\x00b", strings.Repeat("x", 248)} {
		profile := store.Profile{ID: id, Name: "Campus", Gateway: "vpn.example.test", Remember: true}
		if err := service.SaveProfileWithCredentials(profile, "pw", "fc14116030915409", false); err == nil || !strings.Contains(err.Error(), "ID") {
			t.Fatalf("bad ID should be rejected before touching the vault, got %v", err)
		}
	}
	if len(service.State().Profiles) != 0 {
		t.Fatal("invalid profile was published")
	}
}

func TestSaveProfileWithPasswordAndHasSavedPassword(t *testing.T) {
	secrets := newMemorySecrets()
	var seenPassword string
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		seenPassword = settings.Password
		return gateway{label: "A"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	profile := store.Profile{
		ID:       "p1",
		Name:     "Campus",
		Gateway:  "vpn.example.edu",
		Method:   "auth/psw",
		Username: "alice",
	}
	if err := service.SaveProfileWithPassword(profile, "secret-123"); err != nil {
		t.Fatal(err)
	}
	if !service.HasSavedPassword("p1") {
		t.Fatal("expected HasSavedPassword to be true")
	}
	if val, err := secrets.Get("p1.password"); err != nil || string(val) != "secret-123" {
		t.Fatalf("secrets password = %q, err = %v", val, err)
	}
	// Editing without entering password preserves existing saved password when identity unchanged.
	profile.Name = "Campus Renamed"
	profile.Remember = true
	if err := service.SaveProfileWithPassword(profile, ""); err != nil {
		t.Fatal(err)
	}
	if !service.HasSavedPassword("p1") {
		t.Fatal("expected saved password to persist across non-identity edit")
	}
	if err := service.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)
	if seenPassword != "secret-123" {
		t.Fatalf("connector got password %q, want secret-123", seenPassword)
	}
	// Disconnect and turn off Remember -> clears saved password.
	if err := service.Disconnect("p1", false); err != nil {
		t.Fatal(err)
	}
	profile.Remember = false
	if err := service.SaveProfileWithPassword(profile, ""); err != nil {
		t.Fatal(err)
	}
	if service.HasSavedPassword("p1") {
		t.Fatal("expected saved password to be cleared when Remember turned off")
	}
}

func TestSaveProfileWithPasswordInMemoryWhenSecretsUnavailable(t *testing.T) {
	var seenPassword string
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		seenPassword = settings.Password
		return gateway{label: "A"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfileWithPassword(store.Profile{
		ID: "p1", Name: "Mem", Gateway: "vpn.example.org", Method: "auth/psw", Username: "bob",
	}, "mem-pass"); err != nil {
		t.Fatal(err)
	}
	if !service.HasSavedPassword("p1") {
		t.Fatal("expected in-memory password to report saved")
	}
	if err := service.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)
	if seenPassword != "mem-pass" {
		t.Fatalf("got password %q, want mem-pass", seenPassword)
	}
}

func TestDetectGatewayRejectsSensitiveURLWithoutLoggingIt(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if _, err := service.DetectGateway(t.Context(), "https://account:private@vpn.example.org:8443/callback?ticket=sample"); err == nil {
		t.Fatal("gateway with credentials and query was accepted")
	}
	logs := service.Logs().FormatAll()
	if !strings.Contains(logs, "vpn.example.org:8443") || strings.Contains(logs, "account") || strings.Contains(logs, "private") ||
		strings.Contains(logs, "callback") || strings.Contains(logs, "ticket") {
		t.Fatalf("unexpected discovery logs: %s", logs)
	}
}

func TestSaveProfileRejectsInvalidGatewayBeforeChangingCredentials(t *testing.T) {
	for _, protocol := range []string{store.ProtocolATrust, store.ProtocolEasyConnect} {
		t.Run(protocol, func(t *testing.T) {
			secrets := newMemorySecrets()
			service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			profile := store.Profile{ID: "p1", Name: "Campus", Protocol: protocol, Gateway: " vpn.example.org:8443/ "}
			if err := service.SaveProfileWithPassword(profile, "saved"); err != nil {
				t.Fatal(err)
			}
			profile = service.State().Profiles[0].Profile
			if profile.Gateway != "https://vpn.example.org:8443" {
				t.Fatalf("normalized gateway = %q", profile.Gateway)
			}
			for _, invalid := range []string{
				"[::1]:443", "2001:db8::1", "vpn.example.org:0", "vpn.example.org:65536", "vpn.example.org:", "https://user@vpn.example.org",
				"vpn..example.org", "vpn,example.org", ".example.org", "-vpn.example.org", "192.0.2.999", strings.Repeat("a", 64) + ".example.org",
			} {
				next := profile
				next.Gateway = invalid
				if err := service.SaveProfile(next); err == nil {
					t.Errorf("accepted invalid gateway %q", invalid)
				}
			}
			if got := service.State().Profiles[0].Gateway; got != profile.Gateway || !service.HasSavedPassword(profile.ID) {
				t.Fatalf("invalid edit affected saved profile, gateway = %q", got)
			}
		})
	}
}

func TestStartAutoLoginAndDetectGateway(t *testing.T) {
	var mu sync.Mutex
	connected := make(map[string]int)
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		mu.Lock()
		connected[settings.Username]++
		mu.Unlock()
		return gateway{label: settings.Username}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	service.SetDetector(func(_ context.Context, gw string) (vpn.GatewayAuth, error) {
		return vpn.GatewayAuth{DefaultDomain: "local", Options: []vpn.AuthOption{{AuthType: "auth/psw", LoginDomain: "local", AuthName: "密码", Supported: true}}}, nil
	})
	config, err := service.DetectGateway(context.Background(), "vpn.example.org")
	if err != nil || config.DefaultDomain != "local" || len(config.Options) != 1 || config.Options[0].AuthType != "auth/psw" {
		t.Fatalf("DetectGateway = (%+v, %v)", config, err)
	}

	if err := service.SaveProfileWithPassword(store.Profile{ID: "auto", Name: "Auto", Gateway: "vpn.example.org", Username: "auto", AutoLogin: true}, "test-password"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{ID: "manual", Name: "Manual", Gateway: "vpn.example.org", Username: "manual", AutoLogin: false}); err != nil {
		t.Fatal(err)
	}
	service.StartAutoLogin()
	// Calling again while connecting/online should not launch duplicate login.
	service.StartAutoLogin()

	deadline := time.After(3 * time.Second)
	for {
		state := service.State()
		if state.Profiles[0].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("auto-login profile did not come online")
		}
	}
	if service.State().Profiles[1].Status != app.Offline {
		t.Fatal("manual profile should remain offline")
	}
	mu.Lock()
	autoCount := connected["auto"]
	manualCount := connected["manual"]
	mu.Unlock()
	if autoCount != 1 || manualCount != 0 {
		t.Fatalf("unexpected connect counts: auto=%d manual=%d", autoCount, manualCount)
	}
}

func TestSettingsValidationAndRoutingBehavior(t *testing.T) {
	directListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directListener.Close()
	go func() {
		for {
			c, err := directListener.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "D")
			_ = c.Close()
		}
	}()

	matchedIP := netip.MustParseAddr("192.0.2.50")
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{
			label: "T",
			resources: []routing.Resource{
				{AppID: "app1", AppName: "测试应用", First: matchedIP, Last: matchedIP, FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	// Validation checks
	for _, bad := range []store.Settings{
		{ListenAddress: "0.0.0.0", SOCKSPort: 1080, HealthCheckIntervalSeconds: 60},
		{ListenAddress: "127.0.0.1", SOCKSPort: 0, HealthCheckIntervalSeconds: 60},
		{ListenAddress: "127.0.0.1", SOCKSPort: 1080, HealthCheckIntervalSeconds: 5},
	} {
		if err := service.UpdateSettings(bad); err == nil {
			t.Fatalf("expected validation error for %+v", bad)
		}
	}

	if err := service.UpdateSettings(store.Settings{
		ListenAddress:              "localhost",
		SOCKSPort:                  2080,
		SOCKSEnabled:               store.BoolPtr(false),
		HealthCheckIntervalSeconds: 30,
		AutoReconnect:              store.BoolPtr(false),
	}); err != nil {
		t.Fatal(err)
	}
	gotSettings := service.Settings()
	if gotSettings.ListenAddress != "localhost" || gotSettings.SOCKSPort != 2080 ||
		gotSettings.IsSOCKSEnabled() || gotSettings.HealthCheckIntervalSeconds != 30 ||
		gotSettings.IsAutoReconnect() {
		t.Fatalf("unexpected persisted settings: %+v", gotSettings)
	}

	if err := service.SaveProfile(store.Profile{ID: "A", Name: "A", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unmatched: HTTP -> direct; SOCKS5 -> ErrUnmatched
	if _, err := service.DialSOCKSContext(ctx, "tcp", directListener.Addr().String()); !errors.Is(err, routing.ErrUnmatched) {
		t.Fatalf("SOCKS unmatched = %v, want ErrUnmatched", err)
	}
	httpConn, err := service.DialHTTPContext(ctx, "tcp", directListener.Addr().String())
	if err != nil {
		t.Fatalf("HTTP unmatched failed: %v", err)
	}
	var b [1]byte
	_, _ = io.ReadFull(httpConn, b[:])
	httpConn.Close()
	if b[0] != 'D' {
		t.Fatalf("expected direct reply D, got %q", b[:])
	}

	// Matched enabled app: both HTTP and SOCKS5 -> tunnel
	for _, fn := range []func(context.Context, string, string) (net.Conn, error){service.DialHTTPContext, service.DialSOCKSContext} {
		tunConn, err := fn(ctx, "tcp", "192.0.2.50:443")
		if err != nil {
			t.Fatalf("matched dial failed: %v", err)
		}
		tunConn.Close()
	}
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestSOCKSManagerDynamicLifecycle(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	mgr := app.NewSOCKSManager(service)
	defer mgr.Close()

	p1 := reserveFreePort(t)
	s1 := store.Settings{
		ListenAddress:              "127.0.0.1",
		SOCKSPort:                  p1,
		SOCKSEnabled:               store.BoolPtr(true),
		HealthCheckIntervalSeconds: 60,
		AutoReconnect:              store.BoolPtr(true),
	}
	if err := mgr.Apply(s1); err != nil {
		t.Fatal(err)
	}
	if !mgr.Enabled() || mgr.Address() == "" || mgr.Error() != "" {
		t.Fatalf("unexpected SOCKSManager state: enabled=%t addr=%q err=%q", mgr.Enabled(), mgr.Address(), mgr.Error())
	}
	firstAddr := mgr.Address()
	// Verify SOCKS5 dialer reaches the listener.
	dialer, err := proxy.SOCKS5("tcp", firstAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dialer.(proxy.ContextDialer).DialContext(context.Background(), "tcp", "192.0.2.1:80"); err == nil {
		t.Fatal("expected unmatched target to be rejected")
	}

	// Re-applying same target keeps listener running.
	if err := mgr.Apply(s1); err != nil || mgr.Address() != firstAddr {
		t.Fatalf("re-apply failed: err=%v addr=%q", err, mgr.Address())
	}

	// Switching to a new port restarts on new port.
	p2 := reserveFreePort(t)
	s2 := s1
	s2.SOCKSPort = p2
	if err := mgr.Apply(s2); err != nil {
		t.Fatal(err)
	}
	if mgr.Address() == firstAddr || !strings.Contains(mgr.Address(), ":") {
		t.Fatalf("expected updated address, got %q", mgr.Address())
	}

	// Port conflict reports error cleanly.
	occupy, err := net.Listen("tcp4", mgr.Address())
	if err == nil {
		occupy.Close()
		t.Fatal("expected port to be occupied by SOCKSManager")
	}
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	conflictSettings := s1
	conflictSettings.SOCKSPort = blocker.Addr().(*net.TCPAddr).Port
	if err := mgr.Apply(conflictSettings); err == nil || mgr.Enabled() || mgr.Error() == "" {
		t.Fatalf("expected bind error, got err=%v enabled=%t msg=%q", err, mgr.Enabled(), mgr.Error())
	}

	// Disabling stops cleanly.
	disabled := s1
	disabled.SOCKSEnabled = store.BoolPtr(false)
	if err := mgr.Apply(disabled); err != nil {
		t.Fatal(err)
	}
	if mgr.Enabled() || mgr.Address() != "" || mgr.Error() != "" {
		t.Fatalf("expected disabled state, got enabled=%t addr=%q err=%q", mgr.Enabled(), mgr.Address(), mgr.Error())
	}
}

func TestSetAllEnabled(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	service, err := app.Open(cfgPath, nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{
			label: "A",
			resources: []routing.Resource{
				{AppID: "app1", AppName: "App 1", Domain: "one.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "app1", AppName: "App 1", Domain: "one-alt.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
				{AppID: "app2", AppName: "App 2", Domain: "two.test", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
			},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfile(store.Profile{ID: "p1", Name: "Campus", Gateway: "vpn.example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	waitForOnline(t, service)

	if err := service.SetAllEnabled("missing", false); err == nil {
		t.Fatal("expected error for unknown profile")
	}

	if err := service.SetAllEnabled("p1", false); err != nil {
		t.Fatal(err)
	}
	persisted, err := store.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !persisted.Profiles[0].Disabled["app1"] || !persisted.Profiles[0].Disabled["app2"] {
		t.Fatalf("expected both apps disabled on disk, got %+v", persisted.Profiles[0].Disabled)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, addr := range []string{"one.test:443", "one-alt.test:443", "two.test:443"} {
		if _, err := service.DialContext(ctx, "tcp", addr); !errors.Is(err, routing.ErrDisabled) {
			t.Fatalf("DialContext(%s) = %v, want ErrDisabled", addr, err)
		}
	}

	if err := service.SetAllEnabled("p1", true); err != nil {
		t.Fatal(err)
	}
	persisted, err = store.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Profiles[0].Disabled) != 0 {
		t.Fatalf("expected all apps enabled on disk, got %+v", persisted.Profiles[0].Disabled)
	}
	for _, addr := range []string{"one.test:443", "two.test:443"} {
		c, err := service.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("DialContext(%s) after re-enable failed: %v", addr, err)
		}
		c.Close()
	}

	logs := service.Logs().Entries()
	var sawDisableLog, sawEnableLog bool
	for _, entry := range logs {
		if strings.Contains(entry.Message, "接入点「Campus」已全部停用 2 个应用") {
			sawDisableLog = true
		}
		if strings.Contains(entry.Message, "接入点「Campus」已全部启用 2 个应用") {
			sawEnableLog = true
		}
	}
	if !sawDisableLog || !sawEnableLog {
		t.Fatalf("expected summary logs for SetAllEnabled, got %+v", logs)
	}
}

func TestConnectAllAndDisconnectAll(t *testing.T) {
	secrets := newMemorySecrets()
	var mu sync.Mutex
	connectCalls := make(map[string]int)
	challengeStarted := make(chan struct{}, 1)

	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		mu.Lock()
		connectCalls[settings.Username]++
		mu.Unlock()
		if settings.Username == "pending" {
			select {
			case challengeStarted <- struct{}{}:
			default:
			}
			_, err := ask(ctx, vpn.Challenge{Kind: "code"})
			return nil, err
		}
		return gateway{label: settings.Username}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfileWithPassword(store.Profile{
		ID: "p_saved", Name: "Saved", Gateway: "vpn.example.org", Method: "auth/psw", Username: "saved", Remember: true,
	}, "pw1"); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{
		ID: "p_nosaved", Name: "NoSaved", Gateway: "vpn.example.org", Method: "auth/psw", Username: "nosaved",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{
		ID: "p_sms", Name: "SMS", Gateway: "vpn.example.org", Method: "auth/sms", Username: "sms",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{
		ID: "p_already", Name: "Already", Gateway: "vpn.example.org", Method: "auth/sms", Username: "already",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p_already", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		if service.State().Profiles[3].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("p_already did not come online")
		}
	}

	started := service.ConnectAll()
	if started != 2 {
		t.Fatalf("ConnectAll() started = %d, want 2", started)
	}

	deadline = time.After(3 * time.Second)
	for {
		state := service.State()
		if state.Profiles[0].Status == app.Online && state.Profiles[2].Status == app.Online && state.Profiles[3].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatalf("ConnectAll profiles did not come online: %+v", state.Profiles)
		}
	}
	if service.State().Profiles[1].Status != app.Offline {
		t.Fatalf("p_nosaved should remain Offline, got %v", service.State().Profiles[1].Status)
	}
	mu.Lock()
	alreadyCount := connectCalls["already"]
	nosavedCount := connectCalls["nosaved"]
	mu.Unlock()
	if alreadyCount != 1 || nosavedCount != 0 {
		t.Fatalf("unexpected connect counts: already=%d nosaved=%d", alreadyCount, nosavedCount)
	}

	// Add a profile stuck in Connecting (waiting on challenge) and verify DisconnectAll(false) stops both Online and Connecting.
	if err := service.SaveProfile(store.Profile{
		ID: "p_pending", Name: "Pending", Gateway: "vpn.example.org", Method: "auth/sms", Username: "pending",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p_pending", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-challengeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("pending profile did not enter challenge")
	}

	if err := service.DisconnectAll(false); err != nil {
		t.Fatal(err)
	}
	for _, p := range service.State().Profiles {
		if p.Status != app.Offline || p.Pending != nil {
			t.Fatalf("expected profile %s offline with no pending prompt, got %+v", p.ID, p)
		}
	}
	if !service.HasSavedPassword("p_saved") {
		t.Fatal("DisconnectAll(false) should keep saved password")
	}

	// Save another offline profile with a password; DisconnectAll(true) should only forget connected/connecting profiles.
	if err := service.SaveProfileWithPassword(store.Profile{
		ID: "p_offline_saved", Name: "OfflineSaved", Gateway: "vpn.example.org", Method: "auth/psw", Username: "offsaved", Remember: true,
	}, "pw2"); err != nil {
		t.Fatal(err)
	}
	if err := service.Connect("p_saved", ""); err != nil {
		t.Fatal(err)
	}
	deadline = time.After(3 * time.Second)
	for {
		if service.State().Profiles[0].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("p_saved did not come online")
		}
	}
	if err := service.DisconnectAll(true); err != nil {
		t.Fatal(err)
	}
	if service.HasSavedPassword("p_saved") {
		t.Fatal("DisconnectAll(true) should forget p_saved credentials")
	}
	if !service.HasSavedPassword("p_offline_saved") {
		t.Fatal("DisconnectAll(true) should not forget already-offline profile credentials")
	}
}

func TestServiceSubscribeFanOutAndUnsubscribe(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	const numSubscribers = 5
	subs := make([]<-chan struct{}, numSubscribers)
	unsubs := make([]func(), numSubscribers)
	for i := range numSubscribers {
		subs[i], unsubs[i] = service.Subscribe()
	}

	// Also ensure legacy Changes() receives notifications alongside Subscribe().
	legacyCh := service.Changes()
	drain := func(ch <-chan struct{}) {
		for {
			select {
			case <-ch:
			default:
				return
			}
		}
	}
	drain(legacyCh)

	if err := service.SaveProfile(store.Profile{
		ID:       "fanout-1",
		Name:     "Fanout",
		Gateway:  "vpn.example.org",
		Method:   "auth/psw",
		Username: "alice",
	}); err != nil {
		t.Fatal(err)
	}

	for i, ch := range subs {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d did not receive SaveProfile notification", i)
		}
	}
	select {
	case <-legacyCh:
	case <-time.After(time.Second):
		t.Fatal("legacy Changes() did not receive SaveProfile notification")
	}

	// Unsubscribe subscriber 0 twice (must be idempotent and safe).
	unsubs[0]()
	unsubs[0]()

	// Concurrent notifications and unsubscriptions.
	var wg sync.WaitGroup
	for i := 1; i < numSubscribers; i++ {
		wg.Add(1)
		go func(idx int, ch <-chan struct{}, unsub func()) {
			defer wg.Done()
			defer unsub()
			received := 0
			deadline := time.After(2 * time.Second)
			for received < 10 {
				select {
				case <-ch:
					received++
				case <-deadline:
					t.Errorf("subscriber %d timed out after %d notifications", idx, received)
					return
				}
			}
		}(i, subs[i], unsubs[i])
	}

	for i := range 20 {
		if err := service.SaveProfile(store.Profile{
			ID:       "fanout-1",
			Name:     "Fanout",
			Gateway:  "vpn.example.org",
			Method:   "auth/psw",
			Username: "alice",
			Domain:   string(rune('a' + (i % 26))),
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	wg.Wait()

	// Unsubscribed channel 0 must not receive further notifications.
	drain(subs[0])
	if err := service.SaveProfile(store.Profile{
		ID:       "fanout-2",
		Name:     "Fanout2",
		Gateway:  "vpn2.example.org",
		Method:   "auth/psw",
		Username: "bob",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-subs[0]:
		t.Fatal("unsubscribed channel should not receive notifications")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestEasyConnectProfileNormalizationAndProtocolSwitch(t *testing.T) {
	secrets := newMemorySecrets()
	gotSettings := make(chan vpn.Settings, 2)
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		gotSettings <- settings
		return gateway{label: "EC"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	// Invalid HID MAC or HID value must be rejected on save.
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p-bad",
		Name:     "Bad MAC",
		Protocol: "EasyConnect",
		Gateway:  "ec.example.edu",
		HIDMAC:   "invalid-mac",
	}, "s3cr3t"); err == nil {
		t.Fatal("expected error for invalid HID MAC")
	}
	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p-bad-hid",
		Name:     "Bad HID",
		Protocol: "EasyConnect",
		Gateway:  "ec.example.edu",
		HID:      "bad hid",
	}, "s3cr3t"); err == nil {
		t.Fatal("expected error for invalid HID value")
	}

	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p1",
		Name:     "Campus EC",
		Protocol: "EasyConnect",
		Gateway:  "ec.example.edu",
		Method:   "auth/cas",
		Phone:    "13800138000",
		Domain:   "cas",
		Username: "alice",
	}, "s3cr3t"); err != nil {
		t.Fatal(err)
	}
	st := service.State()
	if len(st.Profiles) != 1 {
		t.Fatalf("expected 1 profile, got %+v", st.Profiles)
	}
	p := st.Profiles[0].Profile
	if p.Protocol != store.ProtocolEasyConnect || p.Method != "auth/psw" || p.Phone != "" || p.Domain != "" || !p.Remember {
		t.Fatalf("unexpected normalized EasyConnect profile: %+v", p)
	}
	if !service.HasSavedPassword("p1") {
		t.Fatal("expected EasyConnect password to be saved")
	}

	// Updating HID fields must preserve the saved password and normalize MAC separators and HID.
	if err := service.SaveProfile(store.Profile{
		ID:          "p1",
		Name:        "Campus EC",
		Protocol:    store.ProtocolEasyConnect,
		Gateway:     "ec.example.edu",
		Username:    "alice",
		HID:         " 0123456789abcdef0123456789abcdef ",
		HIDMAC:      "02:AB:00:00:00:01",
		HIDHostname: " MY-PC ",
		HIDRegister: true,
		Remember:    true,
	}); err != nil {
		t.Fatal(err)
	}
	if !service.HasSavedPassword("p1") {
		t.Fatal("updating HID fields should not clear saved password")
	}
	if got := service.State().Profiles[0].Profile.HID; got != "0123456789ABCDEF0123456789ABCDEF" {
		t.Fatalf("stored HID = %q, want normalized uppercase value", got)
	}

	if err := service.Connect("p1", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case settings := <-gotSettings:
		if settings.Protocol != store.ProtocolEasyConnect {
			t.Fatalf("connector got protocol %q, want %q", settings.Protocol, store.ProtocolEasyConnect)
		}
		if settings.HID != "0123456789ABCDEF0123456789ABCDEF" || settings.HIDMAC != "02-ab-00-00-00-01" || settings.HIDHostname != "MY-PC" || !settings.HIDRegister {
			t.Fatalf("connector got unexpected HID settings: %+v", settings)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for connect")
	}
	waitForOnline(t, service)
	if err := service.Disconnect("p1", false); err != nil {
		t.Fatal(err)
	}

	// Switching protocol from EasyConnect back to aTrust must clear saved credentials and HID fields.
	if err := service.SaveProfile(store.Profile{
		ID:          "p1",
		Name:        "Campus aTrust",
		Protocol:    store.ProtocolATrust,
		Gateway:     "ec.example.edu",
		Method:      "auth/psw",
		Username:    "alice",
		HID:         "0123456789ABCDEF0123456789ABCDEF",
		HIDMAC:      "02-ab-00-00-00-01",
		HIDHostname: "MY-PC",
		HIDRegister: true,
		Remember:    true,
	}); err != nil {
		t.Fatal(err)
	}
	if service.HasSavedPassword("p1") {
		t.Fatal("expected saved password to be cleared when switching protocol")
	}
	after := service.State().Profiles[0].Profile
	if after.HID != "" || after.HIDMAC != "" || after.HIDHostname != "" || after.HIDRegister {
		t.Fatalf("expected HID fields cleared for aTrust, got %+v", after)
	}
}

func TestServiceChangePasswordUpdatesSecrets(t *testing.T) {
	secrets := newMemorySecrets()
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	if err := service.SaveProfileWithPassword(store.Profile{
		ID:       "p1",
		Name:     "Campus",
		Protocol: store.ProtocolEasyConnect,
		Gateway:  "ec.example.edu",
		Username: "alice",
		Remember: true,
	}, "old-pw"); err != nil {
		t.Fatal(err)
	}
	_ = secrets.Set("p1.session", []byte(`{"device_id":"dev-1","cookies":[{"name":"sid","value":"stale"},{"name":"trust","value":"keep"}]}`))

	var gotReq vpn.PasswordChangeRequest
	var gotProto string
	service.SetPasswordChanger(func(_ context.Context, s vpn.Settings, req vpn.PasswordChangeRequest, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) error {
		gotProto = s.Protocol
		gotReq = req
		return nil
	})
	if err := service.ChangePassword(context.Background(), "p1", "", "new-pw"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if gotProto != store.ProtocolEasyConnect || gotReq.OldPassword != "old-pw" || gotReq.NewPassword != "new-pw" {
		t.Fatalf("unexpected password change call: proto=%q req=%+v", gotProto, gotReq)
	}
	pw, _ := secrets.Get("p1.password")
	if string(pw) != "new-pw" {
		t.Fatalf("saved password = %q, want new-pw", string(pw))
	}
}
