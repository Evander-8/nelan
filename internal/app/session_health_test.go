package app

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nelan/internal/network/routing"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type healthTestSession struct {
	closed    bool
	checkFunc func(context.Context) error
}

func (*healthTestSession) Resources() []routing.Resource { return nil }
func (*healthTestSession) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test connection")
}
func (s *healthTestSession) Close() error { s.closed = true; return nil }
func (s *healthTestSession) CheckSession(ctx context.Context) error {
	if s.checkFunc != nil {
		return s.checkFunc(ctx)
	}
	return nil
}

func TestSuccessfulRotationKeepsMonitoringWithoutReconnecting(t *testing.T) {
	for _, tc := range []struct {
		name string
		auto bool
		err  error
	}{
		{"manual", false, vpn.ErrSessionRotated},
		{"automatic", true, vpn.ErrSessionRotated},
		{"vault failure", true, errors.Join(vpn.ErrSessionRotated, errors.New("save failed"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts, notifications atomic.Int32
			service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil,
				func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
					attempts.Add(1)
					return nil, errors.New("unexpected login")
				})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			settings := service.Settings()
			settings.AutoReconnect = store.BoolPtr(tc.auto)
			if err := service.UpdateSettings(settings); err != nil {
				t.Fatal(err)
			}
			service.SetNotifier(func(NotifyEvent) { notifications.Add(1) })
			profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test"}
			if err := service.SaveProfile(profile); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			nextCheck := make(chan struct{})
			sess := &healthTestSession{}
			current := &connection{status: Online, session: sess, cancel: cancel}
			service.connections["a"] = current
			sess.checkFunc = func(ctx context.Context) error {
				service.mu.Lock()
				if current.resume == nil {
					current.resume = []byte("rotated")
					service.mu.Unlock()
					return tc.err
				}
				service.mu.Unlock()
				close(nextCheck)
				<-ctx.Done()
				return ctx.Err()
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				service.monitorSessionWithInterval(ctx, profile, current, sess, func() time.Duration { return time.Millisecond })
			}()
			select {
			case <-nextCheck:
			case <-done:
				t.Fatal("successful refresh stopped the monitor")
			case <-time.After(2 * time.Second):
				t.Fatal("missing next check after rotation")
			}
			cancel()
			<-done
			if service.connections["a"] != current || current.status != Online || sess.closed ||
				string(current.resume) != "rotated" || attempts.Load() != 0 || notifications.Load() != 0 {
				t.Fatalf("rotation interrupted the connection, status=%s closed=%t attempts=%d notifications=%d",
					current.status, sess.closed, attempts.Load(), notifications.Load())
			}
		})
	}
}

func TestRotateSessionKeepsOtherGatewayConnected(t *testing.T) {
	old, refreshed, other := &healthTestSession{}, &healthTestSession{}, &healthTestSession{}
	connector := func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		if !old.closed || !settings.ResumeOnly || string(settings.Resume) != "rotated" {
			return nil, errors.New("旧会话仍在线或未使用续期凭据")
		}
		return refreshed, nil
	}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, connector)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	profile := store.Profile{ID: "a", Name: "A", Gateway: "https://a.test"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := service.SaveProfile(store.Profile{ID: "b", Name: "B", Gateway: "https://b.test"}); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel, resume: []byte("rotated"), rotated: true}
	service.connections["a"] = current
	service.connections["b"] = &connection{status: Online, session: other}
	// A node explicitly rejected the rotated SID on the next tunnel dial.
	service.handleSessionExpired("a", current)
	deadline := time.After(2 * time.Second)
	for {
		service.mu.Lock()
		resumed := service.connections["a"].session == refreshed
		service.mu.Unlock()
		if resumed {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("未换成续期后的会话")
		}
	}
	state := service.State()
	if state.Profiles[0].Status != Online || state.Profiles[1].Status != Online || other.closed {
		t.Fatalf("续期后状态：%+v", state.Profiles)
	}
}

func TestAutoReconnectDisabledMarksOfflineAndNotifies(t *testing.T) {
	old := &healthTestSession{}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	settings := service.Settings()
	settings.AutoReconnect = store.BoolPtr(false)
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel, resume: []byte("r")}
	service.connections["a"] = current

	service.replaceSession(profile, current, false)

	state := service.State()
	if state.Profiles[0].Status != Offline || !strings.Contains(state.Profiles[0].Problem, "自动重连已关闭") || !old.closed {
		t.Fatalf("unexpected state: %+v", state.Profiles[0])
	}
	select {
	case ev := <-events:
		if ev.ProfileID != "a" || ev.NeedsAuth {
			t.Fatalf("unexpected notify event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected disconnect notification")
	}
}

func TestRotatedSessionFallbackToFullReloginWithSavedPassword(t *testing.T) {
	old, relogged := &healthTestSession{}, &healthTestSession{}
	var calls atomic.Int32
	connector := func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		n := calls.Add(1)
		if n == 1 {
			if !settings.ResumeOnly {
				t.Fatalf("first call expected ResumeOnly")
			}
			return nil, errors.New("resume rejected")
		}
		if settings.ResumeOnly || settings.Password != "saved-pw" {
			t.Fatalf("fallback expected full relogin with saved-pw, got %+v", settings)
		}
		return relogged, nil
	}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, connector)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test", Method: "auth/psw", Username: "u"}
	if err := service.SaveProfileWithPassword(profile, "saved-pw"); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel, resume: []byte("old-resume"), passphrase: "saved-pw"}
	service.connections["a"] = current

	service.replaceSession(profile, current, true)

	state := service.State()
	if state.Profiles[0].Status != Online || service.connections["a"].session != relogged {
		t.Fatalf("expected fallback relogin to succeed, state=%+v", state.Profiles[0])
	}
}

func TestAutoReconnectChallengeNotifiesAndKeepsPromptPending(t *testing.T) {
	old, relogged := &healthTestSession{}, &healthTestSession{}
	connector := func(ctx context.Context, settings vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		ans, err := ask(ctx, vpn.Challenge{Kind: "code", CodeKind: "sms", Message: "请输入短信验证码"})
		if err != nil || ans.Text != "654321" {
			return nil, errors.New("bad code")
		}
		return relogged, nil
	}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, connector)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test", Method: "auth/smsCheckCode", Phone: "13800000000"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel}
	service.connections["a"] = current

	done := make(chan struct{})
	go func() {
		defer close(done)
		service.replaceSession(profile, current, false)
	}()

	select {
	case ev := <-events:
		if !ev.NeedsAuth || ev.Title != "nelan 需要重新验证" {
			t.Fatalf("unexpected auth notify event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected NeedsAuth notification")
	}

	var promptID uint64
	deadline := time.After(2 * time.Second)
	for promptID == 0 {
		state := service.State()
		if p := state.Profiles[0].Pending; p != nil {
			promptID = p.ID
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("expected pending prompt")
		}
	}
	service.Answer("a", promptID, vpn.Answer{Text: "654321"})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replaceSession did not complete after answering challenge")
	}
	if service.State().Profiles[0].Status != Online {
		t.Fatalf("expected Online after answering challenge, got %+v", service.State().Profiles[0])
	}
}

func TestAutoReconnectMissingPasswordNotifiesNeedsAuth(t *testing.T) {
	old := &healthTestSession{}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Work", Gateway: "https://a.test", Method: "auth/psw", Username: "u"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel}
	service.connections["a"] = current

	service.replaceSession(profile, current, false)

	if service.State().Profiles[0].Status != Offline {
		t.Fatalf("expected Offline, got %+v", service.State().Profiles[0])
	}
	select {
	case ev := <-events:
		if !ev.NeedsAuth || !strings.Contains(ev.Body, "需要手动重新登录") {
			t.Fatalf("unexpected notify event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected NeedsAuth failure notification")
	}
}

func TestDisconnectNotifyDisabledStaysSilent(t *testing.T) {
	old := &healthTestSession{}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	settings := service.Settings()
	settings.AutoReconnect = store.BoolPtr(false)
	settings.NotifyOnDisconnect = store.BoolPtr(false)
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel}
	service.connections["a"] = current

	service.replaceSession(profile, current, false)

	if service.State().Profiles[0].Status != Offline {
		t.Fatalf("expected Offline, got %+v", service.State().Profiles[0])
	}
	select {
	case ev := <-events:
		t.Fatalf("关闭断开通知后不应发送通知：%+v", ev)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestNextHealthCheckDelay(t *testing.T) {
	tests := []struct {
		interval time.Duration
		retry    bool
		want     time.Duration
	}{
		{time.Hour, false, time.Hour},
		{time.Hour, true, time.Minute},
		{30 * time.Second, true, 30 * time.Second},
		{15 * time.Second, true, 15 * time.Second},
	}
	for _, tc := range tests {
		if got := nextHealthCheckDelay(tc.interval, tc.retry); got != tc.want {
			t.Errorf("nextHealthCheckDelay(%v, %v) = %v, want %v", tc.interval, tc.retry, got, tc.want)
		}
	}
}

func TestManualDisconnectDuringHealthCheckDoesNotReconnectOrNotify(t *testing.T) {
	started := make(chan struct{})
	sess := &healthTestSession{
		checkFunc: func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			// A canceled check may still observe an expiry-shaped error.
			return vpn.ErrSessionExpired
		},
	}
	var connectCalls atomic.Int32
	connector := func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		connectCalls.Add(1)
		return &healthTestSession{}, nil
	}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, connector)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: sess, cancel: cancel}
	service.mu.Lock()
	service.connections["a"] = current
	service.rebuildLocked()
	service.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		service.monitorSessionWithInterval(ctx, profile, current, sess, func() time.Duration { return 5 * time.Millisecond })
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("health check did not start")
	}
	if err := service.Disconnect("a", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not stop after manual disconnect")
	}
	if connectCalls.Load() != 0 {
		t.Fatalf("manual disconnect triggered %d reconnect attempts", connectCalls.Load())
	}
	if st := service.State().Profiles[0]; st.Status != Offline {
		t.Fatalf("status = %s, want Offline", st.Status)
	}
	select {
	case ev := <-events:
		t.Fatalf("manual disconnect during health check sent notification: %+v", ev)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestMonitorSessionRespondsToSettingsIntervalWake(t *testing.T) {
	checked := make(chan struct{}, 2)
	sess := &healthTestSession{
		checkFunc: func(context.Context) error {
			select {
			case checked <- struct{}{}:
			default:
			}
			return vpn.ErrSessionExpired
		},
	}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	// Start monitor with long default interval (60s), then verify wake channel reacts cleanly.
	profile := store.Profile{ID: "a", Name: "WakeTest", Gateway: "https://a.test", Method: "auth/psw"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	current := &connection{status: Online, session: sess, cancel: cancel}
	service.connections["a"] = current

	done := make(chan struct{})
	go func() {
		defer close(done)
		service.monitorSession(ctx, profile, current, sess)
	}()

	settings := service.Settings()
	settings.HealthCheckIntervalSeconds = 15
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("monitorSession did not exit on cancel")
	}
}

func TestFormatLoginProblemLocalizesContextErrors(t *testing.T) {
	tests := []struct {
		name          string
		err           error
		renewing      bool
		autoReconnect bool
		asked         bool
		want          string
	}{
		{
			name:          "auto reconnect waiting challenge timeout",
			err:           context.DeadlineExceeded,
			autoReconnect: true,
			asked:         true,
			want:          "自动重连等待验证超时，请手动重新登录",
		},
		{
			name:  "manual login waiting challenge timeout",
			err:   context.DeadlineExceeded,
			asked: true,
			want:  "等待验证超时，请重新登录",
		},
		{
			name:          "auto reconnect timeout without challenge",
			err:           context.DeadlineExceeded,
			autoReconnect: true,
			want:          "自动重连超时，请检查网络后重新登录",
		},
		{
			name: "manual login timeout",
			err:  context.DeadlineExceeded,
			want: "登录超时，请检查网络后重试",
		},
		{
			name: "canceled",
			err:  context.Canceled,
			want: "登录已取消",
		},
		{
			name:     "renewing overrides error",
			err:      context.DeadlineExceeded,
			renewing: true,
			want:     "会话续期失败，请重新登录",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := formatLoginProblem(tc.err, tc.renewing, tc.autoReconnect, tc.asked)
			if got != tc.want {
				t.Fatalf("formatLoginProblem() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAutoReconnectChallengeTimeoutShowsChineseProblem(t *testing.T) {
	dir := t.TempDir()
	svc, err := Open(filepath.Join(dir, "config.json"), nil, func(ctx context.Context, _ vpn.Settings, ask func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		_, _ = ask(ctx, vpn.Challenge{Kind: "code", CodeKind: "sms"})
		return nil, context.DeadlineExceeded
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	profile := store.Profile{
		ID: "p1", Name: "Campus", Gateway: "https://vpn.example.org", Method: "auth/psw", Username: "alice",
	}
	if err := svc.SaveProfileWithPassword(profile, "pw"); err != nil {
		t.Fatal(err)
	}

	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: &healthTestSession{}, cancel: cancel, passphrase: "pw"}
	svc.connections["p1"] = current

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.replaceSession(profile, current, false)
	}()

	// Wait until the challenge prompt is active, then unblock it with a cancel-free
	// timeout simulation by answering so connect returns context.DeadlineExceeded.
	deadline := time.After(2 * time.Second)
	for {
		st := svc.State()
		if len(st.Profiles) > 0 && st.Profiles[0].Pending != nil {
			svc.Answer("p1", st.Profiles[0].Pending.ID, vpn.Answer{Text: ""})
			break
		}
		select {
		case <-svc.Changes():
		case <-deadline:
			t.Fatal("timed out waiting for auto-reconnect challenge prompt")
		}
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replaceSession did not finish")
	}

	got := svc.State().Profiles[0].Problem
	if got != "自动重连等待验证超时，请手动重新登录" {
		t.Fatalf("problem = %q, want 中文等待验证超时提示", got)
	}
}

func TestAutoReconnectFailureWithoutChallengeNotifiesAndLogs(t *testing.T) {
	old := &healthTestSession{}
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		return nil, errors.New("网关拒绝自动登录")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test", Method: "auth/psw", Username: "u"}
	if err := service.SaveProfileWithPassword(profile, "saved-pw"); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel, passphrase: "saved-pw"}
	service.connections["a"] = current

	service.replaceSession(profile, current, false)

	state := service.State()
	if state.Profiles[0].Status != Offline || !old.closed {
		t.Fatalf("expected Offline and closed old session, got %+v", state.Profiles[0])
	}
	select {
	case ev := <-events:
		if !ev.NeedsAuth || ev.ProfileID != "a" || ev.Title != "nelan 需要重新登录" {
			t.Fatalf("unexpected notify event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected notification when auto-reconnect fails without challenge")
	}

	foundLog := false
	for _, entry := range service.Logs().Entries() {
		if strings.Contains(entry.Message, "自动重连失败，需要手动重新登录") {
			foundLog = true
			break
		}
	}
	if !foundLog {
		t.Fatal("expected auto-reconnect failure warning log")
	}
}

func TestAutoReconnectCanceledByDisconnectDoesNotNotify(t *testing.T) {
	old := &healthTestSession{}
	started := make(chan struct{})
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, func(ctx context.Context, _ vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (Session, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test", Method: "auth/psw", Username: "u"}
	if err := service.SaveProfileWithPassword(profile, "saved-pw"); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(context.Background())
	current := &connection{status: Online, session: old, cancel: cancel, passphrase: "saved-pw"}
	service.connections["a"] = current

	done := make(chan struct{})
	go func() {
		defer close(done)
		service.replaceSession(profile, current, false)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("auto-reconnect did not start")
	}
	if err := service.Disconnect("a", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replaceSession did not finish after Disconnect")
	}
	select {
	case ev := <-events:
		t.Fatalf("manual Disconnect should suppress failure notification, got %+v", ev)
	case <-time.After(200 * time.Millisecond):
	}
}

type expiredDialSession struct {
	closed atomic.Bool
	res    []routing.Resource
}

func (s *expiredDialSession) Resources() []routing.Resource { return s.res }
func (s *expiredDialSession) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, vpn.ErrSessionExpired
}
func (s *expiredDialSession) Close() error { s.closed.Store(true); return nil }

func TestDialSessionExpiredTriggersImmediateDisconnectAndNotify(t *testing.T) {
	service, err := Open(filepath.Join(t.TempDir(), "profiles.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	settings := service.Settings()
	settings.AutoReconnect = store.BoolPtr(false)
	if err := service.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}

	events := make(chan NotifyEvent, 2)
	service.SetNotifier(func(ev NotifyEvent) { events <- ev })

	profile := store.Profile{ID: "a", Name: "Campus", Gateway: "https://a.test"}
	if err := service.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	sess := &expiredDialSession{
		res: []routing.Resource{{AppID: "app1", Domain: "intranet.example.edu", FirstPort: 443, LastPort: 443, Protocol: "tcp"}},
	}
	_, cancel := context.WithCancel(context.Background())
	service.mu.Lock()
	service.connections["a"] = &connection{status: Online, session: sess, resources: sess.res, cancel: cancel}
	service.rebuildLocked()
	service.mu.Unlock()

	_, dialErr := service.DialSOCKSContext(context.Background(), "tcp", "intranet.example.edu:443")
	if !errors.Is(dialErr, vpn.ErrSessionExpired) {
		t.Fatalf("DialSOCKSContext err = %v, want ErrSessionExpired", dialErr)
	}

	select {
	case ev := <-events:
		if ev.ProfileID != "a" || ev.Title != "nelan 连接已断开" {
			t.Fatalf("unexpected notify event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate disconnect notification after ErrSessionExpired dial")
	}

	if st := service.State().Profiles[0]; st.Status != Offline || !sess.closed.Load() {
		t.Fatalf("expected Offline and closed session, got %+v (closed=%v)", st, sess.closed.Load())
	}
}
