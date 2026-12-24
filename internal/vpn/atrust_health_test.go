package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

func TestCheckSessionReturnsFreshStateAndReportsExpiry(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != "original" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "refreshed", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()
	var saved auth.ClientAuthData
	health := sessionHealth{
		gateway: strings.TrimPrefix(gateway.URL, "https://"), sid: "original",
		data: auth.ClientAuthData{DeviceID: "device"}, dial: (&net.Dialer{}).DialContext,
		save: func(data []byte) error { return json.Unmarshal(data, &saved) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := health.check(ctx); !errors.Is(err, ErrSessionRotated) {
		t.Fatalf("SID 轮换时返回 %v", err)
	}
	if len(saved.Cookies) != 1 || saved.Cookies[0].Value != "refreshed" || saved.DeviceID != "device" {
		t.Fatal("轮换后的会话没有保存")
	}
	if err := health.check(ctx); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("失效会话返回 %v", err)
	}
}

func TestRefreshKeepsCSRFAndCookiesAcrossChecks(t *testing.T) {
	calls := 0
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" || r.URL.Query().Get("needTicket") != "0" {
			http.NotFound(w, r)
			return
		}
		calls++
		wantSID := fmt.Sprintf("sid-%d", calls-1)
		wantCSRF := ""
		if calls > 1 {
			wantCSRF = fmt.Sprintf("csrf-%d", calls-1)
		}
		cookie, err := r.Cookie("sid")
		if err != nil || cookie.Value != wantSID || r.Header.Get("x-csrf-token") != wantCSRF {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("sid-%d", calls), Path: "/"})
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":1,"security":{"csrfToken":"csrf-%d"}}}`, calls)
	}))
	defer gateway.Close()

	host := strings.TrimPrefix(gateway.URL, "https://")
	var saved []auth.ClientAuthData
	health := sessionHealth{
		gateway: host,
		sid:     "sid-0",
		data: auth.ClientAuthData{
			DeviceID: "device",
			Cookies:  []auth.Cookie{{Host: host, Scheme: "https", Name: "sid", Value: "sid-0"}},
		},
		dial: (&net.Dialer{}).DialContext,
		save: func(data []byte) error {
			var value auth.ClientAuthData
			if err := json.Unmarshal(data, &value); err != nil {
				return err
			}
			saved = append(saved, value)
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 1; i <= 2; i++ {
		if err := health.check(ctx); !errors.Is(err, ErrSessionRotated) {
			t.Fatalf("check %d = %v, want ErrSessionRotated", i, err)
		}
	}
	if calls != 2 {
		t.Fatalf("refresh calls = %d, want 2", calls)
	}
	if len(saved) != 2 || saved[1].DeviceID != "device" {
		t.Fatalf("saved snapshots = %+v", saved)
	}
	lastSID := ""
	for _, cookie := range saved[1].Cookies {
		if cookie.Name == "sid" {
			lastSID = cookie.Value
		}
	}
	if lastSID != "sid-2" {
		t.Fatalf("saved sid = %q, want sid-2", lastSID)
	}
}

func TestCheckSessionCancellationDoesNotPoisonControlSession(t *testing.T) {
	requested := make(chan struct{})
	var calls atomic.Int32
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			close(requested)
			<-r.Context().Done()
			return
		}
		cookie, _ := r.Cookie("sid")
		if cookie == nil || cookie.Value != "sid-0" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()

	host := strings.TrimPrefix(gateway.URL, "https://")
	health := sessionHealth{
		gateway: host,
		sid:     "sid-0",
		data:    auth.ClientAuthData{DeviceID: "device"},
		dial:    (&net.Dialer{}).DialContext,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- health.check(ctx) }()
	select {
	case <-requested:
	case <-time.After(2 * time.Second):
		t.Fatal("health request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled check = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("health check did not stop after cancel")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if err := health.check(ctx2); err != nil {
		t.Fatalf("follow-up check = %v, want nil", err)
	}
}

func TestSessionRotationSurvivesSaveFailure(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "refreshed", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()
	saveErr := errors.New("vault unavailable")
	h := sessionHealth{
		gateway: strings.TrimPrefix(gateway.URL, "https://"), sid: "original",
		data: auth.ClientAuthData{DeviceID: "device"}, dial: (&net.Dialer{}).DialContext,
		save: func([]byte) error { return saveErr },
	}
	if err := h.check(t.Context()); !errors.Is(err, ErrSessionRotated) || !errors.Is(err, saveErr) {
		t.Fatalf("expected both rotation and persistence failure, got %v", err)
	}
}

func TestSessionSnapshotAvailableDuringRefreshAndSave(t *testing.T) {
	requested, saving := make(chan struct{}), make(chan struct{})
	respond, finishSave := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requested)
		select {
		case <-respond:
		case <-ctx.Done():
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer gateway.Close()
	defer cancel()
	s := &Session{health: sessionHealth{
		gateway: strings.TrimPrefix(gateway.URL, "https://"), sid: "initial",
		data: auth.ClientAuthData{DeviceID: "device", Cookies: []auth.Cookie{{Name: "sid", Value: "initial"}}},
		dial: (&net.Dialer{}).DialContext,
		save: func([]byte) error {
			close(saving)
			select {
			case <-finishSave:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}}
	done := make(chan error, 1)
	go func() { done <- s.CheckSession(ctx) }()

	for _, phase := range []struct {
		ready, release chan struct{}
		wantSID        string
	}{{requested, respond, "initial"}, {saving, finishSave, "rotated"}} {
		select {
		case <-phase.ready:
		case err := <-done:
			t.Fatalf("refresh ended early: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// Disconnect and Close read ClientData while holding the service
		// lock that the save callback itself needs to acquire.
		read := make(chan bool, 1)
		go func() {
			raw, err := s.ClientData()
			var data auth.ClientAuthData
			read <- err == nil && json.Unmarshal(raw, &data) == nil && len(data.Cookies) == 1 &&
				data.Cookies[0].Value == phase.wantSID && s.currentSID() == phase.wantSID
		}()
		select {
		case ok := <-read:
			if !ok {
				t.Fatalf("inconsistent snapshot, want SID %q", phase.wantSID)
			}
		case <-time.After(time.Second):
			t.Fatalf("snapshot blocked during refresh (want SID %q)", phase.wantSID)
		}
		close(phase.release)
	}
	if err := <-done; !errors.Is(err, ErrSessionRotated) {
		t.Fatalf("refresh result = %v", err)
	}
}
