package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestSPAHealthRefresh(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, err := r.Cookie("sid")
		if err != nil || sid.Value != "original" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "renewed", Path: "/"})
		_, _ = io.WriteString(w, `{"code":0,"data":{"isLogin":1}}`)
	}))
	defer server.Close()
	addr := server.Listener.Addr().String()
	spa, err := newSPADialer("fc14116030915409", spaRandomDeviceID(), (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	spa.controllerAddr = addr
	h := sessionHealth{spa: true, gateway: addr, sid: "original", dial: spa.DialContext}
	if err := h.check(t.Context()); !errors.Is(err, ErrSessionRotated) || h.currentSID() != "renewed" {
		t.Fatalf("refresh: %v", err)
	}
	if err := h.check(t.Context()); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired: %v", err)
	}
}
