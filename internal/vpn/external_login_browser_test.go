package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client/authchallenge"
	"golang.org/x/net/websocket"
)

func TestMain(m *testing.M) {
	// Never launch a real system browser during unit tests unless a test explicitly injects a stub.
	captureExternalLoginFn = nil
	os.Exit(m.Run())
}

func TestReadDevToolsEndpointValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{"valid unix newline", "9222\n/devtools/browser/abc-123\n", "ws://127.0.0.1:9222/devtools/browser/abc-123"},
		{"valid windows crlf", "9222\r\n/devtools/browser/abc-456\r\n", "ws://127.0.0.1:9222/devtools/browser/abc-456"},
		{"invalid path prefix", "9222\n/evil/path\n", ""},
		{"empty browser id", "9222\n/devtools/browser/\n", ""},
		{"traversal browser id", "9222\n/devtools/browser/../page/1\n", ""},
		{"query in browser id", "9222\n/devtools/browser/abc?x=1\n", ""},
		{"fragment in browser id", "9222\n/devtools/browser/abc#frag\n", ""},
		{"port zero", "0\n/devtools/browser/abc\n", ""},
		{"port too large", "65536\n/devtools/browser/abc\n", ""},
		{"non-numeric port", "abc\n/devtools/browser/abc\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			exited := make(chan struct{})
			if tc.want == "" {
				close(exited)
			}
			got, err := readDevToolsEndpoint(t.Context(), dir, exited, time.Second)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("readDevToolsEndpoint(%q) = %q, want error", tc.content, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("readDevToolsEndpoint(%q) = %q, %v; want %q", tc.content, got, err, tc.want)
			}
		})
	}
}

func startFakeCDPServer(t *testing.T, handler func(ws *websocket.Conn)) (*websocket.Conn, <-chan struct{}) {
	t.Helper()
	done := make(chan struct{})
	var closeOnce sync.Once
	srv := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
		defer closeOnce.Do(func() { close(done) })
		handler(ws)
	}))
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	cfg, err := websocket.NewConfig(wsURL, "http://nelan-test.invalid")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, done
}

func TestCaptureExternalLoginCDPCASOrderingUppercaseAndExplicitPort(t *testing.T) {
	var (
		mu                 sync.Mutex
		commandOrder       []string
		sawNavigateURL     string
		sawFetchPattern    string
		sawPageAutoAttach  bool
		sawContinuedOther  bool
		sawAbortedCallback bool
	)

	conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
		for {
			var req struct {
				ID        int             `json:"id"`
				Method    string          `json:"method"`
				SessionID string          `json:"sessionId"`
				Params    json.RawMessage `json:"params"`
			}
			if err := websocket.JSON.Receive(ws, &req); err != nil {
				return
			}
			mu.Lock()
			if req.SessionID == "sess-page" {
				commandOrder = append(commandOrder, req.Method)
			}
			mu.Unlock()
			switch req.Method {
			case "Target.setAutoAttach":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				if req.SessionID == "" {
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-worker",
							"targetInfo": map[string]any{"type": "service_worker"},
						},
					})
					// Internal browser chrome page should not hijack primary navigation.
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-sidebar",
							"targetInfo": map[string]any{"type": "page", "url": "edge://sidebar"},
						},
					})
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-page",
							"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
						},
					})
				} else if req.SessionID == "sess-page" {
					mu.Lock()
					sawPageAutoAttach = true
					mu.Unlock()
				}
			case "Fetch.enable":
				var p struct {
					Patterns []struct {
						URLPattern string `json:"urlPattern"`
					} `json:"patterns"`
				}
				_ = json.Unmarshal(req.Params, &p)
				if req.SessionID == "sess-page" && len(p.Patterns) > 0 {
					mu.Lock()
					sawFetchPattern = p.Patterns[0].URLPattern
					mu.Unlock()
				}
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Runtime.runIfWaitingForDebugger", "Page.bringToFront":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Page.navigate":
				var p struct {
					URL string `json:"url"`
				}
				_ = json.Unmarshal(req.Params, &p)
				mu.Lock()
				sawNavigateURL = p.URL
				mu.Unlock()
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				_ = websocket.JSON.Send(ws, map[string]any{
					"method":    "Fetch.requestPaused",
					"sessionId": "sess-page",
					"params": map[string]any{
						"requestId": "req-other",
						"request":   map[string]any{"url": "https://other.example.org/passport/v1/auth/cas?ticket=ST-bad"},
					},
				})
				_ = websocket.JSON.Send(ws, map[string]any{
					"method":    "Fetch.requestPaused",
					"sessionId": "sess-page",
					"params": map[string]any{
						"requestId": "req-cas",
						"request":   map[string]any{"url": "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-999"},
					},
				})
			case "Fetch.continueRequest":
				mu.Lock()
				sawContinuedOther = true
				mu.Unlock()
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Fetch.failRequest":
				mu.Lock()
				sawAbortedCallback = true
				mu.Unlock()
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				return
			}
		}
	})

	// Uppercase gateway verifies case-insensitive pattern canonicalization.
	gateway, _ := url.Parse("https://VPN.Example.Org")
	login, _ := url.Parse("https://VPN.Example.Org/passport/v1/public/casLogin?sfDomain=cas1")
	got, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginCAS)
	_ = conn.Close()
	<-handlerDone

	if err != nil {
		t.Fatalf("captureExternalLoginCDP failed: %v", err)
	}
	if got != "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-999" {
		t.Fatalf("captured = %q", got)
	}
	if sawNavigateURL != login.String() {
		t.Fatalf("navigated URL = %q, want %q", sawNavigateURL, login.String())
	}
	if sawFetchPattern != "https://vpn.example.org*/passport/v1/auth/cas*" {
		t.Fatalf("fetch pattern = %q", sawFetchPattern)
	}
	if !sawPageAutoAttach || !sawContinuedOther || !sawAbortedCallback {
		t.Fatalf("expected pageAutoAttach=%v continue=%v abort=%v", sawPageAutoAttach, sawContinuedOther, sawAbortedCallback)
	}
	fetchIdx, resumeIdx, navIdx := -1, -1, -1
	for i, m := range commandOrder {
		switch m {
		case "Fetch.enable":
			fetchIdx = i
		case "Runtime.runIfWaitingForDebugger":
			resumeIdx = i
		case "Page.navigate":
			navIdx = i
		}
	}
	if fetchIdx < 0 || resumeIdx <= fetchIdx || navIdx <= fetchIdx {
		t.Fatalf("invalid CDP command order on primary page: %v", commandOrder)
	}
}

func TestCaptureExternalLoginCDPOAuth2CustomPortAndIPv4(t *testing.T) {
	conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
		for {
			var req struct {
				ID        int             `json:"id"`
				Method    string          `json:"method"`
				SessionID string          `json:"sessionId"`
				Params    json.RawMessage `json:"params"`
			}
			if err := websocket.JSON.Receive(ws, &req); err != nil {
				return
			}
			switch req.Method {
			case "Target.setAutoAttach":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				if req.SessionID == "" {
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-page",
							"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
						},
					})
				}
			case "Fetch.enable", "Runtime.runIfWaitingForDebugger", "Page.bringToFront":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Page.navigate":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				_ = websocket.JSON.Send(ws, map[string]any{
					"method":    "Fetch.requestPaused",
					"sessionId": "sess-page",
					"params": map[string]any{
						"requestId": "req-oauth2",
						"request":   map[string]any{"url": "https://192.0.2.10:8443/passport/v1/auth/httpsOauth2?code=abc-123"},
					},
				})
			case "Fetch.failRequest":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				return
			}
		}
	})

	gateway, _ := url.Parse("https://192.0.2.10:8443")
	login, _ := url.Parse("https://192.0.2.10:8443/passport/v1/public/oauth2")
	got, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginOAuth2)
	_ = conn.Close()
	<-handlerDone

	if err != nil || got != "https://192.0.2.10:8443/passport/v1/auth/httpsOauth2?code=abc-123" {
		t.Fatalf("OAuth2 IPv4 custom port capture = %q, %v", got, err)
	}
	if hint := externalLoginCallbackHint(authchallenge.ExternalLoginOAuth2); !strings.Contains(hint, "/passport/v1/auth/httpsOauth2") || !strings.Contains(hint, "code") {
		t.Fatalf("unexpected OAuth2 hint: %q", hint)
	}
}

func TestCaptureExternalLoginCDPMacOSWindowCloseDetectsDetach(t *testing.T) {
	conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
		for {
			var req struct {
				ID        int    `json:"id"`
				Method    string `json:"method"`
				SessionID string `json:"sessionId"`
			}
			if err := websocket.JSON.Receive(ws, &req); err != nil {
				return
			}
			switch req.Method {
			case "Target.setAutoAttach":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				if req.SessionID == "" {
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-page",
							"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
						},
					})
				}
			case "Fetch.enable", "Runtime.runIfWaitingForDebugger", "Page.bringToFront":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Page.navigate":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				// Simulate macOS closing the last browser window while Chromium stays alive.
				_ = websocket.JSON.Send(ws, map[string]any{
					"method": "Target.detachedFromTarget",
					"params": map[string]any{"sessionId": "sess-page"},
				})
				var sink map[string]any
				_ = websocket.JSON.Receive(ws, &sink)
				return
			}
		}
	})

	gateway, _ := url.Parse("https://vpn.example.org")
	login, _ := url.Parse("https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1")
	start := time.Now()
	_, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginCAS)
	elapsed := time.Since(start)
	_ = conn.Close()
	<-handlerDone

	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("expected window closed error, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("expected immediate return on last page detach, took %v", elapsed)
	}
}

func TestCaptureExternalLoginCDPIframeFetchErrorStillResumesDebugger(t *testing.T) {
	var (
		mu            sync.Mutex
		iframeResumed bool
	)
	conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
		for {
			var req struct {
				ID        int    `json:"id"`
				Method    string `json:"method"`
				SessionID string `json:"sessionId"`
			}
			if err := websocket.JSON.Receive(ws, &req); err != nil {
				return
			}
			switch req.Method {
			case "Target.setAutoAttach":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				if req.SessionID == "" {
					_ = websocket.JSON.Send(ws, map[string]any{
						"method": "Target.attachedToTarget",
						"params": map[string]any{
							"sessionId":  "sess-page",
							"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
						},
					})
				}
			case "Fetch.enable":
				if req.SessionID == "sess-iframe" {
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "error": map[string]any{"code": -32000}})
				} else {
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				}
			case "Runtime.runIfWaitingForDebugger":
				if req.SessionID == "sess-iframe" {
					mu.Lock()
					iframeResumed = true
					mu.Unlock()
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					_ = websocket.JSON.Send(ws, map[string]any{
						"method":    "Fetch.requestPaused",
						"sessionId": "sess-page",
						"params": map[string]any{
							"requestId": "req-cas",
							"request":   map[string]any{"url": "https://vpn.example.org/passport/v1/auth/cas?ticket=ST-ok"},
						},
					})
				} else {
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				}
			case "Page.bringToFront":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Page.navigate":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				_ = websocket.JSON.Send(ws, map[string]any{
					"method": "Target.attachedToTarget",
					"params": map[string]any{
						"sessionId":  "sess-iframe",
						"targetInfo": map[string]any{"type": "iframe", "url": "https://sso.example.org/embed"},
					},
				})
			case "Fetch.failRequest":
				_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				return
			}
		}
	})

	gateway, _ := url.Parse("https://vpn.example.org")
	login, _ := url.Parse("https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1")
	got, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginCAS)
	_ = conn.Close()
	<-handlerDone

	if err != nil || got != "https://vpn.example.org/passport/v1/auth/cas?ticket=ST-ok" {
		t.Fatalf("iframe Fetch error case = %q, %v", got, err)
	}
	if !iframeResumed {
		t.Fatalf("expected Runtime.runIfWaitingForDebugger on iframe even after Fetch.enable error")
	}
}

func TestCaptureExternalLoginCDPFailRequestErrorAndCancel(t *testing.T) {
	t.Run("Fetch.failRequest error rejects callback", func(t *testing.T) {
		conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
			for {
				var req struct {
					ID        int    `json:"id"`
					Method    string `json:"method"`
					SessionID string `json:"sessionId"`
				}
				if err := websocket.JSON.Receive(ws, &req); err != nil {
					return
				}
				switch req.Method {
				case "Target.setAutoAttach":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					if req.SessionID == "" {
						_ = websocket.JSON.Send(ws, map[string]any{
							"method": "Target.attachedToTarget",
							"params": map[string]any{
								"sessionId":  "sess-page",
								"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
							},
						})
					}
				case "Fetch.enable", "Runtime.runIfWaitingForDebugger", "Page.bringToFront":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				case "Page.navigate":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					_ = websocket.JSON.Send(ws, map[string]any{
						"method":    "Fetch.requestPaused",
						"sessionId": "sess-page",
						"params": map[string]any{
							"requestId": "req-cas",
							"request":   map[string]any{"url": "https://vpn.example.org/passport/v1/auth/cas?ticket=ST-1"},
						},
					})
				case "Fetch.failRequest":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "error": map[string]any{"code": -32000}})
					return
				}
			}
		})
		gateway, _ := url.Parse("https://vpn.example.org")
		login, _ := url.Parse("https://vpn.example.org/passport/v1/public/casLogin")
		got, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginCAS)
		_ = conn.Close()
		<-handlerDone
		if err == nil {
			t.Fatalf("expected error on Fetch.failRequest failure, got %q", got)
		}
	})

	t.Run("malformed callback aborted and rejected", func(t *testing.T) {
		var (
			mu      sync.Mutex
			aborted bool
		)
		conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
			for {
				var req struct {
					ID        int    `json:"id"`
					Method    string `json:"method"`
					SessionID string `json:"sessionId"`
				}
				if err := websocket.JSON.Receive(ws, &req); err != nil {
					return
				}
				switch req.Method {
				case "Target.setAutoAttach":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					if req.SessionID == "" {
						_ = websocket.JSON.Send(ws, map[string]any{
							"method": "Target.attachedToTarget",
							"params": map[string]any{
								"sessionId":  "sess-page",
								"targetInfo": map[string]any{"type": "page", "url": "about:blank"},
							},
						})
					}
				case "Fetch.enable", "Runtime.runIfWaitingForDebugger", "Page.bringToFront":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
				case "Page.navigate":
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					_ = websocket.JSON.Send(ws, map[string]any{
						"method":    "Fetch.requestPaused",
						"sessionId": "sess-page",
						"params": map[string]any{
							"requestId": "req-missing-ticket",
							"request":   map[string]any{"url": "https://vpn.example.org/passport/v1/auth/cas?sfDomain=cas1"},
						},
					})
				case "Fetch.failRequest":
					mu.Lock()
					aborted = true
					mu.Unlock()
					_ = websocket.JSON.Send(ws, map[string]any{"id": req.ID, "result": map[string]any{}})
					return
				}
			}
		})
		gateway, _ := url.Parse("https://vpn.example.org")
		login, _ := url.Parse("https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1")
		got, err := captureExternalLoginCDP(t.Context(), conn, login, gateway, authchallenge.ExternalLoginCAS)
		_ = conn.Close()
		<-handlerDone
		if err == nil {
			t.Fatalf("expected error for missing ticket, got %q", got)
		}
		if !aborted {
			t.Fatalf("malformed callback request was not aborted before returning error")
		}
	})

	t.Run("context cancel unblocks Receive immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		conn, handlerDone := startFakeCDPServer(t, func(ws *websocket.Conn) {
			var req map[string]any
			_ = websocket.JSON.Receive(ws, &req)
			cancel()
			_ = websocket.JSON.Receive(ws, &req)
		})
		stop := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		})
		defer stop()
		gateway, _ := url.Parse("https://vpn.example.org")
		login, _ := url.Parse("https://vpn.example.org/passport/v1/public/casLogin")
		_, err := captureExternalLoginCDP(ctx, conn, login, gateway, authchallenge.ExternalLoginCAS)
		_ = conn.Close()
		<-handlerDone
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestChallengeHandlerAutoCaptureGatingFallbackAndErrorHint(t *testing.T) {
	if (Settings{AutoCaptureBrowser: true, SPA: "j7vU-uv2V-GrJu"}).shouldAutoCaptureBrowser() {
		t.Fatal("SPA profile must not enable browser auto-capture")
	}
	if !(Settings{AutoCaptureBrowser: true}).shouldAutoCaptureBrowser() {
		t.Fatal("non-SPA interactive login should allow browser auto-capture")
	}
	gateway, _ := url.Parse("https://vpn.example.org")

	t.Run("auto capture disabled by default for background/non-interactive callers", func(t *testing.T) {
		prev := captureExternalLoginFn
		t.Cleanup(func() { captureExternalLoginFn = prev })
		launched := false
		captureExternalLoginFn = func(context.Context, *url.URL, *url.URL, authchallenge.ExternalLoginKind) (string, error) {
			launched = true
			return "", nil
		}
		h := challengeHandler(t.Context(), gateway, func(_ context.Context, _ Challenge) (Answer, error) {
			return Answer{Text: "https://vpn.example.org/passport/v1/auth/cas?ticket=ST-manual"}, nil
		})
		resp, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Kind:     authchallenge.ExternalLoginCAS,
			LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
		})
		if err != nil || launched || resp.CallbackURL != "https://vpn.example.org/passport/v1/auth/cas?ticket=ST-manual" {
			t.Fatalf("default autoCapture=false got resp=%+v err=%v launched=%v", resp, err, launched)
		}
	})

	t.Run("interactive auto capture succeeds without prompting", func(t *testing.T) {
		prev := captureExternalLoginFn
		t.Cleanup(func() { captureExternalLoginFn = prev })
		captureExternalLoginFn = func(_ context.Context, login, gw *url.URL, kind authchallenge.ExternalLoginKind) (string, error) {
			if login.String() != "https://vpn.example.org/passport/v1/public/casLogin?sfDomain=cas1" || gw != gateway || kind != authchallenge.ExternalLoginCAS {
				t.Errorf("unexpected capture args: login=%v gw=%v kind=%v", login, gw, kind)
			}
			return "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-auto", nil
		}
		prompted := false
		h := newChallengeHandler(t.Context(), gateway, true, func(context.Context, Challenge) (Answer, error) {
			prompted = true
			return Answer{}, errors.New("should not prompt")
		})
		resp, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Kind:     authchallenge.ExternalLoginCAS,
			LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
		})
		if err != nil || prompted || resp.CallbackURL != "https://vpn.example.org:443/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-auto" {
			t.Fatalf("auto capture = %+v, %v, prompted=%v", resp, err, prompted)
		}
	})

	t.Run("fallback to manual prompt shows fallback note and invalid hint", func(t *testing.T) {
		prev := captureExternalLoginFn
		t.Cleanup(func() { captureExternalLoginFn = prev })
		captureExternalLoginFn = func(context.Context, *url.URL, *url.URL, authchallenge.ExternalLoginKind) (string, error) {
			return "", errors.New("browser window closed")
		}
		var messages []string
		answers := []string{
			"https://vpn.example.org/portal/#!/service_center",
			"  https://vpn.example.org/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-manual  ",
		}
		h := newChallengeHandler(t.Context(), gateway, true, func(_ context.Context, c Challenge) (Answer, error) {
			messages = append(messages, c.Message)
			return Answer{Text: answers[len(messages)-1]}, nil
		})
		resp, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Kind:     authchallenge.ExternalLoginCAS,
			LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
		})
		if err != nil || resp.CallbackURL != "https://vpn.example.org/passport/v1/auth/cas?sfDomain=cas1&ticket=ST-manual" {
			t.Fatalf("fallback manual = %+v, %v", resp, err)
		}
		if len(messages) != 2 || !strings.Contains(messages[0], "未能自动捕获回调") || !strings.Contains(messages[1], "/passport/v1/auth/cas") || !strings.Contains(messages[1], "ticket") {
			t.Fatalf("unexpected prompt messages=%q", messages)
		}
	})

	t.Run("canceled context stops without manual prompt", func(t *testing.T) {
		prev := captureExternalLoginFn
		t.Cleanup(func() { captureExternalLoginFn = prev })
		ctx, cancel := context.WithCancel(t.Context())
		captureExternalLoginFn = func(context.Context, *url.URL, *url.URL, authchallenge.ExternalLoginKind) (string, error) {
			cancel()
			return "", context.Canceled
		}
		prompted := false
		h := newChallengeHandler(ctx, gateway, true, func(context.Context, Challenge) (Answer, error) {
			prompted = true
			return Answer{}, nil
		})
		_, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Kind:     authchallenge.ExternalLoginCAS,
			LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
		})
		if !errors.Is(err, context.Canceled) || prompted {
			t.Fatalf("expected context.Canceled without prompt, got err=%v prompted=%v", err, prompted)
		}
	})

	t.Run("nil ask fails without launching browser", func(t *testing.T) {
		prev := captureExternalLoginFn
		t.Cleanup(func() { captureExternalLoginFn = prev })
		launched := false
		captureExternalLoginFn = func(context.Context, *url.URL, *url.URL, authchallenge.ExternalLoginKind) (string, error) {
			launched = true
			return "", nil
		}
		h := newChallengeHandler(t.Context(), gateway, true, nil)
		if _, err := h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Kind:     authchallenge.ExternalLoginCAS,
			LoginURL: "/passport/v1/public/casLogin?sfDomain=cas1",
		}); err == nil || launched {
			t.Fatalf("expected error without browser launch, err=%v launched=%v", err, launched)
		}
	})
}
