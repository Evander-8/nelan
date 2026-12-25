package vpn

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mythologyli/zju-connect/client/authchallenge"
	"golang.org/x/net/websocket"
)

const (
	externalLoginCaptureTimeout = 5 * time.Minute
	browserStartupTimeout       = 15 * time.Second
)

// captureExternalLoginFn is overridden in unit tests to avoid launching a real browser.
var captureExternalLoginFn = captureExternalLoginWithBrowser

func externalLoginSpec(kind authchallenge.ExternalLoginKind) (path, param string, ok bool) {
	switch kind {
	case authchallenge.ExternalLoginCAS:
		return "/passport/v1/auth/cas", "ticket", true
	case authchallenge.ExternalLoginOAuth2:
		return "/passport/v1/auth/httpsOauth2", "code", true
	default:
		return "", "", false
	}
}

func isExternalCallbackEndpoint(raw string, gateway *url.URL, expectedPath string) bool {
	if !isHTTPS(gateway) || expectedPath == "" {
		return false
	}
	target, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !isHTTPS(target) || !sameGateway(target, gateway) {
		return false
	}
	return target.Path == expectedPath
}

func matchExternalCallback(raw string, gateway *url.URL, kind authchallenge.ExternalLoginKind) (string, bool) {
	expectedPath, param, ok := externalLoginSpec(kind)
	if !ok || !isHTTPS(gateway) {
		return "", false
	}
	callback, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !isHTTPS(callback) || !sameGateway(callback, gateway) || callback.Fragment != "" {
		return "", false
	}
	if callback.Path != expectedPath || callback.Query().Get(param) == "" {
		return "", false
	}
	return callback.String(), true
}

func externalLoginCallbackHint(kind authchallenge.ExternalLoginKind) string {
	expectedPath, expectedParam, ok := externalLoginSpec(kind)
	if !ok {
		return "网关的浏览器认证类型不受支持。"
	}
	return fmt.Sprintf("回调地址格式无效：请粘贴完整 HTTPS 回调地址（路径需为 %s 且包含 %s 参数，不含 #）。", expectedPath, expectedParam)
}

func findChromiumExecutable() string {
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		)
	case "windows":
		for _, root := range []string{os.Getenv("PROGRAMFILES"), os.Getenv("PROGRAMFILES(X86)"), os.Getenv("LOCALAPPDATA")} {
			if root == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(root, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(root, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
			)
		}
	}
	candidates = append(candidates, "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge")
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

func isValidDevToolsBrowserPath(path string) bool {
	const prefix = "/devtools/browser/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	id := strings.TrimPrefix(path, prefix)
	if id == "" || strings.Contains(id, "..") {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || r == '/' || r == '\\' || r == '?' || r == '#' {
			return false
		}
	}
	return true
}

func readDevToolsEndpoint(ctx context.Context, profileDir string, exited <-chan struct{}, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	portFile := filepath.Join(profileDir, "DevToolsActivePort")
	for {
		data, err := os.ReadFile(portFile)
		if err == nil {
			normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
			lines := strings.Split(strings.TrimSpace(normalized), "\n")
			if len(lines) >= 2 {
				port, portErr := strconv.Atoi(strings.TrimSpace(lines[0]))
				path := strings.TrimSpace(lines[1])
				if portErr == nil && port > 0 && port <= 65535 && isValidDevToolsBrowserPath(path) {
					return "ws://127.0.0.1:" + strconv.Itoa(port) + path, nil
				}
			}
		}
		if time.Now().After(deadline) {
			return "", errors.New("browser debugging endpoint timed out")
		}
		select {
		case <-exited:
			return "", errors.New("browser exited before debugging was ready")
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func randomCDPOrigin() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "http://nelan-cdp.invalid"
	}
	return "http://nelan-" + hex.EncodeToString(b[:]) + ".invalid"
}

func removeDirWithRetry(dir string) {
	for i := range 5 {
		if err := os.RemoveAll(dir); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		if i < 4 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func isNavigablePageURL(raw string) bool {
	return raw == "" || raw == "about:blank" ||
		strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

// captureExternalLoginWithBrowser launches a temporary Chromium window with CDP
// Fetch interception armed so the single-use CAS/OAuth2 callback is captured
// and aborted before the browser can redeem it on the gateway.
func captureExternalLoginWithBrowser(ctx context.Context, login, gateway *url.URL, kind authchallenge.ExternalLoginKind) (string, error) {
	if !isHTTPS(login) || !isHTTPS(gateway) {
		return "", errors.New("invalid external login URL or gateway")
	}
	if _, _, ok := externalLoginSpec(kind); !ok {
		return "", errors.New("unsupported external login kind")
	}
	executable := findChromiumExecutable()
	if executable == "" {
		return "", errors.New("supported Chromium browser not found")
	}
	profile, err := os.MkdirTemp("", "nelan-login-")
	if err != nil {
		return "", err
	}
	defer removeDirWithRetry(profile)

	captureCtx, cancel := context.WithTimeout(ctx, externalLoginCaptureTimeout)
	defer cancel()

	origin := randomCDPOrigin()
	cmd := exec.CommandContext(captureCtx, executable,
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=0",
		"--remote-allow-origins="+origin,
		"--user-data-dir="+profile,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--window-size=1100,760",
		"about:blank",
	)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start browser: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	defer func() {
		select {
		case <-exited:
			return
		default:
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exited
	}()

	endpoint, err := readDevToolsEndpoint(captureCtx, profile, exited, browserStartupTimeout)
	if err != nil {
		return "", err
	}

	wsCfg, err := websocket.NewConfig(endpoint, origin)
	if err != nil {
		return "", err
	}
	wsCfg.Dialer = &net.Dialer{Timeout: 5 * time.Second}
	conn, err := wsCfg.DialContext(captureCtx)
	if err != nil {
		return "", fmt.Errorf("connect browser debugger: %w", err)
	}
	defer conn.Close()

	if deadline, ok := captureCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}

	// Polite browser shutdown runs after AfterFunc is disarmed and before conn.Close/Kill.
	defer func() {
		if captureCtx.Err() != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if err := websocket.JSON.Send(conn, map[string]any{"id": 1000000000, "method": "Browser.close"}); err != nil {
			return
		}
		select {
		case <-exited:
		case <-captureCtx.Done():
		case <-time.After(1500 * time.Millisecond):
		}
	}()

	stopClose := context.AfterFunc(captureCtx, func() {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	})
	defer stopClose()

	return captureExternalLoginCDP(captureCtx, conn, login, gateway, kind)
}

func captureExternalLoginCDP(ctx context.Context, conn *websocket.Conn, login, gateway *url.URL, kind authchallenge.ExternalLoginKind) (string, error) {
	expectedPath, expectedParam, ok := externalLoginSpec(kind)
	if !ok || !isHTTPS(login) || !isHTTPS(gateway) {
		return "", errors.New("invalid external login capture parameters")
	}

	type pendingCmd struct {
		method     string
		sessionID  string
		targetType string
		isPrimary  bool
		callback   string
		bestEffort bool
	}
	pending := make(map[int]pendingCmd)
	nextID := 0
	send := func(method, sessionID string, params any, meta pendingCmd) error {
		nextID++
		meta.method = method
		meta.sessionID = sessionID
		pending[nextID] = meta
		return websocket.JSON.Send(conn, struct {
			ID        int    `json:"id"`
			Method    string `json:"method"`
			SessionID string `json:"sessionId,omitempty"`
			Params    any    `json:"params"`
		}{nextID, method, sessionID, params})
	}

	autoAttachParams := map[string]any{
		"autoAttach":             true,
		"waitForDebuggerOnStart": true,
		"flatten":                true,
	}
	if err := send("Target.setAutoAttach", "", autoAttachParams, pendingCmd{}); err != nil {
		return "", err
	}

	// Anchor scheme + lowercased host so third-party IdP URLs carrying the callback
	// in query parameters (e.g. ?service=...) are never paused and mixed-case
	// gateway hostnames still match Chromium canonical lowercase request URLs.
	urlPattern := "https://" + strings.ToLower(gateway.Hostname()) + "*" + expectedPath + "*"
	navigated := false
	primaryPageClaimed := false
	pageSessions := make(map[string]bool)

	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		var event struct {
			ID        int             `json:"id"`
			Method    string          `json:"method"`
			SessionID string          `json:"sessionId"`
			Params    json.RawMessage `json:"params"`
			Error     *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := websocket.JSON.Receive(conn, &event); err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("browser capture ended: %w", err)
		}
		if event.ID != 0 {
			req, known := pending[event.ID]
			delete(pending, event.ID)
			if !known {
				continue
			}
			if event.Error != nil {
				if req.bestEffort {
					// Never leave a paused best-effort popup/iframe frozen if Fetch.enable failed.
					if req.method == "Fetch.enable" && req.sessionID != "" {
						_ = send("Runtime.runIfWaitingForDebugger", req.sessionID, struct{}{}, pendingCmd{bestEffort: true})
					}
					continue
				}
				return "", fmt.Errorf("browser %s failed (%d)", req.method, event.Error.Code)
			}
			switch req.method {
			case "Fetch.enable":
				if err := send("Runtime.runIfWaitingForDebugger", req.sessionID, struct{}{}, pendingCmd{bestEffort: true}); err != nil {
					return "", err
				}
				if !navigated && req.isPrimary && pageSessions[req.sessionID] {
					navigated = true
					if err := send("Page.bringToFront", req.sessionID, struct{}{}, pendingCmd{bestEffort: true}); err != nil {
						return "", err
					}
					if err := send("Page.navigate", req.sessionID, map[string]any{"url": login.String()}, pendingCmd{}); err != nil {
						return "", err
					}
				}
			case "Fetch.failRequest":
				if req.callback != "" {
					matched, valid := matchExternalCallback(req.callback, gateway, kind)
					if !valid {
						return "", fmt.Errorf("captured callback is invalid or missing %s", expectedParam)
					}
					return matched, nil
				}
			}
			continue
		}

		switch event.Method {
		case "Target.attachedToTarget":
			var attached struct {
				SessionID  string `json:"sessionId"`
				TargetInfo struct {
					Type string `json:"type"`
					URL  string `json:"url"`
				} `json:"targetInfo"`
			}
			if err := json.Unmarshal(event.Params, &attached); err != nil {
				return "", err
			}
			targetType := attached.TargetInfo.Type
			if targetType != "page" && targetType != "iframe" {
				if err := send("Runtime.runIfWaitingForDebugger", attached.SessionID, struct{}{}, pendingCmd{bestEffort: true}); err != nil {
					return "", err
				}
				continue
			}
			isPrimary := false
			if targetType == "page" && isNavigablePageURL(attached.TargetInfo.URL) {
				pageSessions[attached.SessionID] = true
				if !primaryPageClaimed {
					primaryPageClaimed = true
					isPrimary = true
				}
			}
			// Propagate Target.setAutoAttach to page/iframe sessions so cross-origin OOPIF
			// iframes are also intercepted before sending requests.
			if err := send("Target.setAutoAttach", attached.SessionID, autoAttachParams, pendingCmd{bestEffort: true}); err != nil {
				return "", err
			}
			if err := send("Fetch.enable", attached.SessionID, map[string]any{
				"patterns": []map[string]string{{"urlPattern": urlPattern, "requestStage": "Request"}},
			}, pendingCmd{
				targetType: targetType,
				isPrimary:  isPrimary,
				bestEffort: !isPrimary,
			}); err != nil {
				return "", err
			}
		case "Target.detachedFromTarget":
			var detached struct {
				SessionID string `json:"sessionId"`
			}
			if err := json.Unmarshal(event.Params, &detached); err != nil {
				return "", err
			}
			if pageSessions[detached.SessionID] {
				delete(pageSessions, detached.SessionID)
				// On macOS closing the last Chromium window leaves the process alive with
				// zero page targets; detect that immediately and fall back cleanly.
				if navigated && len(pageSessions) == 0 {
					return "", errors.New("browser window closed")
				}
			}
		case "Fetch.requestPaused":
			var paused struct {
				RequestID string `json:"requestId"`
				Request   struct {
					URL string `json:"url"`
				} `json:"request"`
			}
			if err := json.Unmarshal(event.Params, &paused); err != nil {
				return "", err
			}
			if isExternalCallbackEndpoint(paused.Request.URL, gateway, expectedPath) {
				if err := send("Fetch.failRequest", event.SessionID, map[string]any{
					"requestId":   paused.RequestID,
					"errorReason": "Aborted",
				}, pendingCmd{callback: paused.Request.URL}); err != nil {
					return "", err
				}
			} else if err := send("Fetch.continueRequest", event.SessionID, map[string]any{
				"requestId": paused.RequestID,
			}, pendingCmd{bestEffort: true}); err != nil {
				return "", err
			}
		}
	}
}
