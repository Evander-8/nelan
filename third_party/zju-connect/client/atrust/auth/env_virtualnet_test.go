package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReportEnvIncludesVirtualNetworkDomainComponent(t *testing.T) {
	signKey := []byte("test-sign-key")
	var sawReport bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/controller/v1/public/endpointStrategy":
			if r.Method != http.MethodGet {
				t.Errorf("endpointStrategy method = %s, want GET", r.Method)
			}
			if r.URL.Query().Get("timing") != "pre-login" || r.URL.Query().Get("ticket") != "tk-1" {
				t.Errorf("endpointStrategy query = %s", r.URL.RawQuery)
			}
			wantSig := sangforHMAC(signKey, []byte(r.URL.RequestURI()))
			if r.Header.Get("x-sdp-signature") != wantSig {
				t.Errorf("endpointStrategy signature = %q, want %q", r.Header.Get("x-sdp-signature"), wantSig)
			}
			_, _ = io.WriteString(w, `{"code":0,"data":{"env":[]}}`)
		case "/controller/v1/public/reportEnv":
			sawReport = true
			if r.Method != http.MethodPost {
				t.Errorf("reportEnv method = %s, want POST", r.Method)
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read reportEnv body: %v", err)
			}
			var payload struct {
				Ticket   string         `json:"ticket"`
				DeviceID string         `json:"deviceId"`
				Timing   string         `json:"timing"`
				Failure  []string       `json:"failure"`
				Env      map[string]any `json:"env"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatalf("decode reportEnv body: %v", err)
			}
			if payload.Ticket != "tk-1" || payload.DeviceID != "dev-1" || payload.Timing != "pre-login" {
				t.Errorf("unexpected reportEnv envelope: %+v", payload)
			}
			if payload.Env["endpoint.uem_client.version"] != atrustUEMClientVersion {
				t.Errorf("endpoint.uem_client.version = %v, want %q", payload.Env["endpoint.uem_client.version"], atrustUEMClientVersion)
			}
			if payload.Env["endpoint.sandboxType"] != "WithUem" {
				t.Errorf("endpoint.sandboxType = %v, want WithUem", payload.Env["endpoint.sandboxType"])
			}
			if payload.Env["endpoint.device.type"] != "client" {
				t.Errorf("endpoint.device.type = %v, want client", payload.Env["endpoint.device.type"])
			}
			endpoint, ok := payload.Env["endpoint"].(map[string]any)
			if !ok {
				t.Errorf("nested endpoint object missing: %#v", payload.Env["endpoint"])
			} else if device, _ := endpoint["device"].(map[string]any); device["type"] != "client" {
				t.Errorf("nested endpoint.device = %#v, want type=client", endpoint["device"])
			}
			for _, field := range payload.Failure {
				if field == "endpoint.uem_client.version" {
					t.Errorf("endpoint.uem_client.version must not be in failure: %v", payload.Failure)
				}
			}
			wantSig := sangforHMAC(signKey, append([]byte(r.URL.RequestURI()), raw...))
			if r.Header.Get("X-Request-Sig") != wantSig || r.Header.Get("x-sdp-signature") != wantSig {
				t.Errorf("reportEnv signatures = (%q, %q), want %q", r.Header.Get("X-Request-Sig"), r.Header.Get("x-sdp-signature"), wantSig)
			}
			_, _ = io.WriteString(w, `{"code":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	session := NewSession(strings.TrimPrefix(server.URL, "https://"), nil)
	session.ticket = "tk-1"
	session.deviceID = "dev-1"
	session.macAddresses = []string{"02:11:22:33:44:55"}
	session.csrfToken = "csrf-1"
	session.signKey = signKey
	if err := session.endpointStrategy(); err != nil {
		t.Fatalf("endpointStrategy failed: %v", err)
	}
	if err := session.reportEnv(); err != nil {
		t.Fatalf("reportEnv failed: %v", err)
	}
	if !sawReport {
		t.Fatal("reportEnv was not requested")
	}
}
