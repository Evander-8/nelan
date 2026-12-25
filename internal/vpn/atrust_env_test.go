package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestATrustReportEnvUsesStrategy(t *testing.T) {
	var items []atrustEnvItem
	if err := json.Unmarshal([]byte(`[
		{"type":"var","name":"endpoint.device_id"},
		"endpoint.os.family",
		{"type":"var","name":"endpoint.uem_client.version"},
		{"type":"var","name":"endpoint.uem_client.version"},
		{"type":"var","name":"endpoint.sandboxType"},
		{"type":"fn","name":"customCheck","bindId":"check-1"},
		{"type":"fn","name":"customCheck","bindId":"check-2"},
		{"type":"var","name":"deviceName"}
	]`), &items); err != nil {
		t.Fatal(err)
	}
	env, failed := atrustCollectEnv("dev-1", []string{"02:11:22:33:44:55"}, items)
	if !slices.Equal(failed, []string{"endpoint.uem_client.version", "endpoint.sandboxType", "customCheck.check-1", "customCheck.check-2"}) {
		t.Fatalf("failure = %v", failed)
	}
	for _, name := range append(failed, "endpoint.edr_agentid", "endpoint.client_ips", "endpoint.security.is_firewall_enabled", "customCheck") {
		if _, ok := env[name]; ok {
			t.Errorf("unexpected environment value for %s", name)
		}
	}
	if env["deviceName"] == nil || env["deviceName"] != env["endpoint.os.hostname"] {
		t.Error("legacy host name missing or inconsistent")
	}
	endpoint := atrustNestedEnv(env)["endpoint"].(map[string]any)
	if endpoint["device_id"] != "dev-1" || endpoint["device"].(map[string]any)["type"] != "client" {
		t.Error("legacy identity not preserved")
	}
	if endpoint["os"].(map[string]any)["family"] != atrustOSFamily() {
		t.Error("missing OS family")
	}
}

func TestATrustEndpointVarsNotFoundSummary(t *testing.T) {
	for _, tc := range []struct {
		item atrustEnvItem
		want string
	}{
		{atrustEnvItem{Name: "endpoint.function.file", Type: "fn", BindID: "private-id"}, "函数 endpoint.function.file"},
		{atrustEnvItem{Name: "private-check", Type: "fn", BindID: "endpoint.edr_agentid"}, "函数（名称已隐藏）"},
		{atrustEnvItem{Name: "endpoint.private"}, "变量（名称已隐藏）"},
		{atrustEnvItem{Name: "endpoint.internet_ip"}, "变量 endpoint.internet_ip"},
	} {
		items := []atrustEnvItem{{Name: "endpoint.os.arch"}, tc.item, tc.item}
		env, failed := atrustCollectEnv("private-device", nil, items)
		s := atrustPwdSession{envSummary: atrustEnvSummary(items, env, len(failed))}
		_, err := s.checkResponseData("authCheck", []byte(`{"code":73700002,"message":"acl check not passed(‘L000001’): EndpointVarsNotFound"}`))
		want := "上报缺项 1 条。第 2 项为" + tc.want
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "endpoint.edr_agentid") {
			t.Errorf("expected %q without private data, got %v", want, err)
		}
	}
}

func TestATrustReportEnvNoStrategy(t *testing.T) {
	env, failed := atrustCollectEnv("dev-1", nil, nil)
	if failed == nil || len(failed) != 0 {
		t.Fatalf("failure must be an empty array, got %#v", failed)
	}
	if env["endpoint.device_id"] != "dev-1" || env["endpoint.device.type"] != "client" {
		t.Fatal("missing client identity")
	}
	for _, key := range []string{"endpoint.os.hostname", "endpoint.client_ips", "endpoint.uem_client.version", "endpoint.sandboxType"} {
		if _, ok := env[key]; ok {
			t.Errorf("unrequested %s included", key)
		}
	}
}

func TestATrustBoundCheckCounts(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		distinctNames, distinctBindings int
		want                            string
	}{
		{"one name with nine bindings", 1, 9, "未采集 9 条（1 个不同名称，9 条带绑定 ID），上报缺项 9 条"},
		{"nine repeated checks", 1, 1, "未采集 9 条（1 个不同名称，9 条带绑定 ID），上报缺项 1 条"},
		{"nine distinct names", 9, 1, "未采集 9 条（9 个不同名称，9 条带绑定 ID），上报缺项 9 条"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checks []atrustEnvItem
			for i := 0; i < 9; i++ {
				checks = append(checks, atrustEnvItem{Type: "var", Name: fmt.Sprintf("private-name-%d", i%tc.distinctNames), BindID: fmt.Sprintf("private-binding-%d", i%tc.distinctBindings)})
			}
			raw, err := json.Marshal(map[string]any{"env": checks[:7], "reportItems": checks[7:]})
			if err != nil {
				t.Fatal(err)
			}
			items, err := atrustStrategyItems(raw)
			if err != nil {
				t.Fatal(err)
			}
			env, failed := atrustCollectEnv("private-device", nil, items)
			summary := atrustEnvSummary(items, env, len(failed))
			if !strings.Contains(summary, "检查 9 条（env 7，reportItems 2），已采集 0 条") || !strings.Contains(summary, tc.want) || strings.Contains(summary, "private") {
				t.Fatalf("unexpected summary: %s", summary)
			}
		})
	}
}

func TestATrustEndpointStrategyErrors(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body, want string
	}{
		{"legacy", 404, "unknown method", ""},
		{"empty strategy", 200, `{"code":0,"data":{"env":[]}}`, ""},
		{"gateway failure", 200, `{"code":10000008,"message":"private error"}`, "获取终端策略，错误码 10000008"},
		{"server error", 503, "private error", "HTTP 503"},
		{"bad JSON", 200, "private error", "获取终端策略响应格式无效"},
		{"no code", 200, `{"message":"private error"}`, "获取终端策略响应格式无效"},
		{"empty code", 200, `{"code":""}`, "获取终端策略响应格式无效"},
		{"bad function", 200, `{"code":0,"data":{"env":[{"type":"fn","name":"private"}]}}`, "终端策略格式无效"},
		{"bad item", 200, `{"code":0,"data":{"env":[null]}}`, "终端策略格式无效"},
		{"bad report item", 200, `{"code":0,"data":{"env":[],"reportItems":[null]}}`, "终端策略格式无效"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/controller/v1/public/endpointStrategy":
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				case "/controller/v1/public/reportEnv":
					if tc.want != "" {
						t.Error("reported an environment after policy error")
					}
					fmt.Fprint(w, `{"code":0}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			s := newATrustPwdSession(strings.TrimPrefix(srv.URL, "https://"), nil, nil)
			defer s.httpClient.CloseIdleConnections()
			s.ticket = "private-ticket"
			err := localizeATrustError(s.reportEnv(t.Context()))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected diagnostic %v", err)
			}
		})
	}
}

func TestATrustEndpointStrategyCanceled(t *testing.T) {
	s := newATrustPwdSession("127.0.0.1", nil, nil)
	s.ticket = "private-ticket"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.reportEnv(ctx); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), s.ticket) {
		t.Fatalf("unexpected cancel error: %v", err)
	}
}

func TestATrustEnvironmentRejectsRedirects(t *testing.T) {
	for _, endpoint := range []string{"endpointStrategy", "reportEnv"} {
		t.Run(endpoint, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/controller/v1/public/" + endpoint:
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
				case "/unexpected":
					t.Error("environment request followed a redirect")
				default:
					fmt.Fprint(w, `{"code":0,"data":{"env":[]}}`)
				}
			}))
			defer srv.Close()
			s := newATrustPwdSession(strings.TrimPrefix(srv.URL, "https://"), nil, nil)
			defer s.httpClient.CloseIdleConnections()
			s.ticket = "private-ticket"
			if err := s.reportEnv(t.Context()); err == nil || !strings.Contains(err.Error(), "HTTP 307") || strings.Contains(err.Error(), s.ticket) {
				t.Fatalf("unexpected redirect error: %v", err)
			}
		})
	}
}

func TestATrustCheckDiagnostics(t *testing.T) {
	s := atrustPwdSession{envSummary: "本机有 1 项未能采集"}
	for _, tc := range []struct {
		name, body, want, deny string
	}{
		{"structured reason", `{"code":"73700002","data":{"reason":"EndpointVarsNotFound","policyCode":"L000003","policyId":"internal-only"}}`, "L000003", "internal-only"},
		{"other policy", `{"code":73700002,"message":"PolicyDisobeyed"}`, "PolicyDisobeyed", "未能采集"},
		{"required component", `{"code":75500000,"message":"Login failed. Please log in from a client with the virtual network domain component installed"}`, "虚拟网络域组件", "未能采集"},
		{"generic auth error", `{"code":75500000,"message":"invalid account"}`, "invalid account", "虚拟网络域组件"},
		{"missing status", `{"data":{"nextService":""}}`, "格式无效", "未能采集"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.decodeCheckResponse("auth/accessCheck", []byte(tc.body))
			err = localizeATrustError(err)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.deny) {
				t.Fatalf("unexpected diagnostic %v", err)
			}
		})
	}
}
