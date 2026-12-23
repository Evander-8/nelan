package vpn

import "testing"

func TestATrustReportEnvReportsVirtualNetworkDomainComponent(t *testing.T) {
	env, failure := atrustReportEnv("dev-1", []string{"02:11:22:33:44:55"})
	if got := env["endpoint.uem_client.version"]; got != atrustUEMClientVersion {
		t.Fatalf("endpoint.uem_client.version = %v, want %q", got, atrustUEMClientVersion)
	}
	if got := env["endpoint.sandboxType"]; got != "WithUem" {
		t.Fatalf("endpoint.sandboxType = %v, want WithUem", got)
	}
	if got := env["endpoint.device.type"]; got != "client" {
		t.Fatalf("endpoint.device.type = %v, want client", got)
	}
	endpoint, ok := env["endpoint"].(map[string]any)
	if !ok {
		t.Fatalf("nested endpoint object missing: %#v", env["endpoint"])
	}
	device, ok := endpoint["device"].(map[string]any)
	if !ok || device["type"] != "client" {
		t.Fatalf("nested endpoint.device = %#v, want type=client", endpoint["device"])
	}
	for _, field := range failure {
		if field == "endpoint.uem_client.version" {
			t.Fatalf("endpoint.uem_client.version must not be reported as failed: %v", failure)
		}
	}
}
