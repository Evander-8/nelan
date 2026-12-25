package vpn

import (
	"regexp"
	"slices"
	"testing"
)

func TestATrustWindowsEnvironment(t *testing.T) {
	items := []atrustEnvItem{
		{Name: "endpoint.os.version"},
		{Name: "endpoint.security.is_domain"},
		{Name: "endpoint.security.is_antivirus_enabled"},
		{Name: "endpoint.security.is_firewall_enabled"},
		{Name: "endpoint.antivirus.is_latest"},
		{Name: "endpoint.antivirus.out_of_date"},
	}
	env, failed := atrustCollectEnv("device", nil, items)
	latest, known := env["endpoint.antivirus.is_latest"].(bool)
	outdated, reported := env["endpoint.antivirus.out_of_date"].(bool)
	if known != reported || (known && latest == outdated) {
		t.Error("inconsistent antivirus update status")
	}
	if v, ok := env["endpoint.os.version"].(string); !ok || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(v) {
		t.Error("expected a Windows build number")
	}
	if _, ok := env["endpoint.domain_name"]; ok {
		t.Error("domain membership check disclosed the domain name")
	}
	for _, item := range items[1:] {
		_, reported := env[item.Name].(bool)
		if !reported {
			t.Logf("unavailable on this machine: %s", item.Name)
		}
		if reported == slices.Contains(failed, item.Name) {
			t.Errorf("%s must be either a boolean or a failed check", item.Name)
		}
	}
}

func TestATrustSecurityCenterStatus(t *testing.T) {
	tests := []struct {
		name      string
		products  [][2]int32
		enabled   bool
		signature int // -1 unavailable, 0 outdated, 1 current
	}{
		{"no products", nil, false, -1},
		{"inactive products", [][2]int32{{1, 0}, {2, 0}, {3, 0}}, false, -1},
		{"only active products count", [][2]int32{{1, 0}, {0, 1}}, true, 1},
		{"outdated", [][2]int32{{0, 0}, {0, 1}}, true, 0},
		{"signature read failed", [][2]int32{{0, 1}, {0, -1}}, true, -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var status wscStatus
			for _, p := range tc.products {
				if !status.add(p[0], p[1]) {
					t.Fatal("unexpected product state")
				}
			}
			sig := status.current()
			if status.enabled != tc.enabled || (sig == nil) != (tc.signature == -1) || (sig != nil && *sig != (tc.signature == 1)) {
				t.Fatalf("unexpected aggregate status %+v", status)
			}
		})
	}
	if (&wscStatus{}).add(-1, -1) {
		t.Fatal("failed state query must not turn into a negative result")
	}
}
