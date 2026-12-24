package routing

import "testing"

func TestInternalZone(t *testing.T) {
	for domain, want := range map[string]string{
		"oa.example.com":       "example.com",
		"*.Oa.Example.com.":    "example.com",
		"example.com":          "example.com",
		"git.corp.example.cn":  "example.cn",
		"oa.example.com.cn":    "example.com.cn",
		"com.cn":               "",
		"*.com":                "",
		"com":                  "",
		"*":                    "",
		"":                     "",
		"printer.local":        "",
		"10.0.0.1":             "",
		"bad name.example.com": "",
		"-x.example.com":       "",
		"a..example.com":       "",
		"../../etc.example":    "",
	} {
		if got := InternalZone(domain); got != want {
			t.Errorf("InternalZone(%q) = %q, want %q", domain, got, want)
		}
	}
}

func TestValidDomain(t *testing.T) {
	for domain, want := range map[string]bool{
		"example.com":          true,
		"oa.example.com":       true,
		"internal_host.corp":   true,
		"example.com.":         false,
		"localhost":            false,
		"":                     false,
		"192.168.1.1":          false,
		"10.0.0.1":             false,
		"1.2.3.4.5":            false,
		"bad name.example.com": false,
		"-x.example.com":       false,
		"x-.example.com":       false,
		"a..example.com":       false,
		"*.example.com":        false,
		"Example.com":          false,
		"a.b":                  true,
		"a.123":                false,
	} {
		if got := ValidDomain(domain); got != want {
			t.Errorf("ValidDomain(%q) = %v, want %v", domain, got, want)
		}
	}
}

func TestParentZone(t *testing.T) {
	has := func(zone string) bool { return zone == "example.com" }
	for host, want := range map[string]string{
		"example.com":        "example.com",
		"a.b.Example.com.":   "example.com",
		"notexample.com":     "",
		"example.com.evil.x": "",
		"":                   "",
	} {
		if got := ParentZone(host, has); got != want {
			t.Errorf("ParentZone(%q) = %q, want %q", host, got, want)
		}
	}
}
