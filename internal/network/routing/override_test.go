package routing

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestGenerateOverrideYAML_AllRuleTypesAndOptions(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:     "corp",
			Name:   "公司内网",
			Online: true,
			Resources: []Resource{
				{AppID: "git", AppName: "GitLab", Domain: "  GitLab.Corp.Example.COM. ", Protocol: "tcp"},
				{AppID: "git", AppName: "GitLab", Domain: "*.corp.example.com.", Protocol: "tcp"},
				{AppID: "catchall", AppName: "All", Domain: "*", Protocol: "all"},
				{AppID: "emptywild", AppName: "EmptyWild", Domain: "*.", Protocol: "tcp"},
				{AppID: "net", AppName: "内网网段", First: netip.MustParseAddr("192.0.2.1"), Last: netip.MustParseAddr("192.0.2.7"), Protocol: "all"},
				{AppID: "v6", AppName: "IPv6服务", First: netip.MustParseAddr("2001:db8::1"), Last: netip.MustParseAddr("2001:db8::4"), Protocol: "tcp"},
			},
			Disabled: map[string]bool{},
		},
	}

	res := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideYAML,
		NoResolve:       true,
		IncludeComments: true,
	})

	if res.DomainCount != 1 {
		t.Fatalf("DomainCount = %d, want 1", res.DomainCount)
	}
	if res.SuffixCount != 1 {
		t.Fatalf("SuffixCount = %d, want 1", res.SuffixCount)
	}
	// IPv4 192.0.2.1..192.0.2.7 => /32, /31, /30 (3)
	// IPv6 2001:db8::1..2001:db8::4 => ::1/128, ::2/127, ::4/128 (3)
	if res.CIDRCount != 6 {
		t.Fatalf("CIDRCount = %d, want 6", res.CIDRCount)
	}
	if res.TotalRules != 8 {
		t.Fatalf("TotalRules = %d, want 8", res.TotalRules)
	}

	expectedParts := []string{
		"# nelan 自动生成的 Mihomo / Clash 覆写配置",
		`  - name: "nelan"`,
		"    type: socks5",
		"    server: 127.0.0.1",
		"    port: 1080",
		"    udp: false",
		"rules:",
		"  # 公司内网 · GitLab",
		"  - 'DOMAIN,gitlab.corp.example.com,nelan'",
		"  - 'DOMAIN-SUFFIX,corp.example.com,nelan'",
		"  # 公司内网 · 内网网段",
		"  - 'IP-CIDR,192.0.2.1/32,nelan,no-resolve'",
		"  - 'IP-CIDR,192.0.2.2/31,nelan,no-resolve'",
		"  - 'IP-CIDR,192.0.2.4/30,nelan,no-resolve'",
		"  # 公司内网 · IPv6服务",
		"  - 'IP-CIDR6,2001:db8::1/128,nelan,no-resolve'",
		"  - 'IP-CIDR6,2001:db8::2/127,nelan,no-resolve'",
		"  - 'IP-CIDR6,2001:db8::4/128,nelan,no-resolve'",
	}
	for _, want := range expectedParts {
		if !strings.Contains(res.Content, want) {
			t.Fatalf("expected output to contain %q\ngot:\n%s", want, res.Content)
		}
	}
	if strings.Contains(res.Content, "*,") || strings.Contains(res.Content, "DOMAIN,*") {
		t.Fatalf("wildcard catch-all must not appear in output:\n%s", res.Content)
	}
}

func TestGenerateOverrideJS_FormatAndIdempotencyBoilerplate(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:     "campus",
			Name:   "学校VPN",
			Online: true,
			Resources: []Resource{
				{AppID: "oa", AppName: "办公系统", Domain: "oa.edu.example", Protocol: "tcp"},
				{AppID: "lib", AppName: "图书馆", Domain: "*.lib.edu.example", Protocol: "tcp"},
				{AppID: "subnet", AppName: "校园网", First: netip.MustParseAddr("10.20.0.0"), Last: netip.MustParseAddr("10.20.255.255"), Protocol: "all"},
			},
		},
	}

	res := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideJS,
		ProxyName:       "CampusSocks",
		ListenHost:      "127.0.0.1",
		ListenPort:      7891,
		NoResolve:       false,
		IncludeComments: true,
	})

	if res.TotalRules != 3 {
		t.Fatalf("TotalRules = %d, want 3", res.TotalRules)
	}

	requiredSnippets := []string{
		"function main(config) {",
		`name: "CampusSocks",`,
		`type: "socks5",`,
		`server: "127.0.0.1",`,
		"port: 7891,",
		"udp: false },",
		"const proxies = [",
		"const index = config.proxies.findIndex((p) => p && p.name === proxy.name);",
		"for (const proxy of proxies) {",
		"config.proxies.push(proxy);",
		"// 学校VPN · 办公系统",
		`"DOMAIN,oa.edu.example,CampusSocks",`,
		"// 学校VPN · 图书馆",
		`"DOMAIN-SUFFIX,lib.edu.example,CampusSocks",`,
		"// 学校VPN · 校园网",
		`"IP-CIDR,10.20.0.0/16,CampusSocks",`,
		"const ruleSet = new Set(rules);",
		"config.rules = rules.concat(existingRules.filter((r) => !ruleSet.has(r)));",
		"return config;",
	}
	for _, snippet := range requiredSnippets {
		if !strings.Contains(res.Content, snippet) {
			t.Fatalf("expected JS output to contain %q\ngot:\n%s", snippet, res.Content)
		}
	}
	if strings.Contains(res.Content, ",no-resolve") {
		t.Fatalf("did not expect no-resolve when NoResolve=false:\n%s", res.Content)
	}
}

func TestGenerateOverrideRuleSet_NoProxyName(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:     "p1",
			Name:   "Prod",
			Online: true,
			Resources: []Resource{
				{AppID: "a1", AppName: "Git", Domain: "gitlab.corp.example.com", Protocol: "tcp"},
				{AppID: "a1", AppName: "Git", Domain: "*.corp.example.com", Protocol: "tcp"},
				{AppID: "a2", AppName: "VPC", First: netip.MustParseAddr("10.20.0.0"), Last: netip.MustParseAddr("10.20.255.255"), Protocol: "all"},
				{AppID: "a3", AppName: "V6", First: netip.MustParseAddr("fd00::1"), Last: netip.MustParseAddr("fd00::1"), Protocol: "tcp"},
			},
		},
	}

	res := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideRuleSet,
		ProxyName:       "ShouldNotAppear",
		NoResolve:       true,
		IncludeComments: false,
	})

	if res.DomainCount != 1 || res.SuffixCount != 1 || res.CIDRCount != 2 || res.TotalRules != 4 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if strings.Contains(res.Content, "ShouldNotAppear") {
		t.Fatalf("ruleset must not include proxy name:\n%s", res.Content)
	}
	if strings.Contains(res.Content, "# Prod ·") {
		t.Fatalf("did not expect group comments when IncludeComments=false:\n%s", res.Content)
	}

	expectedLines := []string{
		"payload:",
		"  - 'DOMAIN,gitlab.corp.example.com'",
		"  - 'DOMAIN-SUFFIX,corp.example.com'",
		"  - 'IP-CIDR,10.20.0.0/16,no-resolve'",
		"  - 'IP-CIDR6,fd00::1/128,no-resolve'",
	}
	for _, line := range expectedLines {
		if !strings.Contains(res.Content, line) {
			t.Fatalf("expected ruleset to contain %q\ngot:\n%s", line, res.Content)
		}
	}
}

func TestGenerateOverride_NoClashVergeWording(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:     "corp",
			Name:   "公司内网",
			Online: true,
			Resources: []Resource{
				{AppID: "git", AppName: "GitLab", Domain: "gitlab.corp.example.com", Protocol: "tcp"},
			},
		},
	}

	for _, format := range []OverrideFormat{OverrideYAML, OverrideJS, OverrideRuleSet} {
		for _, includeComments := range []bool{false, true} {
			res := GenerateOverride(profiles, OverrideOptions{
				Format:          format,
				ProxyName:       "nelan",
				ListenHost:      "127.0.0.1",
				ListenPort:      1080,
				NoResolve:       true,
				IncludeComments: includeComments,
			})
			if strings.Contains(res.Content, "Clash Verge") {
				t.Fatalf("format %q includeComments=%v output must not contain \"Clash Verge\":\n%s", format, includeComments, res.Content)
			}
		}
	}
}

func TestGenerateOverride_FilteringAndDeduplication(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:     "p1",
			Name:   "Profile 1",
			Online: true,
			Resources: []Resource{
				{AppID: "app1", AppName: "App One", Domain: "dup.example.com", Protocol: "tcp"},
				{AppID: "app1", AppName: "App One", Domain: "DUP.EXAMPLE.COM.", Protocol: "udp"},
				{AppID: "disabledApp", AppName: "Disabled", Domain: "disabled.example.com", Protocol: "tcp"},
				{AppID: "ipdup", AppName: "IPs", First: netip.MustParseAddr("10.0.0.1"), Last: netip.MustParseAddr("10.0.0.1"), Protocol: "tcp"},
			},
			Disabled: map[string]bool{"disabledApp": true},
		},
		{
			ID:     "p2",
			Name:   "Profile 2",
			Online: false,
			Resources: []Resource{
				{AppID: "off", AppName: "Offline App", Domain: "offline.example.com", Protocol: "tcp"},
				// Entirely duplicated from p1: should not leave an orphan comment header.
				{AppID: "dupOnly", AppName: "Dup Only", Domain: "dup.example.com", Protocol: "tcp"},
				// Partially overlaps 10.0.0.1/32 (from p1) and adds 10.0.0.2/32.
				{AppID: "ip2", AppName: "IP2", First: netip.MustParseAddr("10.0.0.1"), Last: netip.MustParseAddr("10.0.0.2"), Protocol: "tcp"},
			},
		},
	}

	// OnlyOnline=true, OnlyEnabled=true
	onlineEnabled := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideRuleSet,
		OnlyEnabled:     true,
		OnlyOnline:      true,
		IncludeComments: true,
	})
	if onlineEnabled.TotalRules != 2 {
		t.Fatalf("onlineEnabled TotalRules = %d, want 2\n%s", onlineEnabled.TotalRules, onlineEnabled.Content)
	}
	if strings.Contains(onlineEnabled.Content, "disabled.example.com") || strings.Contains(onlineEnabled.Content, "offline.example.com") {
		t.Fatalf("disabled or offline rules should be filtered:\n%s", onlineEnabled.Content)
	}

	// OnlyOnline=false, OnlyEnabled=false (all known resources, deduplicated across profiles)
	allKnown := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideRuleSet,
		OnlyEnabled:     false,
		OnlyOnline:      false,
		IncludeComments: true,
	})
	if allKnown.DomainCount != 3 || allKnown.CIDRCount != 2 || allKnown.TotalRules != 5 {
		t.Fatalf("unexpected counts for allKnown: %+v\n%s", allKnown, allKnown.Content)
	}
	if strings.Contains(allKnown.Content, "Dup Only") {
		t.Fatalf("group whose rules were all duplicates must not emit orphan comment:\n%s", allKnown.Content)
	}
	if strings.Count(allKnown.Content, "DOMAIN,dup.example.com") != 1 {
		t.Fatalf("dup.example.com should appear once:\n%s", allKnown.Content)
	}
	if strings.Count(allKnown.Content, "IP-CIDR,10.0.0.1/32") != 1 {
		t.Fatalf("10.0.0.1/32 should appear once:\n%s", allKnown.Content)
	}
	if !strings.Contains(allKnown.Content, "IP-CIDR,10.0.0.2/32") {
		t.Fatalf("10.0.0.2/32 should be present:\n%s", allKnown.Content)
	}

	// ProfileID filter
	onlyP2 := GenerateOverride(profiles, OverrideOptions{
		Format:    OverrideRuleSet,
		ProfileID: "p2",
	})
	if onlyP2.DomainCount != 2 || onlyP2.CIDRCount != 2 || onlyP2.TotalRules != 4 {
		t.Fatalf("unexpected counts for ProfileID=p2: %+v\n%s", onlyP2, onlyP2.Content)
	}
	if !strings.Contains(onlyP2.Content, "offline.example.com") {
		t.Fatalf("expected offline.example.com when OnlyOnline=false and ProfileID=p2:\n%s", onlyP2.Content)
	}
}

func TestGenerateOverride_SpecialCharsEscaping(t *testing.T) {
	specialProxy := "  nelan \"Work\" 'VPN': #1 \\ [v2]\nInjected: true  "
	specialHost := "::1"
	profiles := []OverrideProfile{
		{
			ID:     "p1",
			Name:   "Line1\nEvil: true",
			Online: true,
			Resources: []Resource{
				{AppID: "app1", AppName: "App\r\nAlert(1)", Domain: "intranet.example.com", Protocol: "tcp"},
			},
		},
	}

	yamlRes := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideYAML,
		ProxyName:       specialProxy,
		ListenHost:      specialHost,
		ListenPort:      1080,
		IncludeComments: true,
	})

	// Must never inject an unescaped newline into YAML keys or comments.
	if strings.Contains(yamlRes.Content, "\nInjected: true") || strings.Contains(yamlRes.Content, "\nEvil: true") || strings.Contains(yamlRes.Content, "\nAlert(1)") {
		t.Fatalf("newline injection detected in YAML:\n%s", yamlRes.Content)
	}
	if !strings.Contains(yamlRes.Content, `server: "::1"`) {
		t.Fatalf("IPv6 listen host should be YAML-quoted:\n%s", yamlRes.Content)
	}
	// Verify YAML double-quoted proxy name line decodes cleanly as JSON/YAML string.
	for _, line := range strings.Split(yamlRes.Content, "\n") {
		if strings.HasPrefix(line, "  - name: ") {
			raw := strings.TrimPrefix(line, "  - name: ")
			var decoded string
			if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
				t.Fatalf("YAML proxy name %s not valid quoted string: %v", raw, err)
			}
			if decoded != `nelan "Work" 'VPN': #1 \ [v2] Injected: true` {
				t.Fatalf("decoded proxy name = %q", decoded)
			}
		}
		if strings.HasPrefix(line, "  - '") {
			// Single-quoted YAML rule line must escape inner ' as ''.
			if !strings.Contains(line, "''VPN''") {
				t.Fatalf("expected single quotes escaped as '' in YAML rule line: %s", line)
			}
		}
	}

	jsRes := GenerateOverride(profiles, OverrideOptions{
		Format:          OverrideJS,
		ProxyName:       specialProxy,
		ListenHost:      specialHost,
		ListenPort:      1080,
		IncludeComments: true,
	})
	if strings.Contains(jsRes.Content, "\nAlert(1)") || strings.Contains(jsRes.Content, "\nEvil: true") {
		t.Fatalf("newline injection detected in JS comments:\n%s", jsRes.Content)
	}
	// Verify JS string literals inside const proxy and nelanRules are valid JSON/JS strings.
	for _, line := range strings.Split(jsRes.Content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "name: ") {
			lit := strings.TrimSuffix(strings.TrimPrefix(trimmed, "name: "), ",")
			var decoded string
			if err := json.Unmarshal([]byte(lit), &decoded); err != nil {
				t.Fatalf("JS proxy name %s invalid: %v", lit, err)
			}
		}
		if strings.HasPrefix(trimmed, `"DOMAIN,`) {
			lit := strings.TrimSuffix(trimmed, ",")
			var decoded string
			if err := json.Unmarshal([]byte(lit), &decoded); err != nil {
				t.Fatalf("JS rule literal %s invalid: %v", lit, err)
			}
		}
	}
}

func TestGenerateOverride_EmptyAndInvalidInputs(t *testing.T) {
	emptyProfiles := []OverrideProfile{
		{
			ID:     "p1",
			Online: false,
			Resources: []Resource{
				{AppID: "bad1", Domain: "*", Protocol: "all"},
				{AppID: "bad2", Domain: "   ", First: netip.MustParseAddr("10.0.0.5"), Last: netip.MustParseAddr("10.0.0.1"), Protocol: "tcp"},
				{AppID: "bad3", First: netip.MustParseAddr("10.0.0.1"), Last: netip.MustParseAddr("fe80::1"), Protocol: "tcp"},
				{AppID: "bad4", Domain: "invalid,domain.com", Protocol: "tcp"},
				{AppID: "bad5", Domain: "foo*.example.com", Protocol: "tcp"},
			},
		},
	}

	for _, format := range []OverrideFormat{OverrideYAML, OverrideJS, OverrideRuleSet, OverrideFormat("")} {
		res := GenerateOverride(emptyProfiles, OverrideOptions{Format: format})
		if res.TotalRules != 0 || res.DomainCount != 0 || res.SuffixCount != 0 || res.CIDRCount != 0 {
			t.Fatalf("format %q expected 0 rules, got %+v", format, res)
		}
		if !strings.Contains(res.Content, "当前暂无可用内网规则") {
			t.Fatalf("format %q missing empty notice:\n%s", format, res.Content)
		}
		switch format {
		case OverrideYAML, "":
			if !strings.Contains(res.Content, "rules: []") || !strings.Contains(res.Content, `name: "nelan"`) {
				t.Fatalf("unexpected empty YAML:\n%s", res.Content)
			}
		case OverrideJS:
			if !strings.Contains(res.Content, "const rules = [];") || !strings.Contains(res.Content, "function main(config)") {
				t.Fatalf("unexpected empty JS:\n%s", res.Content)
			}
		case OverrideRuleSet:
			if !strings.Contains(res.Content, "payload: []") {
				t.Fatalf("unexpected empty ruleset:\n%s", res.Content)
			}
		}
	}
}

func TestGenerateOverride_DedicatedSOCKS5PortsHybrid(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:           "p1",
			Name:         "公司,内网",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    1081,
			Resources: []Resource{
				{AppID: "a", AppName: "App A", Domain: "a.corp.example", Protocol: "tcp"},
			},
		},
		{
			ID:     "p2",
			Name:   "学校",
			Online: true,
			Resources: []Resource{
				{AppID: "b", AppName: "App B", Domain: "b.edu.example", Protocol: "tcp"},
			},
		},
		{
			ID:           "p3",
			Name:         "研发",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    2083,
			Resources: []Resource{
				{AppID: "c", AppName: "App C", Domain: "c.dev.example", Protocol: "tcp"},
			},
		},
	}

	yamlRes := GenerateOverride(profiles, OverrideOptions{Format: OverrideYAML})
	yamlSnippets := []string{
		"  - name: \"nelan\"\n",
		"    port: 1080\n",
		"  - name: \"nelan-公司-内网\"\n",
		"    port: 1081\n",
		"  - name: \"nelan-研发\"\n",
		"    port: 2083\n",
		"'DOMAIN,a.corp.example,nelan-公司-内网'",
		"'DOMAIN,b.edu.example,nelan'",
		"'DOMAIN,c.dev.example,nelan-研发'",
	}
	for _, want := range yamlSnippets {
		if !strings.Contains(yamlRes.Content, want) {
			t.Fatalf("YAML output missing %q:\n%s", want, yamlRes.Content)
		}
	}
	if got := strings.Count(yamlRes.Content, "  - name: "); got != 3 {
		t.Fatalf("YAML proxy count = %d, want 3:\n%s", got, yamlRes.Content)
	}

	jsRes := GenerateOverride(profiles, OverrideOptions{Format: OverrideJS})
	jsSnippets := []string{
		`name: "nelan",`,
		"port: 1080,",
		`name: "nelan-公司-内网",`,
		"port: 1081,",
		`name: "nelan-研发",`,
		"port: 2083,",
		`"DOMAIN,a.corp.example,nelan-公司-内网",`,
		`"DOMAIN,b.edu.example,nelan",`,
		`"DOMAIN,c.dev.example,nelan-研发",`,
	}
	for _, want := range jsSnippets {
		if !strings.Contains(jsRes.Content, want) {
			t.Fatalf("JS output missing %q:\n%s", want, jsRes.Content)
		}
	}
}

func TestGenerateOverride_AllDedicatedOmitsUnifiedProxy(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:           "p1",
			Name:         "One",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    1081,
			Resources:    []Resource{{AppID: "a", AppName: "A", Domain: "one.corp.example"}},
		},
		{
			ID:           "p2",
			Name:         "Two",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    2082,
			Resources:    []Resource{{AppID: "b", AppName: "B", Domain: "two.corp.example"}},
		},
	}

	yamlRes := GenerateOverride(profiles, OverrideOptions{Format: OverrideYAML})
	if strings.Contains(yamlRes.Content, "  - name: \"nelan\"\n") || strings.Contains(yamlRes.Content, "port: 1080") {
		t.Fatalf("all-dedicated YAML must omit unified proxy:\n%s", yamlRes.Content)
	}
	for _, want := range []string{
		"  - name: \"nelan-One\"\n",
		"    port: 1081\n",
		"  - name: \"nelan-Two\"\n",
		"    port: 2082\n",
		"'DOMAIN,one.corp.example,nelan-One'",
		"'DOMAIN,two.corp.example,nelan-Two'",
	} {
		if !strings.Contains(yamlRes.Content, want) {
			t.Fatalf("YAML output missing %q:\n%s", want, yamlRes.Content)
		}
	}

	jsRes := GenerateOverride(profiles, OverrideOptions{Format: OverrideJS})
	if strings.Contains(jsRes.Content, `name: "nelan",`) || strings.Contains(jsRes.Content, "port: 1080,") {
		t.Fatalf("all-dedicated JS must omit unified proxy:\n%s", jsRes.Content)
	}
	for _, want := range []string{
		`name: "nelan-One",`,
		"port: 1081,",
		`name: "nelan-Two",`,
		"port: 2082,",
		`"DOMAIN,one.corp.example,nelan-One",`,
		`"DOMAIN,two.corp.example,nelan-Two",`,
	} {
		if !strings.Contains(jsRes.Content, want) {
			t.Fatalf("JS output missing %q:\n%s", want, jsRes.Content)
		}
	}
}

func TestOverrideSkipsNonTCPResourcesBeforeDeduplication(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "a", Name: "One", SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{Domain: "shared.example", Protocol: "udp", FirstPort: 443, LastPort: 443},
			{First: netip.MustParseAddr("192.0.2.4"), Last: netip.MustParseAddr("192.0.2.4"), Protocol: "udp"},
			{Domain: "bad.example", Protocol: "tcp", FirstPort: 443, LastPort: 80},
		}},
		{ID: "b", Name: "Two", SOCKSEnabled: true, SOCKSPort: 1082, Resources: []Resource{
			{Domain: "shared.example", Protocol: "tcp", FirstPort: 443, LastPort: 443},
		}},
	}
	for _, format := range []OverrideFormat{OverrideYAML, OverrideJS, OverrideRuleSet} {
		res := GenerateOverride(profiles, OverrideOptions{Format: format})
		if res.TotalRules != 1 || !strings.Contains(res.Content, "DOMAIN,shared.example") || strings.Contains(res.Content, "nelan-One") {
			t.Errorf("%s included unusable rules:\n%s", format, res.Content)
		}
		if format != OverrideRuleSet && !strings.Contains(res.Content, "DOMAIN,shared.example,nelan-Two") {
			t.Errorf("%s omitted the TCP profile", format)
		}
	}
}

func TestGenerateOverride_DedicatedScopeFiltersAndFallbacks(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:           "p1",
			Name:         "One",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    1081,
			Resources:    []Resource{{AppID: "a", AppName: "A", Domain: "one.corp.example"}},
		},
		{
			ID:           "p2",
			Name:         "Two",
			Online:       false,
			SOCKSEnabled: true,
			SOCKSPort:    2082,
			Resources:    []Resource{{AppID: "b", AppName: "B", Domain: "two.corp.example"}},
		},
	}

	scoped := GenerateOverride(profiles, OverrideOptions{Format: OverrideYAML, ProfileID: "p1"})
	if strings.Contains(scoped.Content, "name: \"nelan\"\n") || strings.Contains(scoped.Content, "name: \"nelan-Two\"") {
		t.Fatalf("scoped dedicated profile must only emit its own proxy:\n%s", scoped.Content)
	}
	if !strings.Contains(scoped.Content, "'DOMAIN,one.corp.example,nelan-One'") {
		t.Fatalf("scoped rule missing dedicated target:\n%s", scoped.Content)
	}

	onlineOnly := GenerateOverride(profiles, OverrideOptions{Format: OverrideYAML, OnlyOnline: true})
	if !strings.Contains(onlineOnly.Content, "name: \"nelan-One\"") {
		t.Fatalf("online dedicated profile should be included:\n%s", onlineOnly.Content)
	}
	if strings.Contains(onlineOnly.Content, "nelan-Two") || strings.Contains(onlineOnly.Content, "two.corp.example") {
		t.Fatalf("offline dedicated profile should be filtered:\n%s", onlineOnly.Content)
	}
	if strings.Contains(onlineOnly.Content, "name: \"nelan\"\n") || strings.Contains(onlineOnly.Content, "port: 1080") {
		t.Fatalf("only a dedicated profile remains online; unified proxy should be omitted:\n%s", onlineOnly.Content)
	}

	invalidPort := GenerateOverride([]OverrideProfile{{
		ID:           "p1",
		Name:         "One",
		Online:       true,
		SOCKSEnabled: true,
		SOCKSPort:    0,
		Resources:    []Resource{{AppID: "a", AppName: "A", Domain: "one.corp.example"}},
	}}, OverrideOptions{Format: OverrideYAML})
	if strings.Contains(invalidPort.Content, "name: \"nelan-One\"") {
		t.Fatalf("invalid dedicated port must fall back to unified:\n%s", invalidPort.Content)
	}
	if !strings.Contains(invalidPort.Content, "'DOMAIN,one.corp.example,nelan'") {
		t.Fatalf("fallback rule should target unified proxy:\n%s", invalidPort.Content)
	}
}

func TestGenerateOverride_DedicatedNameCollisions(t *testing.T) {
	profiles := []OverrideProfile{
		{
			ID:           "p1",
			Name:         "A,B",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    1081,
			Resources:    []Resource{{AppID: "a", AppName: "A", Domain: "one.corp.example"}},
		},
		{
			ID:           "p2",
			Name:         "A-B",
			Online:       true,
			SOCKSEnabled: true,
			SOCKSPort:    1082,
			Resources:    []Resource{{AppID: "b", AppName: "B", Domain: "two.corp.example"}},
		},
	}
	res := GenerateOverride(profiles, OverrideOptions{Format: OverrideYAML})
	for _, want := range []string{
		"  - name: \"nelan-A-B\"\n",
		"  - name: \"nelan-A-B-2\"\n",
		"'DOMAIN,one.corp.example,nelan-A-B'",
		"'DOMAIN,two.corp.example,nelan-A-B-2'",
	} {
		if !strings.Contains(res.Content, want) {
			t.Fatalf("collision test missing %q:\n%s", want, res.Content)
		}
	}
	if strings.Contains(res.Content, "nelan-A,B") {
		t.Fatalf("dedicated proxy name must not contain commas:\n%s", res.Content)
	}
}

func TestGenerateOverride_RuleSetUnaffectedByDedicatedPorts(t *testing.T) {
	profiles := []OverrideProfile{{
		ID:           "p1",
		Name:         "One",
		Online:       true,
		SOCKSEnabled: true,
		SOCKSPort:    1081,
		Resources: []Resource{
			{AppID: "a", AppName: "A", Domain: "one.corp.example"},
			{AppID: "a", AppName: "A", Domain: "*.one.corp.example"},
		},
	}}
	res := GenerateOverride(profiles, OverrideOptions{Format: OverrideRuleSet, ProxyName: "nelan"})
	for _, forbidden := range []string{"nelan-One", "1081", "1080", "port:"} {
		if strings.Contains(res.Content, forbidden) {
			t.Fatalf("ruleset must not contain proxy target or port %q:\n%s", forbidden, res.Content)
		}
	}
	if res.TotalRules != 2 || !strings.Contains(res.Content, "  - 'DOMAIN,one.corp.example'") || !strings.Contains(res.Content, "  - 'DOMAIN-SUFFIX,one.corp.example'") {
		t.Fatalf("unexpected ruleset output:\n%s", res.Content)
	}
}

func TestGenerateOverride_IPv4AndIPv6RangeDecompositionAndDeterminism(t *testing.T) {
	// Verify IPv4 full /0, IPv4-mapped IPv6 unmapping, IPv6 /64 and unaligned range, and deterministic output.
	profiles := []OverrideProfile{
		{
			ID:     "p1",
			Name:   "Core",
			Online: true,
			Resources: []Resource{
				{AppID: "z", AppName: "App", Domain: "z.example.com"},
				{AppID: "z", AppName: "App", Domain: "a.example.com"},
				{AppID: "mapped", AppName: "Mapped", First: netip.MustParseAddr("::ffff:172.16.0.1"), Last: netip.MustParseAddr("::ffff:172.16.0.2")},
				{AppID: "v6net", AppName: "V6Net", First: netip.MustParseAddr("fd00:1234::"), Last: netip.MustParseAddr("fd00:1234::ffff:ffff:ffff:ffff")},
				{AppID: "v6all", AppName: "V6All", First: netip.MustParseAddr("::"), Last: netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
			},
		},
	}

	opts := OverrideOptions{Format: OverrideRuleSet, IncludeComments: true}
	first := GenerateOverride(profiles, opts)
	for i := 0; i < 20; i++ {
		again := GenerateOverride(profiles, opts)
		if again != first {
			t.Fatalf("non-deterministic output on iteration %d", i)
		}
	}

	var ruleLines []string
	for _, line := range strings.Split(first.Content, "\n") {
		if strings.HasPrefix(line, "  - ") {
			ruleLines = append(ruleLines, strings.TrimSpace(line))
		}
	}
	want := []string{
		"- 'DOMAIN,a.example.com'",
		"- 'DOMAIN,z.example.com'",
		"- 'IP-CIDR,172.16.0.1/32'",
		"- 'IP-CIDR,172.16.0.2/32'",
		"- 'IP-CIDR6,fd00:1234::/64'",
		"- 'IP-CIDR6,::/0'",
	}
	if !slices.Equal(ruleLines, want) {
		t.Fatalf("got ruleLines:\n%v\nwant:\n%v", ruleLines, want)
	}
}
