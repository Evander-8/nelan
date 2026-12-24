package routing

import (
	"net/netip"
	"strings"
	"testing"
)

func TestGenerateOverride_WholeZones(t *testing.T) {
	profiles := []OverrideProfile{{ID: "p1", Name: "办公网", Online: true, Resources: []Resource{
		{AppID: "oa", AppName: "OA", Domain: "oa.corp.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		{AppID: "git", AppName: "Git", Domain: "*.git.example.com", FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		{AppID: "host", AppName: "Host", Domain: "intranet", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		{AppID: "net", AppName: "Net", First: netip.MustParseAddr("10.1.0.0"), Last: netip.MustParseAddr("10.1.0.255"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
	}}}
	res := GenerateOverride(profiles, OverrideOptions{WholeZones: true, NoResolve: true})
	if res.SuffixCount != 1 || res.DomainCount != 1 || res.CIDRCount != 1 {
		t.Fatalf("规则数量不正确：%+v", res)
	}
	for _, want := range []string{"DOMAIN-SUFFIX,example.com,nelan", "DOMAIN,intranet,nelan", "IP-CIDR,10.1.0.0/24,nelan,no-resolve"} {
		if !strings.Contains(res.Content, want) {
			t.Errorf("缺少规则 %q：\n%s", want, res.Content)
		}
	}
	if res := GenerateOverride(profiles, OverrideOptions{}); strings.Contains(res.Content, "DOMAIN-SUFFIX,example.com,") {
		t.Fatal("默认不应扩大到整个域名后缀")
	}
}

func TestWholeZonesKeepsProtocolAndPortFilters(t *testing.T) {
	profiles := []OverrideProfile{{Resources: []Resource{
		{Domain: "udp.example.com", Protocol: "udp"},
		{Domain: "invalid.example.org", Protocol: "tcp", FirstPort: 500, LastPort: 1},
	}}}
	if got := GenerateOverride(profiles, OverrideOptions{WholeZones: true}); got.TotalRules != 0 {
		t.Fatalf("expanded an excluded resource: %s", got.Content)
	}
}

func TestGenerateOverride_WholeZonesDoesNotExpandUnsafeDomains(t *testing.T) {
	profiles := []OverrideProfile{{ID: "p1", Name: "办公网", Online: true, Resources: []Resource{
		{AppID: "public", AppName: "PublicSuffix", Domain: "com.cn", Protocol: "tcp"},
		{AppID: "local", AppName: "Local", Domain: "printer.local", Protocol: "tcp"},
		{AppID: "ip", AppName: "IP", Domain: "10.0.0.1", Protocol: "tcp"},
		{AppID: "bad", AppName: "Bad", Domain: "bad_name.-example.com", Protocol: "tcp"},
		{AppID: "ok", AppName: "OK", Domain: "oa.example.com", Protocol: "tcp"},
	}}}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true}).Content
	for _, unwanted := range []string{
		"DOMAIN-SUFFIX,com.cn",
		"DOMAIN-SUFFIX,local",
		"DOMAIN-SUFFIX,10.0.0.1",
		"DOMAIN-SUFFIX,-example.com",
		"DOMAIN-SUFFIX,example.com.cn",
	} {
		if strings.Contains(content, unwanted) {
			t.Errorf("不应扩大到不安全域名 %q：\n%s", unwanted, content)
		}
	}
	for _, want := range []string{
		"DOMAIN,com.cn,nelan",
		"DOMAIN,printer.local,nelan",
		"DOMAIN,10.0.0.1,nelan",
		"DOMAIN-SUFFIX,example.com,nelan",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("缺少规则 %q：\n%s", want, content)
		}
	}
}

func TestGenerateOverride_WholeZonesKeepsGatewaysDirect(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "p1", Name: "办公网", Gateway: "https://VPN.example.com:4430", Online: true, Resources: []Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.example.com", FirstPort: 80, LastPort: 80, Protocol: "tcp"},
		}},
		{ID: "p2", Name: "离线", Gateway: "https://login.example.com"},
		{ID: "p3", Name: "其他", Gateway: "https://vpn.example.org"},
		{ID: "p4", Name: "地址", Gateway: "https://192.0.2.1"},
		{ID: "p5", Name: "旧配置", Gateway: "Legacy.Example.com:8443"},
		{ID: "p6", Name: "主机名", Gateway: "other.example.com"},
	}
	for _, format := range []OverrideFormat{OverrideYAML, OverrideJS, OverrideRuleSet} {
		content := GenerateOverride(profiles, OverrideOptions{Format: format, OnlyOnline: true, WholeZones: true}).Content
		zone := strings.Index(content, "DOMAIN-SUFFIX,example.com")
		for _, host := range []string{"vpn.example.com", "login.example.com", "legacy.example.com", "other.example.com"} {
			if at := strings.Index(content, "DOMAIN,"+host+",DIRECT"); at < 0 || at > zone {
				t.Errorf("%s: %s 应在后缀规则之前直连：\n%s", format, host, content)
			}
		}
		if strings.Contains(content, "example.org") || strings.Contains(content, "192.0.2.1") {
			t.Errorf("%s: 不应为无关网关生成规则：\n%s", format, content)
		}
		if format == OverrideRuleSet && !strings.Contains(content, "#   - DOMAIN,vpn.example.com,DIRECT") {
			t.Errorf("规则集不支持指定目标，只能用注释说明：\n%s", content)
		}
		if content := GenerateOverride(profiles, OverrideOptions{Format: format}).Content; strings.Contains(content, "DIRECT") {
			t.Errorf("%s: 默认不应生成直连规则：\n%s", format, content)
		}
	}
}

func TestGenerateOverride_WholeZonesDirectHintFollowsComments(t *testing.T) {
	profiles := []OverrideProfile{{
		ID: "p1", Name: "办公网", Gateway: "https://vpn.example.com", Online: true,
		Resources: []Resource{{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"}},
	}}
	for _, format := range []OverrideFormat{OverrideYAML, OverrideJS} {
		withComments := GenerateOverride(profiles, OverrideOptions{Format: format, WholeZones: true, IncludeComments: true}).Content
		if !strings.Contains(withComments, directGatewayHint) {
			t.Errorf("%s: 开启注释时应包含直连提醒：\n%s", format, withComments)
		}
		withoutComments := GenerateOverride(profiles, OverrideOptions{Format: format, WholeZones: true}).Content
		if strings.Contains(withoutComments, directGatewayHint) {
			t.Errorf("%s: 关闭注释时不应输出提示：\n%s", format, withoutComments)
		}
		if !strings.Contains(withoutComments, "DOMAIN,vpn.example.com,DIRECT") {
			t.Errorf("%s: 直连规则本身不应依赖注释开关：\n%s", format, withoutComments)
		}
	}
	ruleSet := GenerateOverride(profiles, OverrideOptions{Format: OverrideRuleSet, WholeZones: true}).Content
	if !strings.Contains(ruleSet, "#   - DOMAIN,vpn.example.com,DIRECT") || !strings.Contains(ruleSet, directGatewayHint) {
		t.Errorf("规则集应始终以注释提醒直连：\n%s", ruleSet)
	}
}

func TestGenerateOverride_WholeZonesKeepsDedicatedSOCKS(t *testing.T) {
	profiles := []OverrideProfile{{
		ID: "p1", Name: "办公网", Gateway: "https://vpn.example.com", Online: true,
		SOCKSEnabled: true, SOCKSPort: 1081,
		Resources: []Resource{{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"}},
	}}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true}).Content
	for _, want := range []string{
		"name: \"nelan-办公网\"",
		"port: 1081",
		"DOMAIN,vpn.example.com,DIRECT",
		"DOMAIN-SUFFIX,example.com,nelan-办公网",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("缺少 %q：\n%s", want, content)
		}
	}
	if strings.Contains(content, "name: \"nelan\"") || strings.Contains(content, ",nelan\n") || strings.Contains(content, ",nelan'") {
		t.Errorf("全部使用专属端口时不应生成统一代理或统一目标规则：\n%s", content)
	}
	if strings.Index(content, "DOMAIN,vpn.example.com,DIRECT") > strings.Index(content, "DOMAIN-SUFFIX,example.com") {
		t.Errorf("直连规则应在后缀规则之前：\n%s", content)
	}
}

func TestGenerateOverride_WholeZonesAvoidsDedicatedConflict(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "p1", Name: "办公网", Online: true, SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"},
		}},
		{ID: "p2", Name: "研发网", Online: true, SOCKSEnabled: true, SOCKSPort: 1082, Resources: []Resource{
			{AppID: "git", AppName: "Git", Domain: "git.example.com", Protocol: "tcp"},
		}},
		{ID: "p3", Name: "其他", Online: true, SOCKSEnabled: true, SOCKSPort: 1083, Resources: []Resource{
			{AppID: "other", AppName: "Other", Domain: "app.other.com", Protocol: "tcp"},
		}},
	}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true}).Content
	if strings.Contains(content, "DOMAIN-SUFFIX,example.com") {
		t.Errorf("存在专属端口冲突的后缀不应扩大：\n%s", content)
	}
	for _, want := range []string{
		"DOMAIN,oa.example.com,nelan-办公网",
		"DOMAIN,git.example.com,nelan-研发网",
		"DOMAIN-SUFFIX,other.com,nelan-其他",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("缺少规则 %q：\n%s", want, content)
		}
	}
}

func TestGenerateOverride_WholeZonesAvoidsDedicatedUnifiedConflict(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "p1", Name: "专属", Online: true, SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"},
		}},
		{ID: "p2", Name: "统一", Online: true, Resources: []Resource{
			{AppID: "git", AppName: "Git", Domain: "git.example.com", Protocol: "tcp"},
		}},
	}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true}).Content
	if strings.Contains(content, "DOMAIN-SUFFIX,example.com") {
		t.Errorf("专属端口与统一端口冲突的后缀不应扩大：\n%s", content)
	}
	for _, want := range []string{
		"DOMAIN,oa.example.com,nelan-专属",
		"DOMAIN,git.example.com,nelan",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("缺少规则 %q：\n%s", want, content)
		}
	}
}

func TestGenerateOverride_WholeZonesConflictRespectsFilters(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "p1", Name: "离线专属", Online: false, SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"},
		}},
		{ID: "p2", Name: "在线", Online: true, Resources: []Resource{
			{AppID: "git", AppName: "Git", Domain: "git.example.com", Protocol: "tcp"},
		}},
	}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true, OnlyOnline: true}).Content
	if !strings.Contains(content, "DOMAIN-SUFFIX,example.com,nelan") {
		t.Errorf("被过滤掉的接入点不应造成冲突：\n%s", content)
	}
	if strings.Contains(content, "oa.example.com") {
		t.Errorf("离线接入点不应出现在规则中：\n%s", content)
	}
}

func TestGenerateOverride_WholeZonesSameDedicatedPortCanExpand(t *testing.T) {
	profiles := []OverrideProfile{
		{ID: "p1", Name: "一个", Online: true, SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{AppID: "oa", AppName: "OA", Domain: "oa.example.com", Protocol: "tcp"},
		}},
		{ID: "p2", Name: "两个", Online: true, SOCKSEnabled: true, SOCKSPort: 1081, Resources: []Resource{
			{AppID: "git", AppName: "Git", Domain: "git.example.com", Protocol: "tcp"},
		}},
	}
	content := GenerateOverride(profiles, OverrideOptions{WholeZones: true}).Content
	if !strings.Contains(content, "DOMAIN-SUFFIX,example.com,nelan-一个") {
		t.Errorf("相同专属端口不存在目标冲突，应可扩大：\n%s", content)
	}
}
