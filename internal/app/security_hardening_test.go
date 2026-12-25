package app_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"nelan/internal/app"
	"nelan/internal/network/routing"
	"nelan/internal/vpn"
)

func TestHTTPBlocksSystemDNSForInternalDomains(t *testing.T) {
	service, err := app.Open(filepath.Join(t.TempDir(), "config.json"), nil, func(context.Context, vpn.Settings, func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		return gateway{resources: []routing.Resource{
			{AppID: "corp-ip", First: netip.MustParseAddr("10.0.0.1"), Last: netip.MustParseAddr("10.0.0.1"), FirstPort: 443, LastPort: 443, Protocol: "tcp"},
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	for _, host := range []string{"oa.internal:443", "db.corp:5432", "wiki.lan:80", "intranet:8080"} {
		conn, err := service.DialHTTPContext(t.Context(), "tcp", host)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, routing.ErrUnmatched) {
			t.Fatalf("%s: expected ErrUnmatched without system DNS fallback, got %v", host, err)
		}
	}
}

func TestLogStoreRedactsSensitiveTokens(t *testing.T) {
	logs := app.NewLogStore(10)
	logs.Add(app.LogWarn, "login failed: password=my-secret&sid=abc123&ticket=tk999")
	logs.Add(app.LogWarn, "Authorization: Bearer super-secret-token")
	logs.Add(app.LogWarn, "Cookie: sid=xyz; other=1")

	all := logs.FormatAll()
	for _, secret := range []string{"my-secret", "abc123", "tk999", "super-secret-token", "sid=xyz"} {
		if strings.Contains(all, secret) {
			t.Fatalf("log leaked sensitive value %q in %q", secret, all)
		}
	}
	if !strings.Contains(all, "<redacted>") {
		t.Fatalf("expected <redacted> marker in %q", all)
	}
}
