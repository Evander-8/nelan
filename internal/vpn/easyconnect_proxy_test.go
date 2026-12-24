package vpn

import (
	"net/http"
	"net/url"
	"testing"
)

func TestEasyConnectClonedTransportRespectsGatewayLifetime(t *testing.T) {
	var gateways gatewaySet
	proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:3128"}
	base := &http.Transport{Proxy: http.ProxyURL(proxy)}
	configured := gateways.transport(base)
	// Mimic the clone made inside zju-connect.
	client := configured.Clone()
	check := func(tr *http.Transport, address string, want *url.URL) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := tr.Proxy(req); err != nil || got != want {
			t.Fatalf("%s proxy = %v, %v, want %v", address, got, err, want)
		}
	}
	const resource = "https://vpn.example.test:443/por/rclist.csp"
	check(client, resource, proxy)
	first := gateways.register("VPN.Example.test:443")
	second := gateways.register("vpn.example.test:443")
	check(base, resource, proxy)
	check(client, resource, nil)
	check(client, "https://vpn.example.test/por/conf.csp", nil)
	check(client, "https://vpn.example.test:8443/por/conf.csp", proxy)
	check(client, "https://github.com/Voemp/nelan/releases", proxy)
	check(client, "http://vpn.example.test:443/", proxy)
	first()
	first()
	check(client, resource, nil)
	second()
	check(client, resource, proxy)
}
