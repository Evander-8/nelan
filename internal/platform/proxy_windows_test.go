//go:build windows

package platform

import "testing"

func TestSplitServer(t *testing.T) {
	cases := []struct {
		server string
		host   string
		port   int
	}{
		{"", "", 0},
		{"10.0.0.9", "10.0.0.9", 0},
		{"10.0.0.9:8888", "10.0.0.9", 8888},
		{"[::1]:8888", "::1", 8888},
		{"10.0.0.9:abc", "10.0.0.9:abc", 0},
		{"proxy.internal:0", "proxy.internal:0", 0},
		{"proxy.internal:0080", "proxy.internal:0080", 0},
		{"proxy.internal:-1", "proxy.internal:-1", 0},
	}
	for _, c := range cases {
		host, port := splitServer(c.server)
		if host != c.host || port != c.port {
			t.Errorf("splitServer(%q) = %q, %d；期望 %q, %d", c.server, host, port, c.host, c.port)
		}
	}
}
