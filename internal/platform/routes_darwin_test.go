package platform

import (
	"net/netip"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestDarwinRouteCache(t *testing.T) {
	const transient = unix.RTF_UP | unix.RTF_HOST | unix.RTF_WASCLONED
	for _, flags := range []int{unix.RTF_LLINFO, transient, transient | unix.RTF_GATEWAY | unix.RTF_IFSCOPE} {
		if !darwinRouteCache(flags) {
			t.Errorf("transient entry %#x blocks a route", flags)
		}
	}
	for _, flags := range []int{
		unix.RTF_HOST, unix.RTF_HOST | unix.RTF_STATIC, unix.RTF_CLONING, unix.RTF_PRCLONING,
		unix.RTF_WASCLONED, transient | unix.RTF_STATIC, transient | unix.RTF_PINNED,
		transient | unix.RTF_LOCAL, transient | unix.RTF_BROADCAST, transient | unix.RTF_MULTICAST,
		transient | unix.RTF_REJECT, transient | unix.RTF_BLACKHOLE,
	} {
		if darwinRouteCache(flags) {
			t.Errorf("ignored protected route %#x", flags)
		}
	}
}

func TestDarwinRoutePrefix(t *testing.T) {
	row := &route.RouteMessage{Addrs: make([]route.Addr, unix.RTAX_MAX)}
	row.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: [4]byte{172, 16, 0, 0}}
	row.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{255, 240, 0, 0}}
	if got := darwinRoutePrefix(row); got != netip.MustParsePrefix("172.16.0.0/12") {
		t.Fatalf("网段解析错误：%s", got)
	}
	row.Flags = unix.RTF_HOST
	row.Addrs[unix.RTAX_NETMASK] = nil
	if got := darwinRoutePrefix(row); got != netip.MustParsePrefix("172.16.0.0/32") {
		t.Fatalf("主机路由解析错误：%s", got)
	}
}
