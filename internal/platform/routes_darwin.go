package platform

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type routingTable struct{}

func newRoutesBackend() (routesBackend, error) { return routingTable{}, nil }

func RoutesSupported() bool { return true }

func (routingTable) Lookup(ctx context.Context, prefix netip.Prefix) ([]Route, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	var found []Route
	for _, message := range messages {
		row, ok := message.(*route.RouteMessage)
		if !ok || darwinRouteCache(row.Flags) || darwinRoutePrefix(row) != prefix {
			continue
		}
		iface, err := net.InterfaceByIndex(row.Index)
		if err != nil {
			return nil, err
		}
		var gateway netip.Addr
		switch hop := row.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			gateway = netip.AddrFrom4(hop.IP)
		case *route.LinkAddr:
			if row.Flags&unix.RTF_GATEWAY != 0 {
				return nil, fmt.Errorf("前缀 %s 已存在链路网关路由", prefix)
			}
		default:
			return nil, fmt.Errorf("无法识别前缀 %s 的下一跳", prefix)
		}
		found = append(found, Route{Prefix: prefix, Interface: iface.Name, Gateway: gateway, Scoped: row.Flags&unix.RTF_IFSCOPE != 0})
	}
	return found, nil
}

// XNU creates transient per-destination host entries when resolving a
// cloning route. They can disappear or be replaced by a real host route.
// Keep the parent, explicit routes, and protected destinations in preflight.
func darwinRouteCache(flags int) bool {
	if flags&unix.RTF_LLINFO != 0 {
		return true
	}
	const clone = unix.RTF_HOST | unix.RTF_WASCLONED
	const protected = unix.RTF_STATIC | unix.RTF_PINNED | unix.RTF_LOCAL |
		unix.RTF_BROADCAST | unix.RTF_MULTICAST | unix.RTF_REJECT | unix.RTF_BLACKHOLE
	return flags&clone == clone && flags&protected == 0
}

func darwinRoutePrefix(row *route.RouteMessage) netip.Prefix {
	dst, ok := row.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
	if !ok {
		return netip.Prefix{}
	}
	bits := 32
	if row.Flags&unix.RTF_HOST == 0 {
		mask, ok := row.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
		if !ok {
			return netip.Prefix{}
		}
		var size int
		bits, size = net.IPMask(mask.IP[:]).Size()
		if size != 32 {
			return netip.Prefix{}
		}
	}
	return netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked()
}

func (b routingTable) Install(ctx context.Context, entry Route) error {
	return b.apply(ctx, "add", entry, true)
}

func (b routingTable) Remove(ctx context.Context, entry Route) error {
	if !IsElevated() {
		return errUTUNCleanupPending
	}
	return b.apply(ctx, "delete", entry, false)
}

func (b routingTable) apply(ctx context.Context, action string, entry Route, wantPresent bool) error {
	kind, destination := "-net", entry.Prefix.String()
	if entry.Prefix.IsSingleIP() {
		kind, destination = "-host", entry.Prefix.Addr().String()
	}
	cmd := exec.CommandContext(ctx, "/sbin/route", "-n", action, kind, destination, "-interface", entry.Interface)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("系统路由命令失败：%w（%s）", err, strings.TrimSpace(string(output)))
	}
	// route can report a routing socket error while returning status zero.
	current, err := b.Lookup(ctx, entry.Prefix)
	if err != nil {
		return err
	}
	if slices.Contains(current, entry) != wantPresent {
		return fmt.Errorf("系统路由表未应用变更，请确认管理员权限（%s）", strings.TrimSpace(string(output)))
	}
	return nil
}
