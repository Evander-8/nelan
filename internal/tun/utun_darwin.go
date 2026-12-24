package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mythologyli/sing-tun"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/sys/unix"
)

// Constants from sys/kern_control.h and net/if_utun.h.
const (
	sysprotoControl = 2
	utunOptIfname   = 2
)

func utunName(fd int) (string, error) {
	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		return "", err
	}
	suffix, ok := strings.CutPrefix(name, "utun")
	if _, err := strconv.ParseUint(suffix, 10, 32); !ok || err != nil {
		return "", errors.New("系统返回了无效的 utun 接口")
	}
	return name, nil
}

// OpenUTUN runs in the authorized helper. Unit zero asks the kernel for a
// free interface. The helper keeps a descriptor until route removal finishes
// so even a failed packet stack cannot race reuse of the interface name.
func OpenUTUN(ctx context.Context, prefixes []netip.Prefix) (int, string, error) {
	if err := checkRoutes(prefixes); err != nil {
		return -1, "", err
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return -1, "", err
	}
	unix.CloseOnExec(fd)
	name, err := configureUTUN(ctx, fd)
	if err != nil {
		unix.Close(fd)
		return -1, "", wrapCreateError("utun", err)
	}
	return fd, name, nil
}

func configureUTUN(ctx context.Context, fd int) (string, error) {
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &info); err != nil {
		return "", err
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id}); err != nil {
		return "", err
	}
	name, err := utunName(fd)
	if err != nil {
		return "", err
	}
	addr := InterfaceAddress().String()
	mask := net.IP(net.CIDRMask(interfacePrefix.Bits(), 32)).String()
	cmd := exec.CommandContext(ctx, "/sbin/ifconfig", name, "inet", addr, addr, "netmask", mask, "mtu", strconv.Itoa(mtu), "up")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("配置 %s 失败：%w（%s）", name, err, strings.TrimSpace(string(out)))
	}
	return name, nil
}

// StartUTUN takes ownership of the received descriptor, including on error.
// The ordinary user process runs sing-tun and the same packet stack as Start.
func StartUTUN(ctx context.Context, fd int, routes []netip.Prefix, dial Dial) (*Tunnel, error) {
	name, err := utunName(fd)
	if err == nil {
		err = checkRoutes(routes)
	}
	if err == nil {
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	device, err := tun.New(tun.Options{
		Name: name, FileDescriptor: fd, MTU: mtu,
		Inet4Address: []netip.Prefix{interfacePrefix}, Logger: logger.NOP(),
	})
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return newTunnel(ctx, packetDevice{Tun: device}, name, interfacePrefix, routes, dial)
}
