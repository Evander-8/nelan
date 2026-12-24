package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"nelan/internal/tun"
)

const tunHelperFlag = "--nelan-utun-helper"

// Use the background launch pattern from Apple TN2065. The authorization
// script only returns the PID. The authenticated socket owns the session.
// All variable arguments are separately quoted. No credentials or VPN
// settings are passed on the command line.
const authorizeUTUNScript = `on run argv
	set cmd to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin"
	repeat with arg in argv
		set cmd to cmd & " " & quoted form of (contents of arg)
	end repeat
	try
		return do shell script (cmd & " </dev/null >/dev/null 2>&1 & echo $!") with administrator privileges
	on error number -128
		return "cancelled"
	end try
end run`

// RunTUNHelper handles only the internal, single-session invocation. This must
// run before the application lock, user settings, keychain or GUI are opened.
func RunTUNHelper(args []string) (bool, error) {
	if len(args) == 0 || args[0] != tunHelperFlag {
		return false, nil
	}
	if len(args) != 4 || !IsElevated() {
		return true, errors.New("无效的 TUN 授权请求")
	}
	uid, uidErr := strconv.ParseUint(args[2], 10, 32)
	pid, pidErr := strconv.Atoi(args[3])
	if uidErr != nil || uid == 0 || pidErr != nil || pid <= 0 {
		return true, errors.New("无效的 TUN 客户端身份")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: args[1], Net: "unix"})
	if err != nil {
		return true, err
	}
	defer conn.Close()
	if err := checkAdminPeer(conn, uint32(uid), pid); err != nil {
		return true, err
	}
	return true, runUTUNSession(conn)
}

func runUTUNSession(conn *net.UnixConn) error {
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	prefixes, err := readAdminPlan(conn)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fd, name, err := tun.OpenUTUN(ctx, prefixes)
	if err != nil {
		if _, e := conn.Write([]byte{0}); e == nil {
			_ = writeAdminMessage(conn, []byte(err.Error()))
		}
		return err
	}
	defer unix.Close(fd)
	if err := sendDevice(conn, fd); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	return serveAdminRoutes(conn, routingTable{}, name, prefixes)
}

// Both sides check the expected UID and PID, even inside the private directory.
func checkAdminPeer(conn *net.UnixConn, uid uint32, pid int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil || cred.Uid != uid {
			peerErr = errors.New("TUN 授权进程用户不匹配")
			return
		}
		if pid != 0 {
			actual, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
			if err != nil || actual != pid {
				peerErr = errors.New("TUN 客户端进程不匹配")
			}
		}
	})
	return errors.Join(err, peerErr)
}

func requestUTUN(ctx context.Context) (*net.UnixConn, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(exe) {
		return nil, errors.New("无法确定 TUN 授权进程路径")
	}
	dir, err := os.MkdirTemp("/tmp", "nelan-utun-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "ctl")}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	authCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(authCtx, "/usr/bin/osascript", "-e", authorizeUTUNScript,
		exe, tunHelperFlag, addr.Name, strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getpid()))
	cmd.WaitDelay = 2 * time.Second
	output, err := cmd.Output()
	if authCtx.Err() != nil {
		return nil, authCtx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("无法请求 macOS 管理员授权：%w", err)
	}
	reply := strings.TrimSpace(string(output))
	if reply == "cancelled" {
		return nil, ErrElevationCanceled
	}
	pid, err := strconv.Atoi(reply)
	if err != nil || pid <= 0 {
		return nil, errors.New("macOS 未返回有效的 TUN 授权进程")
	}
	if err := listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	conn, err := listener.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("macOS 未能启动 TUN 授权进程，请检查管理员权限并重试")
	}
	if err := checkAdminPeer(conn, 0, pid); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// AuthorizedTunnel keeps the privileged route writer alive through Remove.
type AuthorizedTunnel struct {
	*tun.Tunnel
	routes *Routes
	admin  *adminRoutes
	once   sync.Once
}

func (r *Routes) StartAuthorizedTUN(ctx context.Context, prefixes []netip.Prefix, dial tun.Dial) (*AuthorizedTunnel, error) {
	if dial == nil {
		return nil, errors.New("tun: dial is required")
	}
	plan, err := r.prepareAdminPlan(ctx, prefixes)
	if err != nil {
		return nil, err
	}
	conn, err := requestUTUN(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}
	if err := writeAdminMessage(conn, plan.wire); err != nil {
		conn.Close()
		return nil, err
	}
	fd, err := receiveDevice(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		unix.Close(fd)
		conn.Close()
		return nil, err
	}
	device, err := tun.StartUTUN(ctx, fd, plan.prefixes, dial)
	if err != nil {
		conn.Close()
		return nil, err
	}
	r.mu.Lock()
	admin := newAdminRoutes(r.backend, conn, device.InterfaceName(), plan.prefixes)
	r.backend = admin
	r.mu.Unlock()
	authorized := &AuthorizedTunnel{Tunnel: device, routes: r, admin: admin}
	go func() {
		<-admin.done
		_ = authorized.Close()
	}()
	return authorized, nil
}

func (t *AuthorizedTunnel) Close() error {
	// Restore local lookups before Done wakes TunMode's cleanup path.
	t.once.Do(func() { t.routes.detachAdmin(t.admin) })
	return t.Tunnel.Close()
}
