package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"nelan/internal/tun"
)

const tunHelperFlag = "--nelan-utun-helper"

// The only shell interpolation is AppleScript's quoted form of each separate
// argument. No credentials, VPN settings or command text come from the GUI.
const authorizeUTUNScript = `on run argv
	set cmd to "exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin"
	repeat with arg in argv
		set cmd to cmd & " " & quoted form of (contents of arg)
	end repeat
	try
		do shell script cmd with administrator privileges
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

// Reject an impostor even if it can reach the private socket. The parent
// expects a root peer. The helper checks both UID and PID of its launcher.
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

// requestUTUN keeps osascript alive only until the helper's socket closes.
// Cancelling the startup context must not kill an already active tunnel.
func requestUTUN(ctx context.Context) (*net.UnixConn, <-chan struct{}, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp("/tmp", "nelan-utun-")
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "ctl")}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, nil, err
	}
	defer listener.Close()
	cmd := exec.Command("/usr/bin/osascript", "-e", authorizeUTUNScript,
		exe, tunHelperFlag, addr.Name, strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getpid()))
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("无法请求 macOS 管理员授权：%w", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
		listener.Close()
	}()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	conn, err := listener.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			_ = cmd.Process.Kill()
			return nil, nil, ctx.Err()
		}
		<-done
		if string(bytes.TrimSpace(output.Bytes())) == "cancelled" {
			return nil, nil, ErrElevationCanceled
		}
		return nil, nil, errors.New("macOS 未能启动 TUN 授权进程，请检查管理员权限并重试")
	}
	if err := checkAdminPeer(conn, 0, 0); err != nil {
		conn.Close()
		_ = cmd.Process.Kill()
		return nil, nil, err
	}
	return conn, done, nil
}

// AuthorizedTunnel keeps the privileged route writer alive through Remove.
type AuthorizedTunnel struct {
	*tun.Tunnel
	routes *Routes
	admin  *adminRoutes
	done   <-chan struct{}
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
	conn, done, err := requestUTUN(ctx)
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
	device, err := tun.StartUTUN(ctx, fd, plan.prefixes, dial)
	if err != nil {
		conn.Close()
		return nil, err
	}
	r.mu.Lock()
	admin := newAdminRoutes(r.backend, conn, device.InterfaceName(), plan.prefixes)
	r.backend = admin
	r.mu.Unlock()
	go func() {
		<-done
		conn.Close()
		_ = device.Close() // notify TunMode if the helper stopped unexpectedly
	}()
	return &AuthorizedTunnel{Tunnel: device, routes: r, admin: admin, done: done}, nil
}

func (t *AuthorizedTunnel) Close() error {
	err := t.Tunnel.Close()
	t.once.Do(func() {
		t.routes.mu.Lock()
		t.routes.backend = t.admin.routesBackend
		t.routes.mu.Unlock()
		t.admin.conn.Close()
		select {
		case <-t.done:
		case <-time.After(2 * time.Second):
		}
	})
	return err
}
