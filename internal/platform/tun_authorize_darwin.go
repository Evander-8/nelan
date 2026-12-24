package platform

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"nelan/internal/tun"
)

const tunHelperFlag = "--nelan-utun-helper"

// Pass data as quoted argv, never as script text. The command is constant
// and runs without inherited shell or dynamic loader settings.
const authorizeUTUNScript = `on run argv
	set cmd to "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/sh -c " & quoted form of (item 1 of argv) & " nelan"
	repeat with arg in items 3 thru -1 of argv
		set cmd to cmd & " " & quoted form of (contents of arg)
	end repeat
	try
		return do shell script cmd with prompt (item 2 of argv) with administrator privileges
	on error number -128
		return "cancelled"
	end try
end run`

// The application may be user-writable. Stage a private copy and compare it
// to the digest from before the authorization prompt, as in RipperTs/nelan
// 9085dcd. The launcher waits for exec before this copy can be unlinked.
const stageUTUN = `set -eu
umask 077
dir=$(/usr/bin/mktemp -d /var/root/nelan.XXXXXXXX)
trap '/bin/rm -f "$dir/nelan"; /bin/rmdir "$dir"' EXIT
/bin/cat "$1" > "$dir/nelan"
actual=$(/usr/bin/shasum -a 256 "$dir/nelan")
[ "${actual%% *}" = "$2" ] || exit 1
/bin/chmod 700 "$dir/nelan"
shift 2
"$dir/nelan" "$@"`

func executableDigest(exe string) (string, error) {
	file, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func runAuthorized(ctx context.Context, prompt string, args ...string) (string, error) {
	exe, err := os.Executable()
	if err != nil || !filepath.IsAbs(exe) {
		return "", errors.New("无法确定 TUN 授权进程路径")
	}
	digest, err := executableDigest(exe)
	if err != nil {
		return "", fmt.Errorf("校验 TUN 授权程序失败：%w", err)
	}
	authCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	argv := []string{"-e", authorizeUTUNScript, stageUTUN, prompt, exe, digest, tunHelperFlag}
	cmd := exec.CommandContext(authCtx, "/usr/bin/osascript", append(argv, args...)...)
	cmd.WaitDelay = 2 * time.Second
	output, err := cmd.Output()
	if authCtx.Err() != nil {
		return "", authCtx.Err()
	}
	if err != nil {
		return "", fmt.Errorf("macOS 未能完成 TUN 管理员操作，请检查应用文件和系统授权：%w", err)
	}
	reply := strings.TrimSpace(string(output))
	if reply == "cancelled" {
		return "", ErrElevationCanceled
	}
	return reply, nil
}

// Only the short-lived launcher is attached to the system dialog. The
// authenticated socket owns the lifetime of the actual helper.
func launchUTUN(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, err := fmt.Println(cmd.Process.Pid)
	return errors.Join(err, cmd.Process.Release())
}

// RunTUNHelper handles only internal helper invocations. This must
// run before the application lock, user settings, keychain or GUI are opened.
func RunTUNHelper(args []string) (bool, error) {
	if len(args) == 0 || args[0] != tunHelperFlag {
		return false, nil
	}
	if !IsElevated() || len(args) < 4 {
		return true, errors.New("无效的 TUN 授权请求")
	}
	if len(args) == 5 && args[1] == "launch" && filepath.IsAbs(args[2]) {
		exe, err := os.Executable()
		if err != nil {
			return true, err
		}
		return true, launchUTUN(exe, []string{tunHelperFlag, args[2], args[3], args[4]})
	}
	if len(args) != 4 {
		return true, errors.New("无效的 TUN 授权参数")
	}
	uid, uidErr := strconv.ParseUint(args[2], 10, 32)
	if uidErr != nil || uid == 0 || uid >= 1<<31 {
		return true, errors.New("无效的 TUN 客户端用户")
	}
	job := tunJobFor(uint32(uid))
	switch args[1] {
	case "install":
		return true, job.change(true, args[3])
	case "remove":
		return true, job.change(false, "")
	case "serve":
		return true, job.serve(args[3])
	}
	pid, pidErr := strconv.Atoi(args[3])
	if !filepath.IsAbs(args[1]) || pidErr != nil || pid <= 0 {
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
	return true, runUTUNSession(conn, "")
}

func runUTUNSession(conn *net.UnixConn, grant string) error {
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	prefixes, err := readAdminPlan(conn)
	if grant != "" && errors.Is(err, io.EOF) {
		return nil // installation probe closed after verifying the grant
	}
	if err != nil {
		return err
	}
	if grant != "" {
		if err := checkTUNGrant(grant, prefixes); err != nil {
			return err
		}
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

func (r *Routes) requestUTUN(ctx context.Context, prefixes []netip.Prefix) (*net.UnixConn, error) {
	prompt := "nelan 需要为本次 TUN 连接创建虚拟网卡并设置路由。"
	if r.TUNAccessInstalled() {
		if conn, err := tunJobFor(uint32(os.Geteuid())).connect(ctx, prefixes); err == nil {
			return conn, nil
		}
		// A changed route set, updated app or disabled service must not
		// silently extend or replace a previously approved installation.
		prompt = "已保存的授权不适用于当前版本或路由，或网络助手不可用。仅授权本次 TUN 连接。可在设置中更新授权。"
	}
	if err := ctx.Err(); err != nil {
		return nil, err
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
	reply, err := runAuthorized(ctx, prompt, "launch",
		addr.Name, strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getpid()))
	if err != nil {
		return nil, err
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
	conn, err := r.requestUTUN(ctx, plan.prefixes)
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
