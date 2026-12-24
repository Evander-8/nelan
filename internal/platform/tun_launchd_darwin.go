package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// launchd activation and the per-user layout are adapted from ripper's
// RipperTs/nelan@9085dcd. Use a separate label and protocol so neither
// installation can claim or remove the other's helper.
type tunJob struct {
	uid                          uint32
	label, binary, plist, socket string
}

func tunJobFor(uid uint32) tunJob {
	label := fmt.Sprintf("top.voemp.nelan.routes.%d", uid)
	return tunJob{
		uid: uid, label: label,
		binary: "/Library/PrivilegedHelperTools/" + label,
		plist:  "/Library/LaunchDaemons/" + label + ".plist",
		socket: "/var/run/" + label + ".sock",
	}
}

func (j tunJob) definition(grant string) ([]byte, error) {
	if j.uid == 0 || !validTUNGrant(grant) {
		return nil, errors.New("无效的网络助手授权")
	}
	// 384 is 0600 in a plist. launchd owns the listening socket and passes
	// one accepted connection as stdin. No privileged process waits at idle.
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>%[1]s</string>
  <key>AssociatedBundleIdentifiers</key><string>top.voemp.nelan</string>
  <key>ProgramArguments</key><array>
    <string>%[2]s</string><string>%[3]s</string><string>serve</string>
    <string>%[4]d</string><string>%[5]s</string>
  </array>
  <key>Sockets</key><dict><key>Listener</key><dict>
    <key>SockPathName</key><string>%[6]s</string>
    <key>SockPathOwner</key><integer>%[4]d</integer>
    <key>SockPathMode</key><integer>384</integer>
  </dict></dict>
  <key>inetdCompatibility</key><dict><key>Wait</key><false/></dict>
</dict></plist>
`, j.label, j.binary, tunHelperFlag, j.uid, grant, j.socket)), nil
}

// TUNAccessInstalled reports only the presence of our job. Every use still
// checks the actual peer identity and current route plan.
func (r *Routes) TUNAccessInstalled() bool {
	_, err := os.Lstat(tunJobFor(uint32(os.Geteuid())).plist)
	return err == nil
}

// SetTUNAccess is reached only from an explicit settings action. Neither
// startup nor an ordinary TUN toggle can install or update a system job.
func (r *Routes) SetTUNAccess(ctx context.Context, enable bool, prefixes []netip.Prefix) error {
	if IsElevated() {
		return errors.New("请以普通用户运行 nelan 后设置 TUN 授权")
	}
	uid := strconv.Itoa(os.Geteuid())
	if !enable {
		r.mu.Lock()
		_, active := r.backend.(*adminRoutes)
		r.mu.Unlock()
		if active {
			return errors.New("请先关闭 TUN，再移除网络助手")
		}
		_, err := runAuthorized(ctx, "移除 nelan 的 TUN 网络助手和已保存的授权。", "remove", uid, "-")
		return err
	}
	if len(prefixes) == 0 {
		return errors.New("请先连接接入点并启用有 IPv4 TCP 路由的应用")
	}
	if _, err := processCode(os.Getpid(), nil); err != nil {
		return err
	}
	plan, err := r.prepareAdminPlan(ctx, prefixes)
	if err != nil {
		return err
	}
	grant, err := tunGrant(plan.prefixes)
	if err != nil {
		return err
	}
	prompt := fmt.Sprintf("为当前用户安装或更新 nelan 网络助手。仅本版本可复用授权，创建 TUN 网卡并管理本次选定的 %d 条路由。", len(plan.prefixes))
	if _, err := runAuthorized(ctx, prompt, "install", uid, grant); err != nil {
		return err
	}
	// Verify the real installed service, without opening an interface or
	// writing a route. This catches disabled jobs and a rejected code identity.
	conn, err := tunJobFor(uint32(os.Geteuid())).connect(ctx, plan.prefixes)
	if err != nil {
		return fmt.Errorf("无法验证已安装的网络助手，请检查系统设置中的登录项或移除助手：%w", err)
	}
	return conn.Close()
}

func (j tunJob) connect(ctx context.Context, prefixes []netip.Prefix) (*net.UnixConn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	c, err := dialer.DialContext(ctx, "unix", j.socket)
	if err != nil {
		return nil, err
	}
	conn := c.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err == nil {
		err = checkAdminPeer(conn, 0, 0) // launchd is the root listener
	}
	if err == nil {
		var grant []byte
		if grant, err = readAdminMessage(conn, 64); err == nil {
			err = checkTUNGrant(string(grant), prefixes)
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (j tunJob) serve(grant string) error {
	if !validTUNGrant(grant) {
		return errors.New("网络助手授权无效")
	}
	inherited, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer inherited.Close()
	conn, ok := inherited.(*net.UnixConn)
	if !ok {
		return errors.New("网络助手需要本地连接")
	}
	if err := verifyTUNClient(conn, j.uid); err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err := writeAdminMessage(conn, []byte(grant)); err != nil {
		return err
	}
	return runUTUNSession(conn, grant)
}

// The installer has no user-controlled destination, executable or command.
// Refuse symlinks and directories writable by non-root users.
func protectedJobDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("网络助手目录不安全")
	}
	return nil
}

func writeJobFile(path string, mode os.FileMode, src io.Reader) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".nelan-install-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = io.Copy(file, src)
	if err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func launchctl(ctx context.Context, args ...string) error {
	return exec.CommandContext(ctx, "/bin/launchctl", args...).Run()
}

func (j tunJob) unload(ctx context.Context) error {
	target := "system/" + j.label
	if err := launchctl(ctx, "print", target); err != nil {
		// A job disabled in System Settings may have no loaded instance.
		var status *exec.ExitError
		// launchctl versions use ESRCH or the launchd-specific "service not found".
		if errors.As(err, &status) && (status.ExitCode() == int(syscall.ESRCH) || status.ExitCode() == 113) {
			return nil
		}
		return err
	}
	return launchctl(ctx, "bootout", target)
}

func (j tunJob) change(install bool, grant string) error {
	if !IsElevated() || j.uid == 0 {
		return errors.New("网络助手安装参数无效")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, path := range []string{j.binary, j.plist} {
		if err := protectedJobDir(filepath.Dir(path)); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
				return errors.New("已有网络助手文件不安全，未做改动")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if !install {
		if err := j.unload(ctx); err != nil {
			return err
		}
		return j.removeFiles()
	}
	if _, err := processCode(os.Getpid(), nil); err != nil {
		return err
	}
	plist, err := j.definition(grant)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	src, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer src.Close()
	var previous *os.File
	old, err := os.ReadFile(j.plist)
	if err == nil {
		previous, err = os.Open(j.binary)
		if err != nil {
			return err
		}
		defer previous.Close()
		if err := j.unload(ctx); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := j.load(ctx, src, plist); err != nil {
		// Preserve a previous grant on a failed upgrade. A bootstrap
		// timeout may have already registered the new job.
		rollback, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if stopErr := j.unload(rollback); stopErr != nil {
			return errors.Join(err, stopErr)
		}
		if previous != nil {
			return errors.Join(err, j.load(rollback, previous, old))
		}
		return errors.Join(err, j.removeFiles())
	}
	return nil
}

func (j tunJob) load(ctx context.Context, src io.Reader, plist []byte) error {
	if err := writeJobFile(j.binary, 0700, src); err != nil {
		return err
	}
	if err := writeJobFile(j.plist, 0644, bytes.NewReader(plist)); err != nil {
		return err
	}
	// bootout can finish asynchronously. Do not override the user's
	// System Settings decision by calling launchctl enable.
	for attempt := 0; ; attempt++ {
		err := launchctl(ctx, "bootstrap", "system", j.plist)
		if err == nil {
			return nil
		}
		if attempt == 10 || ctx.Err() != nil {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (j tunJob) removeFiles() error {
	var result error
	for _, path := range []string{j.plist, j.binary, j.socket} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}
