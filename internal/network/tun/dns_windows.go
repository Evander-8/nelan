package tun

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// sing-tun sets a DNS server on its adapter during creation. Clear it before
// installing routes because this data plane has no DNS listener at that address.
func clearInterfaceDNS(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "netsh.exe"), "interface", "ipv4", "set", "dnsservers",
		"name="+name, "source=static", "address=none", "register=none", "validate=no")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("清除 TUN 网卡的 DNS 设置失败：%w（%s）", err, strings.TrimSpace(string(output)))
	}
	return nil
}
