//go:build !windows && !darwin

package vpn

import (
	"os"
	"strings"
)

func atrustPlatformEnv(want map[string]bool, env map[string]any) {
	if want["endpoint.os.version"] {
		if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil && len(strings.TrimSpace(string(raw))) != 0 {
			env["endpoint.os.version"] = strings.TrimSpace(string(raw))
		}
	}
}
