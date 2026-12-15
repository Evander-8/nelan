//go:build !windows

package platform

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

const waitPIDFlag = "--wait-pid"

// ErrElevationCanceled is returned when an elevation prompt is declined.
var ErrElevationCanceled = errors.New("已取消管理员授权")

// CanElevate reports whether the current OS supports relaunching elevated via UAC.
func CanElevate() bool { return false }

// IsElevated reports whether the current process is running as root.
func IsElevated() bool { return os.Geteuid() == 0 }

// ParseWaitPID extracts a positive parent PID passed via "--wait-pid <pid>".
func ParseWaitPID(args []string) (int, bool) {
	for i := 0; i < len(args); i++ {
		if args[i] == waitPIDFlag && i+1 < len(args) {
			pid, err := strconv.Atoi(strings.TrimSpace(args[i+1]))
			if err == nil && pid > 0 {
				return pid, true
			}
		}
		if after, ok := strings.CutPrefix(args[i], waitPIDFlag+"="); ok {
			pid, err := strconv.Atoi(strings.TrimSpace(after))
			if err == nil && pid > 0 {
				return pid, true
			}
		}
	}
	return 0, false
}

// WaitForParentExit is a no-op on non-Windows platforms.
func WaitForParentExit([]string, time.Duration) {}

// RelaunchElevated is unsupported on non-Windows platforms.
func RelaunchElevated(int) error {
	return errors.New("当前系统不支持自动提权重启，请使用管理员权限运行 nelan")
}
