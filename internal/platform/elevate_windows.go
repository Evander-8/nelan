package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const waitPIDFlag = "--wait-pid"

var (
	user32DLL                  = windows.NewLazySystemDLL("user32.dll")
	procAllowSetForegroundWin  = user32DLL.NewProc("AllowSetForegroundWindow")
)

// ErrElevationCanceled is returned when the user declines the Windows UAC prompt.
var ErrElevationCanceled = errors.New("已取消管理员授权")

// CanElevate reports whether the current OS supports relaunching elevated via UAC.
func CanElevate() bool { return true }

// IsElevated reports whether the current process holds an elevated Administrator token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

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

// WaitForParentExit waits until the process referenced by "--wait-pid" exits or
// timeout elapses, preventing races with the single-instance lock after UAC relaunch.
func WaitForParentExit(args []string, timeout time.Duration) {
	pid, ok := ParseWaitPID(args)
	if !ok || pid == os.Getpid() {
		return
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(handle)
	waitMs := uint32(windows.INFINITE)
	if timeout > 0 {
		waitMs = uint32(timeout.Milliseconds())
	}
	_, _ = windows.WaitForSingleObject(handle, waitMs)
}

// RelaunchElevated starts a new elevated copy of the current executable via
// ShellExecuteW("runas"), passing "--wait-pid <parentPID>" so the new process
// waits for this instance to release the single-instance lock.
func RelaunchElevated(parentPID int) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("定位可执行文件失败：%w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	params := ""
	if parentPID > 0 {
		params = fmt.Sprintf("%s %d", waitPIDFlag, parentPID)
	}
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	var paramsPtr *uint16
	if params != "" {
		paramsPtr, err = windows.UTF16PtrFromString(params)
		if err != nil {
			return err
		}
	}
	cwdPtr, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	// Pass foreground activation right to the elevated process before ShellExecute.
	const asfwAny = ^uintptr(0)
	_, _, _ = procAllowSetForegroundWin.Call(asfwAny)
	if err := windows.ShellExecute(0, verbPtr, exePtr, paramsPtr, cwdPtr, windows.SW_SHOWNORMAL); err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrElevationCanceled
		}
		return fmt.Errorf("以管理员身份启动失败：%w", err)
	}
	return nil
}
