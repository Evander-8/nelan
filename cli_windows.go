package main

import (
	"context"
	"os"

	"golang.org/x/sys/windows"
)

func attachCLIConsole(stop context.CancelFunc) {
	// MyGo packages Windows apps with -H=windowsgui, so they start without a console.
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	const attachParentProcess = 0xffffffff
	if ok, _, _ := kernel.NewProc("AttachConsole").Call(attachParentProcess); ok == 0 {
		return
	}
	os.Stdin = consoleFile(os.Stdin, windows.STD_INPUT_HANDLE, "stdin")
	os.Stdout = consoleFile(os.Stdout, windows.STD_OUTPUT_HANDLE, "stdout")
	os.Stderr = consoleFile(os.Stderr, windows.STD_ERROR_HANDLE, "stderr")
	// AttachConsole resets the control handlers installed by the Go runtime.
	handler := windows.NewCallback(func(event uint32) uintptr {
		if event == windows.CTRL_C_EVENT || event == windows.CTRL_BREAK_EVENT {
			stop()
			return 1
		}
		return 0
	})
	kernel.NewProc("SetConsoleCtrlHandler").Call(handler, 1)
}

func consoleFile(original *os.File, id uint32, name string) *os.File {
	if _, err := original.Stat(); err == nil {
		return original
	}
	handle, err := windows.GetStdHandle(id)
	if err != nil || handle == 0 || uintptr(handle) == original.Fd() {
		return original
	}
	return os.NewFile(uintptr(handle), name)
}
