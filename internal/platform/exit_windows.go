package platform

import (
	"os"

	"golang.org/x/sys/windows"
)

// ExitClean terminates the current Windows process after all Go defers and MyGo
// shutdown hooks have completed. Calling TerminateProcess avoids ExitProcess's
// DllMain(DLL_PROCESS_DETACH) invoking Go syscall callbacks while Go's
// runtime.exit holds suspendLock, which otherwise throws in exitsyscall and
// self-deadlocks inside exit(2), leaving a zombie holding the single-instance lock.
func ExitClean(code int) {
	_ = windows.TerminateProcess(windows.CurrentProcess(), uint32(code))
	os.Exit(code)
}
