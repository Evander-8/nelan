package platform

import (
	"errors"
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Darwin sys/codesign.h, kern/cs_blobs.h and mach/message.h. Query the
// running image via the kernel, never the path reported by another process.
const (
	csOpsStatus    = 0
	csOpsCDHash    = 5
	csValid        = 0x00000001
	csGetTaskAllow = 0x00000004
	csRuntime      = 0x00010000
	csDebugged     = 0x10000000
	csSigned       = 0x20000000
)

type auditToken [8]uint32
type codeHash [20]byte

var errUntrustedTUNClient = errors.New("复用 TUN 授权需要与网络助手一致的加固签名版本，请更新授权或使用单次授权")

// The audit token binds both csops checks to the process that opened the
// socket, including its PID version. A bare PID or a shared UID is insufficient.
func processCode(pid int, token *auditToken) (codeHash, error) {
	var digest codeHash
	if pid <= 0 || (token == nil && pid != os.Getpid()) {
		return digest, errUntrustedTUNClient
	}
	trap := uintptr(unix.SYS_CSOPS)
	if token != nil {
		trap = unix.SYS_CSOPS_AUDITTOKEN
	}
	_, _, errno := unix.Syscall6(trap, uintptr(pid), csOpsCDHash, uintptr(unsafe.Pointer(&digest)), unsafe.Sizeof(digest), uintptr(unsafe.Pointer(token)), 0)
	if errno != 0 || digest == (codeHash{}) {
		return codeHash{}, errUntrustedTUNClient
	}
	var flags uint32
	_, _, errno = unix.Syscall6(trap, uintptr(pid), csOpsStatus, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), uintptr(unsafe.Pointer(token)), 0)
	const required = csValid | csSigned | csRuntime
	if errno != 0 || flags&required != required || flags&(csDebugged|csGetTaskAllow) != 0 {
		return codeHash{}, errUntrustedTUNClient
	}
	return digest, nil
}

func verifyTUNClient(conn *net.UnixConn, uid uint32) error {
	if err := checkAdminPeer(conn, uid, 0); err != nil {
		return err
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var token auditToken
	var pid int
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(token))
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, unix.LOCAL_PEERTOKEN,
			uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 || size != uint32(unsafe.Sizeof(token)) {
			peerErr = errUntrustedTUNClient
			return
		}
		pid, peerErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	})
	if err != nil || peerErr != nil {
		return errors.Join(err, peerErr)
	}
	ours, err := processCode(os.Getpid(), nil)
	if err != nil {
		return err
	}
	peer, err := processCode(pid, &token)
	if err != nil || peer != ours {
		return errUntrustedTUNClient
	}
	return nil
}
