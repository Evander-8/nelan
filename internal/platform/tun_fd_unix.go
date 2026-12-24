//go:build darwin || linux

package platform

import (
	"errors"
	"io"
	"net"

	"golang.org/x/sys/unix"
)

func sendDevice(conn *net.UnixConn, fd int) error {
	rights := unix.UnixRights(fd)
	n, oob, err := conn.WriteMsgUnix([]byte{1}, rights, nil)
	if err == nil && (n != 1 || oob != len(rights)) {
		return io.ErrShortWrite
	}
	return err
}

func receiveDevice(conn *net.UnixConn) (int, error) {
	var flag [1]byte
	control := make([]byte, unix.CmsgSpace(4))
	n, oob, flags, _, err := conn.ReadMsgUnix(flag[:], control)
	if err != nil {
		return -1, err
	}
	if n == 1 && flag[0] == 0 && oob == 0 {
		msg, err := readAdminMessage(conn, maxReplySize)
		if err != nil {
			return -1, err
		}
		return -1, errors.New(string(msg))
	}
	messages, err := unix.ParseSocketControlMessage(control[:oob])
	if err != nil {
		return -1, err
	}
	var fds []int
	for i := range messages {
		rights, err := unix.ParseUnixRights(&messages[i])
		if err == nil {
			fds = append(fds, rights...)
		}
	}
	if n != 1 || flag[0] != 1 || flags&unix.MSG_CTRUNC != 0 || len(fds) != 1 || fds[0] <= 0 {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return -1, errors.New("授权进程未返回有效的 TUN 设备")
	}
	unix.CloseOnExec(fds[0])
	return fds[0], nil
}
