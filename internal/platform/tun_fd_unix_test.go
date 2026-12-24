//go:build darwin || linux

package platform

import (
	"io"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func adminSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "admin-test")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return wrap(fds[0]), wrap(fds[1])
}

func TestTransferDeviceDescriptor(t *testing.T) {
	parent, helper := adminSocketPair(t)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	defer reader.Close()
	if err := sendDevice(helper, int(reader.Fd())); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	fd, err := receiveDevice(parent)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "received")
	defer file.Close()
	if flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("received fd may leak into children: flags %d, %v", flags, err)
	}
	if _, err := writer.WriteString("ok"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if data, err := io.ReadAll(file); err != nil || string(data) != "ok" {
		t.Fatalf("read %q, %v", data, err)
	}
}

func TestReceiveDeviceFailure(t *testing.T) {
	parent, helper := adminSocketPair(t)
	helper.Write([]byte{0})
	writeAdminMessage(helper, []byte("创建失败"))
	if fd, err := receiveDevice(parent); err == nil || err.Error() != "创建失败" || fd != -1 {
		t.Fatalf("helper error = %d, %v", fd, err)
	}
	helper.Write([]byte{1})
	if fd, err := receiveDevice(parent); err == nil || fd != -1 {
		t.Fatal("accepted missing descriptor")
	}
}
