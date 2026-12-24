package platform

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestUTUNCallerIdentity(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "nelan-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	address := &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	uid := uint32(os.Geteuid())
	if err := checkAdminPeer(client, uid, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if err := checkAdminPeer(server, uid, 0); err != nil {
		t.Fatal(err)
	}
	if checkAdminPeer(client, uid, os.Getpid()+1) == nil || checkAdminPeer(server, uid+1, 0) == nil {
		t.Fatal("accepted a different client or user")
	}
}

func TestUTUNScriptCompilesWithoutExecuting(t *testing.T) {
	cmd := exec.Command("/usr/bin/osacompile", "-o", filepath.Join(t.TempDir(), "test.scpt"), "-e", authorizeUTUNScript)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("osacompile: %v (%s)", err, output)
	}
}

// Exercise the actual launch and SCM_RIGHTS exchange with a child of the
// current user and a pipe. No authorization dialog or network changes.
func TestUTUNUnprivilegedLaunch(t *testing.T) {
	const marker = "--test-utun-socket"
	if i := slices.Index(os.Args, marker); i >= 0 {
		address, parent := os.Args[i+1], os.Args[i+2]
		pid, err := strconv.Atoi(parent)
		if err != nil || pid <= 0 {
			t.Fatal("invalid parent pid")
		}
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Net: "unix", Name: address})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := checkAdminPeer(conn, uint32(os.Geteuid()), pid); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		// Do not send until osascript has already returned the launch PID.
		if msg, err := readAdminMessage(conn, 16); err != nil || string(msg) != "ready" {
			t.Fatal("missing parent acknowledgement")
		}
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		defer writer.Close()
		if err := sendDevice(conn, int(reader.Fd())); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.WriteString("ok"); err != nil {
			t.Fatal(err)
		}
		return
	}
	script := strings.ReplaceAll(authorizeUTUNScript, " with administrator privileges", "")
	if script == authorizeUTUNScript || strings.Contains(script, "administrator") {
		t.Fatal("test must run without administrator privileges")
	}
	dir, err := os.MkdirTemp("/tmp", "nelan test'-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	address := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "ctl")}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, exe,
		"-test.run=^TestUTUNUnprivilegedLaunch$", "--", marker, address.Name, strconv.Itoa(os.Getpid()))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		t.Fatalf("launch did not return a pid: %q", out)
	}
	deadline, _ := ctx.Deadline()
	_ = listener.SetDeadline(deadline)
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if err := checkAdminPeer(conn, uint32(os.Geteuid()), pid); err != nil {
		t.Fatal(err)
	}
	if err := writeAdminMessage(conn, []byte("ready")); err != nil {
		t.Fatal(err)
	}
	fd, err := receiveDevice(conn)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "received")
	defer file.Close()
	if data, err := io.ReadAll(file); err != nil || string(data) != "ok" {
		t.Fatalf("received %q, %v", data, err)
	}
}

func TestRejectInvalidUTUNInvocation(t *testing.T) {
	if handled, err := RunTUNHelper([]string{"--wait-pid", "1"}); handled || err != nil {
		t.Fatal("ordinary startup was mistaken for a helper")
	}
	for _, args := range [][]string{{tunHelperFlag}, {tunHelperFlag, "", "0", "0"}, {tunHelperFlag, "", "x", "-1"}} {
		if handled, err := RunTUNHelper(args); !handled || err == nil {
			t.Fatalf("invalid helper invocation accepted: %v", args)
		}
	}
}
