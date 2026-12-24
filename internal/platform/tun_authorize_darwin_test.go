package platform

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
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
