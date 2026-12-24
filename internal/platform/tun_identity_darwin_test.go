package platform

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Exercise the real kernel identity checks without a root process, network
// changes, a launchd installation, or a developer certificate.
func TestHardenedTUNPeer(t *testing.T) {
	if os.Getenv("NELAN_TEST_HARDENED_PEER") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		testApp := filepath.Join(t.TempDir(), "nelan-peer")
		data, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(testApp, data, 0700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/bin/codesign", "-f", "-s", "-", "--options", "runtime", testApp).CombinedOutput(); err != nil {
			t.Fatalf("sign test: %v (%s)", err, out)
		}
		cmd := exec.CommandContext(t.Context(), testApp, "-test.run=^TestHardenedTUNPeer$")
		cmd.Env = append(os.Environ(), "NELAN_TEST_HARDENED_PEER=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("peer test: %v (%s)", err, out)
		}
		return
	}
	dir, err := os.MkdirTemp("/tmp", "nelan-peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Net: "unix", Name: filepath.Join(dir, "s")}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := verifyTUNClient(server, uint32(os.Geteuid())); err != nil {
		t.Fatal(err)
	}
	if verifyTUNClient(server, uint32(os.Geteuid()+1)) == nil {
		t.Fatal("accepted different user")
	}
	if _, err := processCode(os.Getpid(), &auditToken{}); err == nil {
		t.Fatal("accepted fabricated audit token")
	}
}
