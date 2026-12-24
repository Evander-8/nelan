package platform

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signTestHelper(t *testing.T, exe, identifier string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nelan-peer")
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "/usr/bin/codesign", "-f", "-s", "-", "--options", "runtime", "--identifier", identifier, path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sign test: %v (%s)", err, out)
	}
	return path
}

// Exercise the real kernel identity checks without a root process, network
// changes, a launchd installation, or a developer certificate.
func TestHardenedTUNPeer(t *testing.T) {
	if os.Getenv("NELAN_TEST_HARDENED_PEER") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		testApp := signTestHelper(t, exe, "top.voemp.nelan.test")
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
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, different := range []bool{false, true} {
		helper := exe
		if different {
			helper = signTestHelper(t, exe, "top.voemp.nelan.different")
		}
		probeTestHelper(t, listener, addr, helper, different)
	}
}

// Emulate launchd passing an accepted socket as stdin to a second process.
// Test the installation probe only. No route list or utun is requested.
func probeTestHelper(t *testing.T, listener *net.UnixListener, addr *net.UnixAddr, exe string, reject bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline, _ := ctx.Deadline()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := server.File()
	server.Close()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestServeTUNProbeChild$")
	cmd.Stdin = stdin
	cmd.Env = append(os.Environ(), "NELAN_TEST_TUN_PROBE=accept")
	if reject {
		cmd.Env = append(os.Environ(), "NELAN_TEST_TUN_PROBE=reject")
	}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	err = cmd.Start()
	stdin.Close()
	if err != nil {
		t.Fatal(err)
	}
	grant, readErr := readAdminMessage(client, 64)
	client.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("serve probe: %v (%s)", err, output.String())
	}
	if reject {
		if readErr == nil || len(grant) > 0 {
			t.Fatal("different code identity received a grant")
		}
	} else if readErr != nil || string(grant) != strings.Repeat("a", 64) {
		t.Fatalf("expected grant on matching code identity, got %q, %v", grant, readErr)
	}
}

func TestServeTUNProbeChild(t *testing.T) {
	probe := os.Getenv("NELAN_TEST_TUN_PROBE")
	if probe == "" {
		t.Skip("requires a connected Unix socket on stdin")
	}
	err := tunJobFor(uint32(os.Geteuid())).serve(strings.Repeat("a", 64))
	if probe == "reject" {
		if !errors.Is(err, errUntrustedTUNClient) {
			t.Fatalf("expected code identity rejection, got %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
}
