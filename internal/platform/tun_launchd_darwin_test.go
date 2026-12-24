package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestTUNLaunchdDefinition(t *testing.T) {
	j := tunJobFor(501)
	other := tunJobFor(502)
	grant, err := tunGrant(testPrefixes())
	if err != nil {
		t.Fatal(err)
	}
	plist, err := j.definition(grant)
	if err != nil {
		t.Fatal(err)
	}
	if j.binary == other.binary || j.socket == other.socket || j.plist == other.plist ||
		filepath.Base(j.plist) != j.label+".plist" || strings.Contains(string(plist), testPrefixes()[0].String()) {
		t.Fatal("job not isolated or leaked a network address")
	}
	cmd := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", "--", "-")
	cmd.Stdin = bytes.NewReader(plist)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("parse plist: %v (%s)", err, out)
	}
	var cfg struct {
		Label            string
		ProgramArguments []string
		Sockets          map[string]struct {
			SockPathName                string
			SockPathOwner, SockPathMode int
		}
		InetdCompatibility struct{ Wait *bool }
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	listener := cfg.Sockets["Listener"]
	if cfg.Label != j.label || !slices.Equal(cfg.ProgramArguments, []string{j.binary, tunHelperFlag, "serve", strconv.Itoa(int(j.uid)), grant}) ||
		listener.SockPathName != j.socket || listener.SockPathMode != 0600 || listener.SockPathOwner != 501 ||
		cfg.InetdCompatibility.Wait == nil || *cfg.InetdCompatibility.Wait {
		t.Fatalf("incorrect launchd job: %+v", cfg)
	}
	if _, err := j.definition(strings.Repeat("<", 64)); err == nil {
		t.Fatal("accepted untrusted XML")
	}
	if _, err := tunJobFor(0).definition(grant); err == nil {
		t.Fatal("accepted root as client")
	}
}

func TestReusableGrantRejectsWrongPlanBeforeOpeningUTUN(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "nlt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	addr := &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, probe := range []bool{false, true} {
		client, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		if !probe {
			data, _ := json.Marshal(testPrefixes())
			if err := writeAdminMessage(client, data); err != nil {
				t.Fatal(err)
			}
		}
		client.Close()
		err = runUTUNSession(conn, strings.Repeat("0", 64))
		conn.Close()
		if probe && err != nil || !probe && (err == nil || !strings.Contains(err.Error(), "路由范围")) {
			t.Fatalf("probe %v: %v", probe, err)
		}
	}
}

func TestJobFileCommitAndCleanup(t *testing.T) {
	dir := t.TempDir()
	j := tunJob{binary: filepath.Join(dir, "binary"), plist: filepath.Join(dir, "job"), socket: filepath.Join(dir, "socket")}
	if err := writeJobFile(j.binary, 0700, strings.NewReader("old")); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	writer.CloseWithError(io.ErrUnexpectedEOF)
	defer reader.Close()
	if err := writeJobFile(j.binary, 0700, reader); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("write failure lost: %v", err)
	}
	if data, err := os.ReadFile(j.binary); err != nil || string(data) != "old" {
		t.Fatal("failed upgrade replaced the installed helper")
	}
	if err := writeJobFile(j.plist, 0644, strings.NewReader("test")); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{j.binary: 0700, j.plist: 0644} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("mode of %s: %v, %v", path, info, err)
		}
	}
	if err := j.removeFiles(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("orphaned files %v, %v", entries, err)
	}
}

func TestAccessRequiresManualActionAndRoutes(t *testing.T) {
	r, _, _ := newFakeRoutes(t, nil)
	if err := r.SetTUNAccess(context.Background(), true, nil); err == nil {
		t.Fatal("installed a job without approved resources")
	}
}
