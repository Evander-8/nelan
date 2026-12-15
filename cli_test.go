package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/atrust"
	"nelan/internal/store"
)

func TestCLIListOnlyShowsPublicProfileFields(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NELAN_CONFIG_DIR", dir)
	path := filepath.Join(dir, "config.json")
	profile := store.Profile{ID: "p1", Name: "总部", Username: "private-user", Phone: "private-phone", AutoLogin: true}
	if err := store.Save(path, store.Config{Version: 1, Profiles: []store.Profile{profile}}); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := listCLI(&out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "ID\t名称\t自动登录\np1\t总部\t是\n" {
		t.Fatalf("list output = %q", got)
	}
}

func TestCLIProfileSelection(t *testing.T) {
	profiles := []app.ProfileState{
		{Profile: store.Profile{ID: "p1", Name: "总部", AutoLogin: true}},
		{Profile: store.Profile{ID: "p2", Name: "分部"}},
		{Profile: store.Profile{ID: "p3", Name: "分部"}},
		{Profile: store.Profile{ID: "p4", Name: "p1"}},
	}
	for _, tc := range []struct {
		selectors []string
		want      []string
	}{
		{nil, []string{"p1"}},
		{[]string{"--all"}, []string{"p1", "p2", "p3", "p4"}},
		{[]string{"p2", "总部", "p1"}, []string{"p2", "p1"}},
		{[]string{"分部"}, nil},
		{[]string{"总部", "不存在"}, nil},
	} {
		got, err := cliProfiles(profiles, tc.selectors)
		var ids []string
		for _, p := range got {
			ids = append(ids, p.ID)
		}
		if (err != nil) != (tc.want == nil) || !slices.Equal(ids, tc.want) {
			t.Errorf("selectors %v returned %v, %v, want %v", tc.selectors, ids, err, tc.want)
		}
	}
}

func TestCLIConnectHandlesChallengesAndPartialFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	settings := store.DefaultSettings()
	settings.SOCKSPort = reserveFreeLoopbackPort(t)
	profiles := []store.Profile{
		{ID: "a", Name: "总部", Method: "auth/psw", AutoLogin: true},
		{ID: "b", Name: "分部", Method: "auth/cas", AutoLogin: true},
		{ID: "c", Name: "测试", Method: "auth/smsCheckCode", AutoLogin: true},
		{ID: "d", Name: "手动", Method: "auth/psw"},
	}
	if err := store.Save(path, store.Config{Version: 1, Profiles: profiles, Settings: settings}); err != nil {
		t.Fatal(err)
	}
	service, err := app.Open(path, nil, func(ctx context.Context, s atrust.Settings, ask func(context.Context, atrust.Challenge) (atrust.Answer, error)) (app.Session, error) {
		var challenge atrust.Challenge
		var want string
		switch s.Method {
		case "auth/psw":
			if s.Password != " demo pass " {
				return nil, errors.New("密码不匹配")
			}
			challenge = atrust.Challenge{Kind: "code", Message: "动态口令"}
			want = "654321"
		case "auth/cas":
			challenge = atrust.Challenge{Kind: "external", URL: "https://login.example.test"}
			want = "https://gateway.example.test/callback"
		default:
			challenge = atrust.Challenge{Kind: "click-captcha"}
		}
		answer, err := ask(ctx, challenge)
		if err != nil {
			return nil, err
		}
		if answer.Text != want {
			return nil, errors.New("验证响应不匹配")
		}
		return &fakeSession{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	read := func(_ context.Context, prompt string) (string, error) {
		switch {
		case strings.Contains(prompt, "总部」密码"):
			return " demo pass ", nil
		case strings.Contains(prompt, "总部」动态口令"):
			return "654321", nil
		case strings.Contains(prompt, "https://login.example.test"):
			return "https://gateway.example.test/callback", nil
		default:
			t.Errorf("unexpected prompt %q", prompt)
			return "", io.EOF
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, w := io.Pipe()
	defer r.Close()
	go func() {
		w.CloseWithError(connectCLI(ctx, service, nil, w, read))
	}()
	var output strings.Builder
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fmt.Fprintln(&output, scanner.Text())
		if strings.Count(output.String(), "已连接") == 2 && strings.Contains(output.String(), "测试」验证失败") {
			cancel()
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled {
		t.Fatalf("timed out waiting for CLI status: %s", output.String())
	}
	for _, want := range []string{"总部」已连接", "分部」已连接", "测试」验证失败"} {
		if strings.Count(output.String(), want) != 1 {
			t.Errorf("want %q once in %s", want, output.String())
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"demo pass", "654321", "https://gateway.example.test/callback"} {
		if strings.Contains(output.String(), secret) || strings.Contains(string(data), secret) {
			t.Error("input appeared in status output or config")
		}
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", settings.SOCKSPort))
	if err != nil {
		t.Fatalf("SOCKS5 listener still active: %v", err)
	}
	ln.Close()
}
