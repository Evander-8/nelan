package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/egoist/mygo"
	"golang.org/x/term"

	"nelan/internal/app"
	"nelan/internal/atrust"
	"nelan/internal/store"
)

const cliUsage = `用法
  nelan                                  打开桌面客户端
  nelan --cli list                       列出已保存的接入点
  nelan --cli                            连接开启自动登录的接入点
  nelan --cli connect <名称或 ID> ...    连接指定接入点
  nelan --cli connect --all              连接全部接入点

连接时按配置启动本地 SOCKS5，按 Ctrl+C 断开并退出。
`

func cliMain(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	attachCLIConsole(stop)
	if len(args) > 0 && (args[0] == "--cli" || args[0] == "cli") {
		args = args[1:]
	}
	var err error
	switch {
	case len(args) == 0:
		err = runCLI(ctx, nil)
	case len(args) == 1 && args[0] == "list":
		err = listCLI(os.Stdout)
	case slices.Contains(args, "-h"), slices.Contains(args, "--help"), slices.Equal(args, []string{"help"}):
		fmt.Fprint(os.Stdout, cliUsage)
	case args[0] == "connect" && len(args) > 1 && (len(args) == 2 || !slices.Contains(args, "--all")):
		err = runCLI(ctx, args[1:])
	default:
		fmt.Fprint(os.Stderr, cliUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nelan:", err)
		return 1
	}
	return 0
}

func listCLI(out io.Writer) error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	cfg, err := store.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	if len(cfg.Profiles) == 0 {
		fmt.Fprintln(out, "暂无接入点，请先在桌面客户端添加接入点。")
		return nil
	}
	fmt.Fprintln(out, "ID\t名称\t自动登录")
	for _, p := range cfg.Profiles {
		auto := "否"
		if p.AutoLogin {
			auto = "是"
		}
		fmt.Fprintf(out, "%s\t%s\t%s\n", p.ID, p.Name, auto)
	}
	return nil
}

func runCLI(ctx context.Context, selectors []string) error {
	if !mygo.App.RequestSingleInstanceLock() {
		return errors.New("请先退出正在运行的 nelan 实例")
	}
	dir, err := configDir()
	if err != nil {
		return err
	}
	mygo.App.SetPath(mygo.PathUserData, dir)
	_, _, problems := restoreNetwork(dir)
	for _, problem := range problems {
		fmt.Fprintln(os.Stderr, problem)
	}
	service, err := openService(dir)
	if err != nil {
		return err
	}
	defer service.Close()
	return connectCLI(ctx, service, selectors, os.Stdout, readCLISecret)
}

func cliProfiles(profiles []app.ProfileState, selectors []string) ([]store.Profile, error) {
	if len(profiles) == 0 {
		return nil, errors.New("暂无接入点，请先在桌面客户端添加接入点")
	}
	var targets []store.Profile
	all := slices.Equal(selectors, []string{"--all"})
	if len(selectors) == 0 || all {
		for _, p := range profiles {
			if all || p.AutoLogin {
				targets = append(targets, p.Profile)
			}
		}
		if len(targets) == 0 {
			return nil, errors.New("没有开启自动登录的接入点，请用 nelan --cli connect <名称或 ID> 指定接入点")
		}
		return targets, nil
	}
	selected := make(map[string]bool)
	for _, key := range selectors {
		var matches []store.Profile
		for _, p := range profiles {
			if p.ID == key {
				matches = []store.Profile{p.Profile}
				break
			}
			if p.Name == key {
				matches = append(matches, p.Profile)
			}
		}
		switch len(matches) {
		case 0:
			return nil, fmt.Errorf("找不到接入点 %q，请用 nelan --cli list 查看", key)
		case 1:
			p := matches[0]
			if !selected[p.ID] {
				selected[p.ID] = true
				targets = append(targets, p)
			}
		default:
			return nil, fmt.Errorf("多个接入点名为 %q，请改用 ID", key)
		}
	}
	return targets, nil
}

type cliRead func(context.Context, string) (string, error)

func connectCLI(ctx context.Context, service *app.Service, selectors []string, out io.Writer, read cliRead) error {
	profiles, err := cliProfiles(service.State().Profiles, selectors)
	if err != nil {
		return err
	}
	settings := service.Settings()
	if !settings.IsSOCKSEnabled() {
		return errors.New("SOCKS5 已关闭，请先在设置中开启统一入口")
	}
	socks := app.NewSOCKSManager(service)
	defer socks.Close()
	if err := socks.Apply(settings); err != nil {
		return fmt.Errorf("SOCKS5 启动失败：%w", err)
	}
	fmt.Fprintf(out, "SOCKS5 监听 socks5://%s，按 Ctrl+C 退出。\n", socks.Address())
	for _, p := range profiles {
		if ctx.Err() != nil {
			return nil
		}
		var passphrase string
		if (p.Method == "auth/psw" || p.Method == "") && !service.HasSavedPassword(p.ID) {
			passphrase, err = read(ctx, fmt.Sprintf("接入点「%s」密码", p.Name))
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				fmt.Fprintf(out, "接入点「%s」无法读取密码：%v\n", p.Name, err)
				continue
			}
		}
		if err := service.Connect(p.ID, passphrase); err != nil {
			return err
		}
	}
	return monitorCLI(ctx, service, out, read)
}

func readCLISecret(ctx context.Context, prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", errors.New("需要在交互式终端中输入")
	}
	fmt.Fprint(os.Stderr, prompt, "（输入隐藏）：")
	defer fmt.Fprintln(os.Stderr)
	done := make(chan struct{})
	var input []byte
	go func() {
		input, err = term.ReadPassword(fd)
		close(done)
	}()
	select {
	case <-ctx.Done():
		_ = term.Restore(fd, state)
		return "", ctx.Err()
	case <-done:
		if err != nil {
			return "", err
		}
		if len(input) == 0 {
			return "", errors.New("输入不能为空")
		}
		return string(input), nil
	}
}

func (read cliRead) challenge(ctx context.Context, profile app.ProfileState) (atrust.Answer, error) {
	ch := profile.Pending.Challenge
	prompt := fmt.Sprintf("接入点「%s」%s", profile.Name, ch.Message)
	switch ch.Kind {
	case "code":
	case "external":
		prompt += "\n" + ch.URL + "\n回调地址"
	default:
		return atrust.Answer{}, errors.New("请在桌面客户端完成此类验证")
	}
	text, err := read(ctx, prompt)
	return atrust.Answer{Text: strings.TrimSpace(text)}, err
}

func cliStatus(p app.ProfileState) string {
	line := fmt.Sprintf("接入点「%s」%s", p.Name, p.Status)
	if p.Status == app.Online {
		line += fmt.Sprintf("（%d 条资源规则）", len(p.Resources))
	}
	if p.Problem != "" {
		line += "：" + p.Problem
	}
	return line
}

func monitorCLI(ctx context.Context, service *app.Service, out io.Writer, read cliRead) error {
	changes, unsubscribe := service.Subscribe()
	defer unsubscribe()
	ctx, cancel := context.WithCancel(ctx)
	type reply struct {
		answer atrust.Answer
		err    error
	}
	var replies chan reply
	var pending *app.ProfileState
	defer func() {
		cancel()
		if replies != nil {
			<-replies
		}
	}()
	shown := make(map[string]string)
	answered := make(map[string]uint64)
	for ctx.Err() == nil {
		active := false
		for _, p := range service.State().Profiles {
			if p.Status == app.Offline && p.Problem == "" {
				continue
			}
			if p.Status != app.Offline {
				active = true
			}
			line := cliStatus(p)
			if shown[p.ID] != line {
				fmt.Fprintln(out, line)
				shown[p.ID] = line
			}
			if pending == nil && p.Pending != nil && answered[p.ID] != p.Pending.ID {
				pending = &p
			}
		}
		if !active {
			return errors.New("所有接入点均已离线")
		}
		if pending != nil && replies == nil {
			replies = make(chan reply)
			go func() {
				answer, err := read.challenge(ctx, *pending)
				replies <- reply{answer, err}
			}()
		}
		select {
		case <-ctx.Done():
		case <-changes:
		case result := <-replies:
			p := pending
			pending, replies = nil, nil
			if ctx.Err() != nil {
				return nil
			}
			if result.err != nil {
				fmt.Fprintf(out, "接入点「%s」验证失败：%v\n", p.Name, result.err)
				_ = service.Disconnect(p.ID, false)
				continue
			}
			answered[p.ID] = p.Pending.ID
			service.Answer(p.ID, p.Pending.ID, result.answer)
		}
	}
	return nil
}
