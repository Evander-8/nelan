package desktop

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/assets"
	"nelan/internal/platform"
	"nelan/internal/store"
	"nelan/internal/tun"
	"nelan/internal/ui"
	"nelan/internal/updater"
	"nelan/internal/vpn"
)

// Run starts the TUN helper or the desktop application.
func Run() {
	if runTUNHelper() {
		return
	}
	vpn.ConfigureGatewayHTTP()
	if runMain() {
		platform.ExitClean(0)
	}
}

func runMain() bool {
	logger := log.New(os.Stderr, "nelan: ", log.LstdFlags)
	// zju-connect writes raw gateway errors to the standard logger.
	log.SetOutput(io.Discard)
	// Wait for an exiting non-elevated instance if relaunched via UAC.
	platform.WaitForParentExit(os.Args[1:], 15*time.Second)

	if !mygo.App.RequestSingleInstanceLock() {
		return false
	}

	appDir := strings.TrimSpace(os.Getenv("NELAN_CONFIG_DIR"))
	if appDir == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			logger.Fatal(err)
		}
		appDir = filepath.Join(configDir, "nelan")
	}
	mygo.App.SetPath(mygo.PathUserData, appDir)

	mygo.Theme.SetSource(mygo.ThemeSystem)

	var settings *platform.Proxy
	var routes *platform.Routes
	var options workspace.NetworkOptions
	var startupErrors []string

	if platform.ProxySupported() {
		var err error
		settings, err = platform.OpenProxy(filepath.Join(appDir, "system-proxy.json"))
		if err != nil {
			startupErrors = append(startupErrors, "系统代理恢复失败："+err.Error())
		}
	}
	if tun.Supported() && platform.RoutesSupported() {
		var err error
		routes, err = platform.OpenRoutes(filepath.Join(appDir, "tun-routes.json"))
		if err != nil {
			startupErrors = append(startupErrors, "TUN 路由恢复失败："+err.Error())
		}
	}
	options.StartupError = strings.Join(startupErrors, "\n")
	for _, problem := range startupErrors {
		logger.Print(problem)
	}

	secrets := store.NewSecretStore(mygo.Secrets, filepath.Join(appDir, "secrets"))
	service, err := app.Open(filepath.Join(appDir, "config.json"), secrets, nil)
	if err != nil {
		logger.Fatal(err)
	}
	defer service.Close()

	socksMgr := app.NewSOCKSManager(service)
	if err := socksMgr.Apply(service.Settings()); err != nil {
		logger.Printf("SOCKS5 启动失败：%v", err)
	}
	defer socksMgr.Close()
	options.SOCKS = socksMgr

	if settings != nil {
		options.Proxy = app.NewProxyMode(settings, service.DialHTTPContext)
		options.Proxy.WithLogger(service.Logs())
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := options.Proxy.Close(ctx); err != nil {
				logger.Printf("还原系统代理失败：%v", err)
			}
		}()
	}
	if routes != nil {
		options.TUN = app.NewTunMode(service.IPv4Routes, service.DialTUNContext, systemTunStarter(routes))
		if access, ok := any(routes).(workspace.TUNAccess); ok && !platform.IsElevated() {
			options.TUNAccess = access
		}
		options.TUN.WithRoutes(routes)
		options.TUN.WithLogger(service.Logs())
		if options.Proxy != nil {
			app.LinkModes(options.Proxy, options.TUN)
		}
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := options.TUN.Close(ctx); err != nil {
				logger.Printf("关闭 TUN 失败：%v", err)
			}
		}()
	}

	ctrl := &workspace.Controller{}
	options.Controller = ctrl
	var quitting atomic.Bool
	options.OnConfirmQuit = func() {
		quitting.Store(true)
		mygo.App.Quit()
	}
	if platform.CanElevate() && !platform.IsElevated() {
		options.RelaunchAsAdmin = func() error {
			if err := platform.RelaunchElevated(os.Getpid()); err != nil {
				return err
			}
			quitting.Store(true)
			mygo.App.Quit()
			return nil
		}
	}

	appVersion := strings.TrimSpace(mygo.App.Version())
	if appVersion == "" {
		appVersion = updater.DefaultVersion
	}
	updateMgr := updater.NewManager(updater.Options{
		CurrentVersion: appVersion,
		OnRelaunch: func() {
			quitting.Store(true)
			mygo.App.Relaunch()
		},
		Logger: func(level, msg string) {
			service.Log(app.LogLevel(level), msg)
		},
	})
	options.Updater = updateMgr

	var win *mygo.Window
	var tray *mygo.Tray
	if runtime.GOOS == "windows" {
		options.SetTrayIcon = func(monochrome bool) error {
			if tray == nil {
				return fmt.Errorf("系统托盘不可用")
			}
			opts := trayOptions(runtime.GOOS, "", monochrome)
			return tray.SetIcon(opts.Icon, opts.IconIsTemplate)
		}
	}
	trayCtx, cancelTray := context.WithCancel(context.Background())
	defer cancelTray()
	var proxyToggleBusy atomic.Bool

	showMainWindow := func() {
		if win == nil {
			return
		}
		if runtime.GOOS == "darwin" && mygo.App.ActivationPolicy() == mygo.ActivationPolicyAccessory {
			mygo.App.Dock.Show()
		}
		win.Show()
		win.Restore()
		win.Focus()
	}

	// Keep process alive when the main window is hidden to the system tray.
	mygo.App.OnWindowAllClosed(func() {})
	mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
		if !quitting.Load() && !e.SessionEnding {
			e.PreventDefault()
			showMainWindow()
			ctrl.RequestQuit()
		}
	})
	mygo.App.OnQuitCanceled(func() {
		quitting.Store(false)
		updateMgr.RestartCanceled()
	})
	mygo.App.OnQuit(func() {
		cancelTray()
		if tray != nil {
			tray.Destroy()
			tray = nil
		}
	})
	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		showMainWindow()
	})
	mygo.App.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows {
			showMainWindow()
		}
	})

	mygo.App.WhenReady(func() {
		win = mygo.NewWindow(mygo.WindowOptions{
			Title:                "nelan",
			Width:                1080,
			Height:               700,
			MinWidth:             840,
			MinHeight:            560,
			StateKey:             "main",
			TitleBarStyle:        mygo.TitleBarHiddenInset,
			TitleBarHeight:       32,
			TrafficLightPosition: &mygo.Point{X: 14, Y: 10},
			Content:              ui.View(workspace.View(service, socksMgr.Address(), options)),
		})
		if err := win.SetIcon(assets.WindowIconPNG); err != nil {
			logger.Printf("设置窗口图标失败：%v", err)
		}
		if runtime.GOOS == "darwin" {
			if err := mygo.App.Dock.SetIcon(assets.AppIconPNG); err != nil {
				logger.Printf("设置 Dock 图标失败：%v", err)
			}
		}
		win.OnClose(func(e *mygo.CloseEvent) {
			if !quitting.Load() {
				e.PreventDefault()
				win.Hide()
				// Keep a way to reopen the window if the menu bar item failed.
				if runtime.GOOS == "darwin" && tray != nil {
					mygo.App.Dock.Hide()
				}
			}
		})

		initialTip := trayToolTipText(service.State())
		t, err := mygo.NewTray(trayOptions(runtime.GOOS, initialTip, service.MonochromeTray()))
		if err != nil {
			logger.Printf("创建系统托盘失败：%v", err)
		} else {
			tray = t
			tray.OnClick(showMainWindow)
			tray.OnRightClick(func() {
				items := []*mygo.MenuItem{
					{
						Label:    trayMenuStatusText(service.State()),
						Disabled: true,
					},
					{
						Label: trayMenuShowWindowLabel,
						Click: func(*mygo.MenuItem, *mygo.Window) { showMainWindow() },
					},
				}
				if options.Proxy != nil {
					items = append(items,
						mygo.Separator(),
						&mygo.MenuItem{
							Label:   trayMenuSystemProxyLabel,
							Type:    mygo.MenuItemCheckbox,
							Checked: options.Proxy.Active(),
							Click: func(*mygo.MenuItem, *mygo.Window) {
								if !proxyToggleBusy.CompareAndSwap(false, true) {
									return
								}
								targetEnabled := !options.Proxy.Active()
								go func() {
									defer proxyToggleBusy.Store(false)
									defer ctrl.SyncNetworkState()
									ctx, cancel := context.WithTimeout(trayCtx, 20*time.Second)
									defer cancel()
									wasTUNActive := targetEnabled && options.TUN != nil && options.TUN.Active()
									if wasTUNActive {
										if err := options.TUN.Set(ctx, false); err != nil {
											service.Logf(app.LogError, "关闭 TUN 失败，未启用系统代理：%v", err)
											return
										}
									}
									err := options.Proxy.Set(ctx, targetEnabled)
									if err == nil {
										service.RecordNetworkMode(options.Proxy, options.TUN)
									}
									if err != nil && wasTUNActive && !options.Proxy.Active() {
										restore, stop := context.WithTimeout(trayCtx, app.TunStartTimeout())
										defer stop()
										_ = options.TUN.Restore(restore)
									}
								}()
							},
						},
					)
				}
				items = append(items,
					mygo.Separator(),
					&mygo.MenuItem{
						Label: trayMenuQuitLabel,
						Click: func(*mygo.MenuItem, *mygo.Window) {
							showMainWindow()
							ctrl.RequestQuit()
						},
					},
				)
				menu := mygo.NewMenu(items)
				tray.SetMenu(menu)
				tray.PopUpMenu()
				tray.SetMenu(nil)
			})

			go func() {
				ch, unsub := service.Subscribe()
				defer unsub()
				lastTip := initialTip
				if tip := trayToolTipText(service.State()); tip != lastTip {
					lastTip = tip
					t.SetToolTip(tip)
				}
				for {
					select {
					case <-ch:
						tip := trayToolTipText(service.State())
						if tip != lastTip {
							lastTip = tip
							t.SetToolTip(tip)
						}
					case <-trayCtx.Done():
						return
					}
				}
			}()
		}

		sendNotification := func(id, title, body string, onClick func()) {
			if !mygo.NotificationsSupported() {
				service.Log(app.LogWarn, "当前环境不支持系统通知，已跳过通知发送")
				return
			}
			n := mygo.NewNotification(mygo.NotificationOptions{
				ID:    id,
				Title: title,
				Body:  body,
				Image: assets.WindowIconPNG,
			})
			if onClick != nil {
				n.OnClick(onClick)
			}
			if err := n.Show(); err != nil {
				logger.Printf("发送系统通知失败：%v", err)
				service.Logf(app.LogWarn, "发送系统通知失败：%v", err)
			}
		}

		service.SetNotifier(func(ev app.NotifyEvent) {
			id := ""
			if ev.ProfileID != "" {
				id = "nelan-disconnect-" + ev.ProfileID
			}
			sendNotification(id, ev.Title, ev.Body, func() {
				showMainWindow()
				if ev.NeedsAuth {
					ctrl.FocusProfileChallenge(ev.ProfileID)
				}
			})
		})

		if rolledBack := strings.TrimPrefix(strings.TrimSpace(mygo.Updater.RolledBack()), "v"); rolledBack != "" {
			msg := fmt.Sprintf("更新 v%s 首次启动异常，已自动回退到当前版本。", rolledBack)
			logger.Print(msg)
			service.Log(app.LogWarn, msg)
			sendNotification("nelan-update-rollback", "nelan 更新已回退", msg, showMainWindow)
		}

		service.StartAutoLogin()
		if os.Getenv("NELAN_DISABLE_AUTO_UPDATE") != "1" {
			go updateMgr.CheckSilent(trayCtx)
		}
	})

	if err := mygo.App.Run(); err != nil {
		logger.Print(err)
	}
	return true
}

func trayOptions(goos, tip string, monochrome bool) mygo.TrayOptions {
	opts := mygo.TrayOptions{ID: "nelan-tray", Icon: assets.TrayIconPNG, ToolTip: tip}
	if goos == "darwin" || (goos == "windows" && monochrome) {
		opts.Icon, opts.IconIsTemplate = assets.TrayTemplatePNG, true
	}
	return opts
}

func countOnlineProfiles(st app.State) int {
	n := 0
	for _, p := range st.Profiles {
		if p.Status == app.Online {
			n++
		}
	}
	return n
}

func trayToolTipText(st app.State) string {
	online := countOnlineProfiles(st)
	if len(st.Profiles) == 0 || online == 0 {
		return "nelan · 待机"
	}
	return fmt.Sprintf("nelan · %d/%d 在线", online, len(st.Profiles))
}

const (
	trayMenuShowWindowLabel  = "显示窗口"
	trayMenuSystemProxyLabel = "系统代理"
	trayMenuQuitLabel        = "退出"
)

func trayMenuStatusText(st app.State) string {
	if len(st.Profiles) == 0 {
		return "nelan · 待机"
	}
	return fmt.Sprintf("%d/%d 在线", countOnlineProfiles(st), len(st.Profiles))
}

func trayMenuLabels(st app.State, hasProxy bool) []string {
	labels := []string{
		trayMenuStatusText(st),
		trayMenuShowWindowLabel,
	}
	if hasProxy {
		labels = append(labels, trayMenuSystemProxyLabel)
	}
	return append(labels, trayMenuQuitLabel)
}
