# nelan 开发约定与工程约束

## 强制工作流规范

- **MyGo 开发与原生适配**：涉及到 MyGo 框架的开发、维护或原生能力适配时，必须使用 `$mygo-maintenance` 和 `$mygo-native-modules` 技能。
- **E2E 与截图验证**：可以使用 MyGo `plugins/automation`（`-tags e2e`）实现自动化测试与真实窗口截图验证。
- **及时提交**：每次完成改动并通过验证后，立即创建清晰的 git commit。
- **发版与 Release 更新日志**：发版时除更新 `mygo.json` 与 `CHANGELOG.md` 并推送 `v*` 标签外，必须在对应的 GitHub Release 正文中写入当前版本的更新日志（优先由 `.github/workflows/release.yml` 从 `CHANGELOG.md` 自动提取，必要时通过 `gh release edit <tag>` 补充或同步）。

## 目录与测试归属

- 根目录的 Go 文件保留 `main.go`（调用 `desktop.Run()`）与 `main_test.go`（入口和 `mygo.json` 配置测试）。窗口、托盘、TUN 启动适配与生命周期逻辑放在 `internal/desktop`。
- 新增功能优先放入职责相符的现有包，按职责、依赖方向和独立性决定是否拆包。应用更新放在 `internal/desktop/updater`，路由和虚拟网卡分别放在 `internal/network/routing` 和 `internal/network/tun`。
- 单元测试使用 `*_test.go`，与实现同目录。测试数据放在对应包的 `testdata/` 下。
- 跨模块集成测试按功能放在 `tests/integration`，真窗口测试放在 `tests/e2e`，跨测试包共用的辅助函数放在 `tests/testutil`。正式代码不得依赖测试包。
- 图标、字标、嵌入声明和生成器统一放在 `internal/assets`。修改 `logo_hd.png` 或 `tray_template.svg` 后，在仓库根目录运行 `go generate ./internal/assets`。

## 构建、检查与 E2E 自动化

- 常用检查（仓库根目录执行）：
  - `CGO_ENABLED=0 go test ./...`
  - `go tool mygo vet .`
  - `go vet -tags e2e . ./internal/desktop ./internal/ui ./tests/...`
  - `go tool mygo vet ./internal/desktop`
  - `go tool mygo vet ./internal/ui`
  - `go tool mygo vet ./internal/ui/kit`
- E2E 真窗口自动化测试：
  - `go test -tags e2e -v ./tests/...`（设置 `NELAN_SCREENSHOT_DIR` 可导出测试截图）
- E2E 已知坑点（见 `internal/desktop/automation_e2e.go`、`tests/e2e/automation_test.go`）：
  - 必须带 `-tags e2e` 编译/运行，才会链接 `internal/desktop/automation_e2e.go` 中的 `github.com/egoist/mygo/plugins/automation`。
  - 始终通过 `NELAN_CONFIG_DIR` 指向临时目录以隔离用户真实配置。
  - Windows 受 `AF_UNIX` `sun_path` 长度限制，`MYGO_AUTOMATION` 必须使用极短路径（如 `filepath.Join(os.MkdirTemp("", "mg-"), "a.sock")`）。

## 网络、路由与持久化不变量

- **`internal/vpn`**：
  - `zju-connect` 上游刷新在会话过期时会直接终止进程，禁止随意依赖其自动刷新；会话保活由 `internal/vpn/atrust_health.go` 承担。
  - 网关校验（`parseGatewayPort`）拒绝 IPv6 字面量，仅接受域名或 IPv4。
  - 若 `tun.Supported()` 为真，underlay dialer 必须调用 `transport.ExcludeIP(tun.InterfaceAddress().AsSlice())` 防止流量回环。
- **`internal/network/tun`**：
  - 基于 `sing-tun`（`MTU=1400`，虚拟接口前缀 `198.18.0.1/30`）+ gVisor IPv4 TCP 协议栈，仅承载 TCP。
  - Windows 创建 TUN 网卡后、安装路由前必须先通过 `netsh` 清除网卡 DNS（`clearInterfaceDNS`），避免将查询指向无监听器的虚拟地址。
- **`internal/platform`**：
  - 修改系统代理或路由前必须先写入预写式恢复日志（`system-proxy.json`、`tun-routes.json`），以便正常关闭或崩溃重启后自动还原。
  - 严格非破坏性：发现第三方代理、PAC 脚本或冲突路由时直接拒绝接管并保留原设置。
- **`internal/network` 与 `internal/app`**：
  - SOCKS5（`ListenSOCKS`）仅允许回环地址绑定，且通过注入的 `Dial` 回调建连；必须保留原始域名不提前解析，以确保 `routing` 域名匹配生效。
  - `ProxyMode` 与 `TunMode` 通过 `app.LinkModes` 强制互斥；`SOCKSManager` 独立于二者运行。
- **`internal/store`**：
  - `Save` 必须使用同目录临时文件 + `Sync` + `Rename` 原子写入。
  - 密码与会话凭据统一存入 `mygo.Secrets`，严禁写入 `config.json`；超过 `mygo.MaxSecretSize`（2560B）的值由 `SecretStore` 使用保存在 `mygo.Secrets` 中的主密钥以 AES-256-GCM 加密写入 `<appDir>/secrets`，仍严禁写入 `config.json`。

## MyGo UI 与资源约束

- **响应式与生命周期**：
  - 视图函数只在挂载时运行一次；条件分支与集合渲染使用 `ui.Show`、`ui.For`（稳定 ID key）与 `ui.DynamicOn`；切片/map 信号使用 `ui.NewSignalFunc` 并遵循写时复制。
  - 严禁在 goroutine 中读取 `ui.Current()` 或写入信号；须在 UI 线程捕获 `c := ui.Current()`，在 `ui.OnCleanup` 注册取消逻辑，并通过 `c.Post(...)` 回到主线程更新信号。
  - `Draw` 回调内仅通过 `.Peek()` 读取信号，并由 `ui.Watch` 或 `ui.Effect` 调用 `Repaint()` 驱动重绘。
- **布局与控件规范（`internal/ui`、`internal/ui/kit`）**：
  - 虚拟化 `ui.List` 必须位于有界弹性容器（`style.Grow(1), style.MinHeight(0)`）中，严禁放入 `ui.ScrollView`。
  - `style.LightDark` 颜色对总数须保持精简，远低于 MyGo 的 224 对上限。
  - `Button`/`IconButton`/`Select`/`TextField` 统一固定高度档位：`SizeSM`（`32`）、`SizeMD`（`36`，默认）、`SizeLG`（`40`），通过 `kit.ControlHeight` 维护单一真源。
  - 自定义标题栏在 `internal/desktop/run.go` 使用 `mygo.TitleBarHiddenInset`（Windows 设 `TitleBarHeight: 32`，macOS 设 `TrafficLightPosition: &mygo.Point{X: 14, Y: 10}`），布局配合 `c.TitleBar()` 响应式安全区与 `.DragWindow()`。
- **UI 测试与图标资源**：
  - `ui.NewTester` 测试须使用 `assertCleanUI` / `assertCleanReactiveGraph` 断言 `Untracked()`、`StaticEffects()`、`OwnedWrites()` 均为空，并用 `tt.Advance(...)` 推进时钟而非 `time.Sleep`。
  - 系统图标（`internal/assets/*.png`）须为带透明圆角（四角 `alpha == 0`、中心 `alpha == 0xffff`）的 32-bit RGBA PNG，且 `assets.AppIconPNG` 必须与 `internal/assets/icon.png` 字节完全一致；macOS 运行时额外通过 `mygo.App.Dock.SetIcon(assets.AppIconPNG)` 设置 Dock 图标。
