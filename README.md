<p align="center">
  <img src="docs/banner.png" alt="nelan（匿连）" width="100%">
</p>

# nelan · 匿连

nelan 是一个面向 Windows 与 macOS 的多接入点 aTrust 桌面客户端，使用纯 Go 与 [MyGo](https://github.com/egoist/mygo) 原生界面构建。它基于 [zju-connect](https://github.com/Mythologyli/zju-connect) 的公开协议接口同时维护多个接入点会话，并按网关下发的应用资源执行分流。

## 核心能力

nelan 将多接入点连接、分流控制、覆写导出和运行观测集中在同一桌面窗口内，提供以下能力。

- **多接入点并发管理**。在同一窗口保存并同时连接多个 aTrust 接入点，支持网关认证方式自动探测、启动自动登录、会话保活，以及图形点选、图形验证码、短信、TOTP、RADIUS、信任设备与外部浏览器认证。
- **按应用资源分流**。按网关下发的应用列表逐项启用或停用分流规则，检测多接入点之间的路由归属冲突并在首页指定目标接入点。
- **统一 SOCKS5 入口**。默认监听回环地址 `127.0.0.1:1080`（可在 **设置** 中修改回环地址与端口），保留原始域名用于域名规则匹配，未匹配目标默认拒绝。
- **系统代理接管**。在 Windows 与 macOS 上按需接管系统 HTTP 与 HTTPS CONNECT 代理，命中启用应用的流量进入对应隧道，未命中流量直连，已停用或离线应用不静默回退直连。
- **IPv4 TCP TUN 模式**。基于 `sing-tun` 与 gVisor 用户态协议栈为已启用应用安装 IPv4 路由并转发 TCP 流量，默认 `MTU=1400`，虚拟接口前缀为 `198.18.0.1/30`。
- **Clash 与 Mihomo 覆写生成**。在 **覆写** 页生成 YAML 覆写片段、JS 覆写脚本与 Mihomo Rule-Provider 规则集，并内置 **路由诊断** 测试任意域名、IP 或端口的命中结果。
- **分流日志与托盘驻留**。在 **日志** 页记录系统代理、SOCKS5 与 TUN 的 `[分流]` 转发、直连与拦截结果，支持按级别和关键字筛选。关闭主窗口后，应用可驻留系统托盘运行。
- **签名自动更新**。使用 MyGo 官方 `mygo.Updater` 执行 Ed25519 + ML-DSA-65（FIPS 204）混合后量子签名校验与 bsdiff 增量更新（混合后量子签名校验适用于通过 `mygo.Updater` 触发的应用内更新），在标题栏与 **设置** 页展示进度并在重启后生效。

## 安装

推荐从 [GitHub Releases](https://github.com/Voemp/nelan/releases/latest) 获取官方预构建安装包，或运行对应平台的一键安装脚本。

### Windows

在 PowerShell 中运行安装脚本，脚本会按 CPU 架构下载安装程序、校验 `SHA256SUMS` 并完成当前用户安装。

```powershell
irm https://github.com/Voemp/nelan/releases/latest/download/install.ps1 | iex
```

你也可以从 Releases 页面手动下载 `nelan-setup-<version>-amd64.exe` 或 `nelan-setup-<version>-arm64.exe`。安装程序默认写入 `%LOCALAPPDATA%\Programs\nelan`，不需要管理员权限，支持后续应用内自动更新。

### macOS

在终端运行安装脚本，脚本会按架构下载更新归档、使用内置公钥校验 Ed25519 签名并安装到 `/Applications` 或 `~/Applications`。

```sh
curl -fsSL https://github.com/Voemp/nelan/releases/latest/download/install.sh | sh
```

你也可以从 Releases 页面手动下载对应架构的 `nelan-<version>-arm64.dmg` 或 `nelan-<version>-amd64.dmg`。

## 快速上手

完成安装后，按以下步骤连接第一个接入点并启用分流。

1. 打开 nelan，在 **首页** 点击 **添加接入点**。
2. 填写接入点名称与网关地址（支持域名或 IPv4），点击 **探测认证方式** 获取网关支持的登录方式。
3. 填写凭据并保存，点击该接入点卡片上的 **连接**，按提示完成二次验证。
4. 切换到 **应用** 页，核对已下发的应用列表，按需开关单个应用的分流状态。
5. 返回 **首页** 选择流量接入方式。若使用第三方代理客户端（如 Mihomo），保持 **统一入口 (SOCKS5)** 开启，并前往 **覆写** 页复制对应配置。若需要直接接管本机流量，打开 **系统代理** 或 **TUN 模式**。

## 命令行模式

在桌面端保存接入点并开启 **统一入口 (SOCKS5)**。连接前从托盘退出桌面端。命令行与桌面端共用配置、系统凭据库和单实例锁，`list` 可以在任一实例运行时使用。

```sh
nelan --cli list                    # 查看接入点 ID、名称和自动登录设置
nelan --cli connect "总部" "分部"   # 按名称或 ID 连接一个或多个接入点
nelan --cli connect --all           # 连接全部接入点
nelan --cli                         # 仅连接开启自动登录的接入点
nelan --cli --help                  # 查看用法
```

从源码运行时，将 `nelan` 替换为 `go run .`。macOS 安装版可直接运行 `/Applications/nelan.app/Contents/MacOS/nelan --cli list`。Windows 安装版使用图形子系统，在 PowerShell 中用 `Start-Process -NoNewWindow -Wait -FilePath "$env:LOCALAPPDATA\Programs\nelan\nelan.exe" -ArgumentList '--cli','list'` 等待命令执行完毕。

终端会显示 SOCKS5 监听地址、各接入点的登录状态和资源规则数。遇到重名时用 ID 指定接入点。需要输入密码、短信验证码、动态口令或浏览器认证回调地址时，请在交互式终端按提示输入，输入内容会隐藏。图形验证码、点选验证、系统代理和 TUN 模式请使用桌面端。

按 `Ctrl+C` 断开连接并释放端口。部分接入点登录失败时，其余接入点继续运行。正常退出返回 `0`，启动失败或所有接入点离线返回 `1`，命令用法错误返回 `2`。

## 网络模式与安全约束

使用网络接管功能前，需要了解以下运行约束。

| 模式 | 承载范围 | 互斥关系 | 权限与边界 |
| :--- | :--- | :--- | :--- |
| 统一入口 (SOCKS5) | TCP（保留域名） | 独立运行 | 仅允许绑定回环地址，未匹配目标直接拒绝 |
| 系统代理 | HTTP 与 HTTPS CONNECT | 与 TUN 互斥 | 修改前写入 `system-proxy.json`，发现第三方代理或 PAC 脚本时拒绝接管 |
| TUN 模式 | IPv4 TCP | 与系统代理互斥 | 需要管理员权限，修改前写入 `tun-routes.json`，冲突路由拒绝接管 |

- **非破坏性恢复**。系统代理与 TUN 路由在修改系统配置前会先写入预写式恢复日志，正常退出或异常崩溃重启后自动还原原有系统设置。
- **凭据隔离存储**。配置文件 `config.json` 采用同目录临时文件同步后原子重命名写入，密码与会话凭据统一存入系统凭据库（`mygo.Secrets`），不写入明文配置。
- **当前限制**。TUN 模式仅转发 IPv4 TCP，不转发 UDP、IPv6 与内网 DNS。网关校验仅接受域名或 IPv4 地址。

## 从源码构建与验证

本地开发需要 Go 1.27.4 或更高版本，MyGo 工具链通过 `go.mod` 中的 `tool` 指令固定版本，不需要额外安装全局 CLI。

### 运行与构建

克隆仓库后，在根目录执行以下命令。

```sh
# 直接运行开发版
go run .

# 为当前平台构建可分发产物（输出至 build/）
go tool mygo build

# 交叉构建指定目标平台
go tool mygo build -platform windows/amd64,windows/arm64
```

在非 Windows 环境构建 Windows 安装程序需要安装 NSIS（例如 `brew install makensis` 或 `apt install nsis`）。无需安装程序时可附加 `-skip-installer`。macOS 代码签名与 `.dmg` 打包需要在 macOS 环境下执行。

### 测试与静态检查

提交改动前，在仓库根目录运行全套单元测试与 MyGo 静态检查。

```sh
CGO_ENABLED=0 go test -count=1 ./...
go vet -tags e2e .
go tool mygo vet .
go tool mygo vet ./internal/ui
go tool mygo vet ./internal/ui/kit
```

运行真实窗口端到端自动化测试时，启用 `e2e` 构建标签。设置 `NELAN_SCREENSHOT_DIR` 可导出测试截图。

```sh
go test -tags e2e -v .
```

### 常用环境变量

以下环境变量用于本地调试、测试隔离和发布签名。

| 变量 | 用途 |
| :--- | :--- |
| `NELAN_CONFIG_DIR` | 指定独立的配置与恢复日志目录，用于隔离真实用户配置 |
| `NELAN_DISABLE_AUTO_UPDATE` | 设为 `1` 时跳过启动静默更新检查 |
| `NELAN_SCREENSHOT_DIR` | 运行 `-tags e2e` 测试时导出窗口截图的目标目录 |
| `MYGO_UPDATER_PRIVATE_KEY` | 发布构建时用于签名更新归档与生成增量补丁的 Ed25519 私钥 |
| `MYGO_UPDATER_PRIVATE_KEY_ML_DSA_65` | 发布构建时用于附加 FIPS 204 混合后量子签名的 ML-DSA-65 私钥 |

## 项目结构

仓库按职责划分为以下内部包。

```text
.
├── main.go                 # 进程入口、窗口配置、托盘与生命周期接线
├── mygo.json               # MyGo 应用元数据、许可证与签名更新配置
├── resources/icon.png      # 应用打包图标（32-bit RGBA 圆角 PNG）
├── internal/
│   ├── app/                # 核心服务、多接入点会话、路由诊断、网络模式与日志存储
│   ├── assets/             # 内嵌图标与字标资源
│   ├── atrust/             # zju-connect 协议适配、认证探测、二次验证与会话保活
│   ├── network/            # 回环 SOCKS5 与 HTTP CONNECT 代理监听
│   ├── platform/           # Windows 与 macOS 系统代理及路由管理（含预写恢复日志）
│   ├── routing/            # 应用规则编译、目标匹配与多接入点冲突检测
│   ├── store/              # 原子配置持久化与系统密钥库封装
│   ├── tun/                # sing-tun 虚拟网卡与 gVisor IPv4 TCP 协议栈
│   ├── ui/                 # MyGo 原生界面与 kit 组件库
│   └── updater/            # 基于官方 mygo.Updater 的应用内更新状态机
└── docs/banner.png         # README 顶部横幅
```

## 许可证与致谢

nelan 采用 [GNU Affero General Public License v3.0](LICENSE) 开源许可。

项目的实现依托或参考了以下开源项目。

- [MyGo](https://github.com/egoist/mygo)，纯 Go 跨平台桌面 GUI 框架与签名更新工具链。
- [zju-connect](https://github.com/Mythologyli/zju-connect)，aTrust 协议与隧道底层实现。
- [sing-tun](https://github.com/SagerNet/sing-tun)，跨平台 TUN 虚拟网卡实现。
- [gVisor](https://github.com/google/gvisor)，用户态网络协议栈（netstack）。
- [aTrustHub](https://github.com/weigram/aTrustHub)，多接入点管理与按应用分流的产品设计参考。
