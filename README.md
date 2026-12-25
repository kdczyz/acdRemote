# acdRemote

聚合 **DSH**、**Antigravity**、**Codex** 与 **Hermes** 四端的桌面登录与 E2EE 聚合中继宿主机项目（支持 Windows / macOS / Linux）。

电脑端打开登录一个账号，即可在同一条端到端加密通道（同 `hostId`、局域网直连优先、9 域名容灾）里同时接入手机端的 DSH、Antigravity Desktop、Codex Desktop、Hermes Agent、本机任意可读目录文件浏览器与交互式终端。

---

## 目录结构

```text
acdRemote/
├── acd-remote.mjs            # 主入口：同时启动统一聚合中继引擎 + 本地控制台 (127.0.0.1:44697)
├── src/
│   ├── core/                 # 零依赖核心引擎（E2EE v2/v3、agent-bridge、hermes-bridge、LAN 直连、三泳道、9 域名路由）
│   ├── auth.mjs              # 邮箱登录 / 注册 / Cookie 导入 / 自建中转配置
│   ├── runtime.mjs           # 统一运行时：自动发现并挂载 DSH + Antigravity + Codex + Hermes
│   ├── console-server.mjs    # 仅监听 127.0.0.1 的桌面控制台 API 与实时 SSE
│   ├── cli.mjs               # 无头终端 CLI（服务器 / 脚本场景）
│   └── ui/                   # 桌面登录与运行总览界面（纯原生 HTML/CSS/JS，零外部依赖）
├── electron/                 # Electron 桌面外壳与系统托盘（支持打包 Win/Mac/Linux 安装包）
├── relay-server/             # 可选：公网盲中转服务端与 Cloudflare Worker 源码
└── test/
    └── acd-remote.test.mjs   # 集成与安全回归测试
```

---

## 快速使用（零依赖，仅需 Node.js >= 20）

### 1. 直接打开桌面控制台（推荐）
```bash
cd acdRemote
node acd-remote.mjs --open
```
会自动弹出本地桌面控制台（`http://127.0.0.1:44697`）：
- 支持 **GitHub 登录**、**邮箱登录**、**注册账号**、**GitHub Cookie 导入**、**自建中转** 以及 **纯局域网模式**；
- 登录后自动登记本机为独立节点并拉起 `rt` / `bulk` / `media` 三泳道与局域网直连监听；
- 自动探测并挂载本机运行中的 **DSH Web**、**Antigravity Desktop Hub**、**Codex 共享守护进程** 与 **Hermes Gateway**（绝不强杀或重启运行中的桌面守护进程）；
- 支持在控制台或命令行配置 **Hermes 账号密码**（以 `scrypt` 哈希写入 `~/.hermes/config.yaml` 的 `dashboard.basic_auth`，与 `hermes webapp password` 完全互通）。

### 2. 无头命令行模式
```bash
# 登录并登记本机
node src/cli.mjs login --email you@example.com --password '你的密码' --device-name "主力工作站"

# 设置供手机端 Quay 验证的 Hermes 账号密码（scrypt 哈希，明文不落盘）
node src/cli.mjs hermes-auth --username admin --password '你的Hermes密码'

# 前台启动聚合中继（默认 ~/.acd-remote，本地 E2EE 代理端口 44698）
node src/cli.mjs up

# 输出五项服务状态与诊断 JSON
node src/cli.mjs status
```

### 3. Electron 桌面客户端与安装包构建
```bash
npm install
npm run electron            # 以原生窗口 + 系统托盘模式启动
npm run desktop:build:mac:local # 本机 macOS .app（ad-hoc 签名测试包）
npm run desktop:build:win   # Windows NSIS / Portable 安装包
npm run desktop:build:mac   # macOS DMG / ZIP
npm run desktop:build:linux # Linux AppImage / deb
```

### 4. macOS 客户端（第一版）
- 登录页支持 **GitHub 登录**：系统浏览器完成 OAuth，服务端回调桌面端 `127.0.0.1` 一次性地址，登录过程中可取消。
- 窗口关闭后隐藏到菜单栏，中继继续在后台运行；菜单栏右键可启动/停止中继、打开数据目录或退出。
- 登录项与中继运行时解耦：macOS 登录后静默启动到后台，只有点击菜单栏图标或重新打开 App 才显示窗口。
- 账号设备凭据（`secret` / `accountTicketSecret`）通过 Electron `safeStorage` 加密，密钥保存在 **macOS 钥匙串**；数据目录中只保留密文保险库。
- 旧版本的 `~/.acd-remote` 数据会迁移到 `~/Library/Application Support/acdRemote/relay`，迁移时不会复制明文身份文件；旧明文身份只在成功写入钥匙串后删除。
- 首次启动会展示安全存储、菜单栏后台运行和本地网络权限说明，并可选择是否登录时自动启动。
- Electron 菜单、单实例、窗口位置恢复、外链拦截、仅回环控制台与 macOS 本地网络用途声明均已启用。
- Codex 探测兼容新版 `ChatGPT.app -> CodexCLI.app` 打包路径；桌面端只暴露私有 stdio 时，首次连接会启动 CLI 自带的独立共享 app-server，不会关闭或接管桌面版进程。
- **内置 BotScreen 虚拟屏**：按原样迁入 `dsh-quay-bot` 的 virtual-screen 模块（MIT），沿用同一套 `127.0.0.1:6200` 接口、`/gw/*` 代理、屏幕 WebSocket 流和输入协议。
- **内置物理主屏幕共享**：迁入 `dsh-quay-bot` 的 host-screen 模块（MIT），沿用 `/botmode/api/host-screen/*` 的 state/config/takeover/release 接口和 `/botmode/api/host-screen/ws` DSHV WebSocket 协议；默认关闭，由本机显式开启。

> 升级说明：设备身份迁移到钥匙串后，旧 `~/.acd-remote/state/gateway-identity.json` 会被移除。若你仍在同一用户下使用无头 CLI，请重新登记该 CLI 节点；桌面客户端可以从菜单栏继续在线。

> GitHub 登录说明：需要中继启用 GitHub OAuth（官方中继已启用）。自建的 Node 网关需配置 `DSH_GITHUB_CLIENT_ID`、`DSH_GITHUB_CLIENT_SECRET`（以及可选的 `DSH_GITHUB_CALLBACK_URL`）；Cloudflare Worker 版当前未实现该 OAuth 流程。

#### 内置虚拟屏（BotScreen）

- acdRemote 现在还携带着 `dsh-quay-bot` 的虚拟屏模块：`/gw/healthz`、`/gw/api/screens/*`、`/gw/ws/screens/<bot>/stream` 与 DSH 使用的接口一致。
- 如果本机 `127.0.0.1:6200` 已有健康的 BotScreen API v4 网关（例如 DSH 正在使用），acdRemote 直接复用，不重启、不抢占。
- 否则首次访问虚拟屏或点击界面上的「启动虚拟屏」时，内置模块会按原项目的流程准备并启动 Linux MicroVM（macOS 使用 Virtualization.framework；Windows 使用 WSL2；Linux 使用 Python/Xvfb 后端）。
- macOS/Windows 的 MicroVM 镜像较大（约 GB 级），不随客户端安装包发布；首次使用会由内置模块按其镜像下载配置拉取到用户数据目录。当前许可证与来源见 `modules/virtual-screen/LICENSE`。
- 成功启动后，手机端通过 QuayRemote 网关看到的虚拟屏地址和画面/输入协议与 DSH 环境一致，虚拟屏流量走中继的 E2E 媒体通道。

#### 内置主屏幕共享（host-screen）

- 与 DSH 相同的接口：`/botmode/api/host-screen/ws`（DSHV 画面帧下行、输入回传上行），以及 `state`、`config`、`takeover`、`release` HTTP 接口。
- 系统采集由内置模块的原生/回退后端负责：macOS 使用 ScreenCaptureKit（已随项目编译并内置 `dsh-hostscreen` 通用二进制），Windows 使用 DXGI/Media Foundation（内置 x64 原生二进制），Linux 使用 X11（内置 aarch64 原生二进制，其他架构走模块原有的构建/下载和 ffmpeg 回退流程）。
- **默认关闭**。总览页「主屏幕共享」卡片中点击「开启主屏幕」后才会启动采集；macOS 首次采集时系统可能要求授予“屏幕录制”权限。采集组件准备过程中可在卡片上看到状态，关闭后立即停止采集并断开观看端。
- 已开启时，主屏幕流走 acdRemote 的 E2E/media 通道；内部桥接服务只监听 `127.0.0.1` 随机端口，并用每进程随机 token 校验，不会把原始采集端口暴露给远端。
- 屏幕能力不绑定具体 Agent 类型：同一台 acdRemote 的已认证 E2EE 会话（DSH、Codex、Antigravity 以及绑定该设备的 Hermes 远程屏幕）都可访问 `/botmode/api/host-screen/*` 与 `/gw/*`；`/__agent/capabilities` 会返回 `screens.hostScreen / hostScreenEnabled / virtualScreen` 供客户端判断。
- 原模块的 `web/index.html` 查看器和 `native/` 源码一并保留在 `modules/host-screen/` 中。

#### macOS 正式发布（签名 + 公证）

本地测试可跳过签名，但正式发布必须使用 Apple Developer ID：

```bash
# 方式一：App Store Connect API Key（推荐）
export APPLE_API_KEY=/absolute/path/AuthKey_XXXXXXXXXX.p8
export APPLE_API_KEY_ID=XXXXXXXXXX
export APPLE_API_ISSUER=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
export CSC_LINK=/absolute/path/developer-id-application.p12
export CSC_KEY_PASSWORD='证书密码'

npm run mac:release:check -- --strict
npm run desktop:build:mac
```

也可使用 `APPLE_ID` + `APPLE_APP_SPECIFIC_PASSWORD` + `APPLE_TEAM_ID`，或 `APPLE_KEYCHAIN` + `APPLE_KEYCHAIN_PROFILE` 进行公证。`electron-builder` 会使用 Hardened Runtime、`build/entitlements.mac.plist` 和 `build/icon.icns`，未配置公证凭据时会自动跳过公证。不要把证书、`.p8` 或密码提交到仓库。

本地测试包（ad-hoc 签名，仅用于本机启动）：

```bash
npm run desktop:build:mac:local
# 产物：dist/mac-arm64/acdRemote.app（或 dist/mac-x64/acdRemote.app）
```

`npm run desktop:build:mac:dir` 只做目录打包、不签名，适合检查产物结构；ad-hoc 签名不会通过 Gatekeeper 分发校验。当前第一版的边界：自动更新源、Developer ID 证书、公证账号和 Windows/Linux 的钥匙串/登录项适配仍需在发布环境补齐；本地构建会明确跳过正式签名与公证。

---

## 手机端（Quay App）接入
1. 在 Quay App 中登录同一 QuayRemote 账号；
2. 添加 **DSH** / **Antigravity** / **Codex** / **Hermes** 设备时选择 **「QuayRemote 网关」**，直接点选该电脑节点即可；
3. 连接 **Hermes** 时，全部流量同样封装在 E2EE v2/v3（`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`）密文通道内（`/__agent/hermes/*`），且手机端 Quay 认证依旧采用 **Hermes 自身的账号密码验证方式**（支持 `POST /auth/password-login`、RFC 8252 Native PKCE 流、Bearer Token、HTTP Basic 与单次 WebSocket 升级票据）；
4. 同 Wi-Fi 下自动优先局域网直连，切 4G/5G 自动通过多中继 E2EE v2 隧道无缝保活。

---

## 自建中转服务端（可选）
`relay-server/` 已完整收录盲中转服务端源码：
- Node.js 部署：`relay-server/src/gateway-server.mjs`
- Cloudflare Workers 部署：`relay-server/workers/gateway-worker.js`（参考 `wrangler.toml.example`）

---

## 运行测试
```bash
npm test
```
