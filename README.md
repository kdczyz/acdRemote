# acdRemote

聚合 **DSH**、**Antigravity** 与 **Codex** 三端的桌面登录与 E2EE 聚合中继宿主机项目（支持 Windows / macOS / Linux）。

电脑端打开登录一个账号，即可在同一条端到端加密通道（同 `hostId`、局域网直连优先、9 域名容灾）里同时接入手机端的 DSH、Antigravity Desktop、Codex Desktop、本机任意可读目录文件浏览器与交互式终端。

---

## 目录结构

```text
acdRemote/
├── acd-remote.mjs            # 主入口：同时启动统一聚合中继引擎 + 本地控制台 (127.0.0.1:44697)
├── src/
│   ├── core/                 # 零依赖核心引擎（E2EE v2/v3、agent-bridge、LAN 直连、三泳道、9 域名路由）
│   ├── auth.mjs              # 邮箱登录 / 注册 / Cookie 导入 / 自建中转配置
│   ├── runtime.mjs           # 统一运行时：自动发现并挂载 DSH + Antigravity + Codex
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
- 支持 **邮箱登录**、**注册账号**、**GitHub Cookie 导入**、**自建中转** 以及 **纯局域网模式**；
- 登录后自动登记本机为独立节点并拉起 `rt` / `bulk` / `media` 三泳道与局域网直连监听；
- 自动探测并挂载本机运行中的 **DSH Web**、**Antigravity Desktop Hub** 与 **Codex 共享守护进程**（绝不强杀或重启运行中的桌面守护进程）。

### 2. 无头命令行模式
```bash
# 登录并登记本机
node src/cli.mjs login --email you@example.com --password '你的密码' --device-name "主力工作站"

# 前台启动聚合中继（默认 ~/.acd-remote，本地 E2EE 代理端口 44698）
node src/cli.mjs up

# 输出四项服务状态与诊断 JSON
node src/cli.mjs status
```

### 3. Electron 桌面客户端与安装包构建
```bash
npm install
npm run electron            # 以原生窗口 + 系统托盘模式启动
npm run desktop:build:win   # Windows NSIS / Portable 安装包
npm run desktop:build:mac   # macOS DMG / ZIP
npm run desktop:build:linux # Linux AppImage / deb
```

---

## 手机端（Quay App）接入
1. 在 Quay App 中登录同一 QuayRemote 账号；
2. 添加 **DSH** / **Antigravity** / **Codex** 设备时选择 **「QuayRemote 网关」**，直接点选该电脑节点即可；
3. 同 Wi-Fi 下自动优先局域网直连，切 4G/5G 自动通过多中继 E2EE v2 隧道无缝保活。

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
