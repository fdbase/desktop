# FDBase Desktop (`desktop/`)

FDBase Desktop 是 FDBase 的**超薄反 RCE Electron 安全壳（`< 3,000 LOC`）× 原生 Rust `fdbase-edge` 本地边车守护进程**，支持多工作台分区隔离、SSO/PKCE 回调、`fdb://pair` 配对、SPKI 证书钉扎与原生双轨音频录制，严格遵守**100% 零内嵌数据库与 Docker**架构红线。

## 核心架构红线

1. **绝不内嵌数据库或 Docker 运行时**：桌面端仅作为轻量客户端通过 HTTP/HTTPS 连接远端或本机 `fdbased`，重型本地状态、OS 钥匙串凭据、TLS SPKI 检查、热目录同步、本机算力节点与原生录音均下沉至独立 Rust `fdbase-edge` 边车。
2. **严格反 RCE 浏览器安全隔离**：所有 `WebContentsView` / `BrowserWindow` 强制绑定冻结对象 `SECURE_WEB_PREFERENCES`（`contextIsolation: true`、`sandbox: true`、`nodeIntegration: false`、`nodeIntegrationInWorker: false`、`nodeIntegrationInSubFrames: false`、`webSecurity: true`、`allowRunningInsecureContent: false`、`webviewTag: false`、`navigateOnDragDrop: false`），全视图拦截 `will-attach-webview`、跨源导航/重定向与弹窗；外部链接仅允许经严格校验的 `https:`/`http:`/`mailto:`。
3. **零明文凭据落盘与主帧 IPC 校验**：所有 IPC 通道强制主帧与来源校验，高危远程操作强制原生弹窗二次确认；与 `fdbase-edge` 通信采用 `stdin` 首行 JSON 注入的 256-bit CSPRNG 令牌与 `0600` UDS / Windows Named Pipe。

## 模块结构

- `src/main.ts`：超薄 Electron 主进程（单实例锁、`fdb-app://shell` 协议与严格 CSP/realpath 防护、多工作台分区隔离与 LRU 回收、`Alt+Space` 快速速记、原生托盘与 `electron-updater` 生命周期）。
- `src/edge-supervisor.ts`：Rust `fdbase-edge` 边车监管器（256-bit `stdin` 令牌握手、版本强一致校验、有界 HTTP/SSE/stderr 缓冲、指数退避自动恢复、零孤儿优雅退出）。
- `src/security.ts`：冻结 `SECURE_WEB_PREFERENCES`、同源导航守卫、`https:`/`http:`/`mailto:` 外链白名单、可信发布源校验、`fdb://` 深度链接解析器与防符号链接越狱 `isPathWithinRoot`。
- `src/oidc-loopback.ts`：本地回环 PKCE S256 OIDC 回调服务（仅 `GET /cb`、严格 CSP/防点击劫持头、超时与并发防重放保护）。
- `src/preload-shell.ts` / `src/preload-remote.ts` / `src/preload-quick-capture.ts`：三套最小权限沙盒 preload 桥接层（编译为同步 `.cjs`），远端视图严禁暴露跨服 CRUD 或原始 Node 原语。
- `src/tray.ts` / `src/ipc-types.ts`：系统托盘菜单构造与共享 IPC 类型契约。
- `src/launcher/`：本地 `fdb-app://shell` 静态启动器、顶部栏、偏好设置与快速速记界面（经 `tsconfig.launcher.json` `checkJs` 校验）。
- `electron-builder.yml` & `scripts/after-pack.mjs`：跨平台打包与 macOS Hardened Runtime / Inside-Out 签名配置（`macOS arm64/x64`、`Windows x64/arm64`、`Linux AppImage/deb`）。

## 本地校验与测试

先在 `../edge` 构建 `fdbase-edge` release 二进制，再运行完整类型检查与单元测试/E2E：

```bash
(cd ../edge && cargo build --release --bin fdbase-edge)
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm test
```

## 打包发布

```bash
pnpm run build
pnpm run package
```

跨平台签名打包与 OTA 发布由 `.github/workflows/release.yml` 执行。
