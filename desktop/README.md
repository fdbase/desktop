# FDBase Desktop (`desktop/`)

FDBase Desktop 是 FDBase 的**零硬编码多服远程连接安全壳 × 可选本地算力与 Harness 枢纽**，支持 SSO、`fdb://pair` 配对与 OS 钥匙串加密凭据管理，严格遵守 [AGENTS.md](../AGENTS.md) 架构红线（**100% 零内嵌数据库**）。

## 三条核心架构红线

1. **绝不内嵌数据库或 Docker 运行时**：桌面端仅作为轻量客户端通过 HTTP/HTTPS 连接远端或本机 `fdbased`，彻底规避嵌入式数据库体积膨胀、中文路径和 WAL 损坏风险。
2. **严格浏览器安全隔离**：所有 `BrowserWindow` 强制绑定冻结对象 `SECURE_WEB_PREFERENCES`（`contextIsolation: true`、`sandbox: true`、`nodeIntegration: false`、`webSecurity: true`、`allowRunningInsecureContent: false`），并拦截跨源导航、重定向与弹窗；外部链接仅允许校验通过的 `http:`/`https:` 经 `shell.openExternal` 打开。
3. **零明文凭据落盘**：多服务器 API Token 经 `SecretStore` 加密持久化（Electron 生产态使用 OS 钥匙串 `safeStorage`，测试/无头环境使用可验证的 `AES-256-GCM` 加密封装），配置文件 `servers.json` 永不落盘明文 Token。

## 模块结构

- `src/security.ts`：冻结 `SECURE_WEB_PREFERENCES`、同源导航守卫 `isAllowedNavigation`、外链校验 `isSafeExternalUrl`、以及与后端 `server/pkg/extsdk/uri.go` 对齐的 `fdb://<space>/<provider>/<kind>/<id>[#<anchor>]` 深度链接解析器 `parseFDBDeepLink`。
- `src/servers.ts`：可注入 `SecretStore`（`ElectronSafeStorageSecretStore` / `AesGcmSecretStore`）与多服务器连接管理器 `ServerManager`（支持公司内网盒子 / 个人云盒 / 本机 `http://127.0.0.1:8080` 切换，以及 `/api/v1/healthz`、`/api/v1/health` 与 `/api/v1/brand` 探测）。
- `src/compute-node.ts`：可选本地算力节点守护进程 `ComputeNodeDaemon`，采集本机真实硬件信息（`os.hostname()`、`os.platform()`、`os.arch()`、`os.cpus().length`、`os.totalmem()`），按 `POST /api/v1/compute-nodes/heartbeat` 真实契约定时发送心跳、失败指数退避、并在退出前发送 `status: "offline"` 优雅释放租约；支持挂载 `LocalTaskExecutor` 并实时同步 `active_slots` 与只读白名单目录状态。
- `src/task-executor.ts`：沙盒化本地算力任务执行器 `LocalTaskExecutor`，内置三类受控能力与强制并发槽位/超时（`AbortController`）限流：
  - `local_file_read`：强制目录监狱（`allowedRoots` 为空时默认 **fail-closed** 拒绝一切读取）、`fs.realpath` 防符号链接越狱、硬拦截 `..` 路径穿越与敏感路径（`.ssh`、`.aws`、`.gnupg`、`.env`、`.master.key`、`id_rsa`、`credentials.json` 等）、单文件 2 MiB 上限。
  - `local_ollama_chat`：严格限定仅访问本机回环地址（`127.0.0.1` / `localhost` / `[::1]`）的 `/api/chat` 且禁止 HTTP 重定向，硬防 SSRF。
  - `system_probe`：采集本机 OS/Arch/CPU/内存/已授权目录数，并向本机 Ollama `/api/tags` 探测可用模型列表（默认 2s 超时，不可达时优雅降级空列表）。
- `src/preload.ts` / `src/ipc-types.ts`：最小权限 `contextBridge.exposeInMainWorld("fdbaseDesktop", ...)` 桥接层，仅暴露白名单通道（含 `LocalTaskExecutor` 状态订阅与只读白名单目录管理，严禁暴露原始文件系统或 Node 原语）。
- `src/tray.ts`：系统托盘菜单构造与状态同步（打开工作台 / 切换服务器 / 开启或暂停本地算力节点 / 退出）。
- `src/main.ts`：Electron 主进程生命周期（单实例锁 `requestSingleInstanceLock`、`fdb://` 协议注册与唤醒、窗口隔离、托盘与优雅退出）。
- `electron-builder.yml`：跨平台打包配置（macOS arm64/x64、Windows x64/arm64、Linux AppImage/deb）。

## 本地校验与测试

无需下载几百 MB 的 Electron 完整二进制或拉起 GUI 窗口，直接在 Node 20+/22+ 环境下即可完成编译与全套单元测试：

```bash
cd desktop
pnpm install --prefer-offline
pnpm run typecheck
pnpm test
```

## 打包发布（需在打包机构建时安装 Electron 与 electron-builder）

```bash
pnpm add -D electron electron-builder
pnpm run build
pnpm run package
```

GitHub Actions 跨平台打包请使用**仅手动触发**的 `.github/workflows/desktop-release.yml`（`on: workflow_dispatch`，支持 `platform: all|macos|windows|linux` 与 `sign: false|true`，内置 `pnpm run typecheck && pnpm test` 与零内嵌数据库门禁）。
