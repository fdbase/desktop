import type { MenuItemConstructorOptions } from "electron";
import type {
  MenuApiLike, MenuLike, NativeImageLike, ServerSummary, TrayLike, TrayMenuActions, TrayMenuState, TrayRuntimeDeps,
} from "./ipc-types.js";

export type { MenuApiLike, MenuLike, NativeImageLike, TrayLike, TrayMenuActions, TrayMenuState, TrayRuntimeDeps };

export function buildTrayMenuTemplate(state: TrayMenuState, actions: TrayMenuActions): MenuItemConstructorOptions[] {
  const isZh = (state.locale || "").toLowerCase().startsWith("zh");
  const t = (zh: string, en: string) => (isZh ? zh : en);
  const active = state.servers.find((s) => s.id === state.activeServerId) ?? null;
  const brand = active?.brandName || state.brandName || "FDBase";
  const labelOf = (s: ServerSummary) =>
    s.alias || (/^(local fdbase|127\.0\.0\.1|localhost)/i.test(s.name) ? t("本机工作台", "Local Workspace") : s.name);
  const mk = (id: string, zh: string, en: string, fn?: () => void): MenuItemConstructorOptions => ({
    id, label: t(zh, en).trim(), ...(fn ? { click: () => fn() } : { enabled: false }), });
  const serverSubmenu: MenuItemConstructorOptions[] = state.servers.length ? state.servers.map((srv) => ({
        id: `server:${srv.id}`, label: labelOf(srv), type: "radio" as const,
        checked: srv.id === state.activeServerId, click: () => actions.onSwitchServer(srv.id), }))
    : [mk("server:empty", "尚未连接工作台", "No workspaces connected")];
  if (actions.onOpenServerLauncher) { serverSubmenu.push({ type: "separator" },
      mk("server:manage", "连接新工作台…", "Connect Workspace…", actions.onOpenServerLauncher),); }
  const running = state.computeNode.enabled;
  const computeText = !running ? t("本机协作：已暂停", "Local Assistant: Paused") : state.computeNode.activeSlots > 0
      ? t("本机协作：正在处理任务", "Local Assistant: Working") : /connect|backoff/i.test(state.computeNode.state)
        ? t("本机协作：重连中", "Local Assistant: Reconnecting") : t("本机协作：运行中", "Local Assistant: Ready");
  const upd = state.updateState;
  const ver = upd?.availableVersion ? `v${upd.availableVersion.replace(/^v/i, "")}` : "";
  const pct = Math.round(upd?.progressPercent ?? 0);
  const updateItem = upd?.status === "downloaded" && actions.onInstallUpdate
      ? mk("install-update", `重启并安装 ${ver}`, `Restart to Install ${ver}`, actions.onInstallUpdate)
      : upd?.status === "deferred_recording"
        ? mk("install-update", `更新就绪（录音中暂缓 ${ver}）`, `Update Ready (Deferred: Recording ${ver})`)
        : upd?.status === "downloading" ? mk("check-updates", `正在下载更新 (${pct}%)…`, `Downloading Update (${pct}%)…`)
          : upd?.status === "checking" ? mk("check-updates", "正在检查更新…", "Checking for Updates…")
            : actions.onCheckForUpdates ? mk("check-updates", "检查更新…", "Check for Updates…", actions.onCheckForUpdates)
              : null;
  const tail: MenuItemConstructorOptions[] = [];
  if (actions.onOpenPreferences || actions.onOpenFeedback || updateItem) { tail.push({ type: "separator" });
    if (actions.onOpenPreferences) {
      tail.push(mk("open-preferences", "偏好设置…", "Preferences…", actions.onOpenPreferences)); }
    if (actions.onOpenFeedback) tail.push(mk("open-feedback", "帮助与问题反馈…", "Help & Feedback…", actions.onOpenFeedback));
    if (updateItem) tail.push(updateItem); }
  return [{ id: "header", label: active ? labelOf(active) : brand, enabled: false }, { type: "separator" },
    mk("open-workbench", "打开工作台", "Open Workbench", actions.onOpenWorkbench),...(actions.onOpenQuickCapture
      ? [mk("quick-capture", "快速速记 (⌥Space)", "Quick Capture (⌥Space)", actions.onOpenQuickCapture)] : []),
    ...(actions.onStartMeetingRecording
      ? [mk("start-meeting-recording", "开始会议录音", "Start Meeting Recording", actions.onStartMeetingRecording)] : []),
    { id: "switch-server", label: t("切换工作台", "Switch Workspace"), type: "submenu", submenu: serverSubmenu },
    ...(actions.onOpenServerLauncher
      ? [mk("connect-server", "连接新工作台…", "Connect New Workspace…", actions.onOpenServerLauncher)] : []),
    { type: "separator" }, { id: "compute-status", label: computeText, enabled: false }, { id: "compute-toggle",
      label: running ? t("暂停本机协作", "Pause Local Assistant") : t("开启本机协作", "Enable Local Assistant"),
      click: () => actions.onToggleComputeNode(!running), },...tail, { type: "separator" },
    { id: "quit", label: t(`退出 ${brand}`, `Quit ${brand}`), click: () => actions.onQuit() },]; }

export class DesktopTrayController {
  private tray: TrayLike | null = null;
  constructor(private readonly deps: TrayRuntimeDeps, private readonly actions: TrayMenuActions) {}
  init(initialState: TrayMenuState): void { if (this.tray) return this.update(initialState);
    this.tray = new this.deps.TrayClass(this.deps.createIcon());
    if ((this.deps.platform ?? process.platform) !== "darwin") {
      this.tray.on("click", () => this.actions.onOpenWorkbench());
      this.tray.on("double-click", () => this.actions.onOpenWorkbench()); }
    this.update(initialState); }
  update(state: TrayMenuState): void { if (!this.tray) return;
    const active = state.servers.find((s) => s.id === state.activeServerId);
    const title = active?.brandName || state.brandName || "FDBase";
    const alias = active ? active.alias || active.name : "";
    this.tray.setToolTip(`${title}${alias ? ` (${alias})` : ""}`);
    this.tray.setContextMenu(this.deps.MenuApi.buildFromTemplate(buildTrayMenuTemplate(state, this.actions))); }
  destroy(): void { this.tray?.destroy(); this.tray = null; } }
