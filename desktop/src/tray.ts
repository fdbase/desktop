import type { MenuItemConstructorOptions, NativeImage, Tray } from "electron";
import type { ComputeNodeSnapshot, DesktopUpdateState, ServerSummary } from "./ipc-types.js";

export interface TrayMenuState {
  readonly brandName: string; readonly servers: readonly ServerSummary[]; readonly activeServerId: string | null;
  readonly computeNode: ComputeNodeSnapshot; readonly updateState?: DesktopUpdateState; readonly locale?: string;
}
export interface TrayMenuActions {
  readonly onOpenWorkbench: () => void; readonly onOpenQuickCapture?: () => void;
  readonly onStartMeetingRecording?: () => void; readonly onOpenServerLauncher?: () => void;
  readonly onOpenPreferences?: () => void; readonly onCheckForUpdates?: () => void;
  readonly onInstallUpdate?: () => void; readonly onSwitchServer: (serverId: string) => void;
  readonly onToggleComputeNode: (enable: boolean) => void; readonly onQuit: () => void;
}
export interface NativeImageLike { isEmpty(): boolean; setTemplateImage?(option: boolean): void; }
export interface MenuLike { readonly items?: unknown[]; }
export interface TrayLike { setToolTip(toolTip: string): void; setContextMenu(menu: MenuLike | null): void; on(event: "click" | "double-click", listener: () => void): unknown; destroy(): void; }
export interface MenuApiLike { buildFromTemplate(template: MenuItemConstructorOptions[]): MenuLike; }

export function buildTrayMenuTemplate(state: TrayMenuState, actions: TrayMenuActions): MenuItemConstructorOptions[] {
  const isZh = (state.locale || "").toLowerCase().startsWith("zh");
  const active = state.servers.find((s) => s.id === state.activeServerId) ?? null;
  const brand = active?.brandName || state.brandName || "FDBase";
  const labelOf = (s: ServerSummary) => s.alias || (/^(local fdbase|127\.0\.0\.1|localhost)/i.test(s.name) ? (isZh ? "本机工作台" : "Local Workspace") : s.name);
  const serverLabel = active ? labelOf(active) : brand;
  const serverSubmenu: MenuItemConstructorOptions[] = state.servers.length > 0
    ? state.servers.map((srv) => ({ id: `server:${srv.id}`, label: labelOf(srv), type: "radio" as const, checked: srv.id === state.activeServerId, click: () => actions.onSwitchServer(srv.id) }))
    : [{ id: "server:empty", label: isZh ? "尚未连接工作台" : "No workspaces connected", enabled: false }];
  if (actions.onOpenServerLauncher) serverSubmenu.push({ type: "separator" }, { id: "server:manage", label: isZh ? "连接新工作台…" : "Connect Workspace…", click: () => actions.onOpenServerLauncher?.() });

  const running = state.computeNode.enabled;
  const computeText = !running ? (isZh ? "本机协作：已暂停" : "Local Assistant: Paused")
    : state.computeNode.activeSlots > 0 ? (isZh ? "本机协作：正在处理任务" : "Local Assistant: Working")
      : /connect|backoff/i.test(state.computeNode.state) ? (isZh ? "本机协作：重连中" : "Local Assistant: Reconnecting")
        : (isZh ? "本机协作：运行中" : "Local Assistant: Ready");

  const upd = state.updateState;
  const updVer = upd?.availableVersion ? `v${upd.availableVersion.replace(/^v/i, "")}` : "";
  const updateItem: MenuItemConstructorOptions | null =
    upd?.status === "downloaded" && actions.onInstallUpdate
      ? { id: "install-update", label: (isZh ? `重启并安装 ${updVer}` : `Restart to Install ${updVer}`).trim(), click: () => actions.onInstallUpdate?.() }
      : upd?.status === "deferred_recording"
        ? { id: "install-update", label: isZh ? `更新就绪（录音中暂缓 ${updVer}）` : `Update Ready (Deferred: Recording ${updVer})`, enabled: false }
        : upd?.status === "downloading"
          ? { id: "check-updates", label: isZh ? `正在下载更新 (${Math.round(upd.progressPercent ?? 0)}%)…` : `Downloading Update (${Math.round(upd.progressPercent ?? 0)}%)…`, enabled: false }
          : upd?.status === "checking"
            ? { id: "check-updates", label: isZh ? "正在检查更新…" : "Checking for Updates…", enabled: false }
            : actions.onCheckForUpdates
              ? { id: "check-updates", label: isZh ? "检查更新…" : "Check for Updates…", click: () => actions.onCheckForUpdates?.() }
              : null;

  return [
    { id: "header", label: serverLabel, enabled: false },
    { type: "separator" },
    { id: "open-workbench", label: isZh ? "打开工作台" : "Open Workbench", click: () => actions.onOpenWorkbench() },
    ...(actions.onOpenQuickCapture ? [{ id: "quick-capture", label: isZh ? "快速速记 (⌥Space)" : "Quick Capture (⌥Space)", click: () => actions.onOpenQuickCapture?.() }] : []),
    ...(actions.onStartMeetingRecording ? [{ id: "start-meeting-recording", label: isZh ? "开始会议录音" : "Start Meeting Recording", click: () => actions.onStartMeetingRecording?.() }] : []),
    { id: "switch-server", label: isZh ? "切换工作台" : "Switch Workspace", type: "submenu", submenu: serverSubmenu },
    ...(actions.onOpenServerLauncher ? [{ id: "connect-server", label: isZh ? "连接新工作台…" : "Connect New Workspace…", click: () => actions.onOpenServerLauncher?.() }] : []),
    { type: "separator" },
    { id: "compute-status", label: computeText, enabled: false },
    { id: "compute-toggle", label: running ? (isZh ? "暂停本机协作" : "Pause Local Assistant") : (isZh ? "开启本机协作" : "Enable Local Assistant"), click: () => actions.onToggleComputeNode(!running) },
    ...(actions.onOpenPreferences || updateItem ? [
      { type: "separator" as const },
      ...(actions.onOpenPreferences ? [{ id: "open-preferences", label: isZh ? "偏好设置…" : "Preferences…", click: () => actions.onOpenPreferences?.() }] : []),
      ...(updateItem ? [updateItem] : []),
    ] : []),
    { type: "separator" },
    { id: "quit", label: isZh ? `退出 ${brand}` : `Quit ${brand}`, click: () => actions.onQuit() },
  ];
}

export interface TrayRuntimeDeps {
  readonly TrayClass: new (image: unknown) => Tray | TrayLike; readonly MenuApi: MenuApiLike;
  readonly createIcon: () => NativeImage | NativeImageLike | string; readonly platform?: NodeJS.Platform;
}

export class DesktopTrayController {
  private readonly deps: TrayRuntimeDeps;
  private readonly actions: TrayMenuActions;
  private tray: TrayLike | null = null;
  constructor(deps: TrayRuntimeDeps, actions: TrayMenuActions) { this.deps = deps; this.actions = actions; }

  init(initialState: TrayMenuState): void {
    if (this.tray) { this.update(initialState); return; }
    this.tray = new this.deps.TrayClass(this.deps.createIcon());
    if ((this.deps.platform ?? process.platform) !== "darwin") {
      this.tray.on("click", () => this.actions.onOpenWorkbench());
      this.tray.on("double-click", () => this.actions.onOpenWorkbench());
    }
    this.update(initialState);
  }

  update(state: TrayMenuState): void {
    if (!this.tray) return;
    const active = state.servers.find((s) => s.id === state.activeServerId);
    const title = active?.brandName || state.brandName || "FDBase";
    const alias = active ? active.alias || active.name : "";
    this.tray.setToolTip(`${title}${alias ? ` (${alias})` : ""}`);
    this.tray.setContextMenu(this.deps.MenuApi.buildFromTemplate(buildTrayMenuTemplate(state, this.actions)));
  }

  destroy(): void { this.tray?.destroy(); this.tray = null; }
}
