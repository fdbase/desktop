import type { MenuItemConstructorOptions, NativeImage, Tray } from "electron";
import type { ComputeNodeSnapshot, ServerSummary } from "./ipc-types.js";

export interface TrayMenuState {
  readonly brandName: string;
  readonly servers: readonly ServerSummary[];
  readonly activeServerId: string | null;
  readonly computeNode: ComputeNodeSnapshot;
  readonly locale?: string;
}

export interface TrayMenuActions {
  readonly onOpenWorkbench: () => void;
  readonly onOpenQuickCapture?: () => void;
  readonly onStartMeetingRecording?: () => void;
  readonly onOpenServerLauncher?: () => void;
  readonly onOpenPreferences?: () => void;
  readonly onSwitchServer: (serverId: string) => void;
  readonly onToggleComputeNode: (enable: boolean) => void;
  readonly onQuit: () => void;
}

export interface NativeImageLike {
  isEmpty(): boolean;
  setTemplateImage?(option: boolean): void;
}

export interface MenuLike {
  readonly items?: unknown[];
}

export interface TrayLike {
  setToolTip(toolTip: string): void;
  setContextMenu(menu: MenuLike | null): void;
  on(event: "click" | "double-click", listener: () => void): unknown;
  destroy(): void;
}

export interface MenuApiLike {
  buildFromTemplate(template: MenuItemConstructorOptions[]): MenuLike;
}

export function buildTrayMenuTemplate(
  state: TrayMenuState,
  actions: TrayMenuActions,
): MenuItemConstructorOptions[] {
  const isZh = (state.locale || "").toLowerCase().startsWith("zh");
  const active = state.servers.find((s) => s.id === state.activeServerId) ?? null;
  const brand = active?.brandName || state.brandName || "FDBase";
  const serverLabel = active ? `${brand} · ${active.alias || active.name}` : brand;

  const serverSubmenu: MenuItemConstructorOptions[] =
    state.servers.length > 0
      ? state.servers.map((srv) => ({
          id: `server:${srv.id}`,
          label: `${srv.alias || srv.name} (${srv.url})`,
          type: "radio" as const,
          checked: srv.id === state.activeServerId,
          click: () => actions.onSwitchServer(srv.id),
        }))
      : [{ id: "server:empty", label: isZh ? "尚未配置服务器" : "No servers configured", enabled: false }];

  if (actions.onOpenServerLauncher) {
    serverSubmenu.push(
      { type: "separator" },
      {
        id: "server:manage",
        label: isZh ? "连接服务器…" : "Connect Server…",
        click: () => actions.onOpenServerLauncher?.(),
      },
    );
  }

  const running = state.computeNode.enabled;
  const computeText = running
    ? isZh
      ? `本机算力节点：${state.computeNode.state}（${state.computeNode.activeSlots}/${state.computeNode.maxSlots}）`
      : `Local Compute Node: ${state.computeNode.state} (${state.computeNode.activeSlots}/${state.computeNode.maxSlots})`
    : isZh
      ? "本机算力节点：已暂停"
      : "Local Compute Node: paused";

  return [
    { id: "header", label: serverLabel, enabled: false },
    { type: "separator" },
    { id: "open-workbench", label: isZh ? "打开工作台" : "Open Workbench", click: () => actions.onOpenWorkbench() },
    ...(actions.onOpenQuickCapture
      ? [{ id: "quick-capture", label: isZh ? "快速速记 (⌥Space)" : "Quick Capture (⌥Space)", click: () => actions.onOpenQuickCapture?.() }]
      : []),
    ...(actions.onStartMeetingRecording
      ? [{ id: "start-meeting-recording", label: isZh ? "开始会议录音" : "Start Meeting Recording", click: () => actions.onStartMeetingRecording?.() }]
      : []),
    { id: "switch-server", label: isZh ? "切换服务器" : "Switch Server", type: "submenu", submenu: serverSubmenu },
    ...(actions.onOpenServerLauncher
      ? [{ id: "connect-server", label: isZh ? "连接新服务器…" : "Connect New Server…", click: () => actions.onOpenServerLauncher?.() }]
      : []),
    { type: "separator" },
    { id: "compute-status", label: computeText, enabled: false },
    {
      id: "compute-toggle",
      label: running
        ? isZh ? "暂停本机算力节点" : "Pause Local Compute Node"
        : isZh ? "启动本机算力节点" : "Start Local Compute Node",
      click: () => actions.onToggleComputeNode(!running),
    },
    ...(actions.onOpenPreferences
      ? [
          { type: "separator" as const },
          { id: "open-preferences", label: isZh ? "偏好设置…" : "Preferences…", click: () => actions.onOpenPreferences?.() },
        ]
      : []),
    { type: "separator" },
    { id: "quit", label: isZh ? `退出 ${brand}` : `Quit ${brand}`, click: () => actions.onQuit() },
  ];
}

export interface TrayRuntimeDeps {
  readonly TrayClass: new (image: unknown) => Tray | TrayLike;
  readonly MenuApi: MenuApiLike;
  readonly createIcon: () => NativeImage | NativeImageLike | string;
  readonly platform?: NodeJS.Platform;
}

export class DesktopTrayController {
  private readonly deps: TrayRuntimeDeps;
  private readonly actions: TrayMenuActions;
  private tray: TrayLike | null = null;

  constructor(deps: TrayRuntimeDeps, actions: TrayMenuActions) {
    this.deps = deps;
    this.actions = actions;
  }

  init(initialState: TrayMenuState): void {
    if (this.tray) {
      this.update(initialState);
      return;
    }
    this.tray = new this.deps.TrayClass(this.deps.createIcon());
    const platform = this.deps.platform ?? process.platform;
    if (platform !== "darwin") {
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

  destroy(): void {
    this.tray?.destroy();
    this.tray = null;
  }
}
