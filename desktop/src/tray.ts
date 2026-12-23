import type { MenuItemConstructorOptions, NativeImage, Tray } from "electron";
import type { ComputeNodeSnapshot } from "./compute-node.js";
import type { ServerSummary } from "./servers.js";

export interface TrayDiscoverySummary {
  readonly availableCliCount: number;
  readonly readyCliCount: number;
  readonly onlineModelCount: number;
  readonly primaryModelLabel?: string;
}

export interface TrayMenuState {
  readonly brandName: string;
  readonly servers: readonly ServerSummary[];
  readonly activeServerId: string | null;
  readonly computeNode: ComputeNodeSnapshot;
  /** Optional OS locale (e.g. `"zh-CN"`, `"en-US"`). Defaults to `"en"`. */
  readonly locale?: string;
  /** Optional local CLI / local model server discovery summary. */
  readonly discoverySummary?: TrayDiscoverySummary;
  /** Optional visibility hint for main window. */
  readonly windowVisible?: boolean;
}

export interface TrayMenuActions {
  readonly onOpenWorkbench: () => void;
  readonly onOpenQuickCapture?: () => void;
  readonly onStartMeetingRecording?: () => void;
  readonly onOpenServerLauncher?: () => void;
  readonly onOpenPreferences?: () => void;
  readonly onOpenLocalDiscovery?: () => void;
  readonly onOpenDataDir?: () => void;
  readonly onExportDiagnostics?: () => void;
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

/**
 * Pure builder for the FDBase Desktop system tray menu.
 * Covers: active server indicator, open workbench, server launcher, multi-server switcher submenu,
 * optional local compute node start/pause toggle, and clean exit.
 */
export function buildTrayMenuTemplate(
  state: TrayMenuState,
  actions: TrayMenuActions,
): MenuItemConstructorOptions[] {
  const isZh = (state.locale || "").toLowerCase().startsWith("zh");
  const activeServer = state.servers.find((s) => s.id === state.activeServerId) ?? null;
  const brand = activeServer?.brandName || state.brandName || "FDBase";
  const displayName = activeServer ? activeServer.alias || activeServer.name : "";
  const serverLabel = activeServer ? `${brand} · ${displayName}` : brand;

  const serverSubmenu: MenuItemConstructorOptions[] =
    state.servers.length > 0
      ? state.servers.map((srv) => ({
          id: `server:${srv.id}`,
          label: `${srv.alias || srv.name} (${srv.url})`,
          type: "radio" as const,
          checked: srv.id === state.activeServerId,
          click: () => actions.onSwitchServer(srv.id),
        }))
      : [
          {
            id: "server:empty",
            label: isZh ? "尚未配置服务器" : "No servers configured",
            enabled: false,
          },
        ];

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

  const computeRunning = state.computeNode.enabled;
  const stateLabelZh: Record<string, string> = {
    running: "运行中",
    starting: "连接中",
    backoff: "重连中",
    stopping: "停止中",
    stopped: "已暂停",
  };
  const computeStatusText = computeRunning
    ? isZh
      ? `本机算力节点：${stateLabelZh[state.computeNode.state] ?? state.computeNode.state}（${state.computeNode.activeSlots}/${state.computeNode.maxSlots} 槽位）`
      : `Local Compute Node: ${state.computeNode.state} (${state.computeNode.activeSlots}/${state.computeNode.maxSlots} slots)`
    : state.computeNode.lastError
      ? isZh
        ? `本机算力节点：不可用（${state.computeNode.lastError}）`
        : `Local Compute Node: unavailable (${state.computeNode.lastError})`
      : isZh
        ? "本机算力节点：已暂停"
        : "Local Compute Node: paused";

  const discoveryItem: MenuItemConstructorOptions | null = state.discoverySummary
    ? (() => {
        const d = state.discoverySummary;
        const cliText = isZh
          ? `${d.availableCliCount} 个 CLI`
          : `${d.availableCliCount} CLI${d.availableCliCount === 1 ? "" : "s"}`;
        const modelText = d.primaryModelLabel
          ? d.primaryModelLabel
          : isZh
            ? `${d.onlineModelCount} 个本地模型`
            : `${d.onlineModelCount} local model${d.onlineModelCount === 1 ? "" : "s"}`;
        const label = isZh
          ? `本机引擎：${cliText} · ${modelText}`
          : `Local Engines: ${cliText} · ${modelText}`;
        return actions.onOpenLocalDiscovery
          ? {
              id: "discovery-summary",
              label,
              click: () => actions.onOpenLocalDiscovery?.(),
            }
          : {
              id: "discovery-summary",
              label,
              enabled: false,
            };
      })()
    : null;

  const diagnosticsSubmenu: MenuItemConstructorOptions[] = [];
  if (actions.onOpenDataDir) {
    diagnosticsSubmenu.push({
      id: "diagnostics:open-data-dir",
      label: isZh ? "打开数据目录" : "Open Data Directory",
      click: () => actions.onOpenDataDir?.(),
    });
  }
  if (actions.onExportDiagnostics) {
    diagnosticsSubmenu.push({
      id: "diagnostics:export",
      label: isZh ? "导出脱敏诊断报告…" : "Export Redacted Diagnostics…",
      click: () => actions.onExportDiagnostics?.(),
    });
  }

  return [
    {
      id: "header",
      label: serverLabel,
      enabled: false,
    },
    { type: "separator" },
    {
      id: "open-workbench",
      label: isZh ? "打开工作台" : "Open Workbench",
      click: () => actions.onOpenWorkbench(),
    },
    ...(actions.onOpenQuickCapture
      ? [
          {
            id: "quick-capture",
            label: isZh ? "快速速记 (⌥Space)" : "Quick Capture (⌥Space)",
            click: () => actions.onOpenQuickCapture?.(),
          },
        ]
      : []),
    ...(actions.onStartMeetingRecording
      ? [
          {
            id: "start-meeting-recording",
            label: isZh ? "开始会议录音" : "Start Meeting Recording",
            click: () => actions.onStartMeetingRecording?.(),
          },
        ]
      : []),
    {
      id: "switch-server",
      label: isZh ? "切换服务器" : "Switch Server",
      type: "submenu",
      submenu: serverSubmenu,
    },
    ...(actions.onOpenServerLauncher
      ? [
          {
            id: "connect-server",
            label: isZh ? "连接新服务器…" : "Connect New Server…",
            click: () => actions.onOpenServerLauncher?.(),
          },
        ]
      : []),
    { type: "separator" },
    {
      id: "compute-status",
      label: computeStatusText,
      enabled: false,
    },
    {
      id: "compute-toggle",
      label: computeRunning
        ? isZh
          ? "暂停本机算力节点"
          : "Pause Local Compute Node"
        : isZh
          ? "启动本机算力节点"
          : "Start Local Compute Node",
      click: () => actions.onToggleComputeNode(!computeRunning),
    },
    ...(discoveryItem ? [discoveryItem] : []),
    ...(actions.onOpenPreferences || diagnosticsSubmenu.length > 0
      ? [
          { type: "separator" as const },
          ...(actions.onOpenPreferences
            ? [
                {
                  id: "open-preferences",
                  label: isZh ? "偏好设置…" : "Preferences…",
                  click: () => actions.onOpenPreferences?.(),
                },
              ]
            : []),
          ...(diagnosticsSubmenu.length > 0
            ? [
                {
                  id: "diagnostics",
                  label: isZh ? "诊断" : "Diagnostics",
                  type: "submenu" as const,
                  submenu: diagnosticsSubmenu,
                },
              ]
            : []),
        ]
      : []),
    { type: "separator" },
    {
      id: "quit",
      label: isZh ? `退出 ${brand}` : `Quit ${brand}`,
      click: () => actions.onQuit(),
    },
  ];
}

export interface TrayRuntimeDeps {
  readonly TrayClass: new (image: any) => Tray | TrayLike;
  readonly MenuApi: MenuApiLike;
  readonly createIcon: () => NativeImage | NativeImageLike | string;
  readonly platform?: NodeJS.Platform;
}

/**
 * Manages the OS system tray icon and keeps its context menu synchronized with
 * active server switches and local compute node state transitions.
 */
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
    // On macOS, clicking the menu bar icon should cleanly open the context menu without
    // simultaneously popping/focusing the main window over the menu.
    if (platform !== "darwin") {
      this.tray.on("click", () => this.actions.onOpenWorkbench());
      this.tray.on("double-click", () => this.actions.onOpenWorkbench());
    }
    this.update(initialState);
  }

  update(state: TrayMenuState): void {
    if (!this.tray) {
      return;
    }
    const isZh = (state.locale || "").toLowerCase().startsWith("zh");
    const active = state.servers.find((s) => s.id === state.activeServerId);
    const title = active?.brandName || state.brandName || "FDBase";
    const activeDisplayName = active ? active.alias || active.name : "";
    const computeSuffix = state.computeNode.enabled
      ? isZh
        ? ` · 算力 ${state.computeNode.state}`
        : ` · Compute ${state.computeNode.state}`
      : "";
    this.tray.setToolTip(
      `${title}${activeDisplayName ? ` (${activeDisplayName})` : ""}${computeSuffix}`,
    );
    const template = buildTrayMenuTemplate(state, this.actions);
    const menu = this.deps.MenuApi.buildFromTemplate(template);
    this.tray.setContextMenu(menu);
  }

  destroy(): void {
    if (this.tray) {
      this.tray.destroy();
      this.tray = null;
    }
  }
}
