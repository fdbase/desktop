import type { MenuItemConstructorOptions, NativeImage, Tray } from "electron";
import type { ComputeNodeSnapshot } from "./compute-node.js";
import type { ServerSummary } from "./servers.js";

export interface TrayMenuState {
  readonly brandName: string;
  readonly servers: readonly ServerSummary[];
  readonly activeServerId: string | null;
  readonly computeNode: ComputeNodeSnapshot;
}

export interface TrayMenuActions {
  readonly onOpenWorkbench: () => void;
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

/**
 * Pure builder for the FDBase Desktop system tray menu.
 * Covers: active server indicator, open workbench, server launcher, multi-server switcher submenu,
 * optional local compute node start/pause toggle, and clean exit.
 */
export function buildTrayMenuTemplate(
  state: TrayMenuState,
  actions: TrayMenuActions,
): MenuItemConstructorOptions[] {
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
            label: "No servers configured",
            enabled: false,
          },
        ];

  if (actions.onOpenServerLauncher) {
    serverSubmenu.push(
      { type: "separator" },
      {
        id: "server:manage",
        label: "Connect Server…",
        click: () => actions.onOpenServerLauncher?.(),
      },
    );
  }

  const computeRunning = state.computeNode.enabled;
  const computeStatusText = computeRunning
    ? `Local Compute Node: ${state.computeNode.state} (${state.computeNode.activeSlots}/${state.computeNode.maxSlots} slots)`
    : "Local Compute Node: paused";

  return [
    {
      id: "header",
      label: serverLabel,
      enabled: false,
    },
    { type: "separator" },
    {
      id: "open-workbench",
      label: "Open Workbench",
      click: () => actions.onOpenWorkbench(),
    },
    {
      id: "switch-server",
      label: "Switch Server",
      type: "submenu",
      submenu: serverSubmenu,
    },
    { type: "separator" },
    {
      id: "compute-status",
      label: computeStatusText,
      enabled: false,
    },
    {
      id: "compute-toggle",
      label: computeRunning ? "Pause Local Compute Node" : "Start Local Compute Node",
      click: () => actions.onToggleComputeNode(!computeRunning),
    },
    ...(actions.onOpenPreferences
      ? [
          { type: "separator" as const },
          {
            id: "open-preferences",
            label: "Preferences…",
            click: () => actions.onOpenPreferences?.(),
          },
        ]
      : []),
    { type: "separator" },
    {
      id: "quit",
      label: `Quit ${brand}`,
      click: () => actions.onQuit(),
    },
  ];
}

export interface TrayRuntimeDeps {
  readonly TrayClass: new (image: any) => Tray | TrayLike;
  readonly MenuApi: MenuApiLike;
  readonly createIcon: () => NativeImage | NativeImageLike | string;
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
    this.tray.on("click", () => this.actions.onOpenWorkbench());
    this.tray.on("double-click", () => this.actions.onOpenWorkbench());
    this.update(initialState);
  }

  update(state: TrayMenuState): void {
    if (!this.tray) {
      return;
    }
    const active = state.servers.find((s) => s.id === state.activeServerId);
    const title = active?.brandName || state.brandName || "FDBase";
    const computeSuffix = state.computeNode.enabled
      ? ` · Compute ${state.computeNode.state}`
      : "";
    this.tray.setToolTip(`${title}${active ? ` (${active.name})` : ""}${computeSuffix}`);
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
