/**
 * FDBase Desktop — Ultra-Thin Hardened Electron Shell (<3k LOC total).
 * All heavy local state, credentials, TLS inspection, compute node WS, watch folders,
 * and native dual-track audio capture live in the Rust `fdbase-edge` sidecar.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type {
  BaseWindow, BaseWindowConstructorOptions, BrowserWindow, BrowserWindowConstructorOptions,
  Event as ElectronEvent, HandlerDetails, MenuItemConstructorOptions, WebContentsView, WindowOpenHandlerResponse,
} from "electron";

import { EdgeSupervisor, type EdgeEventMessage } from "./edge-supervisor.js";
import {
  DEFAULT_LOCAL_CAPABILITY_FLAGS,
  type AddServerInput, type AddWatchFolderShellInput, type AddWatchFolderShellResult,
  type AllowedRootsSnapshot, type BindNodeCredentialsInput, type CacheOpenFileInput,
  type CacheOpenFileResult, type ChromeActionInput, type ChromeStateIPC, type CompanionConfigIPC,
  type CompanionPolicyMode, type CompanionSyncInput, type ComputeNodeSnapshot,
  type DesktopAppInfo, type DesktopAppPreferences, type DesktopAppPreferencesPatch, type DesktopErrorCode, type DesktopUpdateState,
  type FileCacheStats, type IpcMainInvokeEventLike, type LocalCapabilities,
  type LocalCapabilitiesPatch, type LocalPermissionResponseInput, type LocalRunEvent,
  type LocalRunStartInput, type NativeRecordingStartInput, type NodeBindingStatus,
  type NotifyNativeInput, type OfflineShellState, type OidcLoginResult, type PendingPairState,
  type ProbeServerOptions, type QuickCaptureClipboardIPC, type QuickCaptureContextIPC,
  type QuickCaptureSubmitInput, type QuickCaptureSubmitResult, type RecordingLevelFrame,
  type SelectAllowedRootResult, type ServerCapabilitiesIPC, type ServerComputeSummaryIPC,
  type ServerMetaIPC, type ServerProbeResult, type ServerSummary, type ShellRoutePath,
  type ThemeSourcePreference, type UpdateCheckOptions, type UpdateInstallResult, type UpdateServerInput,
  type VersionSkewStatus, type WsStateKind,
} from "./ipc-types.js";
import { DesktopOidcLoopbackManager } from "./oidc-loopback.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "./preload-quick-capture.js";
import { REMOTE_IPC_CHANNELS } from "./preload-remote.js";
import { SHELL_IPC_CHANNELS } from "./preload-shell.js";
import {
  buildSecureWebPreferences, classifyFDBDeepLink, computeCertSpkiSha256, extractFDBDeepLinkFromArgv,
  isAllowedNavigation, isAllowedServerFeedUrl, isPathWithinRoot, isSafeExternalUrl, isSafeOpenableFilename,
  isShellAppOrigin, isTrustedReleaseFeedUrl, normalizeServerOrigin, normalizeSpkiFingerprint,
  normalizeUpdateFeedUrl, resolveDeepLinkUrl, SHA256_HEX_RE, SHELL_APP_ORIGIN, SHELL_APP_SCHEME, type ParsedFDBDeepLink,
} from "./security.js";
import { DesktopTrayController, type MenuApiLike, type NativeImageLike, type TrayLike } from "./tray.js";

export const TONE_WINDOW_BG_LIGHT = "#ffffff";
export const TONE_WINDOW_BG_DARK = "#0a0a0b";
export const DEFAULT_MAX_ACTIVE_SERVER_VIEWS = 2;
export const MAX_CACHE_FILE_BYTES = 100 * 1024 * 1024;
export const MAX_FILE_CACHE_BYTES = 512 * 1024 * 1024;
const TOP_CHROME_HEIGHT = 36;
const QUICK_CAPTURE_ACCELERATOR = "Alt+Space";
const DEFAULT_LOCAL_SERVER_URL = "http://127.0.0.1:8080";
const SHELL_SPA_ROUTES = new Set(["/", "/confirm-pair", "/offline", "/preferences"]);
const ALLOWED_PERMISSIONS = new Set(["notifications", "clipboard-sanitized-write"]);
const MIME_TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2", ".json": "application/json; charset=utf-8" };
const SHELL_CSP_HEADER = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'";
const CLEAR_UPDATE_ERR = { errorCode: undefined, rawDetail: undefined, error: undefined } as const;
const senderUrl = (ev: IpcMainInvokeEventLike): string => ev.senderFrame?.url ?? "";
const unboundStatus = (serverId: string): NodeBindingStatus => ({ bound: false, serverId, wsState: "disconnected" });
export const resolveWindowBackgroundColor = (dark = false): string => (dark ? TONE_WINDOW_BG_DARK : TONE_WINDOW_BG_LIGHT);
export const serverPartitionForId = (serverId: string): string => `persist:fdbase-srv-${serverId}`;
const ipcErr = (code: DesktopErrorCode, rawDetail?: string): Error => Object.assign(new Error(rawDetail ? `[${code}] ${rawDetail}` : `[${code}]`), { code });
const runCleanup = (fns: (() => void)[]): void => { for (const fn of fns) fn(); fns.length = 0; };

export function parseSemVer(raw: string): { major: number; minor: number; patch: number; pre: string[] } | null {
  const m = raw.trim().replace(/^v/i, "").split("+", 1)[0]?.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
  return m ? { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ? m[4].split(".") : [] } : null;
}

export function compareSemVer(a: string, b: string): number | null {
  const pa = parseSemVer(a); const pb = parseSemVer(b);
  if (!pa || !pb) return null;
  for (const [x, y] of [[pa.major, pb.major], [pa.minor, pb.minor], [pa.patch, pb.patch]] as const) if (x !== y) return x < y ? -1 : 1;
  if (!pa.pre.length && !pb.pre.length) return 0;
  if (!pa.pre.length) return 1;
  if (!pb.pre.length) return -1;
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    const sa = pa.pre[i]; const sb = pb.pre[i];
    if (sa === undefined) return -1;
    if (sb === undefined) return 1;
    if (sa === sb) continue;
    const na = /^\d+$/.test(sa); const nb = /^\d+$/.test(sb);
    return na && nb ? (Number(sa) < Number(sb) ? -1 : 1) : na !== nb ? (na ? -1 : 1) : (sa < sb ? -1 : 1);
  }
  return 0;
}

export function classifyVersionSkew(desktopVer: string, minDesktopVer?: string, hardBlockBelow?: string): VersionSkewStatus {
  if (hardBlockBelow && compareSemVer(desktopVer, hardBlockBelow) === -1) return "hard_blocked";
  if (minDesktopVer && compareSemVer(desktopVer, minDesktopVer) === -1) return "soft_update_recommended";
  return "compatible";
}

const RE_ENGINE_ID = /^[a-z0-9][a-z0-9._-]{0,31}$/i;

export interface WebContentsLike {
  readonly id?: number; loadURL(url: string): Promise<void>; getURL(): string; send(channel: string, ...args: unknown[]): void;
  setWindowOpenHandler(handler: (details: HandlerDetails) => WindowOpenHandlerResponse): void;
  on(event: string, listener: (...args: any[]) => void): unknown; isDestroyed?(): boolean; close?(): void;
  reload?(): void; reloadIgnoringCache?(): void; canGoBack?(): boolean; canGoForward?(): boolean;
  goBack?(): void; goForward?(): void; isLoading?(): boolean;
}
export interface SessionPartitionLike {
  readonly protocol?: { handle?(scheme: string, handler: (req: Request) => Response | Promise<Response>): void };
  clearStorageData?(): Promise<void>; fetch?(input: string, init?: RequestInit): Promise<Response>;
  setCertificateVerifyProc?(proc: ((req: { readonly hostname: string; readonly certificate: { readonly data: string } }, cb: (r: number) => void) => void) | null): void;
  setPermissionRequestHandler?(h: ((wc: unknown, perm: string, cb: (ok: boolean) => void, details?: { readonly requestingUrl?: string }) => void) | null): void;
  setPermissionCheckHandler?(h: ((wc: unknown, perm: string, origin: string, details?: { readonly requestingUrl?: string }) => boolean) | null): void;
}
export interface AutoUpdaterLike {
  autoDownload?: boolean; autoInstallOnAppQuit?: boolean;
  setFeedURL?(options: { provider: "generic"; url: string } | string): void;
  checkForUpdates?(): Promise<unknown>; checkForUpdatesAndNotify?(): Promise<unknown>; downloadUpdate?(): Promise<unknown>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  on?(event: string, listener: (...args: any[]) => void): unknown; removeListener?(event: string, listener: (...args: any[]) => void): unknown;
}
export interface ElectronRuntimeLike {
  readonly app: {
    readonly isPackaged?: boolean;
    requestSingleInstanceLock(): boolean; setAsDefaultProtocolClient(protocol: string): boolean; whenReady(): Promise<void>;
    getPath(name: "userData"): string; getVersion(): string; getLocale?(): string; setName(name: string): void;
    setLoginItemSettings?(s: { openAtLogin: boolean }): void; quit(): void; on(event: string, listener: (...args: any[]) => void): unknown;
  };
  readonly BrowserWindow: new (opts?: BrowserWindowConstructorOptions) => BrowserWindow;
  readonly BaseWindow: new (opts?: BaseWindowConstructorOptions) => BaseWindow;
  readonly WebContentsView: new (opts?: { webPreferences?: unknown }) => WebContentsView;
  readonly protocol?: { registerSchemesAsPrivileged?(s: unknown[]): void; handle?(s: string, h: (r: Request) => Response | Promise<Response>): void };
  readonly session?: { fromPartition(partition: string): SessionPartitionLike };
  readonly Menu: MenuApiLike & { setApplicationMenu?(menu: unknown): void };
  readonly Tray: new (image: unknown) => TrayLike;
  readonly nativeImage: { createEmpty(): NativeImageLike; createFromPath?(p: string): NativeImageLike };
  readonly nativeTheme?: { readonly shouldUseDarkColors: boolean; themeSource?: ThemeSourcePreference; on?(e: "updated", fn: () => void): void };
  readonly globalShortcut?: { register(acc: string, cb: () => void): boolean; unregister(acc: string): void };
  readonly clipboard?: { readText(): string; readImage(): { isEmpty(): boolean; toDataURL(): string } };
  readonly Notification?: new (o: { title: string; body: string }) => { on(e: "click", cb: () => void): void; show(): void };
  readonly shell: { openExternal(url: string): Promise<void>; openPath?(p: string): Promise<string>; showItemInFolder?(p: string): void };
  readonly dialog?: { showOpenDialog(o: unknown): Promise<{ canceled: boolean; filePaths: string[] }>; showSaveDialog?(o: unknown): Promise<{ canceled: boolean; filePath?: string }>; showMessageBox?(o: unknown): Promise<{ response: number }> };
  readonly ipcMain: { handle(ch: string, fn: (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>): void };
}
interface PersistedShellState {
  deviceId: string; activeServerId: string | null; servers: ServerSummary[]; preferences: DesktopAppPreferences;
  capabilities: LocalCapabilities; allowedRoots: string[]; companionMode?: CompanionPolicyMode; companionLockedServerId?: string | null;
}

export interface DesktopLoggerLike { info(m: string, ...a: unknown[]): void; warn(m: string, ...a: unknown[]): void; error(m: string, ...a: unknown[]): void; }

export interface FDBaseDesktopAppOptions {
  readonly userDataDir?: string; readonly shellPreloadPath?: string; readonly remotePreloadPath?: string;
  readonly quickCapturePreloadPath?: string; readonly launcherDir?: string; readonly edgeSupervisor?: EdgeSupervisor;
  readonly autoUpdater?: AutoUpdaterLike; readonly logger?: DesktopLoggerLike;
  readonly disableEdgeSidecar?: boolean; readonly seedDefaultLocalServer?: boolean;
  readonly maxActiveServerViews?: number;
  readonly maxCacheFileBytes?: number; readonly maxFileCacheBytes?: number;
  readonly fetchFn?: typeof globalThis.fetch;
}

const moduleDir = () => path.dirname(fileURLToPath(import.meta.url));

export class FDBaseDesktopApp {
  private readonly electron: ElectronRuntimeLike;
  private readonly opts: FDBaseDesktopAppOptions;
  private readonly userDataDir: string;
  private readonly statePath: string;
  private readonly edgeSupervisor: EdgeSupervisor | null;
  private readonly autoUpdater: AutoUpdaterLike | null;
  private readonly logger: DesktopLoggerLike;
  private readonly fetchFn: typeof globalThis.fetch;
  private readonly oidcManager = new DesktopOidcLoopbackManager();
  private readonly trayController: DesktopTrayController;
  private readonly serverFeedUrls = new Map<string, string>();
  private appliedFeedUrl: string | undefined;
  private isRecordingActive = false;
  private updateState: DesktopUpdateState;
  private unsubUpdater: (() => void)[] = [];

  private state: PersistedShellState;
  private baseWindow: BaseWindow | null = null;
  private shellView: WebContentsView | null = null;
  private chromeView: WebContentsView | null = null;
  private quickCaptureWindow: BrowserWindow | null = null;
  private readonly maxActiveServerViews: number;
  private readonly maxCacheFileBytes: number;
  private readonly maxFileCacheBytes: number;
  private readonly serverViews = new Map<string, WebContentsView>();
  private readonly wcToServerId = new Map<number, string>();
  private activeAttachedView: WebContentsView | null = null;
  private activeViewMode: "shell" | "server" = "shell";
  private pendingPair: PendingPairState | null = null;
  private offlineState: OfflineShellState | null = null;
  private computeSnapshot: ComputeNodeSnapshot = { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 };
  private isQuitting = false;
  private edgeStartupPromise: Promise<void> | null = null;
  private unsubEdge: (() => void)[] = [];

  constructor(electron: ElectronRuntimeLike, opts: FDBaseDesktopAppOptions = {}) {
    this.electron = electron;
    this.opts = opts;
    this.maxActiveServerViews = Math.max(1, Math.floor(opts.maxActiveServerViews ?? DEFAULT_MAX_ACTIVE_SERVER_VIEWS));
    this.maxCacheFileBytes = Math.max(1, Math.floor(opts.maxCacheFileBytes ?? MAX_CACHE_FILE_BYTES));
    this.maxFileCacheBytes = Math.max(this.maxCacheFileBytes, Math.floor(opts.maxFileCacheBytes ?? MAX_FILE_CACHE_BYTES));
    this.userDataDir = opts.userDataDir ?? electron.app.getPath("userData");
    this.statePath = path.join(this.userDataDir, "shell-state.json");
    this.state = this.loadState();

    if (opts.seedDefaultLocalServer && this.state.servers.length === 0) {
      const now = new Date().toISOString();
      this.state.servers.push({ id: "local", name: "Local FDBase", url: DEFAULT_LOCAL_SERVER_URL, trustLevel: "standard", hasToken: false, createdAt: now, updatedAt: now });
      this.state.activeServerId = "local";
      this.saveState();
    }

    this.logger = opts.logger ?? console;
    this.edgeSupervisor = opts.disableEdgeSidecar
      ? null
      : (opts.edgeSupervisor ?? new EdgeSupervisor({ appVersion: electron.app.getVersion(), dataDir: path.join(this.userDataDir, "edge"), isPackaged: Boolean(electron.app.isPackaged), logger: this.logger }));
    this.autoUpdater = opts.autoUpdater ?? null;
    this.fetchFn = opts.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.updateState = {
      status: this.isUpdateDisabled() ? "disabled" : "idle", currentVersion: electron.app.getVersion(),
      feedSource: "default", autoUpdateEnabled: this.state.preferences.autoUpdateEnabled !== false,
      offlineMode: this.isOfflineUpdateMode(), deferredByRecording: false,
    };
    this.bindAutoUpdaterEvents();
    this.trayController = new DesktopTrayController(
      {
        TrayClass: electron.Tray, MenuApi: electron.Menu,
        createIcon: () => {
          const p = path.resolve(moduleDir(), "..", "build", "trayTemplate.png");
          if (fs.existsSync(p) && electron.nativeImage.createFromPath) { const img = electron.nativeImage.createFromPath(p); img.setTemplateImage?.(true); return img; }
          return electron.nativeImage.createEmpty();
        },
      },
      {
        onOpenWorkbench: () => this.showMainWindow(), onOpenQuickCapture: () => void this.openQuickCapture(),
        onStartMeetingRecording: () => { this.showMainWindow(); void this.navigateActiveServer("/meetings"); },
        onOpenServerLauncher: () => this.openShellRoute("/"), onOpenPreferences: () => this.openShellRoute("/preferences"),
        onCheckForUpdates: () => { this.showMainWindow(); this.openShellRoute("/preferences", "general"); void this.checkForUpdates(); },
        onInstallUpdate: () => void this.installDownloadedUpdate(), onSwitchServer: (id) => void this.switchServer(id),
        onToggleComputeNode: (e) => void this.setComputeNodeEnabled(e), onQuit: () => void this.quitCleanly(),
      },
    );
  }

  getEdgeSupervisor(): EdgeSupervisor | null { return this.edgeSupervisor; }
  getActiveServerViewIds(): string[] { return [...this.serverViews.keys()]; }
  waitForEdgeStartup(): Promise<void> { return this.edgeStartupPromise ?? Promise.resolve(); }

  start(): boolean {
    if (!this.electron.app.requestSingleInstanceLock()) { this.electron.app.quit(); return false; }
    this.electron.app.setAsDefaultProtocolClient("fdb");
    this.electron.app.on("second-instance", (_e: unknown, argv: string[]) => {
      this.showMainWindow();
      const link = extractFDBDeepLinkFromArgv(argv);
      if (link) void this.handleDeepLink(link);
    });
    this.electron.app.on("open-url", (ev: ElectronEvent, url: string) => { ev.preventDefault(); void this.handleDeepLink(url); });
    this.electron.app.on("before-quit", () => { this.isQuitting = true; void this.shutdown(); });
    this.electron.app.on("window-all-closed", () => {
      if (process.platform !== "darwin" && !this.state.preferences.minimizeToTray) void this.quitCleanly();
    });
    void this.electron.app.whenReady().then(() => this.onReady());
    return true;
  }

  private async onReady(): Promise<void> {
    this.registerShellProtocol();
    this.registerIpcHandlers();
    this.electron.nativeTheme?.on?.("updated", () => {
      this.baseWindow?.setBackgroundColor?.(resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors));
      this.pushChromeState();
    });
    // Show first-frame window immediately; boot sidecar & parallel state sync in background.
    this.ensureBaseWindow();
    const active = this.getActiveServer();
    const initialViewReady = active ? this.activateServerView(active) : Promise.resolve(this.openShellRoute("/"));
    this.installAppMenu();
    this.trayController.init(this.buildTrayState());
    this.syncQuickCaptureShortcut();
    if (this.edgeSupervisor) this.edgeStartupPromise = this.startEdgeSidecarInBackground();
    await initialViewReady;
    const startupLink = extractFDBDeepLinkFromArgv(process.argv);
    if (startupLink) void this.handleDeepLink(startupLink);
  }

  private async startEdgeSidecarInBackground(): Promise<void> {
    if (!this.edgeSupervisor || this.isQuitting) return;
    try {
      await this.edgeSupervisor.start();
      if (this.isQuitting) return;
      this.bindEdgeEvents();
      await this.syncStateToEdge();
    } catch (err) { this.logger.error("Failed to start fdbase-edge sidecar:", err); }
  }

  private get runningEdge(): EdgeSupervisor | null { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor : null; }
  private requireEdge(code: DesktopErrorCode = "EDGE_UNAVAILABLE"): EdgeSupervisor {
    const edge = this.runningEdge;
    if (!edge) throw ipcErr(code);
    return edge;
  }
  private liveWc(view: WebContentsView | null | undefined): WebContentsLike | undefined {
    const wc = view?.webContents as WebContentsLike | undefined;
    return wc && !wc.isDestroyed?.() ? wc : undefined;
  }
  private activeServerWc(): WebContentsLike | undefined {
    const active = this.getActiveServer();
    return active ? this.liveWc(this.serverViews.get(active.id)) : undefined;
  }
  private sendTo(view: WebContentsView | null | undefined, channel: string, payload: unknown): void { this.liveWc(view)?.send(channel, payload); }
  private partitionFetch(serverId: string): (input: string, init?: RequestInit) => Promise<Response> {
    const part = this.electron.session?.fromPartition(serverPartitionForId(serverId));
    return part?.fetch?.bind(part) ?? globalThis.fetch;
  }
  private isZhLocale(): boolean { return (this.electron.app.getLocale?.() ?? "").toLowerCase().startsWith("zh"); }
  private serverTitle(s: ServerSummary): string { return s.alias || s.name; }
  private removeChildViewSafe(win: BaseWindow, view: WebContentsView): void { try { win.contentView.removeChildView(view); } catch { /* ignore */ } }

  private async syncStateToEdge(): Promise<void> {
    const edge = this.runningEdge;
    if (!edge) return;
    const tasks: Promise<unknown>[] = this.state.servers.map((srv) =>
      edge.addServer({ id: srv.id, name: srv.name, url: srv.url, ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) }).catch(() => {}),
    );
    tasks.push(edge.setLocalCapabilities(this.state.capabilities).catch(() => {}));
    if (this.state.allowedRoots.length > 0) tasks.push(edge.setAllowedRoots(this.state.allowedRoots).catch(() => {}));
    await Promise.all(tasks);
  }

  private bindEdgeEvents(): void {
    if (!this.edgeSupervisor) return;
    runCleanup(this.unsubEdge);
    this.unsubEdge = [
      this.edgeSupervisor.onAudioLevel((frame: RecordingLevelFrame) => this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_RECORDING_LEVEL, frame)),
      this.edgeSupervisor.onLocalRunEvent((ev: LocalRunEvent) => this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_EVENT, ev)),
      this.edgeSupervisor.onEvent((ev: EdgeEventMessage) => {
        if (ev.kind === "compute_node_state" && ev.payload && typeof ev.payload === "object") {
          this.applyComputeSnapshot(ev.payload as Partial<ComputeNodeSnapshot>);
          this.trayController.update(this.buildTrayState());
          this.pushChromeState();
          for (const view of this.serverViews.values()) this.sendTo(view, REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, this.computeSnapshot);
        } else if ((ev.kind === "audio_recording_state" || ev.kind === "recording_state") && ev.payload && typeof ev.payload === "object") {
          if ((ev.payload as { active?: boolean }).active) this.isRecordingActive = true;
          else this.handleRecordingStopped();
        }
      }),
    ];
  }

  private applyComputeSnapshot(patch: Partial<ComputeNodeSnapshot>): void {
    const next: ComputeNodeSnapshot = { ...this.computeSnapshot, ...patch };
    this.computeSnapshot = patch.state !== undefined && patch.wsState === undefined ? { ...next, wsState: undefined } : next;
  }

  private resolveChromeWsState(): WsStateKind {
    const raw = this.computeSnapshot.wsState ?? this.computeSnapshot.state;
    if (raw === "connected" || raw === "connecting" || raw === "backoff" || raw === "closing" || raw === "disconnected") return raw;
    if (raw === "reconnecting") return "backoff";
    return raw === "running" ? "connected" : "disconnected";
  }

  private isOfflineUpdateMode(): boolean { return Boolean(this.state.preferences.offlineMode || process.env["FDBASE_OFFLINE_MODE"] === "true"); }
  private isUpdateDisabled(): boolean { return this.isOfflineUpdateMode() || this.state.preferences.autoUpdateEnabled === false; }
  getUpdateState(): DesktopUpdateState { return { ...this.updateState }; }

  private setUpdateState(patch: Partial<DesktopUpdateState>): void {
    this.updateState = { ...this.updateState, ...patch, currentVersion: this.electron.app.getVersion(), autoUpdateEnabled: this.state.preferences.autoUpdateEnabled !== false, offlineMode: this.isOfflineUpdateMode() };
    for (const v of [this.shellView, this.chromeView, ...this.serverViews.values()]) this.sendTo(v, SHELL_IPC_CHANNELS.EVENT_UPDATE_STATE, this.updateState);
    this.trayController.update(this.buildTrayState());
  }

  private setUpdateError(err?: unknown): void {
    this.setUpdateState({ status: "error", errorCode: "UPDATE_FAILED", rawDetail: err instanceof Error ? err.message : String(err ?? ""), error: undefined });
  }

  private bindAutoUpdaterEvents(): void {
    const au = this.autoUpdater;
    if (!au) return;
    au.autoDownload = false;
    au.autoInstallOnAppQuit = false;
    if (typeof au.on !== "function") return;
    const notesText = (raw: unknown): string | undefined =>
      typeof raw === "string" ? raw.trim() || undefined : Array.isArray(raw) ? raw.map((x: any) => x?.note || "").filter(Boolean).join("\n") || undefined : undefined;
    const bind = (ev: string, fn: (...a: any[]) => void) => { au.on!(ev, fn); this.unsubUpdater.push(() => au.removeListener?.(ev, fn)); };
    bind("checking-for-update", () => this.setUpdateState({ status: "checking", ...CLEAR_UPDATE_ERR, lastCheckedAt: new Date().toISOString() }));
    bind("update-available", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) =>
      this.setUpdateState({ status: "available", availableVersion: i?.version, releaseDate: i?.releaseDate, releaseNotes: notesText(i?.releaseNotes), ...CLEAR_UPDATE_ERR }));
    bind("update-not-available", () => this.setUpdateState({ status: "not_available", availableVersion: undefined, progressPercent: undefined, ...CLEAR_UPDATE_ERR }));
    bind("download-progress", (p?: { percent?: number; bytesPerSecond?: number; transferred?: number; total?: number }) =>
      this.setUpdateState({ status: "downloading", progressPercent: Math.round((p?.percent ?? 0) * 10) / 10, bytesPerSecond: p?.bytesPerSecond, transferredBytes: p?.transferred, totalBytes: p?.total }));
    bind("update-downloaded", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) =>
      this.setUpdateState({ status: "downloaded", availableVersion: i?.version ?? this.updateState.availableVersion, releaseDate: i?.releaseDate ?? this.updateState.releaseDate, releaseNotes: notesText(i?.releaseNotes) ?? this.updateState.releaseNotes, progressPercent: 100, ...CLEAR_UPDATE_ERR }));
    bind("error", (err?: unknown) => this.setUpdateError(err));
  }

  private allowLoopbackFeed(): boolean { return !this.electron.app.isPackaged; }

  applyUpdateFeedUrl(overrideUrl?: string, sourceHint?: "server" | "custom"): void {
    const feedOpts = { allowLoopbackHttp: this.allowLoopbackFeed() };
    const active = this.getActiveServer();
    let override = normalizeUpdateFeedUrl(overrideUrl, feedOpts);
    if (override && sourceHint === "server" && active && !isAllowedServerFeedUrl(override, active.url, feedOpts)) override = undefined;
    const custom = normalizeUpdateFeedUrl(this.state.preferences.customUpdateFeedUrl, feedOpts);
    const serverFeed = active ? this.serverFeedUrls.get(active.url) : undefined;
    const url = override ?? custom ?? serverFeed;
    const feedSource: DesktopUpdateState["feedSource"] = override
      ? (sourceHint ?? ([...this.serverFeedUrls.values()].includes(override) ? "server" : "custom"))
      : custom ? "custom" : serverFeed ? "server" : "default";
    if (url && url !== this.appliedFeedUrl) {
      this.autoUpdater?.setFeedURL?.({ provider: "generic", url });
      this.appliedFeedUrl = url;
    }
    if (this.updateState.feedUrl !== url || this.updateState.feedSource !== feedSource) this.setUpdateState({ feedUrl: url, feedSource });
  }

  private withEdgeOr<T>(fn: (edge: EdgeSupervisor) => Promise<T>, fallback: T): Promise<T> { return this.runningEdge ? fn(this.runningEdge) : Promise.resolve(fallback); }
  private uiThemeMeta() {
    return { themeSource: this.state.preferences.themeSource ?? "system", shouldUseDarkColors: Boolean(this.electron.nativeTheme?.shouldUseDarkColors), locale: this.electron.app.getLocale?.() ?? "en" };
  }
  private async listWatchFoldersSafe(serverId?: unknown) {
    const folders = await this.withEdgeOr(async (e) => (await e.listWatchFolders()).folders, []);
    return typeof serverId === "string" && serverId.trim() ? folders.filter((f) => f.serverId === serverId.trim()) : folders;
  }

  private async runUpdateAction(patch: Partial<DesktopUpdateState>, run: () => Promise<unknown> | undefined): Promise<DesktopUpdateState> {
    if (this.isUpdateDisabled()) { this.setUpdateState({ status: "disabled", ...CLEAR_UPDATE_ERR }); return this.getUpdateState(); }
    this.setUpdateState({ ...patch, ...CLEAR_UPDATE_ERR });
    try { await run(); } catch (err) { this.setUpdateError(err); }
    return this.getUpdateState();
  }

  async checkForUpdates(opts?: UpdateCheckOptions): Promise<DesktopUpdateState> {
    if (!this.isUpdateDisabled()) this.applyUpdateFeedUrl(opts?.feedUrl);
    return this.runUpdateAction({ status: "checking", lastCheckedAt: new Date().toISOString() }, () => this.autoUpdater?.checkForUpdates?.() ?? this.autoUpdater?.checkForUpdatesAndNotify?.());
  }

  async downloadUpdate(): Promise<DesktopUpdateState> {
    if (!this.isUpdateDisabled() && this.updateState.status === "downloaded") return this.getUpdateState();
    return this.runUpdateAction({ status: "downloading", progressPercent: this.updateState.progressPercent ?? 0 }, () => this.autoUpdater?.downloadUpdate?.());
  }

  private async isMeetingRecordingActive(): Promise<boolean> {
    const edge = this.runningEdge;
    if (edge && typeof edge.getAudioStatus === "function") {
      try { this.isRecordingActive = Boolean((await edge.getAudioStatus())?.active); return this.isRecordingActive; }
      catch { /* fallback to cached flag */ }
    }
    return this.isRecordingActive;
  }

  private handleRecordingStopped(): void {
    this.isRecordingActive = false;
    if (this.updateState.deferredByRecording) this.setUpdateState({ status: "downloaded", deferredByRecording: false });
  }

  /** Defers if recording is active; always awaits `edgeSupervisor.shutdown()` BEFORE `autoUpdater.quitAndInstall()` (prevents Windows `EBUSY`). */
  async installDownloadedUpdate(): Promise<UpdateInstallResult> {
    if (await this.isMeetingRecordingActive()) {
      this.setUpdateState({ status: "deferred_recording", deferredByRecording: true });
      return { ok: false, deferred: true, reason: "RECORDING_ACTIVE" };
    }
    this.setUpdateState({ status: "installing", deferredByRecording: false });
    this.isQuitting = true;
    await this.shutdown();
    this.autoUpdater?.quitAndInstall(false, true);
    return { ok: true };
  }

  async quitCleanly(): Promise<void> { this.isQuitting = true; await this.shutdown(); this.electron.app.quit(); }

  async shutdown(): Promise<void> {
    this.oidcManager.cancelAll("Application shutting down");
    this.electron.globalShortcut?.unregister(QUICK_CAPTURE_ACCELERATOR);
    runCleanup(this.unsubEdge);
    runCleanup(this.unsubUpdater);
    this.trayController.destroy();
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) this.quickCaptureWindow.destroy();
    this.quickCaptureWindow = null;
    if (this.edgeSupervisor) await this.edgeSupervisor.shutdown();
  }

  /** Exchanges a desktop Bearer token for a one-time web ticket and installs the HttpOnly session cookie in the server partition. */
  async exchangeWebSessionTicket(serverId: string, desktopBearerToken: string): Promise<boolean> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    if (!srv) return false;
    const fetcher = this.partitionFetch(srv.id);
    const mintRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket`, { method: "POST", headers: { Authorization: `Bearer ${desktopBearerToken}`, Accept: "application/json" } });
    if (!mintRes.ok) return false;
    const { ticket } = (await mintRes.json()) as { ticket?: string };
    if (!ticket) return false;
    const exRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket/exchange`, { method: "POST", headers: { "Content-Type": "application/json", Origin: srv.url }, body: JSON.stringify({ ticket }) });
    return exRes.ok;
  }

  // --- Windows & Partition-Isolated Views ---

  private ensureBaseWindow(): BaseWindow {
    if (this.baseWindow && !this.baseWindow.isDestroyed()) return this.baseWindow;
    const win = new this.electron.BaseWindow({
      width: 1360, height: 860, minWidth: 960, minHeight: 620, title: "FDBase",
      backgroundColor: resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors),
      ...(process.platform === "darwin" ? { titleBarStyle: "hiddenInset" as const } : {}),
    });
    this.baseWindow = win;
    win.on("resize", () => this.syncViewBounds());
    win.on("close", (ev: ElectronEvent) => { if (!this.isQuitting && this.state.preferences.minimizeToTray) { ev.preventDefault(); win.hide(); } });
    return win;
  }

  private showMainWindow(): void {
    const win = this.ensureBaseWindow();
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  }

  private hardenWebContents(wc: WebContentsLike, allowOrigin: (u: string) => boolean): void {
    wc.setWindowOpenHandler((d) => { if (isSafeExternalUrl(d.url)) void this.electron.shell.openExternal(d.url); return { action: "deny" }; });
    const guard = (ev: ElectronEvent, u: string) => { if (!allowOrigin(u)) { ev.preventDefault(); if (isSafeExternalUrl(u)) void this.electron.shell.openExternal(u); } };
    wc.on("will-navigate", guard);
    wc.on("will-redirect", guard);
  }

  private createShellView(pathname: string): WebContentsView {
    const preload = this.opts.shellPreloadPath ?? path.join(moduleDir(), "preload-shell.cjs");
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(preload, "fdbase-shell") });
    const wc = view.webContents as WebContentsLike;
    this.hardenWebContents(wc, isShellAppOrigin);
    void wc.loadURL(`${SHELL_APP_ORIGIN}${pathname}`);
    return view;
  }

  private ensureShellView(): WebContentsView {
    return this.liveWc(this.shellView) ? this.shellView! : (this.shellView = this.createShellView("/"));
  }

  private ensureChromeView(): WebContentsView | null {
    if (this.state.preferences.showTopChrome === false) return null;
    return this.liveWc(this.chromeView) ? this.chromeView! : (this.chromeView = this.createShellView("/chrome.html"));
  }

  private attachPartitionTlsPinning(server: ServerSummary): void {
    const part = this.electron.session?.fromPartition(serverPartitionForId(server.id));
    if (!part?.setCertificateVerifyProc) return;
    const sid = server.id;
    part.setCertificateVerifyProc((req, cb) => {
      const cur = this.state.servers.find((s) => s.id === sid);
      if (!cur?.pinnedCertSpkiSha256) { cb(-3); return; }
      let host = "";
      try { host = new URL(cur.url).hostname.toLowerCase(); } catch { cb(-3); return; }
      if (req.hostname.toLowerCase() !== host) { cb(-3); return; }
      try { cb(computeCertSpkiSha256(req.certificate.data) === normalizeSpkiFingerprint(cur.pinnedCertSpkiSha256) ? 0 : -2); }
      catch { cb(-2); }
    });
  }

  private touchServerView(serverId: string, view: WebContentsView): void { this.serverViews.delete(serverId); this.serverViews.set(serverId, view); }

  private disposeServerView(serverId: string, view: WebContentsView): void {
    this.serverViews.delete(serverId);
    const wc = view.webContents as WebContentsLike;
    if (typeof wc.id === "number") this.wcToServerId.delete(wc.id);
    if (this.activeAttachedView === view && this.baseWindow && !this.baseWindow.isDestroyed()) {
      this.removeChildViewSafe(this.baseWindow, view);
      this.activeAttachedView = null;
    }
    try { wc.close?.(); } catch { /* ignore */ }
  }

  private evictOverflowServerViews(keepServerId?: string): void {
    for (const [id, view] of [...this.serverViews.entries()]) {
      if (this.serverViews.size <= this.maxActiveServerViews) break;
      if (id !== keepServerId && view !== this.activeAttachedView) this.disposeServerView(id, view);
    }
  }

  private ensureServerView(server: ServerSummary): WebContentsView {
    const existing = this.serverViews.get(server.id);
    if (this.liveWc(existing)) { this.touchServerView(server.id, existing!); return existing!; }
    if (existing) this.disposeServerView(server.id, existing);
    const partition = serverPartitionForId(server.id);
    const part = this.electron.session?.fromPartition(partition);
    part?.setPermissionRequestHandler?.((_wc, perm, cb, details) => {
      if (!details?.requestingUrl || !isAllowedNavigation(details.requestingUrl, server.url)) { cb(false); return; }
      if (ALLOWED_PERMISSIONS.has(perm)) { cb(true); return; }
      if (perm === "media") {
        void this.confirmRemoteAction("Allow Camera or Microphone", `${this.serverTitle(server)} requested camera or microphone access.`).then(cb, () => cb(false));
        return;
      }
      cb(false);
    });
    part?.setPermissionCheckHandler?.((_wc, perm, origin, details) => {
      const reqUrl = details?.requestingUrl || origin;
      return Boolean(reqUrl && isAllowedNavigation(reqUrl, server.url) && ALLOWED_PERMISSIONS.has(perm));
    });
    this.attachPartitionTlsPinning(server);

    const preload = this.opts.remotePreloadPath ?? path.join(moduleDir(), "preload-remote.cjs");
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(preload, partition) });
    const wc = view.webContents as WebContentsLike;
    if (typeof wc.id === "number") this.wcToServerId.set(wc.id, server.id);

    this.hardenWebContents(wc, (u) => isAllowedNavigation(u, server.url));
    wc.on("did-fail-load", (_e: unknown, code: number, desc: string, _u: string, main: boolean) => {
      if (main && code !== -3) {
        this.offlineState = { serverId: server.id, serverName: this.serverTitle(server), serverUrl: server.url, errorCode: code, errorDescription: desc, failedAt: new Date().toISOString() };
        this.openShellRoute("/offline");
      }
    });
    wc.on("did-finish-load", () => this.pushChromeState());
    wc.on("did-navigate-in-page", () => this.pushChromeState());

    this.serverViews.set(server.id, view);
    this.evictOverflowServerViews(server.id);
    void wc.loadURL(server.url);
    return view;
  }

  private attachView(view: WebContentsView, mode: "shell" | "server"): void {
    const win = this.ensureBaseWindow();
    if (this.activeAttachedView && this.activeAttachedView !== view) this.removeChildViewSafe(win, this.activeAttachedView);
    const chrome = mode === "server" ? this.ensureChromeView() : null;
    if (chrome) { try { win.contentView.addChildView(chrome); } catch { /* ignore */ } }
    else if (this.chromeView) this.removeChildViewSafe(win, this.chromeView);
    if (this.activeAttachedView !== view) { win.contentView.addChildView(view); this.activeAttachedView = view; }
    this.activeViewMode = mode;
    this.syncViewBounds();
    this.pushChromeState();
  }

  private syncViewBounds(): void {
    if (!this.baseWindow || this.baseWindow.isDestroyed() || !this.activeAttachedView) return;
    const b = this.baseWindow.getContentBounds();
    const showChrome = this.activeViewMode === "server" && this.state.preferences.showTopChrome !== false && Boolean(this.chromeView);
    const top = showChrome ? TOP_CHROME_HEIGHT : 0;
    if (showChrome && this.chromeView) this.chromeView.setBounds({ x: 0, y: 0, width: b.width, height: TOP_CHROME_HEIGHT });
    this.activeAttachedView.setBounds({ x: 0, y: top, width: b.width, height: Math.max(0, b.height - top) });
  }

  private async activateServerView(server: ServerSummary): Promise<void> {
    this.offlineState = null;
    const view = this.ensureServerView(server);
    this.attachView(view, "server");
    this.evictOverflowServerViews(server.id);
    this.baseWindow?.setTitle(this.serverTitle(server));
    this.applyUpdateFeedUrl();
    this.trayController.update(this.buildTrayState());
  }

  private async activateActiveServer(): Promise<boolean> {
    const active = this.getActiveServer();
    if (!active) return false;
    await this.activateServerView(active);
    return true;
  }

  private openShellRoute(route: ShellRoutePath, tab?: string): void {
    const view = this.ensureShellView();
    this.attachView(view, "shell");
    this.sendTo(view, SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, { path: route, ...(tab ? { tab } : {}) });
  }

  private async navigateActiveServer(routePath: string): Promise<void> {
    const active = this.getActiveServer();
    if (!active) return;
    const target = new URL(routePath, active.url).toString();
    if (!isAllowedNavigation(target, active.url)) return;
    const view = this.ensureServerView(active);
    this.attachView(view, "server");
    await (view.webContents as WebContentsLike).loadURL(target);
  }

  async handleDeepLink(rawUrl: string): Promise<ParsedFDBDeepLink | null> {
    try {
      const c = classifyFDBDeepLink(rawUrl);
      if (c.kind === "pair") {
        this.pendingPair = { origin: c.pair.origin, ...(c.pair.code ? { code: c.pair.code } : {}), ...(c.pair.fingerprint ? { fingerprint: c.pair.fingerprint } : {}), receivedAt: new Date().toISOString() };
        this.showMainWindow();
        this.openShellRoute("/confirm-pair");
        return null;
      }
      if (c.kind === "auth-callback") {
        await this.oidcManager.handleDeepLinkCallback(c.authCallback.origin, c.authCallback.code);
        return null;
      }
      const active = this.getActiveServer();
      if (!active) return null;
      const { parsed, url } = resolveDeepLinkUrl(active.url, rawUrl);
      const view = this.ensureServerView(active);
      this.attachView(view, "server");
      const wc = view.webContents as WebContentsLike;
      await wc.loadURL(url);
      wc.send(REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK, parsed);
      return parsed;
    } catch { return null; }
  }

  // --- Quick Capture (Alt+Space) ---

  private syncQuickCaptureShortcut(): void {
    const gs = this.electron.globalShortcut;
    if (!gs) return;
    gs.unregister(QUICK_CAPTURE_ACCELERATOR);
    if (this.state.preferences.quickCaptureEnabled !== false) gs.register(QUICK_CAPTURE_ACCELERATOR, () => void this.toggleQuickCapture());
  }

  private readClipboard(): QuickCaptureClipboardIPC {
    const clip = this.electron.clipboard;
    if (!clip) return {};
    const text = clip.readText()?.trim() || undefined;
    const img = clip.readImage();
    const imageDataUrl = img && !img.isEmpty() ? img.toDataURL() : undefined;
    return { ...(text ? { text } : {}), ...(imageDataUrl ? { imageDataUrl } : {}) };
  }

  private buildQuickCaptureContext(): QuickCaptureContextIPC {
    const active = this.getActiveServer();
    const clip = this.readClipboard();
    return { serverName: active ? this.serverTitle(active) : "FDBase", serverOrigin: active?.url ?? "", ...this.uiThemeMeta(), hasClipboardText: Boolean(clip.text), hasClipboardImage: Boolean(clip.imageDataUrl) };
  }

  async openQuickCapture(): Promise<boolean> {
    if (!this.quickCaptureWindow || this.quickCaptureWindow.isDestroyed()) {
      const preload = this.opts.quickCapturePreloadPath ?? path.join(moduleDir(), "preload-quick-capture.cjs");
      const win = new this.electron.BrowserWindow({
        width: 580, height: 220, frame: false, resizable: false, alwaysOnTop: true, skipTaskbar: true, show: false,
        backgroundColor: resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors),
        webPreferences: buildSecureWebPreferences(preload, "fdbase-shell"),
      });
      this.hardenWebContents(win.webContents as unknown as WebContentsLike, isShellAppOrigin);
      win.on("blur", () => win.hide());
      void win.loadURL(`${SHELL_APP_ORIGIN}/quick-capture.html`);
      this.quickCaptureWindow = win;
    }
    this.quickCaptureWindow.show();
    this.quickCaptureWindow.focus();
    this.quickCaptureWindow.webContents.send(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, this.buildQuickCaptureContext());
    return true;
  }

  async toggleQuickCapture(): Promise<boolean> {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed() && this.quickCaptureWindow.isVisible()) { this.quickCaptureWindow.hide(); return false; }
    return this.openQuickCapture();
  }

  private async handleQuickCaptureSubmit(input: QuickCaptureSubmitInput): Promise<QuickCaptureSubmitResult> {
    const active = this.getActiveServer();
    if (!active) return { ok: false, errorCode: "NO_ACTIVE_SERVER" };
    if (input.mode === "note") {
      try {
        const slug = input.spaceSlug?.trim() || "personal";
        const title = input.title?.trim();
        const rawStem = (title || input.text.trim().split(/\r?\n/, 1)[0] || "").slice(0, 48);
        const safeStem = rawStem.replace(/[\\/:*?"<>|\u0000-\u001f\u007f]+/g, "-").replace(/\.+/g, "-").replace(/\s+/g, "-").replace(/^-+|-+$/g, "") || "quick-note";
        const notePath = `notes/${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}-${safeStem}.md`;
        const res = await this.partitionFetch(active.id)(`${active.url}/api/v1/spaces/${encodeURIComponent(slug)}/file`, {
          method: "PUT", headers: { "Content-Type": "application/json", Origin: active.url, Referer: `${active.url}/` },
          body: JSON.stringify({ path: notePath, content: title ? `# ${title}\n\n${input.text}` : input.text }),
        });
        if (res.ok) { this.quickCaptureWindow?.hide(); return { ok: true, code: "SAVED" }; }
      } catch { /* fall through */ }
    }
    const route = input.mode === "agent" ? `/hub?prompt=${encodeURIComponent(input.text)}` : input.mode === "task" ? `/projects?quickTask=${encodeURIComponent(input.text)}` : "/spaces";
    this.quickCaptureWindow?.hide(); this.showMainWindow(); await this.navigateActiveServer(route);
    return { ok: true, code: "OPENED" };
  }

  private registerShellProtocol(): void {
    const rawDir = path.resolve(this.opts.launcherDir ?? path.join(moduleDir(), "launcher"));
    const launcherRoot = fs.existsSync(rawDir) ? fs.realpathSync(rawDir) : rawDir;
    const rootPrefix = launcherRoot.endsWith(path.sep) ? launcherRoot : `${launcherRoot}${path.sep}`;
    const handler = (request: Request): Response => {
      if (!isShellAppOrigin(request.url)) return new Response("Forbidden", { status: 403 });
      const p = new URL(request.url).pathname;
      const rel = SHELL_SPA_ROUTES.has(p) ? "index.html" : p.replace(/^\/+/, "");
      if (rel.includes("..") || rel.includes("\\")) return new Response("Forbidden", { status: 403 });
      const candidate = path.resolve(launcherRoot, rel);
      if (!candidate.startsWith(rootPrefix)) return new Response("Forbidden", { status: 403 });
      let realFile: string;
      try { realFile = fs.realpathSync(candidate); } catch { return new Response("Not Found", { status: 404 }); }
      if (!realFile.startsWith(rootPrefix)) return new Response("Forbidden", { status: 403 });
      if (!fs.statSync(realFile).isFile()) return new Response("Not Found", { status: 404 });
      return new Response(fs.readFileSync(realFile), { status: 200, headers: { "Content-Type": MIME_TYPES[path.extname(realFile).toLowerCase()] ?? "application/octet-stream", "Content-Security-Policy": SHELL_CSP_HEADER, "X-Content-Type-Options": "nosniff" } });
    };
    this.electron.protocol?.handle?.(SHELL_APP_SCHEME, handler);
    this.electron.session?.fromPartition("fdbase-shell")?.protocol?.handle?.(SHELL_APP_SCHEME, handler);
  }

  // --- IPC Registration ---

  private assertMainFrame(ev: IpcMainInvokeEventLike): void {
    if (ev.sender?.mainFrame !== undefined && (!ev.senderFrame || ev.senderFrame !== ev.sender.mainFrame)) {
      throw new Error("IPC restricted to main frame");
    }
  }

  private assertShellSender(ev: IpcMainInvokeEventLike): void {
    this.assertMainFrame(ev);
    if (!isShellAppOrigin(senderUrl(ev))) throw new Error("IPC restricted to fdb-app://shell");
  }

  private resolveRemoteServer(ev: IpcMainInvokeEventLike): ServerSummary {
    this.assertMainFrame(ev);
    const srvId = typeof ev.sender?.id === "number" ? this.wcToServerId.get(ev.sender.id) : this.state.activeServerId;
    const srv = this.state.servers.find((s) => s.id === srvId);
    if (!srv || !isAllowedNavigation(senderUrl(ev), srv.url)) throw new Error("IPC caller origin mismatch");
    return srv;
  }

  private assertTrustedSender(ev: IpcMainInvokeEventLike): "shell" | ServerSummary {
    this.assertMainFrame(ev);
    return isShellAppOrigin(senderUrl(ev)) ? "shell" : this.resolveRemoteServer(ev);
  }

  private async confirmRemoteAction(title: string, message: string): Promise<boolean> {
    if (!this.electron.dialog?.showMessageBox) return false;
    return (await this.electron.dialog.showMessageBox({ type: "warning", buttons: ["Allow", "Cancel"], defaultId: 1, cancelId: 1, title, message })).response === 0;
  }

  private async requireRemoteConfirm(srv: ServerSummary, title: string, detail: string): Promise<void> {
    if (!(await this.confirmRemoteAction(title, `${this.serverTitle(srv)} ${detail}`))) {
      throw ipcErr("PERMISSION_DENIED", "confirmation_required");
    }
  }

  private registerIpcHandlers(): void {
    const h = this.electron.ipcMain.handle.bind(this.electron.ipcMain);
    const sh = (ch: string, fn: (...args: unknown[]) => unknown) => h(ch, (ev, ...args) => { this.assertShellSender(ev); return fn(...args); });
    const rm = (ch: string, fn: (srv: ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.resolveRemoteServer(ev), ...args));
    const sr = (ch: string, fn: (caller: "shell" | ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.assertTrustedSender(ev), ...args));
    const S = SHELL_IPC_CHANNELS; const R = REMOTE_IPC_CHANNELS; const Q = QUICK_CAPTURE_IPC_CHANNELS;

    sr(R.GET_APP_INFO, (): DesktopAppInfo => {
      const a = this.getActiveServer();
      return { version: this.electron.app.getVersion(), platform: process.platform, arch: process.arch, shellMode: "thin-rust-edge-shell", hostname: os.hostname(), deviceId: this.state.deviceId, serverId: a?.id ?? null, serverAlias: a ? this.serverTitle(a) : null, serverOrigin: a?.url ?? null, trustLevel: a?.trustLevel ?? "standard", hasTopChrome: this.state.preferences.showTopChrome !== false, edgeSidecarVersion: this.edgeSupervisor?.sidecarVersion };
    });
    sr(R.GET_ACTIVE_SERVER, () => this.getActiveServer());
    sr(R.OPEN_SERVER_LAUNCHER, () => { this.openShellRoute("/"); return true; });
    sr(R.OPEN_DESKTOP_PREFERENCES, () => { this.openShellRoute("/preferences"); return true; });
    sr(R.OPEN_EXTERNAL, async (_c, u) => { if (!isSafeExternalUrl(String(u))) return false; await this.electron.shell.openExternal(String(u)); return true; });
    sr(R.GET_UPDATE_STATE, () => this.getUpdateState());
    sr(R.UPDATE_CHECK, async (caller, o) => {
      const rawFeed = (o as UpdateCheckOptions | undefined)?.feedUrl;
      if (rawFeed === undefined) return this.checkForUpdates();
      const norm = normalizeUpdateFeedUrl(rawFeed, { allowLoopbackHttp: this.allowLoopbackFeed() });
      if (!norm) throw ipcErr("INVALID_URL", "invalid_update_feed_url");
      if (caller !== "shell" && !isTrustedReleaseFeedUrl(norm)) {
        if (!isAllowedNavigation(norm, caller.url)) throw ipcErr("PERMISSION_DENIED", "untrusted_update_feed");
        await this.requireRemoteConfirm(caller, "Use Custom Update Feed", `requested checking desktop updates from ${norm}.`);
      }
      return this.checkForUpdates({ feedUrl: norm });
    });
    sr(R.UPDATE_DOWNLOAD, () => this.downloadUpdate());
    sr(R.UPDATE_INSTALL, async (caller) => {
      if (caller !== "shell" && !(await this.confirmRemoteAction("Install FDBase Update", `${this.serverTitle(caller)} requested installing the downloaded desktop update.`))) {
        return { ok: false, reason: "USER_CANCELLED" };
      }
      return this.installDownloadedUpdate();
    });

    sh(S.LIST_SERVERS, () => [...this.state.servers]);
    sh(S.ADD_SERVER, (i) => this.addServer(i as AddServerInput));
    sh(S.UPDATE_SERVER, (id, p) => this.updateServer(String(id), p as UpdateServerInput));
    sh(S.REMOVE_SERVER, (id) => this.removeServer(String(id)));
    sh(S.SWITCH_SERVER, (id) => this.switchServer(String(id)));
    sh(S.PROBE_SERVER, (t, o) => this.probeServer(String(t), o as ProbeServerOptions | undefined));
    sh(S.INSPECT_SERVER_CERT, (o) => { if (!this.edgeSupervisor) throw ipcErr("EDGE_UNAVAILABLE"); return this.edgeSupervisor.inspectCert(String(o)); });
    sh(S.RETURN_TO_SERVER, () => this.activateActiveServer());
    sh(S.GET_PENDING_PAIR, () => this.pendingPair);
    sh(S.OPEN_PAIR_LINK, async (u) => { await this.handleDeepLink(String(u)); return true; });
    sh(S.CONFIRM_PAIR, async () => {
      const p = this.pendingPair;
      if (!p) return null;
      this.pendingPair = null;
      const srv = await this.addServer({ name: new URL(p.origin).host, url: p.origin, ...(p.fingerprint ? { pinnedCertSpkiSha256: p.fingerprint } : {}), setActive: true });
      await this.activateServerView(srv);
      return srv;
    });
    sh(S.CANCEL_PAIR, () => { this.pendingPair = null; return true; });
    sh(S.GET_OFFLINE_STATE, () => this.offlineState);
    sh(S.RETRY_ACTIVE_SERVER, () => this.activateActiveServer());
    sh(S.SET_SERVER_LOCAL_CAPABILITIES, (_sid, p) => this.updateLocalCapabilities(p as LocalCapabilitiesPatch));
    sh(S.SELECT_SERVER_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    sh(S.REMOVE_SERVER_ALLOWED_ROOT, (_sid, d) => this.removeAllowedRoot(String(d)));
    sh(S.GET_SERVER_CAPABILITIES, (sid) => this.getServerCapabilities(String(sid)));
    sh(S.SET_SERVER_COMPUTE_ENABLED, (sid, e) => this.setServerComputeEnabled(String(sid), Boolean(e)));
    sh(S.GET_SERVERS_COMPUTE_SUMMARY, () => this.getServersComputeSummary());
    sh(S.DETECT_LOCAL_DEV_SERVERS, () => this.detectLocalDevServers());
    sh(S.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    sh(S.LIST_WATCH_FOLDERS, (sid) => this.listWatchFoldersSafe(sid));
    sh(S.ADD_WATCH_FOLDER, async (raw): Promise<AddWatchFolderShellResult> => {
      const i = raw as AddWatchFolderShellInput;
      let localDir = i.localDir;
      if (!localDir && this.electron.dialog) {
        const picked = await this.electron.dialog.showOpenDialog({ properties: ["openDirectory"] });
        if (picked.canceled || !picked.filePaths[0]) return { canceled: true, folders: await this.listWatchFoldersSafe() };
        localDir = picked.filePaths[0];
      }
      const edge = this.runningEdge;
      if (!localDir || !edge) return { canceled: true, folders: [] };
      const folder = await edge.addWatchFolder({ ...i, localDir });
      return { canceled: false, folder, folders: (await edge.listWatchFolders()).folders };
    });
    sh(S.REMOVE_WATCH_FOLDER, (id) => this.withEdgeOr(async (e) => (await e.deleteWatchFolder(String(id))).deleted, false));
    sh(S.SYNC_WATCH_FOLDER_NOW, (id) => this.requireEdge().syncWatchFolder(String(id)));
    sh(S.TOGGLE_WATCH_FOLDER, (id, e) => this.requireEdge().toggleWatchFolder(String(id), Boolean(e)));
    sh(S.GET_COMPANION_CONFIG, () => this.getCompanionConfig());
    sh(S.SET_COMPANION_POLICY, (m, l) => { this.state.companionMode = m === "locked" ? "locked" : "follow_active"; this.state.companionLockedServerId = typeof l === "string" ? l : null; this.saveState(); return this.getCompanionConfig(); });
    sh(S.SYNC_COMPANION, (sid) => this.syncCompanion({ ...(typeof sid === "string" && sid ? { serverId: sid } : {}) }));
    sh(S.UNSYNC_COMPANION, () => this.unsyncCompanion());
    sh(S.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    sh(S.CLEAR_FILE_CACHE, () => this.clearFileCache());
    sh(S.SEND_TEST_NOTIFICATION, () => {
      if (!this.electron.Notification) return false;
      new this.electron.Notification({ title: "FDBase", body: this.isZhLocale() ? "桌面通知已正常开启。" : "Desktop notifications are active." }).show();
      return true;
    });
    sh(S.GET_DIAGNOSTICS, () => ({ generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), ...(this.edgeSupervisor?.sidecarVersion ? { sidecarVersion: this.edgeSupervisor.sidecarVersion } : {}), recentEvents: [] }));
    sh(S.EXPORT_DIAGNOSTICS, async () => {
      const snap = { generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), sidecarVersion: this.edgeSupervisor?.sidecarVersion, platform: process.platform, arch: process.arch, serverCount: this.state.servers.length };
      if (!this.electron.dialog?.showSaveDialog) return { canceled: true };
      const res = await this.electron.dialog.showSaveDialog({ defaultPath: "fdbase-diagnostics.json" });
      if (res.canceled || !res.filePath) return { canceled: true };
      fs.writeFileSync(res.filePath, JSON.stringify(snap, null, 2), { mode: 0o600 });
      return { canceled: false, path: res.filePath };
    });
    sh(S.GET_APP_PREFERENCES, () => ({ ...this.state.preferences }));
    sh(S.SET_APP_PREFERENCES, (p) => {
      this.state.preferences = { ...this.state.preferences, ...(p as DesktopAppPreferencesPatch) };
      if (this.electron.nativeTheme && this.state.preferences.themeSource) this.electron.nativeTheme.themeSource = this.state.preferences.themeSource;
      this.electron.app.setLoginItemSettings?.({ openAtLogin: this.state.preferences.launchAtLogin });
      this.syncQuickCaptureShortcut();
      this.saveState();
      this.syncViewBounds();
      this.pushChromeState();
      if (this.isUpdateDisabled()) this.setUpdateState({ status: "disabled" });
      else if (this.updateState.status === "disabled") this.setUpdateState({ status: "idle" });
      else this.applyUpdateFeedUrl();
      return { ...this.state.preferences };
    });
    sh(S.OPEN_DATA_DIR, async () => { await this.electron.shell.openPath?.(this.userDataDir); return true; });
    sh(S.REVEAL_PATH, (p) => { this.electron.shell.showItemInFolder?.(String(p)); return true; });
    sh(S.GET_CHROME_STATE, () => this.buildChromeState());
    sh(S.CHROME_ACTION, async (i) => {
      const { action, serverId } = i as ChromeActionInput;
      const wc = this.activeServerWc();
      const ops: Record<ChromeActionInput["action"], () => unknown> = {
        back: () => wc?.goBack?.(), forward: () => wc?.goForward?.(), reload: () => wc?.reload?.(), "force-reload": () => wc?.reloadIgnoringCache?.(),
        "open-launcher": () => this.openShellRoute("/"), "open-prefs": () => this.openShellRoute("/preferences"),
        "switch-server": () => (serverId ? this.switchServer(serverId) : undefined),
      };
      if (Object.hasOwn(ops, action)) await ops[action]();
      return true;
    });
    sh(Q.GET_CONTEXT, () => this.buildQuickCaptureContext());
    sh(Q.READ_CLIPBOARD, () => this.readClipboard());
    sh(Q.SUBMIT, (i) => this.handleQuickCaptureSubmit(i as QuickCaptureSubmitInput));
    sh(Q.HIDE, () => { this.quickCaptureWindow?.hide(); return true; });

    rm(R.GET_SERVER_META, (srv): ServerMetaIPC => ({
      serverId: srv.id, serverOrigin: srv.url, serverAlias: this.serverTitle(srv),
      ...(srv.envColor ? { envColor: srv.envColor } : {}), trustLevel: srv.trustLevel, hasPinnedCert: Boolean(srv.pinnedCertSpkiSha256),
    }));
    rm(R.START_OIDC_LOGIN, (srv, slug): Promise<OidcLoginResult> => this.oidcManager.startLogin({
      serverId: srv.id, origin: srv.url, providerSlug: String(slug),
      openExternal: (u) => this.electron.shell.openExternal(u),
      exchangeCode: async ({ serverId, origin, code, codeVerifier }) => {
        const res = await this.partitionFetch(serverId)(`${origin}/api/v1/auth/oidc/desktop/exchange`, {
          method: "POST", headers: { "Content-Type": "application/json", Origin: origin }, body: JSON.stringify({ code, code_verifier: codeVerifier }),
        });
        if (!res.ok) return { ok: false, errorCode: `HTTP_${res.status}` as DesktopErrorCode };
        const data = (await res.json().catch(() => ({}))) as { desktop_token?: string };
        if (data.desktop_token) await this.exchangeWebSessionTicket(serverId, data.desktop_token);
        return { ok: true };
      },
    }));
    rm(R.REDEEM_OIDC_CODE, (srv, code) => this.oidcManager.redeemManualCode(srv.id, String(code)));
    rm(R.GET_COMPUTE_STATUS, async () => {
      const snap = await this.runningEdge?.getNodeStatus().catch(() => null);
      return snap?.computeNode && typeof snap.computeNode === "object"
        ? { ...this.computeSnapshot, ...(snap.computeNode as Partial<ComputeNodeSnapshot>) }
        : this.computeSnapshot;
    });
    rm(R.SET_COMPUTE_ENABLED, async (srv, e) => {
      const enabled = Boolean(e);
      if (enabled) await this.requireRemoteConfirm(srv, "Enable Local Compute Node", "requested enabling local compute execution on this device.");
      return this.setComputeNodeEnabled(enabled);
    });
    rm(R.GET_LOCAL_CAPABILITIES, () => ({ ...this.state.capabilities }));
    rm(R.SET_LOCAL_CAPABILITIES, async (srv, raw) => {
      const p = (raw ?? {}) as LocalCapabilitiesPatch;
      const elevates = (Object.keys(p) as Array<keyof LocalCapabilities>).some((k) => p[k] === true && !this.state.capabilities[k]);
      if (elevates) await this.requireRemoteConfirm(srv, "Allow Local Capabilities", "requested enabling local workstation capabilities.");
      return this.updateLocalCapabilities(p);
    });
    rm(R.LIST_ALLOWED_ROOTS, () => this.allowedRootsSnapshot());
    rm(R.SELECT_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    rm(R.REMOVE_ALLOWED_ROOT, (_srv, d) => this.removeAllowedRoot(String(d)));
    rm(R.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    rm(R.BIND_NODE_CREDENTIALS, async (srv, raw): Promise<NodeBindingStatus> => {
      await this.requireRemoteConfirm(srv, "Bind Local Compute Node", "requested binding local compute node credentials on this device.");
      const i = raw as BindNodeCredentialsInput;
      return this.withEdgeOr((e) => e.bindNode({ serverId: srv.id, serverUrl: srv.url, slug: i.slug, nodeToken: i.nodeToken, ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) }), unboundStatus(srv.id));
    });
    rm(R.GET_NODE_BINDING_STATUS, (srv): Promise<NodeBindingStatus> => this.withEdgeOr((e) => e.getNodeBinding(srv.id), unboundStatus(srv.id)));
    rm(R.START_LOCAL_RUN, async (srv, raw) => {
      if (!this.state.capabilities.localCliAgents) throw ipcErr("PERMISSION_DENIED", "local_cli_agents_disabled");
      const edge = this.requireEdge();
      const i = raw as LocalRunStartInput & { workDir?: string };
      if (!i || typeof i.engine !== "string" || !RE_ENGINE_ID.test(i.engine.trim())) throw ipcErr("INVALID_INPUT", "invalid_engine");
      if (Array.isArray(i.args) && i.args.length > 64) throw ipcErr("INVALID_INPUT", "too_many_args");
      const workDir = typeof i.cwd === "string" ? i.cwd.trim() : typeof i.workDir === "string" ? i.workDir.trim() : "";
      if (!workDir || !this.state.allowedRoots.some((r) => isPathWithinRoot(workDir, r))) throw ipcErr("INVALID_INPUT", "cwd_outside_allowed_roots");
      if (srv.trustLevel !== "trusted") {
        await this.requireRemoteConfirm(srv, "Start Local CLI Agent", `requested running local agent "${i.engine.trim()}" in ${workDir}.`);
      }
      return edge.startLocalRun({ ...i, engine: i.engine.trim(), cwd: workDir });
    });
    rm(R.STEER_LOCAL_RUN, (_srv, id, p) => this.withEdgeOr(async (e) => (await e.steerLocalRun(String(id), String(p))).ok, false));
    rm(R.CANCEL_LOCAL_RUN, (_srv, id, reason) => this.withEdgeOr(async (e) => (await e.cancelLocalRun(String(id), typeof reason === "string" ? reason : undefined)).ok, false));
    rm(R.RESPOND_LOCAL_PERMISSION, (_srv, raw) => this.withEdgeOr(async (e) => (await e.respondLocalPermission(raw as LocalPermissionResponseInput)).ok, false));
    rm(R.GET_COMPANION_STATUS, async (srv) => (await this.getCompanionConfig(srv.id)).status);
    rm(R.SYNC_COMPANION, async (srv, raw) => {
      await this.requireRemoteConfirm(srv, "Sync Companion Config", "requested writing local companion MCP configuration files.");
      return this.syncCompanion({ serverId: srv.id, ...(raw as CompanionSyncInput) });
    });
    rm(R.UNSYNC_COMPANION, (_srv, targets) => this.unsyncCompanion(Array.isArray(targets) ? targets.map(String) : undefined));
    rm(R.CACHE_AND_OPEN_FILE, (srv, raw) => this.cacheAndOpenFile(srv, raw as CacheOpenFileInput));
    rm(R.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    rm(R.CLEAR_FILE_CACHE, () => this.clearFileCache());
    rm(R.GET_AUDIO_DEVICES, () => this.withEdgeOr(async (e) => (await e.listAudioDevices()).devices, []));
    rm(R.START_NATIVE_RECORDING, async (srv, i) => {
      await this.requireRemoteConfirm(srv, "Start Native Audio Recording", "requested starting native microphone/system audio recording.");
      const st = await this.requireEdge("AUDIO_UNAVAILABLE").startNativeRecording(srv.id, (i as NativeRecordingStartInput) ?? {});
      if (st?.active) this.isRecordingActive = true;
      return st;
    });
    rm(R.STOP_NATIVE_RECORDING, async () => {
      const edge = this.requireEdge("AUDIO_UNAVAILABLE");
      try { return await edge.stopNativeRecording(); } finally { this.handleRecordingStopped(); }
    });
    rm(R.LIST_SPOOLED_AUDIO, (srv) => this.withEdgeOr(async (e) => (await e.listSpooledAudio(srv.id)).entries, []));
    rm(R.RETRY_SPOOLED_AUDIO, (srv, id) => this.retrySpooledAudio(srv, String(id)));
    rm(R.DELETE_SPOOLED_AUDIO, (srv, id) => this.withEdgeOr(async (e) => (await e.deleteSpooledAudio(srv.id, String(id))).deleted, false));
    rm(R.NOTIFY_NATIVE, (_srv, raw) => {
      if (!this.electron.Notification || this.state.preferences.notificationsEnabled === false) return false;
      const p = raw as NotifyNativeInput;
      const n = new this.electron.Notification({ title: p.title, body: p.body });
      n.on("click", () => { this.showMainWindow(); if (p.routePath) void this.navigateActiveServer(p.routePath); });
      n.show();
      return true;
    });
  }

  // --- Lightweight UI State & Sidecar Sync ---

  private getActiveServer(): ServerSummary | null { return this.state.servers.find((s) => s.id === this.state.activeServerId) ?? null; }

  private discoverLocalIntelligence() {
    if (!this.edgeSupervisor?.isRunning) return Promise.resolve({ discovered_at: new Date().toISOString(), installed_agents: [], cli_agents: [], local_models: [] });
    return this.edgeSupervisor.discoverLocalIntelligence();
  }

  async addServer(input: AddServerInput): Promise<ServerSummary> {
    const url = normalizeServerOrigin(input.url); const now = new Date().toISOString(); const id = input.id?.trim() || crypto.randomUUID();
    const srv: ServerSummary = {
      id, name: input.name.trim() || new URL(url).host, url, trustLevel: input.trustLevel ?? "standard", hasToken: Boolean(input.apiToken),
      ...(input.alias ? { alias: input.alias.trim() } : {}), ...(input.envColor ? { envColor: input.envColor } : {}),
      ...(input.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: normalizeSpkiFingerprint(input.pinnedCertSpkiSha256) } : {}),
      ...(input.brandName ? { brandName: input.brandName } : {}), ...(input.serverVersion ? { serverVersion: input.serverVersion } : {}),
      createdAt: now, updatedAt: now,
    };
    if (this.edgeSupervisor) {
      if (!this.edgeSupervisor.isRunning && this.edgeStartupPromise) await this.edgeStartupPromise;
      if (input.apiToken && !this.edgeSupervisor.isRunning) throw ipcErr("EDGE_UNAVAILABLE", "edge_sidecar_not_ready");
      if (this.edgeSupervisor.isRunning) {
        const syncP = this.edgeSupervisor.addServer({ id: srv.id, name: srv.name, url: srv.url, ...(input.apiToken ? { apiToken: input.apiToken } : {}), ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) });
        if (input.apiToken) await syncP; else await syncP.catch(() => {});
      }
    }
    this.state.servers = [...this.state.servers.filter((s) => s.id !== id), srv];
    if (input.setActive || !this.state.activeServerId) this.state.activeServerId = id;
    this.saveState(); this.trayController.update(this.buildTrayState()); return srv;
  }

  async updateServer(serverId: string, patch: UpdateServerInput): Promise<ServerSummary> {
    const idx = this.state.servers.findIndex((s) => s.id === serverId);
    if (idx < 0) throw ipcErr("SERVER_NOT_FOUND", serverId);
    const cur = this.state.servers[idx]!;
    const next: ServerSummary = {
      ...cur,
      ...(patch.name ? { name: patch.name.trim() } : {}),
      ...(patch.alias !== undefined ? { alias: patch.alias.trim() || undefined } : {}),
      ...(patch.url ? { url: normalizeServerOrigin(patch.url) } : {}),
      ...(patch.envColor !== undefined ? { envColor: patch.envColor ?? undefined } : {}),
      ...(patch.trustLevel ? { trustLevel: patch.trustLevel } : {}),
      ...(patch.pinnedCertSpkiSha256 !== undefined ? { pinnedCertSpkiSha256: patch.pinnedCertSpkiSha256 ? normalizeSpkiFingerprint(patch.pinnedCertSpkiSha256) : undefined } : {}),
      updatedAt: new Date().toISOString(),
    };
    this.state.servers[idx] = next;
    this.saveState();
    this.attachPartitionTlsPinning(next);
    if (this.edgeSupervisor?.isRunning) {
      await this.edgeSupervisor.addServer({
        id: next.id, name: next.name, url: next.url,
        ...(next.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: next.pinnedCertSpkiSha256 } : {}),
      }).catch(() => {});
    }
    this.trayController.update(this.buildTrayState());
    return next;
  }

  async removeServer(serverId: string): Promise<boolean> {
    const before = this.state.servers.length;
    this.state.servers = this.state.servers.filter((s) => s.id !== serverId);
    if (this.state.activeServerId === serverId) this.state.activeServerId = this.state.servers[0]?.id ?? null;
    this.saveState();
    const view = this.serverViews.get(serverId);
    if (view) this.disposeServerView(serverId, view);
    const part = this.electron.session?.fromPartition(serverPartitionForId(serverId));
    part?.setCertificateVerifyProc?.(null);
    part?.setPermissionRequestHandler?.(null);
    part?.setPermissionCheckHandler?.(null);
    await part?.clearStorageData?.().catch(() => {});
    if (this.edgeSupervisor?.isRunning) await this.edgeSupervisor.deleteServer(serverId).catch(() => {});
    this.trayController.update(this.buildTrayState());
    return this.state.servers.length < before;
  }

  async switchServer(serverId: string): Promise<ServerSummary> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    if (!srv) throw ipcErr("SERVER_NOT_FOUND", serverId);
    this.state.activeServerId = srv.id;
    this.saveState();
    await this.activateServerView(srv);
    return srv;
  }

  async probeServer(target: string, opts?: ProbeServerOptions): Promise<ServerProbeResult> {
    const found = this.state.servers.find((s) => s.id === target);
    const url = normalizeServerOrigin(found ? found.url : target);
    const t0 = Date.now();
    const timeoutMs = opts?.timeoutMs ?? 5_000;
    try {
      let res = await this.fetchFn(`${url}/api/v1/capabilities`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) res = await this.fetchFn(`${url}/api/v1/health`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      const b = (await res.json().catch(() => ({}))) as {
        server_version?: string; version?: string; brand_name?: string;
        min_desktop_version?: string; hard_block_below?: string; desktop_update_feed_url?: string;
      };
      const serverVersion = b.server_version || b.version;
      const minDesktopVersion = b.min_desktop_version?.trim() || undefined;
      const hardBlockBelow = b.hard_block_below?.trim() || undefined;
      const feedOpts = { allowLoopbackHttp: this.allowLoopbackFeed() };
      const rawFeed = normalizeUpdateFeedUrl(b.desktop_update_feed_url, feedOpts);
      const desktopUpdateFeedUrl = rawFeed && isAllowedServerFeedUrl(rawFeed, url, feedOpts) ? rawFeed : undefined;
      if (res.ok && desktopUpdateFeedUrl) {
        this.serverFeedUrls.set(url, desktopUpdateFeedUrl);
        if (this.getActiveServer()?.url === url) this.applyUpdateFeedUrl(desktopUpdateFeedUrl, "server");
      }
      const versionSkew = res.ok ? classifyVersionSkew(this.electron.app.getVersion(), minDesktopVersion, hardBlockBelow) : undefined;
      return {
        ok: res.ok, reachable: true, healthy: res.ok, url, status: res.status, latencyMs: Date.now() - t0,
        ...(b.brand_name ? { brandName: b.brand_name } : {}),
        ...(serverVersion ? { version: serverVersion, serverVersion } : {}),
        ...(minDesktopVersion ? { minDesktopVersion } : {}),
        ...(hardBlockBelow ? { hardBlockBelow } : {}),
        ...(desktopUpdateFeedUrl ? { desktopUpdateFeedUrl } : {}),
        ...(versionSkew ? { versionSkew } : {}),
        ...(!res.ok ? { errorCode: `HTTP_${res.status}` as DesktopErrorCode, rawDetail: `HTTP ${res.status}` } : {}),
      };
    } catch (err) {
      const e = err as { message?: string; code?: string; cause?: { code?: string; message?: string; errors?: Array<{ code?: string; message?: string }> } };
      const nested = [e?.code, e?.message, e?.cause?.code, e?.cause?.message, ...(e?.cause?.errors ?? []).flatMap((x) => [x?.code, x?.message])].filter(Boolean).join(" ");
      const msg = e?.cause?.message || (err instanceof Error ? err.message : String(err));
      const certError = /cert|tls|ssl|self[- ]signed|unable to verify|DEPTH_ZERO_SELF_SIGNED|ERR_TLS/i.test(nested);
      const errorCode: DesktopErrorCode = certError ? "CERT_SELF_SIGNED" : /ECONNREFUSED/i.test(nested) ? "ECONNREFUSED" : /ENOTFOUND|EAI_AGAIN/i.test(nested) ? "ENOTFOUND" : /timeout|abort|ETIMEDOUT/i.test(nested) ? "TIMEOUT" : "SERVER_UNREACHABLE";
      return { ok: false, reachable: false, healthy: false, url, latencyMs: Date.now() - t0, errorCode, rawDetail: msg, certError };
    }
  }

  private async setComputeNodeEnabled(enabled: boolean, serverId?: string): Promise<ComputeNodeSnapshot> {
    if (this.edgeSupervisor?.isRunning) {
      const res = await this.edgeSupervisor.setNodeEnabled(enabled, serverId ?? this.state.activeServerId ?? undefined);
      this.applyComputeSnapshot(res as Partial<ComputeNodeSnapshot>);
    } else {
      this.applyComputeSnapshot({ enabled, state: enabled ? "running" : "stopped" });
    }
    this.trayController.update(this.buildTrayState());
    this.pushChromeState();
    return this.computeSnapshot;
  }

  private async getServerCapabilities(serverId: string): Promise<ServerCapabilitiesIPC> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    const binding = this.edgeSupervisor?.isRunning ? await this.edgeSupervisor.getNodeBinding(serverId).catch(() => null) : null;
    const secureOrigin = srv ? srv.url.startsWith("https://") || /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(srv.url) : true;
    return {
      serverId, bound: Boolean(binding?.bound), ...(binding?.nodeSlug ? { nodeSlug: binding.nodeSlug } : {}),
      wsState: binding?.wsState ?? "disconnected", computeEnabled: this.computeSnapshot.enabled && Boolean(binding?.bound),
      ...(!binding?.bound ? { computeError: "NODE_UNBOUND" } : !secureOrigin ? { computeError: "INSECURE_ORIGIN" } : {}),
      secureOrigin, localCapabilities: { ...this.state.capabilities }, allowedRoots: [...this.state.allowedRoots],
    };
  }

  private async setServerComputeEnabled(serverId: string, enabled: boolean): Promise<ServerCapabilitiesIPC> { await this.setComputeNodeEnabled(enabled, serverId).catch(() => {}); return this.getServerCapabilities(serverId); }
  private async getServersComputeSummary(): Promise<ServerComputeSummaryIPC[]> {
    return Promise.all(this.state.servers.map(async (s) => { const c = await this.getServerCapabilities(s.id); return { serverId: s.id, bound: c.bound, computeEnabled: c.computeEnabled, wsState: c.wsState, activeSlots: this.computeSnapshot.activeSlots }; }));
  }
  private async detectLocalDevServers(): Promise<ServerProbeResult[]> {
    return (await Promise.all(["http://127.0.0.1:8080", "http://127.0.0.1:18080"].map((u) => this.probeServer(u, { timeoutMs: 800 })))).filter((r) => r.ok);
  }
  private async getCompanionConfig(serverId?: string): Promise<CompanionConfigIPC> {
    const mode: CompanionPolicyMode = this.state.companionMode === "locked" ? "locked" : "follow_active";
    const targetId = serverId ?? (mode === "locked" ? this.state.companionLockedServerId : this.state.activeServerId) ?? undefined;
    const status = this.edgeSupervisor?.isRunning
      ? await this.edgeSupervisor.getCompanionStatus(targetId).catch(() => ({ activeServerUrl: null, activeServerName: null, targets: [] }))
      : { activeServerUrl: this.getActiveServer()?.url ?? null, activeServerName: this.getActiveServer()?.name ?? null, targets: [] };
    return { mode, lockedServerId: this.state.companionLockedServerId ?? null, status };
  }
  private syncCompanion(input?: CompanionSyncInput) { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor.syncCompanion(input) : Promise.resolve({ ok: false, errorCode: "EDGE_UNAVAILABLE" as const, targets: [] }); }
  private unsyncCompanion(targets?: readonly string[]) { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor.unsyncCompanion(targets) : Promise.resolve({ ok: false, errorCode: "EDGE_UNAVAILABLE" as const, targets: [] }); }
  private fileCacheDir(): string { return path.join(this.userDataDir, "file-cache"); }
  private walkFileCache(unlink: boolean): { files: number; bytes: number; cacheDir: string } {
    const cacheDir = this.fileCacheDir(); let files = 0; let bytes = 0;
    if (fs.existsSync(cacheDir)) {
      for (const f of fs.readdirSync(cacheDir)) {
        const fp = path.join(cacheDir, f); const st = fs.statSync(fp);
        if (st.isFile()) { files++; bytes += st.size; if (unlink) fs.unlinkSync(fp); }
      }
    }
    return { files, bytes, cacheDir };
  }
  private getFileCacheStats(): FileCacheStats {
    const { files, bytes, cacheDir } = this.walkFileCache(false);
    return { fileCount: files, totalBytes: bytes, maxBytes: this.maxFileCacheBytes, cacheDir };
  }
  private clearFileCache() {
    const { files, bytes } = this.walkFileCache(true);
    return { ok: true, clearedFiles: files, freedBytes: bytes };
  }

  private evictFileCacheBudget(cacheDir: string, keepPath: string): void {
    const entries = fs.readdirSync(cacheDir)
      .map((f) => { const p = path.join(cacheDir, f); const st = fs.statSync(p); return { p, size: st.size, mtimeMs: st.mtimeMs, isFile: st.isFile() }; })
      .filter((e) => e.isFile);
    let total = entries.reduce((sum, e) => sum + e.size, 0);
    if (total <= this.maxFileCacheBytes) return;
    for (const e of entries.sort((a, b) => a.mtimeMs - b.mtimeMs)) {
      if (total <= this.maxFileCacheBytes) break;
      if (e.p === keepPath) continue;
      try { fs.unlinkSync(e.p); total -= e.size; } catch { /* ignore */ }
    }
  }

  private async cacheAndOpenFile(srv: ServerSummary, input: CacheOpenFileInput): Promise<CacheOpenFileResult> {
    if (!isAllowedNavigation(input.url, srv.url)) return { ok: false, errorCode: "ORIGIN_MISMATCH" };
    if (input.sha256 !== undefined && !SHA256_HEX_RE.test(input.sha256)) return { ok: false, errorCode: "INVALID_INPUT", rawDetail: "invalid_sha256" };
    const expectedSha = input.sha256?.toLowerCase();
    const rawCacheDir = path.resolve(this.fileCacheDir());
    fs.mkdirSync(rawCacheDir, { recursive: true, mode: 0o700 });
    const cacheDir = fs.realpathSync(rawCacheDir);
    const safeName = path.basename(input.filename).replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "") || "download";
    const key = `${(expectedSha ?? crypto.createHash("sha256").update(input.url).digest("hex")).slice(0, 16)}-${safeName}`;
    const localPath = path.resolve(cacheDir, key);
    if (!isPathWithinRoot(localPath, cacheDir) || path.dirname(localPath) !== cacheDir) return { ok: false, errorCode: "INVALID_INPUT", rawDetail: "path_traversal" };
    let fromCache = fs.existsSync(localPath);
    if (fromCache && expectedSha && crypto.createHash("sha256").update(fs.readFileSync(localPath)).digest("hex") !== expectedSha) { fs.unlinkSync(localPath); fromCache = false; }
    if (!fromCache) {
      const res = await this.partitionFetch(srv.id)(input.url);
      if (!res.ok) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: `HTTP_${res.status}` };
      if (res.url && !isAllowedNavigation(res.url, srv.url)) { void res.body?.cancel?.(); return { ok: false, errorCode: "ORIGIN_MISMATCH" }; }
      const cl = Number(res.headers?.get?.("content-length") ?? "");
      if (Number.isFinite(cl) && cl > this.maxCacheFileBytes) { void res.body?.cancel?.(); return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" }; }
      const tmpPath = `${localPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
      const hasher = expectedSha ? crypto.createHash("sha256") : null;
      let fd: number | null = null; let written = 0;
      try {
        fd = fs.openSync(tmpPath, "wx", 0o600);
        if (res.body && typeof res.body.getReader === "function") {
          const reader = res.body.getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
            written += chunk.byteLength;
            if (written > this.maxCacheFileBytes) { await reader.cancel().catch(() => {}); return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" }; }
            hasher?.update(chunk); fs.writeSync(fd, chunk);
          }
        } else {
          const buf = Buffer.from(await res.arrayBuffer());
          if (buf.byteLength > this.maxCacheFileBytes) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" };
          written = buf.byteLength; hasher?.update(buf); fs.writeSync(fd, buf);
        }
        fs.closeSync(fd); fd = null;
        if (expectedSha && hasher!.digest("hex") !== expectedSha) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "sha256_mismatch" };
        fs.renameSync(tmpPath, localPath); this.evictFileCacheBudget(cacheDir, localPath);
      } finally {
        if (fd !== null) { try { fs.closeSync(fd); } catch { /* ignore */ } }
        if (fs.existsSync(tmpPath)) { try { fs.unlinkSync(tmpPath); } catch { /* ignore */ } }
      }
    }
    if (input.revealOnly || !isSafeOpenableFilename(safeName)) this.electron.shell.showItemInFolder?.(localPath);
    else await this.electron.shell.openPath?.(localPath);
    return { ok: true, localPath, fromCache, sizeBytes: fs.statSync(localPath).size };
  }

  private async retrySpooledAudio(srv: ServerSummary, rawId: string): Promise<{ ok: boolean; id: string; meeting?: unknown; errorCode?: DesktopErrorCode; rawDetail?: string }> {
    const id = rawId.trim();
    if (!id || !/^[A-Za-z0-9_-]{1,128}$/.test(id)) return { ok: false, id, errorCode: "INVALID_INPUT" };
    const edge = this.runningEdge;
    if (!edge) return { ok: false, id, errorCode: "EDGE_UNAVAILABLE" };
    try {
      const entry = (await edge.listSpooledAudio(srv.id)).entries.find((e) => e.id === id);
      if (!entry) return { ok: false, id, errorCode: "SERVER_NOT_FOUND", rawDetail: "spooled_audio_not_found" };
      const spoolRoot = path.resolve(edge.dataDir || path.join(this.userDataDir, "edge"), "recordings", "spool");
      const safeSrvDir = path.basename(entry.serverId || srv.id);
      const safeFile = path.basename(entry.filename);
      const audioPath = path.resolve(spoolRoot, safeSrvDir, safeFile);
      if (safeSrvDir !== (entry.serverId || srv.id) || safeSrvDir === "." || safeSrvDir === ".." || safeFile !== entry.filename || !isPathWithinRoot(audioPath, spoolRoot) || !fs.existsSync(audioPath) || !fs.statSync(audioPath).isFile()) {
        return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "spooled_audio_missing" };
      }
      const mime = entry.mimeType || "audio/wav";
      const form = new FormData();
      form.append("file", new Blob([fs.readFileSync(audioPath)], { type: mime }), safeFile);
      for (const [k, v] of [["title", entry.title?.trim() || safeFile], ["filename", safeFile], ["mime_type", mime], ["source", "audio_ingest"], ["consent_ack", "true"], ["retention_policy", "keep"], ["auto_enhance", "true"], ["async", "true"]] as const) form.append(k, v);
      const slug = entry.spaceSlug?.trim() || "personal";
      const res = await this.partitionFetch(srv.id)(`${srv.url}/api/v1/spaces/${encodeURIComponent(slug)}/meetings/transcribe`, { method: "POST", headers: { Origin: srv.url, Referer: `${srv.url}/` }, body: form });
      if (res.url && !isAllowedNavigation(res.url, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
      if (!res.ok) return { ok: false, id, errorCode: `HTTP_${res.status}` as DesktopErrorCode, rawDetail: `HTTP ${res.status}` };
      const meeting = await res.json().catch(() => undefined);
      await edge.deleteSpooledAudio(srv.id, id).catch(() => {});
      return { ok: true, id, ...(meeting !== undefined ? { meeting } : {}) };
    } catch (err) {
      return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: err instanceof Error ? err.message : String(err) };
    }
  }

  private async updateLocalCapabilities(patch: LocalCapabilitiesPatch): Promise<LocalCapabilities> {
    this.state.capabilities = { ...this.state.capabilities, ...patch };
    this.saveState();
    await this.runningEdge?.setLocalCapabilities(this.state.capabilities).catch(() => {});
    return { ...this.state.capabilities };
  }

  private allowedRootsSnapshot(): AllowedRootsSnapshot {
    return { allowedRoots: [...this.state.allowedRoots], count: this.state.allowedRoots.length, failClosed: this.state.allowedRoots.length === 0 };
  }

  private async saveAllowedRoots(next: string[]): Promise<AllowedRootsSnapshot> {
    this.state.allowedRoots = next;
    this.saveState();
    await this.runningEdge?.setAllowedRoots(next).catch(() => {});
    return this.allowedRootsSnapshot();
  }

  private async selectAllowedRootViaDialog(): Promise<SelectAllowedRootResult> {
    if (!this.electron.dialog) return { canceled: true, snapshot: this.allowedRootsSnapshot() };
    const picked = await this.electron.dialog.showOpenDialog({ properties: ["openDirectory"] });
    if (picked.canceled || !picked.filePaths[0]) return { canceled: true, snapshot: this.allowedRootsSnapshot() };
    const dir = picked.filePaths[0];
    const snapshot = this.state.allowedRoots.includes(dir) ? this.allowedRootsSnapshot() : await this.saveAllowedRoots([...this.state.allowedRoots, dir]);
    return { canceled: false, selectedPath: dir, snapshot };
  }

  private removeAllowedRoot(dirPath: string): Promise<AllowedRootsSnapshot> {
    return this.saveAllowedRoots(this.state.allowedRoots.filter((r) => r !== dirPath));
  }

  private buildTrayState() { return { brandName: "FDBase", servers: this.state.servers, activeServerId: this.state.activeServerId, computeNode: this.computeSnapshot, updateState: this.updateState, locale: this.electron.app.getLocale?.() ?? "en" }; }
  private buildChromeState(): ChromeStateIPC {
    const a = this.getActiveServer();
    const wc = this.activeServerWc();
    return {
      serverId: a?.id ?? null, serverTitle: a ? this.serverTitle(a) : "FDBase", serverOrigin: a?.url ?? null,
      ...(a?.envColor ? { envColor: a.envColor } : {}), hasPinnedCert: Boolean(a?.pinnedCertSpkiSha256),
      canGoBack: Boolean(wc?.canGoBack?.()), canGoForward: Boolean(wc?.canGoForward?.()), isLoading: Boolean(wc?.isLoading?.()),
      computeEnabled: this.computeSnapshot.enabled, wsState: this.resolveChromeWsState(),
      activeSlots: this.computeSnapshot.activeSlots, ...this.uiThemeMeta(), platform: process.platform,
    };
  }
  private pushChromeState(): void { this.sendTo(this.chromeView, SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, this.buildChromeState()); }

  private installAppMenu(): void {
    if (!this.electron.Menu.setApplicationMenu) return;
    const isZh = this.isZhLocale();
    const tpl: MenuItemConstructorOptions[] = [
      {
        label: "FDBase",
        submenu: [
          { label: isZh ? "偏好设置…" : "Preferences…", accelerator: "CmdOrCtrl+,", click: () => this.openShellRoute("/preferences") },
          { label: isZh ? "检查更新…" : "Check for Updates…", click: () => { this.showMainWindow(); this.openShellRoute("/preferences", "general"); void this.checkForUpdates(); } },
          { label: isZh ? "切换工作台…" : "Switch Workspace…", accelerator: "CmdOrCtrl+Shift+S", click: () => this.openShellRoute("/") },
          { type: "separator" },
          { label: isZh ? "退出 FDBase" : "Quit FDBase", accelerator: "CmdOrCtrl+Q", click: () => void this.quitCleanly() },
        ],
      },
      { role: "editMenu" }, { role: "viewMenu" }, { role: "windowMenu" },
    ];
    this.electron.Menu.setApplicationMenu(this.electron.Menu.buildFromTemplate(tpl));
  }

  private loadState(): PersistedShellState {
    const defPrefs: DesktopAppPreferences = { launchAtLogin: false, minimizeToTray: true, showTopChrome: true, quickCaptureEnabled: true, autoUpdateEnabled: true, offlineMode: false };
    try {
      const r = JSON.parse(fs.readFileSync(this.statePath, "utf8")) as Partial<PersistedShellState>;
      return {
        deviceId: r.deviceId || crypto.randomBytes(8).toString("hex"), activeServerId: r.activeServerId ?? null,
        servers: Array.isArray(r.servers) ? r.servers : [], preferences: { ...defPrefs, ...r.preferences },
        capabilities: { ...DEFAULT_LOCAL_CAPABILITY_FLAGS, ...r.capabilities }, allowedRoots: Array.isArray(r.allowedRoots) ? r.allowedRoots : [],
        companionMode: r.companionMode, companionLockedServerId: r.companionLockedServerId ?? null,
      };
    } catch {
      return { deviceId: crypto.randomBytes(8).toString("hex"), activeServerId: null, servers: [], preferences: defPrefs, capabilities: { ...DEFAULT_LOCAL_CAPABILITY_FLAGS }, allowedRoots: [] };
    }
  }

  private saveState(): void { fs.mkdirSync(this.userDataDir, { recursive: true }); fs.writeFileSync(this.statePath, JSON.stringify(this.state, null, 2), { mode: 0o600 }); }
}

export async function bootstrapElectronMain(): Promise<FDBaseDesktopApp | null> {
  const proc = process as NodeJS.Process & { type?: string };
  if (typeof process === "undefined" || !(process.versions && "electron" in process.versions) || proc.type !== "browser") return null;
  const [{ default: log }, { default: electronUpdater }, electron] = await Promise.all([
    import("electron-log/main.js"),
    import("electron-updater"),
    import("electron"),
  ]);
  log.initialize();
  electron.app.setName("FDBase");
  electron.protocol.registerSchemesAsPrivileged([
    { scheme: SHELL_APP_SCHEME, privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
  ]);
  const app = new FDBaseDesktopApp(electron as unknown as ElectronRuntimeLike, {
    logger: log,
    autoUpdater: electronUpdater.autoUpdater as AutoUpdaterLike,
  });
  app.start();
  return app;
}

void bootstrapElectronMain();
