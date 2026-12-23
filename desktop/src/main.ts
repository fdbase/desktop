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
import log from "electron-log/main.js";
import electronUpdater from "electron-updater";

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
  type VersionSkewStatus,
} from "./ipc-types.js";
import { DesktopOidcLoopbackManager } from "./oidc-loopback.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "./preload-quick-capture.js";
import { REMOTE_IPC_CHANNELS } from "./preload-remote.js";
import { SHELL_IPC_CHANNELS } from "./preload-shell.js";
import {
  buildSecureWebPreferences, classifyFDBDeepLink, computeCertSpkiSha256, extractFDBDeepLinkFromArgv,
  isAllowedNavigation, isPathWithinRoot, isSafeExternalUrl, isSafeOpenableFilename, isShellAppOrigin,
  normalizeServerOrigin, normalizeSpkiFingerprint, normalizeUpdateFeedUrl, resolveDeepLinkUrl,
  SHA256_HEX_RE, SHELL_APP_ORIGIN, SHELL_APP_SCHEME, type ParsedFDBDeepLink,
} from "./security.js";
import { DesktopTrayController, type MenuApiLike, type NativeImageLike, type TrayLike } from "./tray.js";

export const TONE_WINDOW_BG_LIGHT = "#ffffff";
export const TONE_WINDOW_BG_DARK = "#0a0a0b";
export const DEFAULT_MAX_ACTIVE_SERVER_VIEWS = 2;
const TOP_CHROME_HEIGHT = 36;
const QUICK_CAPTURE_ACCELERATOR = "Alt+Space";
const DEFAULT_LOCAL_SERVER_URL = "http://127.0.0.1:8080";
const ALLOWED_PERMISSIONS = new Set(["notifications", "clipboard-sanitized-write", "media"]);
const MIME_TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2", ".json": "application/json; charset=utf-8" };

export const resolveWindowBackgroundColor = (dark = false): string => (dark ? TONE_WINDOW_BG_DARK : TONE_WINDOW_BG_LIGHT);
export const serverPartitionForId = (serverId: string): string => `persist:fdbase-srv-${serverId}`;
const ipcErr = (code: DesktopErrorCode, rawDetail?: string): Error => Object.assign(new Error(rawDetail ? `[${code}] ${rawDetail}` : `[${code}]`), { code });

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

export interface FDBaseDesktopAppOptions {
  readonly userDataDir?: string; readonly shellPreloadPath?: string; readonly remotePreloadPath?: string;
  readonly quickCapturePreloadPath?: string; readonly launcherDir?: string; readonly edgeSupervisor?: EdgeSupervisor;
  readonly autoUpdater?: AutoUpdaterLike; readonly disableEdgeSidecar?: boolean; readonly seedDefaultLocalServer?: boolean;
  readonly maxActiveServerViews?: number;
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
    this.userDataDir = opts.userDataDir ?? electron.app.getPath("userData");
    this.statePath = path.join(this.userDataDir, "shell-state.json");
    this.state = this.loadState();

    if (opts.seedDefaultLocalServer && this.state.servers.length === 0) {
      const now = new Date().toISOString();
      this.state.servers.push({ id: "local", name: "Local FDBase", url: DEFAULT_LOCAL_SERVER_URL, trustLevel: "standard", hasToken: false, createdAt: now, updatedAt: now });
      this.state.activeServerId = "local";
      this.saveState();
    }

    this.edgeSupervisor = opts.disableEdgeSidecar
      ? null
      : (opts.edgeSupervisor ?? new EdgeSupervisor({ appVersion: electron.app.getVersion(), dataDir: path.join(this.userDataDir, "edge"), isPackaged: Boolean(electron.app.isPackaged), logger: log }));
    this.autoUpdater = opts.autoUpdater ?? (electronUpdater.autoUpdater as AutoUpdaterLike);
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
    } catch (err) { log.error("Failed to start fdbase-edge sidecar:", err); }
  }

  private async syncStateToEdge(): Promise<void> {
    if (!this.edgeSupervisor?.isRunning) return;
    const tasks: Promise<unknown>[] = this.state.servers.map((srv) =>
      this.edgeSupervisor!.addServer({ id: srv.id, name: srv.name, url: srv.url, ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) }).catch(() => {}),
    );
    tasks.push(this.edgeSupervisor.setLocalCapabilities(this.state.capabilities).catch(() => {}));
    if (this.state.allowedRoots.length > 0) tasks.push(this.edgeSupervisor.setAllowedRoots(this.state.allowedRoots).catch(() => {}));
    await Promise.all(tasks);
  }

  private bindEdgeEvents(): void {
    if (!this.edgeSupervisor) return;
    for (const u of this.unsubEdge) u();
    this.unsubEdge = [
      this.edgeSupervisor.onAudioLevel((frame: RecordingLevelFrame) => {
        const active = this.getActiveServer();
        const wc = active ? (this.serverViews.get(active.id)?.webContents as WebContentsLike | undefined) : undefined;
        if (wc && !wc.isDestroyed?.()) wc.send(REMOTE_IPC_CHANNELS.EVENT_RECORDING_LEVEL, frame);
      }),
      this.edgeSupervisor.onLocalRunEvent((ev: LocalRunEvent) => {
        const active = this.getActiveServer();
        const wc = active ? (this.serverViews.get(active.id)?.webContents as WebContentsLike | undefined) : undefined;
        if (wc && !wc.isDestroyed?.()) wc.send(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_EVENT, ev);
      }),
      this.edgeSupervisor.onEvent((ev: EdgeEventMessage) => {
        if (ev.kind === "compute_node_state" && ev.payload && typeof ev.payload === "object") {
          this.computeSnapshot = { ...this.computeSnapshot, ...(ev.payload as Partial<ComputeNodeSnapshot>) };
          this.trayController.update(this.buildTrayState());
          this.pushChromeState();
          for (const view of this.serverViews.values()) {
            const wc = view.webContents as WebContentsLike;
            if (!wc.isDestroyed?.()) wc.send(REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, this.computeSnapshot);
          }
        } else if ((ev.kind === "audio_recording_state" || ev.kind === "recording_state") && ev.payload && typeof ev.payload === "object") {
          const active = Boolean((ev.payload as { active?: boolean }).active);
          if (active) this.isRecordingActive = true;
          else this.handleRecordingStopped();
        }
      }),
    ];
  }

  private isOfflineUpdateMode(): boolean { return Boolean(this.state.preferences.offlineMode || process.env["FDBASE_OFFLINE_MODE"] === "true"); }
  private isUpdateDisabled(): boolean { return this.isOfflineUpdateMode() || this.state.preferences.autoUpdateEnabled === false; }
  getUpdateState(): DesktopUpdateState { return { ...this.updateState }; }

  private setUpdateState(patch: Partial<DesktopUpdateState>): void {
    this.updateState = { ...this.updateState, ...patch, currentVersion: this.electron.app.getVersion(), autoUpdateEnabled: this.state.preferences.autoUpdateEnabled !== false, offlineMode: this.isOfflineUpdateMode() };
    for (const v of [this.shellView, this.chromeView, ...this.serverViews.values()]) {
      const wc = v?.webContents as WebContentsLike | undefined;
      if (wc && !wc.isDestroyed?.()) wc.send(SHELL_IPC_CHANNELS.EVENT_UPDATE_STATE, this.updateState);
    }
    this.trayController.update(this.buildTrayState());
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
    bind("checking-for-update", () => this.setUpdateState({ status: "checking", errorCode: undefined, rawDetail: undefined, error: undefined, lastCheckedAt: new Date().toISOString() }));
    bind("update-available", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) =>
      this.setUpdateState({ status: "available", availableVersion: i?.version, releaseDate: i?.releaseDate, releaseNotes: notesText(i?.releaseNotes), errorCode: undefined, rawDetail: undefined, error: undefined }));
    bind("update-not-available", () => this.setUpdateState({ status: "not_available", availableVersion: undefined, progressPercent: undefined, errorCode: undefined, rawDetail: undefined, error: undefined }));
    bind("download-progress", (p?: { percent?: number; bytesPerSecond?: number; transferred?: number; total?: number }) =>
      this.setUpdateState({ status: "downloading", progressPercent: Math.round((p?.percent ?? 0) * 10) / 10, bytesPerSecond: p?.bytesPerSecond, transferredBytes: p?.transferred, totalBytes: p?.total }));
    bind("update-downloaded", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) =>
      this.setUpdateState({ status: "downloaded", availableVersion: i?.version ?? this.updateState.availableVersion, releaseDate: i?.releaseDate ?? this.updateState.releaseDate, releaseNotes: notesText(i?.releaseNotes) ?? this.updateState.releaseNotes, progressPercent: 100, errorCode: undefined, rawDetail: undefined, error: undefined }));
    bind("error", (err?: unknown) => this.setUpdateState({ status: "error", errorCode: "UPDATE_FAILED", rawDetail: err instanceof Error ? err.message : String(err ?? ""), error: undefined }));
  }

  applyUpdateFeedUrl(overrideUrl?: string, sourceHint?: "server" | "custom"): void {
    const override = normalizeUpdateFeedUrl(overrideUrl);
    const custom = normalizeUpdateFeedUrl(this.state.preferences.customUpdateFeedUrl);
    const active = this.getActiveServer();
    const serverFeed = active ? this.serverFeedUrls.get(active.url) : undefined;
    const url = override ?? custom ?? serverFeed;
    const feedSource: DesktopUpdateState["feedSource"] = override
      ? (sourceHint ?? ([...this.serverFeedUrls.values()].includes(override) ? "server" : "custom"))
      : custom ? "custom" : serverFeed ? "server" : "default";
    if (url && url !== this.appliedFeedUrl) {
      this.autoUpdater?.setFeedURL?.({ provider: "generic", url });
      this.appliedFeedUrl = url;
    }
    if (this.updateState.feedUrl !== url || this.updateState.feedSource !== feedSource) {
      this.setUpdateState({ feedUrl: url, feedSource });
    }
  }

  async checkForUpdates(opts?: UpdateCheckOptions): Promise<DesktopUpdateState> {
    if (this.isUpdateDisabled()) { this.setUpdateState({ status: "disabled", errorCode: undefined, rawDetail: undefined, error: undefined }); return this.getUpdateState(); }
    this.applyUpdateFeedUrl(opts?.feedUrl);
    this.setUpdateState({ status: "checking", errorCode: undefined, rawDetail: undefined, error: undefined, lastCheckedAt: new Date().toISOString() });
    try { await (this.autoUpdater?.checkForUpdates?.() ?? this.autoUpdater?.checkForUpdatesAndNotify?.()); }
    catch (err) { this.setUpdateState({ status: "error", errorCode: "UPDATE_FAILED", rawDetail: err instanceof Error ? err.message : String(err), error: undefined }); }
    return this.getUpdateState();
  }

  async downloadUpdate(): Promise<DesktopUpdateState> {
    if (this.isUpdateDisabled()) { this.setUpdateState({ status: "disabled", errorCode: undefined, rawDetail: undefined, error: undefined }); return this.getUpdateState(); }
    if (this.updateState.status === "downloaded") return this.getUpdateState();
    this.setUpdateState({ status: "downloading", errorCode: undefined, rawDetail: undefined, error: undefined, progressPercent: this.updateState.progressPercent ?? 0 });
    try { await this.autoUpdater?.downloadUpdate?.(); }
    catch (err) { this.setUpdateState({ status: "error", errorCode: "UPDATE_FAILED", rawDetail: err instanceof Error ? err.message : String(err), error: undefined }); }
    return this.getUpdateState();
  }

  private async isMeetingRecordingActive(): Promise<boolean> {
    if (this.edgeSupervisor?.isRunning && typeof this.edgeSupervisor.getAudioStatus === "function") {
      try { this.isRecordingActive = Boolean((await this.edgeSupervisor.getAudioStatus())?.active); return this.isRecordingActive; }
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

  async quitCleanly(): Promise<void> {
    this.isQuitting = true;
    await this.shutdown();
    this.electron.app.quit();
  }

  async shutdown(): Promise<void> {
    this.oidcManager.cancelAll("Application shutting down");
    this.electron.globalShortcut?.unregister(QUICK_CAPTURE_ACCELERATOR);
    for (const u of this.unsubEdge) u();
    this.unsubEdge = [];
    for (const u of this.unsubUpdater) u();
    this.unsubUpdater = [];
    this.trayController.destroy();
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) this.quickCaptureWindow.destroy();
    this.quickCaptureWindow = null;
    if (this.edgeSupervisor) await this.edgeSupervisor.shutdown();
  }

  /** Exchanges a desktop Bearer token for a one-time web ticket and installs the HttpOnly session cookie in the server partition. */
  async exchangeWebSessionTicket(serverId: string, desktopBearerToken: string): Promise<boolean> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    if (!srv) return false;
    const part = this.electron.session?.fromPartition(serverPartitionForId(srv.id));
    const fetcher = part?.fetch?.bind(part) ?? globalThis.fetch;
    const mintRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket`, {
      method: "POST",
      headers: { Authorization: `Bearer ${desktopBearerToken}`, Accept: "application/json" },
    });
    if (!mintRes.ok) return false;
    const { ticket } = (await mintRes.json()) as { ticket?: string };
    if (!ticket) return false;
    const exRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket/exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: srv.url },
      body: JSON.stringify({ ticket }),
    });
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

  private ensureShellView(): WebContentsView {
    if (this.shellView && !(this.shellView.webContents as WebContentsLike).isDestroyed?.()) return this.shellView;
    const preload = this.opts.shellPreloadPath ?? path.join(moduleDir(), "preload-shell.cjs");
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(preload, "fdbase-shell") });
    const wc = view.webContents as WebContentsLike;
    this.hardenWebContents(wc, isShellAppOrigin);
    void wc.loadURL(`${SHELL_APP_ORIGIN}/`);
    this.shellView = view;
    return view;
  }

  private ensureChromeView(): WebContentsView | null {
    if (this.state.preferences.showTopChrome === false) return null;
    if (this.chromeView && !(this.chromeView.webContents as WebContentsLike).isDestroyed?.()) return this.chromeView;
    const preload = this.opts.shellPreloadPath ?? path.join(moduleDir(), "preload-shell.cjs");
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(preload, "fdbase-shell") });
    const wc = view.webContents as WebContentsLike;
    this.hardenWebContents(wc, isShellAppOrigin);
    void wc.loadURL(`${SHELL_APP_ORIGIN}/chrome.html`);
    this.chromeView = view;
    return view;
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
      try { this.baseWindow.contentView.removeChildView(view); } catch { /* ignore */ }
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
    if (existing && !(existing.webContents as WebContentsLike).isDestroyed?.()) {
      this.touchServerView(server.id, existing);
      return existing;
    }
    if (existing) this.disposeServerView(server.id, existing);
    const partition = serverPartitionForId(server.id);
    const part = this.electron.session?.fromPartition(partition);
    part?.setPermissionRequestHandler?.((_wc, perm, cb, details) => {
      cb((!details?.requestingUrl || isAllowedNavigation(details.requestingUrl, server.url)) && ALLOWED_PERMISSIONS.has(perm));
    });
    this.attachPartitionTlsPinning(server);

    const preload = this.opts.remotePreloadPath ?? path.join(moduleDir(), "preload-remote.cjs");
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(preload, partition) });
    const wc = view.webContents as WebContentsLike;
    if (typeof wc.id === "number") this.wcToServerId.set(wc.id, server.id);

    this.hardenWebContents(wc, (u) => isAllowedNavigation(u, server.url));
    wc.on("did-fail-load", (_e: unknown, code: number, desc: string, _u: string, main: boolean) => {
      if (main && code !== -3) {
        this.offlineState = { serverId: server.id, serverName: server.alias || server.name, serverUrl: server.url, errorCode: code, errorDescription: desc, failedAt: new Date().toISOString() };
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
    if (this.activeAttachedView && this.activeAttachedView !== view) {
      try { win.contentView.removeChildView(this.activeAttachedView); } catch { /* ignore */ }
    }
    const chrome = mode === "server" ? this.ensureChromeView() : null;
    if (chrome) { try { win.contentView.addChildView(chrome); } catch { /* ignore */ } }
    else if (this.chromeView) { try { win.contentView.removeChildView(this.chromeView); } catch { /* ignore */ } }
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
    this.baseWindow?.setTitle(server.alias || server.name);
    this.applyUpdateFeedUrl();
    this.trayController.update(this.buildTrayState());
  }

  private openShellRoute(route: ShellRoutePath, tab?: string): void {
    const view = this.ensureShellView();
    this.attachView(view, "shell");
    (view.webContents as WebContentsLike).send(SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, { path: route, ...(tab ? { tab } : {}) });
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
    return {
      serverName: active ? active.alias || active.name : "FDBase",
      serverOrigin: active?.url ?? "",
      themeSource: this.state.preferences.themeSource ?? "system",
      shouldUseDarkColors: Boolean(this.electron.nativeTheme?.shouldUseDarkColors),
      locale: this.electron.app.getLocale?.() ?? "en",
      hasClipboardText: Boolean(clip.text),
      hasClipboardImage: Boolean(clip.imageDataUrl),
    };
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
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed() && this.quickCaptureWindow.isVisible()) {
      this.quickCaptureWindow.hide();
      return false;
    }
    return this.openQuickCapture();
  }

  private async handleQuickCaptureSubmit(input: QuickCaptureSubmitInput): Promise<QuickCaptureSubmitResult> {
    const active = this.getActiveServer();
    if (!active) return { ok: false, errorCode: "NO_ACTIVE_SERVER" };
    if (input.mode === "note") {
      const part = this.electron.session?.fromPartition(serverPartitionForId(active.id));
      const fetcher = part?.fetch?.bind(part) ?? globalThis.fetch;
      try {
        const res = await fetcher(`${active.url}/api/v1/spaces/${encodeURIComponent(input.spaceSlug || "personal")}/notes`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: active.url },
          body: JSON.stringify({ title: input.title || input.text.slice(0, 60), content: input.text }),
        });
        if (res.ok) { this.quickCaptureWindow?.hide(); return { ok: true, code: "SAVED" }; }
      } catch { /* fall through */ }
    }
    const route = input.mode === "agent" ? `/hub?prompt=${encodeURIComponent(input.text)}` : input.mode === "task" ? `/projects?quickTask=${encodeURIComponent(input.text)}` : "/spaces";
    this.quickCaptureWindow?.hide();
    this.showMainWindow();
    await this.navigateActiveServer(route);
    return { ok: true, code: "OPENED" };
  }

  private registerShellProtocol(): void {
    const launcherDir = path.resolve(this.opts.launcherDir ?? path.join(moduleDir(), "launcher"));
    const handler = (request: Request): Response => {
      if (!isShellAppOrigin(request.url)) return new Response("Forbidden", { status: 403 });
      const p = new URL(request.url).pathname;
      const rel = p === "/" || p === "/confirm-pair" || p === "/offline" || p === "/preferences" ? "index.html" : p.replace(/^\/+/, "");
      if (rel.includes("..") || rel.includes("\\")) return new Response("Forbidden", { status: 403 });
      const filePath = path.resolve(launcherDir, rel);
      if (!filePath.startsWith(`${launcherDir}${path.sep}`)) return new Response("Forbidden", { status: 403 });
      if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) return new Response("Not Found", { status: 404 });
      return new Response(fs.readFileSync(filePath), { status: 200, headers: { "Content-Type": MIME_TYPES[path.extname(filePath).toLowerCase()] ?? "application/octet-stream" } });
    };
    this.electron.protocol?.handle?.(SHELL_APP_SCHEME, handler);
    this.electron.session?.fromPartition("fdbase-shell")?.protocol?.handle?.(SHELL_APP_SCHEME, handler);
  }

  // --- IPC Registration ---

  private assertShellSender(ev: IpcMainInvokeEventLike): void {
    if (!isShellAppOrigin(ev.senderFrame?.url ?? ev.sender?.getURL?.() ?? "")) throw new Error("IPC restricted to fdb-app://shell");
  }

  private resolveRemoteServer(ev: IpcMainInvokeEventLike): ServerSummary {
    const srvId = typeof ev.sender?.id === "number" ? this.wcToServerId.get(ev.sender.id) : this.state.activeServerId;
    const srv = this.state.servers.find((s) => s.id === srvId);
    const url = ev.senderFrame?.url ?? ev.sender?.getURL?.() ?? "";
    if (!srv || !isAllowedNavigation(url, srv.url)) throw new Error("IPC caller origin mismatch");
    return srv;
  }

  private assertTrustedSender(ev: IpcMainInvokeEventLike): "shell" | ServerSummary {
    return isShellAppOrigin(ev.senderFrame?.url ?? ev.sender?.getURL?.() ?? "") ? "shell" : this.resolveRemoteServer(ev);
  }

  private async confirmRemoteAction(title: string, message: string): Promise<boolean> {
    if (!this.electron.dialog?.showMessageBox) return false;
    const res = await this.electron.dialog.showMessageBox({ type: "warning", buttons: ["Allow", "Cancel"], defaultId: 1, cancelId: 1, title, message });
    return res.response === 0;
  }

  private registerIpcHandlers(): void {
    const h = this.electron.ipcMain.handle.bind(this.electron.ipcMain);
    const sh = (ch: string, fn: (...args: unknown[]) => unknown) => h(ch, (ev, ...args) => { this.assertShellSender(ev); return fn(...args); });
    const rm = (ch: string, fn: (srv: ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.resolveRemoteServer(ev), ...args));
    const sr = (ch: string, fn: (caller: "shell" | ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.assertTrustedSender(ev), ...args));
    const S = SHELL_IPC_CHANNELS; const R = REMOTE_IPC_CHANNELS; const Q = QUICK_CAPTURE_IPC_CHANNELS;

    sr(R.GET_APP_INFO, (): DesktopAppInfo => {
      const a = this.getActiveServer();
      return { version: this.electron.app.getVersion(), platform: process.platform, arch: process.arch, shellMode: "thin-rust-edge-shell", hostname: os.hostname(), deviceId: this.state.deviceId, serverId: a?.id ?? null, serverAlias: a ? a.alias || a.name : null, serverOrigin: a?.url ?? null, trustLevel: a?.trustLevel ?? "standard", hasTopChrome: this.state.preferences.showTopChrome !== false, edgeSidecarVersion: this.edgeSupervisor?.sidecarVersion };
    });
    sr(R.GET_ACTIVE_SERVER, () => this.getActiveServer());
    sr(R.OPEN_SERVER_LAUNCHER, () => { this.openShellRoute("/"); return true; });
    sr(R.OPEN_DESKTOP_PREFERENCES, () => { this.openShellRoute("/preferences"); return true; });
    sr(R.OPEN_EXTERNAL, async (_c, u) => { if (!isSafeExternalUrl(String(u))) return false; await this.electron.shell.openExternal(String(u)); return true; });
    sr(R.GET_UPDATE_STATE, () => this.getUpdateState());
    sr(R.UPDATE_CHECK, (caller, o) => {
      const rawFeed = (o as UpdateCheckOptions | undefined)?.feedUrl;
      const norm = normalizeUpdateFeedUrl(rawFeed);
      const safeFeed = norm && (caller === "shell" || isAllowedNavigation(norm, caller.url)) ? norm : undefined;
      return this.checkForUpdates(safeFeed ? { feedUrl: safeFeed } : undefined);
    });
    sr(R.UPDATE_DOWNLOAD, () => this.downloadUpdate());
    sr(R.UPDATE_INSTALL, async (caller) => {
      if (caller !== "shell" && !(await this.confirmRemoteAction("Install FDBase Update", `${caller.alias || caller.name} requested installing the downloaded desktop update.`))) {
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
    sh(S.RETURN_TO_SERVER, async () => { const a = this.getActiveServer(); if (!a) return false; await this.activateServerView(a); return true; });
    sh(S.GET_PENDING_PAIR, () => this.pendingPair);
    sh(S.OPEN_PAIR_LINK, async (u) => { await this.handleDeepLink(String(u)); return true; });
    sh(S.CONFIRM_PAIR, async () => {
      if (!this.pendingPair) return null;
      const p = this.pendingPair;
      this.pendingPair = null;
      const srv = await this.addServer({ name: new URL(p.origin).host, url: p.origin, ...(p.fingerprint ? { pinnedCertSpkiSha256: p.fingerprint } : {}), setActive: true });
      await this.activateServerView(srv);
      return srv;
    });
    sh(S.CANCEL_PAIR, () => { this.pendingPair = null; return true; });
    sh(S.GET_OFFLINE_STATE, () => this.offlineState);
    sh(S.RETRY_ACTIVE_SERVER, async () => { const a = this.getActiveServer(); if (!a) return false; await this.activateServerView(a); return true; });
    sh(S.SET_SERVER_LOCAL_CAPABILITIES, (_sid, p) => this.updateLocalCapabilities(p as LocalCapabilitiesPatch));
    sh(S.SELECT_SERVER_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    sh(S.REMOVE_SERVER_ALLOWED_ROOT, (_sid, d) => this.removeAllowedRoot(String(d)));
    sh(S.GET_SERVER_CAPABILITIES, (sid) => this.getServerCapabilities(String(sid)));
    sh(S.SET_SERVER_COMPUTE_ENABLED, (sid, e) => this.setServerComputeEnabled(String(sid), Boolean(e)));
    sh(S.GET_SERVERS_COMPUTE_SUMMARY, () => this.getServersComputeSummary());
    sh(S.DETECT_LOCAL_DEV_SERVERS, () => this.detectLocalDevServers());
    sh(S.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    sh(S.LIST_WATCH_FOLDERS, async (sid) => {
      const folders = this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.listWatchFolders()).folders : [];
      return typeof sid === "string" && sid.trim() ? folders.filter((f) => f.serverId === sid.trim()) : folders;
    });
    sh(S.ADD_WATCH_FOLDER, async (raw): Promise<AddWatchFolderShellResult> => {
      const i = raw as AddWatchFolderShellInput;
      let localDir = i.localDir;
      if (!localDir && this.electron.dialog) {
        const picked = await this.electron.dialog.showOpenDialog({ properties: ["openDirectory"] });
        if (picked.canceled || !picked.filePaths[0]) {
          return { canceled: true, folders: this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.listWatchFolders()).folders : [] };
        }
        localDir = picked.filePaths[0];
      }
      if (!localDir || !this.edgeSupervisor?.isRunning) return { canceled: true, folders: [] };
      const folder = await this.edgeSupervisor.addWatchFolder({ ...i, localDir });
      return { canceled: false, folder, folders: (await this.edgeSupervisor.listWatchFolders()).folders };
    });
    sh(S.REMOVE_WATCH_FOLDER, async (id) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.deleteWatchFolder(String(id))).deleted : false));
    sh(S.SYNC_WATCH_FOLDER_NOW, (id) => { if (!this.edgeSupervisor?.isRunning) throw ipcErr("EDGE_UNAVAILABLE"); return this.edgeSupervisor.syncWatchFolder(String(id)); });
    sh(S.TOGGLE_WATCH_FOLDER, (id, e) => { if (!this.edgeSupervisor?.isRunning) throw ipcErr("EDGE_UNAVAILABLE"); return this.edgeSupervisor.toggleWatchFolder(String(id), Boolean(e)); });
    sh(S.GET_COMPANION_CONFIG, () => this.getCompanionConfig());
    sh(S.SET_COMPANION_POLICY, (m, l) => { this.state.companionMode = m === "locked" ? "locked" : "follow_active"; this.state.companionLockedServerId = typeof l === "string" ? l : null; this.saveState(); return this.getCompanionConfig(); });
    sh(S.SYNC_COMPANION, (sid) => this.syncCompanion({ ...(typeof sid === "string" && sid ? { serverId: sid } : {}) }));
    sh(S.UNSYNC_COMPANION, () => this.unsyncCompanion());
    sh(S.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    sh(S.CLEAR_FILE_CACHE, () => this.clearFileCache());
    sh(S.SEND_TEST_NOTIFICATION, () => {
      if (!this.electron.Notification) return false;
      const isZh = (this.electron.app.getLocale?.() ?? "").toLowerCase().startsWith("zh");
      new this.electron.Notification({ title: "FDBase", body: isZh ? "桌面通知已正常开启。" : "Desktop notifications are active." }).show();
      return true;
    });
    sh(S.GET_DIAGNOSTICS, () => ({ generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), ...(this.edgeSupervisor?.sidecarVersion ? { sidecarVersion: this.edgeSupervisor.sidecarVersion } : {}), recentEvents: [] }));
    sh(S.EXPORT_DIAGNOSTICS, async () => {
      const snap = { generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), sidecarVersion: this.edgeSupervisor?.sidecarVersion, platform: process.platform, arch: process.arch, serverCount: this.state.servers.length };
      if (this.electron.dialog?.showSaveDialog) {
        const res = await this.electron.dialog.showSaveDialog({ defaultPath: "fdbase-diagnostics.json" });
        if (res.canceled || !res.filePath) return { canceled: true };
        fs.writeFileSync(res.filePath, JSON.stringify(snap, null, 2), { mode: 0o600 });
        return { canceled: false, path: res.filePath };
      }
      return { canceled: true };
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
      const act = (i as ChromeActionInput).action;
      const a = this.getActiveServer();
      const wc = a ? (this.serverViews.get(a.id)?.webContents as WebContentsLike | undefined) : undefined;
      if (act === "back") wc?.goBack?.();
      else if (act === "forward") wc?.goForward?.();
      else if (act === "reload") wc?.reload?.();
      else if (act === "force-reload") wc?.reloadIgnoringCache?.();
      else if (act === "open-launcher") this.openShellRoute("/");
      else if (act === "open-prefs") this.openShellRoute("/preferences");
      else if (act === "switch-server" && (i as ChromeActionInput).serverId) await this.switchServer((i as ChromeActionInput).serverId!);
      return true;
    });
    sh(Q.GET_CONTEXT, () => this.buildQuickCaptureContext());
    sh(Q.READ_CLIPBOARD, () => this.readClipboard());
    sh(Q.SUBMIT, (i) => this.handleQuickCaptureSubmit(i as QuickCaptureSubmitInput));
    sh(Q.HIDE, () => { this.quickCaptureWindow?.hide(); return true; });

    rm(R.GET_SERVER_META, (srv): ServerMetaIPC => ({
      serverId: srv.id, serverOrigin: srv.url, serverAlias: srv.alias || srv.name,
      ...(srv.envColor ? { envColor: srv.envColor } : {}), trustLevel: srv.trustLevel, hasPinnedCert: Boolean(srv.pinnedCertSpkiSha256),
    }));
    rm(R.START_OIDC_LOGIN, (srv, slug): Promise<OidcLoginResult> => this.oidcManager.startLogin({
      serverId: srv.id, origin: srv.url, providerSlug: String(slug),
      openExternal: (u) => this.electron.shell.openExternal(u),
      exchangeCode: async ({ serverId, origin, code, codeVerifier }) => {
        const part = this.electron.session?.fromPartition(serverPartitionForId(serverId));
        const res = await (part?.fetch?.bind(part) ?? globalThis.fetch)(`${origin}/api/v1/auth/oidc/desktop/exchange`, {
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
      if (this.edgeSupervisor?.isRunning) {
        const snap = await this.edgeSupervisor.getNodeStatus().catch(() => null);
        if (snap?.computeNode && typeof snap.computeNode === "object") return { ...this.computeSnapshot, ...(snap.computeNode as Partial<ComputeNodeSnapshot>) };
      }
      return this.computeSnapshot;
    });
    rm(R.SET_COMPUTE_ENABLED, (_srv, e) => this.setComputeNodeEnabled(Boolean(e)));
    rm(R.GET_LOCAL_CAPABILITIES, () => ({ ...this.state.capabilities }));
    rm(R.SET_LOCAL_CAPABILITIES, async (srv, raw) => {
      const p = (raw ?? {}) as LocalCapabilitiesPatch;
      const elevates = (Object.keys(p) as Array<keyof LocalCapabilities>).some((k) => p[k] === true && !this.state.capabilities[k]);
      if (elevates && !(await this.confirmRemoteAction("Allow Local Capabilities", `${srv.alias || srv.name} requested enabling local workstation capabilities.`))) {
        throw ipcErr("PERMISSION_DENIED", "confirmation_required");
      }
      return this.updateLocalCapabilities(p);
    });
    rm(R.LIST_ALLOWED_ROOTS, () => this.allowedRootsSnapshot());
    rm(R.SELECT_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    rm(R.REMOVE_ALLOWED_ROOT, (_srv, d) => this.removeAllowedRoot(String(d)));
    rm(R.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    rm(R.BIND_NODE_CREDENTIALS, async (srv, raw): Promise<NodeBindingStatus> => {
      const i = raw as BindNodeCredentialsInput;
      if (!this.edgeSupervisor?.isRunning) return { bound: false, serverId: srv.id, wsState: "disconnected" };
      return this.edgeSupervisor.bindNode({ serverId: srv.id, serverUrl: srv.url, slug: i.slug, nodeToken: i.nodeToken, ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) });
    });
    rm(R.GET_NODE_BINDING_STATUS, async (srv): Promise<NodeBindingStatus> => (this.edgeSupervisor?.isRunning ? this.edgeSupervisor.getNodeBinding(srv.id) : { bound: false, serverId: srv.id, wsState: "disconnected" }));
    rm(R.START_LOCAL_RUN, (_srv, raw) => {
      if (!this.edgeSupervisor?.isRunning) throw ipcErr("EDGE_UNAVAILABLE");
      const i = raw as LocalRunStartInput & { workDir?: string };
      if (!i || typeof i.engine !== "string" || !RE_ENGINE_ID.test(i.engine.trim())) throw ipcErr("INVALID_INPUT", "invalid_engine");
      const workDir = typeof i.cwd === "string" ? i.cwd.trim() : typeof i.workDir === "string" ? i.workDir.trim() : "";
      if (!workDir || !this.state.allowedRoots.some((r) => isPathWithinRoot(workDir, r))) throw ipcErr("INVALID_INPUT", "cwd_outside_allowed_roots");
      return this.edgeSupervisor.startLocalRun({ ...i, engine: i.engine.trim(), cwd: workDir });
    });
    rm(R.STEER_LOCAL_RUN, async (_srv, id, p) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.steerLocalRun(String(id), String(p))).ok : false));
    rm(R.CANCEL_LOCAL_RUN, async (_srv, id, reason) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.cancelLocalRun(String(id), typeof reason === "string" ? reason : undefined)).ok : false));
    rm(R.RESPOND_LOCAL_PERMISSION, async (_srv, raw) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.respondLocalPermission(raw as LocalPermissionResponseInput)).ok : false));
    rm(R.GET_COMPANION_STATUS, async (srv) => (await this.getCompanionConfig(srv.id)).status);
    rm(R.SYNC_COMPANION, (srv, raw) => this.syncCompanion({ serverId: srv.id, ...(raw as CompanionSyncInput) }));
    rm(R.UNSYNC_COMPANION, (_srv, targets) => this.unsyncCompanion(Array.isArray(targets) ? targets.map(String) : undefined));
    rm(R.CACHE_AND_OPEN_FILE, (srv, raw) => this.cacheAndOpenFile(srv, raw as CacheOpenFileInput));
    rm(R.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    rm(R.CLEAR_FILE_CACHE, () => this.clearFileCache());
    rm(R.GET_AUDIO_DEVICES, async () => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.listAudioDevices()).devices : []));
    rm(R.START_NATIVE_RECORDING, async (srv, i) => {
      if (!this.edgeSupervisor?.isRunning) throw ipcErr("AUDIO_UNAVAILABLE");
      const st = await this.edgeSupervisor.startNativeRecording(srv.id, (i as NativeRecordingStartInput) ?? {});
      if (st?.active) this.isRecordingActive = true;
      return st;
    });
    rm(R.STOP_NATIVE_RECORDING, async () => {
      if (!this.edgeSupervisor?.isRunning) throw ipcErr("AUDIO_UNAVAILABLE");
      try { return await this.edgeSupervisor.stopNativeRecording(); } finally { this.handleRecordingStopped(); }
    });
    rm(R.LIST_SPOOLED_AUDIO, async (srv) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.listSpooledAudio(srv.id)).entries : []));
    rm(R.RETRY_SPOOLED_AUDIO, async (_srv, id) => ({ ok: false, id: String(id), errorCode: "UPLOAD_FAILED" as const }));
    rm(R.DELETE_SPOOLED_AUDIO, async (srv, id) => (this.edgeSupervisor?.isRunning ? (await this.edgeSupervisor.deleteSpooledAudio(srv.id, String(id))).deleted : false));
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
      const desktopUpdateFeedUrl = normalizeUpdateFeedUrl(b.desktop_update_feed_url);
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
      this.computeSnapshot = { ...this.computeSnapshot, ...res };
    } else {
      this.computeSnapshot = { ...this.computeSnapshot, enabled, state: enabled ? "running" : "stopped" };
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
  private getFileCacheStats(): FileCacheStats {
    const cacheDir = this.fileCacheDir(); let fileCount = 0; let totalBytes = 0;
    if (fs.existsSync(cacheDir)) for (const f of fs.readdirSync(cacheDir)) { const st = fs.statSync(path.join(cacheDir, f)); if (st.isFile()) { fileCount++; totalBytes += st.size; } }
    return { fileCount, totalBytes, maxBytes: 512 * 1024 * 1024, cacheDir };
  }
  private clearFileCache() {
    const cacheDir = this.fileCacheDir(); let clearedFiles = 0; let freedBytes = 0;
    if (fs.existsSync(cacheDir)) for (const f of fs.readdirSync(cacheDir)) { const fp = path.join(cacheDir, f); const st = fs.statSync(fp); if (st.isFile()) { freedBytes += st.size; fs.unlinkSync(fp); clearedFiles++; } }
    return { ok: true, clearedFiles, freedBytes };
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
      const part = this.electron.session?.fromPartition(serverPartitionForId(srv.id));
      const res = await (part?.fetch?.bind(part) ?? globalThis.fetch)(input.url);
      if (!res.ok) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: `HTTP_${res.status}` };
      const buf = Buffer.from(await res.arrayBuffer());
      if (expectedSha && crypto.createHash("sha256").update(buf).digest("hex") !== expectedSha) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "sha256_mismatch" };
      fs.writeFileSync(localPath, buf, { mode: 0o600 });
    }
    if (input.revealOnly || !isSafeOpenableFilename(safeName)) this.electron.shell.showItemInFolder?.(localPath);
    else await this.electron.shell.openPath?.(localPath);
    return { ok: true, localPath, fromCache, sizeBytes: fs.statSync(localPath).size };
  }

  private async updateLocalCapabilities(patch: LocalCapabilitiesPatch): Promise<LocalCapabilities> {
    this.state.capabilities = { ...this.state.capabilities, ...patch };
    this.saveState();
    if (this.edgeSupervisor?.isRunning) await this.edgeSupervisor.setLocalCapabilities(this.state.capabilities).catch(() => {});
    return { ...this.state.capabilities };
  }

  private allowedRootsSnapshot(): AllowedRootsSnapshot {
    return { allowedRoots: [...this.state.allowedRoots], count: this.state.allowedRoots.length, failClosed: this.state.allowedRoots.length === 0 };
  }

  private async selectAllowedRootViaDialog(): Promise<SelectAllowedRootResult> {
    if (!this.electron.dialog) return { canceled: true, snapshot: this.allowedRootsSnapshot() };
    const picked = await this.electron.dialog.showOpenDialog({ properties: ["openDirectory"] });
    if (picked.canceled || !picked.filePaths[0]) return { canceled: true, snapshot: this.allowedRootsSnapshot() };
    const dir = picked.filePaths[0];
    if (!this.state.allowedRoots.includes(dir)) {
      this.state.allowedRoots = [...this.state.allowedRoots, dir];
      this.saveState();
      if (this.edgeSupervisor?.isRunning) await this.edgeSupervisor.setAllowedRoots(this.state.allowedRoots).catch(() => {});
    }
    return { canceled: false, selectedPath: dir, snapshot: this.allowedRootsSnapshot() };
  }

  private async removeAllowedRoot(dirPath: string): Promise<AllowedRootsSnapshot> {
    this.state.allowedRoots = this.state.allowedRoots.filter((r) => r !== dirPath);
    this.saveState();
    if (this.edgeSupervisor?.isRunning) await this.edgeSupervisor.setAllowedRoots(this.state.allowedRoots).catch(() => {});
    return this.allowedRootsSnapshot();
  }

  private buildTrayState() { return { brandName: "FDBase", servers: this.state.servers, activeServerId: this.state.activeServerId, computeNode: this.computeSnapshot, updateState: this.updateState, locale: this.electron.app.getLocale?.() ?? "en" }; }
  private buildChromeState(): ChromeStateIPC {
    const a = this.getActiveServer();
    const wc = a ? (this.serverViews.get(a.id)?.webContents as WebContentsLike | undefined) : undefined;
    return {
      serverId: a?.id ?? null, serverTitle: a ? a.alias || a.name : "FDBase", serverOrigin: a?.url ?? null,
      ...(a?.envColor ? { envColor: a.envColor } : {}), hasPinnedCert: Boolean(a?.pinnedCertSpkiSha256),
      canGoBack: Boolean(wc?.canGoBack?.()), canGoForward: Boolean(wc?.canGoForward?.()), isLoading: Boolean(wc?.isLoading?.()),
      computeEnabled: this.computeSnapshot.enabled, wsState: this.computeSnapshot.enabled ? "connected" : "disconnected",
      activeSlots: this.computeSnapshot.activeSlots, themeSource: this.state.preferences.themeSource ?? "system",
      shouldUseDarkColors: Boolean(this.electron.nativeTheme?.shouldUseDarkColors), locale: this.electron.app.getLocale?.() ?? "en", platform: process.platform,
    };
  }
  private pushChromeState(): void { const wc = this.chromeView?.webContents as WebContentsLike | undefined; if (wc && !wc.isDestroyed?.()) wc.send(SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, this.buildChromeState()); }

  private installAppMenu(): void {
    if (!this.electron.Menu.setApplicationMenu) return;
    const isZh = (this.electron.app.getLocale?.() ?? "").toLowerCase().startsWith("zh");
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
  log.initialize();
  const electron = await import("electron");
  electron.app.setName("FDBase");
  electron.protocol.registerSchemesAsPrivileged([
    { scheme: SHELL_APP_SCHEME, privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } },
  ]);
  const app = new FDBaseDesktopApp(electron as unknown as ElectronRuntimeLike);
  app.start();
  return app;
}

void bootstrapElectronMain();
