/**
 * FDBase Desktop — Ultra-Thin Hardened Electron Shell (<3k LOC total).
 * All heavy local state, credentials, TLS inspection, compute node WS, watch folders,
 * and native dual-track audio capture live in the Rust `fdbase-edge` sidecar.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { BaseWindow, BaseWindowConstructorOptions, BrowserWindow, BrowserWindowConstructorOptions, Event as ElectronEvent, HandlerDetails, MenuItemConstructorOptions, WebContentsView, WindowOpenHandlerResponse } from "electron";
import { EdgeSupervisor, type EdgeEventMessage } from "./edge-supervisor.js";
import { DEFAULT_LOCAL_CAPABILITY_FLAGS } from "./ipc-types.js";
import type * as T from "./ipc-types.js";
import { DesktopOidcLoopbackManager } from "./oidc-loopback.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "./preload-quick-capture.js";
import { REMOTE_IPC_CHANNELS } from "./preload-remote.js";
import { SHELL_IPC_CHANNELS } from "./preload-shell.js";
import {
  buildSecureWebPreferences, classifyFDBDeepLink, CONTROL_CHAR_RE, extractFDBDeepLinkFromArgv,
  isAllowedNavigation, isAllowedServerFeedUrl, isPathWithinRoot, isSafeExternalUrl, isSafeOpenableFilename,
  isShellAppOrigin, isTrustedReleaseFeedUrl, normalizePinnedOrigin, normalizeServerOrigin,
  normalizeSpkiFingerprint, normalizeUpdateFeedUrl, resolveDeepLinkUrl, SHA256_HEX_RE,
  SHELL_APP_ORIGIN, SHELL_APP_SCHEME, verifyPinnedCertificate, type ParsedFDBDeepLink,
} from "./security.js";
import { DesktopTrayController, type MenuApiLike, type NativeImageLike, type TrayLike } from "./tray.js";

export const TONE_WINDOW_BG_LIGHT = "#ffffff", TONE_WINDOW_BG_DARK = "#0a0a0b";
export const DEFAULT_MAX_ACTIVE_SERVER_VIEWS = 2, MAX_CACHE_FILE_BYTES = 100 * 1024 * 1024, MAX_FILE_CACHE_BYTES = 512 * 1024 * 1024, DEFAULT_AUDIO_CHUNK_THRESHOLD_BYTES = 60 * 1024 * 1024;
const TOP_CHROME_HEIGHT = 36, QUICK_CAPTURE_ACCELERATOR = "Alt+Space", DEFAULT_LOCAL_SERVER_URL = "http://127.0.0.1:8080";
const SHELL_SPA_ROUTES = new Set(["/", "/confirm-pair", "/offline", "/preferences"]);
const ALLOWED_PERMISSIONS = new Set(["notifications", "clipboard-sanitized-write"]);
const VALID_THEME_SOURCES = new Set<T.ThemeSourcePreference>(["system", "light", "dark"]);
const VALID_ENV_COLORS = new Set<T.ServerEnvColor>(["prod", "personal", "dev"]);
const VALID_TRUST_LEVELS = new Set<T.ServerTrustLevel>(["standard", "trusted"]);
const VALID_BILLING_MODES = new Set(["byos_local", "byok", "api"]);
const VALID_AUDIO_CONSENT_MODES = new Set<T.AudioConsentMode>(["explicit_banner", "announced_notice", "local_private"]);
export const COMPLIANCE_NOTICE_ZH = "【会议纪要告知】本次会议将开启本地音频记录用于生成会议纪要与待办（不采集跨会议声纹），如有异议请随时告知停止。";
export const COMPLIANCE_NOTICE_EN = "[Meeting Notice] Local audio recording is enabled to generate meeting minutes and action items (cross-meeting voiceprint is disabled). Please let us know if you prefer not to be recorded.";
export const complianceNoticeText = (locale?: string): string => ((locale ?? "").toLowerCase().startsWith("zh") ? COMPLIANCE_NOTICE_ZH : COMPLIANCE_NOTICE_EN);
const MIME_TYPES: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2", ".json": "application/json; charset=utf-8" };
const SHELL_CSP_HEADER = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const CLEAR_UPDATE_ERR = { errorCode: undefined, rawDetail: undefined, error: undefined } as const;
const RE_ENGINE_ID = /^[a-z0-9][a-z0-9._-]{0,31}$/i;

interface UiManifestSlotLike { readonly slot?: string; readonly extension?: string; readonly path?: string; readonly nav_key?: string; readonly capability?: string; }
interface UiManifestExtensionLike { readonly slug?: string; readonly enabled?: boolean; readonly capabilities?: readonly string[]; }
interface UiManifestLike { readonly capabilities?: Readonly<Record<string, boolean>>; readonly extensions?: readonly UiManifestExtensionLike[]; readonly slots?: readonly UiManifestSlotLike[]; }
const safeRelativeRoute = (raw: unknown): string | null => typeof raw === "string" && raw.startsWith("/") && !raw.startsWith("//") && !CONTROL_CHAR_RE.test(raw) ? raw : null;
const appendRouteQuery = (route: string, key: string, value: string): string => `${route}${route.includes("?") ? "&" : "?"}${key}=${encodeURIComponent(value)}`;
function resolveUiManifestTarget(m: UiManifestLike | null, kind: "meetings" | "agent" | "task"): { readonly route: string | null; readonly provider: "plugin" | "builtin" | "none" } {
  if (!m) return { route: null, provider: "none" };
  const exts = Array.isArray(m.extensions) ? m.extensions : [], slots = Array.isArray(m.slots) ? m.slots : [], caps = isPlainObj(m.capabilities) ? m.capabilities : {};
  const has = (slugs: readonly string[], capTokens: readonly string[] = []): boolean =>
    slugs.some((s) => caps[s] === true) || capTokens.some((c) => caps[c] === true) ||
    exts.some((e) => e.enabled !== false && ((typeof e.slug === "string" && slugs.includes(e.slug)) || (Array.isArray(e.capabilities) && e.capabilities.some((c: string) => capTokens.includes(c)))));
  const slotPath = (slugs: readonly string[], capTokens: readonly string[] = [], fallbackPath?: string): string | null => {
    for (const s of slots) {
      if (s.slot && s.slot !== "view.route" && s.slot !== "nav.workspace") continue;
      const p = safeRelativeRoute(s.path);
      if (!p) continue;
      if ((s.extension && slugs.includes(s.extension)) || (s.nav_key && slugs.includes(s.nav_key)) || (s.capability && capTokens.includes(s.capability)) || (fallbackPath && p === fallbackPath)) return p;
    }
    return null;
  };
  if (kind === "meetings") {
    const p = slotPath(["workspace-meetings"], ["cap.workspace.meetings/v1"]);
    if (p || has(["workspace-meetings"], ["cap.workspace.meetings/v1"])) return { route: p ?? "/workspace/meetings", provider: "plugin" };
    const b = slotPath(["ext-meetings", "meetings"], [], "/meetings");
    if (b || has(["ext-meetings", "meetings"])) return { route: b ?? "/meetings", provider: "builtin" };
    return { route: null, provider: "none" };
  }
  if (kind === "agent") {
    const p = slotPath(["workspace-hub-chat"], ["cap.workspace.hub-chat/v1"]);
    if (p || has(["workspace-hub-chat"], ["cap.workspace.hub-chat/v1"])) return { route: p ?? "/workspace/hub-chat", provider: "plugin" };
    const b = slotPath(["ext-conversations", "conversations"], [], "/hub");
    if (b || has(["ext-conversations", "conversations"])) return { route: b ?? "/hub", provider: "builtin" };
    return { route: null, provider: "none" };
  }
  const p = slotPath(["workspace-projects", "ext-pm"], ["cap.workspace.projects/v1"]);
  if (p || has(["workspace-projects", "ext-pm"], ["cap.workspace.projects/v1"])) return { route: p ?? (has(["workspace-projects"], ["cap.workspace.projects/v1"]) ? "/workspace/projects" : "/spaces"), provider: "plugin" };
  const b = slotPath(["ext-projects", "projects"], [], "/projects");
  if (b || has(["ext-projects", "projects"])) return { route: b ?? "/projects", provider: "builtin" };
  return { route: null, provider: "none" };
}

export const resolveWindowBackgroundColor = (dark = false): string => (dark ? TONE_WINDOW_BG_DARK : TONE_WINDOW_BG_LIGHT);
export const serverPartitionForId = (serverId: string): string => `persist:fdbase-srv-${serverId}`;
const moduleDir = () => path.dirname(fileURLToPath(import.meta.url));
const senderUrl = (ev: T.IpcMainInvokeEventLike): string => ev.senderFrame?.url ?? "";
const unboundStatus = (serverId: string): T.NodeBindingStatus => ({ bound: false, serverId, wsState: "disconnected" });
const ipcErr = (code: T.DesktopErrorCode, rawDetail?: string): Error => Object.assign(new Error(rawDetail ? `[${code}] ${rawDetail}` : `[${code}]`), { code });
const runCleanup = (fns: (() => void)[]): void => { for (const fn of fns) fn(); fns.length = 0; };
const isPlainObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
const reqCleanStr = (v: unknown, maxLen: number, label: string): string => {
  if (typeof v !== "string") throw ipcErr("INVALID_INPUT", label);
  const t = v.trim();
  if (!t || t.length > maxLen || CONTROL_CHAR_RE.test(t)) throw ipcErr("INVALID_INPUT", label);
  return t;
};
const sanitizePin = (raw: string): string => { const fp = normalizeSpkiFingerprint(raw); if (!SHA256_HEX_RE.test(fp)) throw ipcErr("INVALID_INPUT", "invalid_spki_pin"); return fp; };
const sanitizeExtraPins = (raw: unknown, strict: boolean): T.PinnedOriginEntry[] => {
  if (!Array.isArray(raw)) { if (strict) throw ipcErr("INVALID_INPUT", "extra_pinned_origins"); return []; }
  if (strict && raw.length > 32) throw ipcErr("INVALID_INPUT", "too_many_pinned_origins");
  const byOrigin = new Map<string, T.PinnedOriginEntry>();
  for (const item of raw.slice(0, 32)) {
    if (!isPlainObj(item) || typeof item["origin"] !== "string" || typeof item["spkiSha256"] !== "string") { if (strict) throw ipcErr("INVALID_INPUT", "invalid_pinned_origin"); continue; }
    try { const origin = normalizePinnedOrigin(item["origin"]); byOrigin.set(origin, { origin, spkiSha256: sanitizePin(item["spkiSha256"]) }); } catch (err) { if (strict) throw err; }
  }
  return [...byOrigin.values()];
};
const sanitizeCapabilities = (raw: unknown): T.LocalCapabilitiesPatch => !isPlainObj(raw) ? {} : {
  ...(typeof raw["localFiles"] === "boolean" ? { localFiles: raw["localFiles"] } : {}),
  ...(typeof raw["browserAutomation"] === "boolean" ? { browserAutomation: raw["browserAutomation"] } : {}),
  ...(typeof raw["localCliAgents"] === "boolean" ? { localCliAgents: raw["localCliAgents"] } : {}),
  ...(typeof raw["localModelBridge"] === "boolean" ? { localModelBridge: raw["localModelBridge"] } : {}),
};
const FALLBACK_HOME_RE = new RegExp("(?:/" + "Users|/home)/[^/\\s\"'<>`:]+/", "g");
const FALLBACK_WIN_HOME_RE = new RegExp("[A-Za-z]:\\\\\\\\" + "Users\\\\\\\\[^\\\\\\\\\\s\"'<>`:]+\\\\\\\\", "g");
const sanitizeFallbackText = (s: string): string => s.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [REDACTED]").replace(/\b(?:fdb(?:node)?_[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g, "[REDACTED_TOKEN]").replace(FALLBACK_HOME_RE, "<HOME>/").replace(FALLBACK_WIN_HOME_RE, "<HOME>/");
const sanitizePreferencesPatch = (raw: unknown, allowLoopbackHttp: boolean): T.DesktopAppPreferencesPatch => {
  if (!isPlainObj(raw)) return {};
  const out: Record<string, unknown> = {};
  for (const k of ["launchAtLogin", "minimizeToTray", "crashReportingEnabled", "telemetryEnabled", "showTopChrome", "quickCaptureEnabled", "notificationsEnabled", "notifyOnlyWhenUnfocused", "notifyApprovals", "notifyAgentEvents", "notifyMeetings", "notifyWatchFolder", "autoUpdateEnabled", "offlineMode"] as const) if (typeof raw[k] === "boolean") out[k] = raw[k];
  if (typeof raw["themeSource"] === "string" && VALID_THEME_SOURCES.has(raw["themeSource"] as T.ThemeSourcePreference)) out["themeSource"] = raw["themeSource"];
  if (raw["customUpdateFeedUrl"] === "" || raw["customUpdateFeedUrl"] === null) out["customUpdateFeedUrl"] = undefined;
  else if (typeof raw["customUpdateFeedUrl"] === "string") { const norm = normalizeUpdateFeedUrl(raw["customUpdateFeedUrl"], { allowLoopbackHttp }); if (norm) out["customUpdateFeedUrl"] = norm; }
  return out as T.DesktopAppPreferencesPatch;
};
const lockPartitionDenyAll = (part: SessionPartitionLike | undefined): void => {
  part?.setPermissionRequestHandler?.((_wc, _perm, cb) => cb(false));
  part?.setPermissionCheckHandler?.(() => false);
};

export function parseSemVer(raw: string): { major: number; minor: number; patch: number; pre: string[] } | null {
  const m = raw.trim().replace(/^v/i, "").split("+", 1)[0]?.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
  return m ? { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ? m[4].split(".") : [] } : null;
}
export function compareSemVer(a: string, b: string): number | null {
  const pa = parseSemVer(a), pb = parseSemVer(b);
  if (!pa || !pb) return null;
  for (const [x, y] of [[pa.major, pb.major], [pa.minor, pb.minor], [pa.patch, pb.patch]] as const) if (x !== y) return x < y ? -1 : 1;
  if (!pa.pre.length || !pb.pre.length) return pa.pre.length === pb.pre.length ? 0 : pa.pre.length ? -1 : 1;
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    const sa = pa.pre[i], sb = pb.pre[i];
    if (sa === undefined) return -1;
    if (sb === undefined) return 1;
    if (sa === sb) continue;
    const na = /^\d+$/.test(sa), nb = /^\d+$/.test(sb);
    return na && nb ? (Number(sa) < Number(sb) ? -1 : 1) : na !== nb ? (na ? -1 : 1) : (sa < sb ? -1 : 1);
  }
  return 0;
}
export const classifyVersionSkew = (desktopVer: string, minDesktopVer?: string, hardBlockBelow?: string): T.VersionSkewStatus =>
  hardBlockBelow && compareSemVer(desktopVer, hardBlockBelow) === -1 ? "hard_blocked"
    : minDesktopVer && compareSemVer(desktopVer, minDesktopVer) === -1 ? "soft_update_recommended" : "compatible";

export interface NavigationHistoryLike { canGoBack?(): boolean; canGoForward?(): boolean; goBack?(): void; goForward?(): void; }
export interface WebContentsLike {
  readonly id?: number; loadURL(url: string): Promise<void>; getURL(): string; send(channel: string, ...args: unknown[]): void;
  setWindowOpenHandler(handler: (details: HandlerDetails) => WindowOpenHandlerResponse): void;
  on(event: string, listener: (...args: any[]) => void): unknown; isDestroyed?(): boolean; close?(): void;
  readonly navigationHistory?: NavigationHistoryLike;
  reload?(): void; reloadIgnoringCache?(): void; canGoBack?(): boolean; canGoForward?(): boolean; goBack?(): void; goForward?(): void; isLoading?(): boolean;
}
const wcCanGoBack = (wc?: WebContentsLike): boolean => Boolean(wc?.navigationHistory?.canGoBack ? wc.navigationHistory.canGoBack() : wc?.canGoBack?.());
const wcCanGoForward = (wc?: WebContentsLike): boolean => Boolean(wc?.navigationHistory?.canGoForward ? wc.navigationHistory.canGoForward() : wc?.canGoForward?.());
const wcGoBack = (wc?: WebContentsLike): void => { if (wc?.navigationHistory?.goBack) wc.navigationHistory.goBack(); else wc?.goBack?.(); };
const wcGoForward = (wc?: WebContentsLike): void => { if (wc?.navigationHistory?.goForward) wc.navigationHistory.goForward(); else wc?.goForward?.(); };
export interface SessionPartitionLike {
  readonly protocol?: { handle?(scheme: string, handler: (req: Request) => Response | Promise<Response>): void };
  clearStorageData?(): Promise<void>; fetch?(input: string, init?: RequestInit): Promise<Response>;
  setCertificateVerifyProc?(proc: ((req: { readonly hostname: string; readonly port?: number | string; readonly certificate: { readonly data: string } }, cb: (r: number) => void) => void) | null): void;
  setPermissionRequestHandler?(h: ((wc: unknown, perm: string, cb: (ok: boolean) => void, details?: { readonly requestingUrl?: string }) => void) | null): void;
  setPermissionCheckHandler?(h: ((wc: unknown, perm: string, origin: string, details?: { readonly requestingUrl?: string }) => boolean) | null): void;
}
export interface AutoUpdaterLike {
  autoDownload?: boolean; autoInstallOnAppQuit?: boolean; setFeedURL?(options: { provider: "generic"; url: string } | string): void;
  checkForUpdates?(): Promise<unknown>; checkForUpdatesAndNotify?(): Promise<unknown>; downloadUpdate?(): Promise<unknown>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  on?(event: string, listener: (...args: any[]) => void): unknown; removeListener?(event: string, listener: (...args: any[]) => void): unknown;
}
export interface ElectronRuntimeLike {
  readonly app: {
    readonly isPackaged?: boolean; requestSingleInstanceLock(): boolean; setAsDefaultProtocolClient(protocol: string): boolean; whenReady(): Promise<void>;
    getPath(name: "userData"): string; getVersion(): string; getLocale?(): string; setName(name: string): void;
    setLoginItemSettings?(s: { openAtLogin: boolean }): void; quit(): void; on(event: string, listener: (...args: any[]) => void): unknown;
  };
  readonly BrowserWindow: new (opts?: BrowserWindowConstructorOptions) => BrowserWindow;
  readonly BaseWindow: new (opts?: BaseWindowConstructorOptions) => BaseWindow;
  readonly WebContentsView: new (opts?: { webPreferences?: unknown }) => WebContentsView;
  readonly protocol?: { registerSchemesAsPrivileged?(s: unknown[]): void; handle?(s: string, h: (r: Request) => Response | Promise<Response>): void };
  readonly session?: { readonly defaultSession?: SessionPartitionLike; fromPartition(partition: string): SessionPartitionLike };
  readonly Menu: MenuApiLike & { setApplicationMenu?(menu: unknown): void };
  readonly Tray: new (image: unknown) => TrayLike;
  readonly nativeImage: { createEmpty(): NativeImageLike; createFromPath?(p: string): NativeImageLike };
  readonly nativeTheme?: { readonly shouldUseDarkColors: boolean; themeSource?: T.ThemeSourcePreference; on?(e: "updated", fn: () => void): void };
  readonly globalShortcut?: { register(acc: string, cb: () => void): boolean; unregister(acc: string): void };
  readonly clipboard?: { readText(): string; writeText?(text: string): void; readImage(): { isEmpty(): boolean; toDataURL(): string } };
  readonly Notification?: new (o: { title: string; body: string }) => { on(e: "click", cb: () => void): void; show(): void };
  readonly shell: { openExternal(url: string): Promise<void>; openPath?(p: string): Promise<string>; showItemInFolder?(p: string): void };
  readonly dialog?: { showOpenDialog(o: unknown): Promise<{ canceled: boolean; filePaths: string[] }>; showSaveDialog?(o: unknown): Promise<{ canceled: boolean; filePath?: string }>; showMessageBox?(o: unknown): Promise<{ response: number }> };
  readonly ipcMain: { handle(ch: string, fn: (ev: T.IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>): void };
}
interface PersistedShellState {
  deviceId: string; activeServerId: string | null; servers: T.ServerSummary[]; preferences: T.DesktopAppPreferences;
  capabilities: T.LocalCapabilities; allowedRoots: string[]; companionMode?: T.CompanionPolicyMode; companionLockedServerId?: string | null;
}
export interface DesktopLoggerLike { info(m: string, ...a: unknown[]): void; warn(m: string, ...a: unknown[]): void; error(m: string, ...a: unknown[]): void; }
export interface FDBaseDesktopAppOptions {
  readonly userDataDir?: string; readonly shellPreloadPath?: string; readonly remotePreloadPath?: string; readonly quickCapturePreloadPath?: string;
  readonly launcherDir?: string; readonly edgeSupervisor?: EdgeSupervisor; readonly autoUpdater?: AutoUpdaterLike; readonly logger?: DesktopLoggerLike;
  readonly disableEdgeSidecar?: boolean; readonly seedDefaultLocalServer?: boolean; readonly maxActiveServerViews?: number;
  readonly maxCacheFileBytes?: number; readonly maxFileCacheBytes?: number; readonly audioChunkThresholdBytes?: number; readonly fetchFn?: typeof globalThis.fetch;
}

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
  private readonly maxActiveServerViews: number;
  private readonly maxCacheFileBytes: number;
  private readonly maxFileCacheBytes: number;
  private readonly audioChunkThresholdBytes: number;
  private readonly serverViews = new Map<string, WebContentsView>();
  private readonly wcToServerId = new Map<number, string>();
  private appliedFeedUrl: string | undefined;
  private isRecordingActive = false;
  private updateState: T.DesktopUpdateState;
  private unsubUpdater: (() => void)[] = [];
  private state: PersistedShellState;
  private baseWindow: BaseWindow | null = null;
  private shellView: WebContentsView | null = null;
  private chromeView: WebContentsView | null = null;
  private quickCaptureWindow: BrowserWindow | null = null;
  private activeAttachedView: WebContentsView | null = null;
  private activeViewMode: "shell" | "server" = "shell";
  private pendingPair: T.PendingPairState | null = null;
  private offlineState: T.OfflineShellState | null = null;
  private computeSnapshot: T.ComputeNodeSnapshot = { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 };
  private isQuitting = false;
  private edgeStartupPromise: Promise<void> | null = null;
  private unsubEdge: (() => void)[] = [];
  private crashHooksBound = false;
  private readonly onUncaughtException = (err: unknown): void => { const e = err instanceof Error ? err : new Error(String(err)); void this.recordDesktopCrash({ source: "electron_main", message: e.message || String(err), ...(e.stack ? { stackTrace: e.stack } : {}) }); };
  private readonly onUnhandledRejection = (reason: unknown): void => { const e = reason instanceof Error ? reason : null; void this.recordDesktopCrash({ source: "electron_main", message: e?.message || `UnhandledRejection: ${String(reason)}`, ...(e?.stack ? { stackTrace: e.stack } : {}), metadata: { hook: "unhandledRejection" } }); };

  constructor(electron: ElectronRuntimeLike, opts: FDBaseDesktopAppOptions = {}) {
    this.electron = electron; this.opts = opts;
    this.maxActiveServerViews = Math.max(1, Math.floor(opts.maxActiveServerViews ?? DEFAULT_MAX_ACTIVE_SERVER_VIEWS));
    this.maxCacheFileBytes = Math.max(1, Math.floor(opts.maxCacheFileBytes ?? MAX_CACHE_FILE_BYTES));
    this.maxFileCacheBytes = Math.max(this.maxCacheFileBytes, Math.floor(opts.maxFileCacheBytes ?? MAX_FILE_CACHE_BYTES));
    this.audioChunkThresholdBytes = Math.max(1024, Math.floor(opts.audioChunkThresholdBytes ?? DEFAULT_AUDIO_CHUNK_THRESHOLD_BYTES));
    this.userDataDir = opts.userDataDir ?? electron.app.getPath("userData");
    this.statePath = path.join(this.userDataDir, "shell-state.json");
    this.state = this.loadState();
    if (opts.seedDefaultLocalServer && this.state.servers.length === 0) {
      const now = new Date().toISOString();
      this.state.servers.push({ id: "local", name: "Local FDBase", url: DEFAULT_LOCAL_SERVER_URL, trustLevel: "standard", hasToken: false, createdAt: now, updatedAt: now });
      this.state.activeServerId = "local"; this.saveState();
    }
    this.logger = opts.logger ?? console;
    this.edgeSupervisor = opts.disableEdgeSidecar ? null : (opts.edgeSupervisor ?? new EdgeSupervisor({
      appVersion: electron.app.getVersion(), dataDir: path.join(this.userDataDir, "edge"),
      isPackaged: Boolean(electron.app.isPackaged), autoRestartOnCrash: true,
      onRestarted: () => void this.syncStateToEdge(),
      onUnexpectedExit: ({ code, signal, recentLogs }) => void this.recordDesktopCrash({ source: "edge_exit", message: `fdbase-edge exited unexpectedly (code=${code}, signal=${signal})`, stackTrace: recentLogs.slice(-15).map((l) => l.message).join("\n"), metadata: { exitCode: String(code ?? ""), signal: String(signal ?? "") } }),
      logger: this.logger,
    }));
    this.autoUpdater = opts.autoUpdater ?? null;
    this.fetchFn = opts.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.updateState = { status: this.isUpdateDisabled() ? "disabled" : "idle", currentVersion: electron.app.getVersion(), feedSource: "default", autoUpdateEnabled: this.state.preferences.autoUpdateEnabled !== false, offlineMode: this.isOfflineUpdateMode(), deferredByRecording: false };
    this.bindAutoUpdaterEvents();
    this.trayController = new DesktopTrayController({
      TrayClass: electron.Tray, MenuApi: electron.Menu,
      createIcon: () => { const p = path.resolve(moduleDir(), "..", "build", "trayTemplate.png"); if (fs.existsSync(p) && electron.nativeImage.createFromPath) { const img = electron.nativeImage.createFromPath(p); img.setTemplateImage?.(true); return img; } return electron.nativeImage.createEmpty(); },
    }, {
      onOpenWorkbench: () => this.showMainWindow(), onOpenQuickCapture: () => void this.openQuickCapture(),
      onStartMeetingRecording: () => void this.openMeetingsFromTray(),
      onOpenServerLauncher: () => this.openShellRoute("/"), onOpenPreferences: () => this.openShellRoute("/preferences"),
      onOpenFeedback: () => this.openFeedbackModal(),
      onCheckForUpdates: () => { this.showMainWindow(); this.openShellRoute("/preferences", "general"); void this.checkForUpdates(); },
      onInstallUpdate: () => void this.installDownloadedUpdate(), onSwitchServer: (id) => void this.switchServer(id),
      onToggleComputeNode: (e) => void this.setComputeNodeEnabled(e), onQuit: () => void this.quitCleanly(),
    });
  }

  getEdgeSupervisor(): EdgeSupervisor | null { return this.edgeSupervisor; }
  getActiveServerViewIds(): string[] { return [...this.serverViews.keys()]; }
  waitForEdgeStartup(): Promise<void> { return this.edgeStartupPromise ?? Promise.resolve(); }
  getUpdateState(): T.DesktopUpdateState { return { ...this.updateState }; }
  private get runningEdge(): EdgeSupervisor | null { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor : null; }
  private requireEdge(code: T.DesktopErrorCode = "EDGE_UNAVAILABLE"): EdgeSupervisor { const e = this.runningEdge; if (!e) throw ipcErr(code); return e; }
  private liveWc(view: WebContentsView | null | undefined): WebContentsLike | undefined { const wc = view?.webContents as WebContentsLike | undefined; return wc && !wc.isDestroyed?.() ? wc : undefined; }
  private activeServerWc(): WebContentsLike | undefined { const a = this.getActiveServer(); return a ? this.liveWc(this.serverViews.get(a.id)) : undefined; }
  private sendTo(view: WebContentsView | null | undefined, ch: string, payload: unknown): void { this.liveWc(view)?.send(ch, payload); }
  private partitionFetch(serverId: string): (input: string, init?: RequestInit) => Promise<Response> { const part = this.electron.session?.fromPartition(serverPartitionForId(serverId)); return part?.fetch?.bind(part) ?? globalThis.fetch; }
  private isZhLocale(): boolean { return (this.electron.app.getLocale?.() ?? "").toLowerCase().startsWith("zh"); }
  private serverTitle(s: T.ServerSummary): string { return s.alias || s.name; }
  private removeChildViewSafe(win: BaseWindow, view: WebContentsView): void { try { win.contentView.removeChildView(view); } catch { /* ignore */ } }
  private withEdgeOr<R>(fn: (edge: EdgeSupervisor) => Promise<R>, fallback: R): Promise<R> { return this.runningEdge ? fn(this.runningEdge) : Promise.resolve(fallback); }
  private allowLoopbackFeed(): boolean { return !this.electron.app.isPackaged; }
  private isOfflineUpdateMode(): boolean { return Boolean(this.state.preferences.offlineMode || process.env["FDBASE_OFFLINE_MODE"] === "true"); }
  private isUpdateDisabled(): boolean { return this.isOfflineUpdateMode() || this.state.preferences.autoUpdateEnabled === false; }
  private uiThemeMeta() { return { themeSource: this.state.preferences.themeSource ?? "system", shouldUseDarkColors: Boolean(this.electron.nativeTheme?.shouldUseDarkColors), locale: this.electron.app.getLocale?.() ?? "en" }; }
  private async openExternalSafe(rawUrl: unknown): Promise<boolean> { if (typeof rawUrl !== "string" || !isSafeExternalUrl(rawUrl)) return false; await this.electron.shell.openExternal(rawUrl); return true; }
  private syncServerToEdge(edge: EdgeSupervisor, srv: T.ServerSummary, apiToken?: string): Promise<unknown> {
    return edge.addServer({ id: srv.id, name: srv.name, url: srv.url, ...(apiToken ? { apiToken } : {}), ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) });
  }

  start(): boolean {
    if (!this.electron.app.requestSingleInstanceLock()) { this.electron.app.quit(); return false; }
    if (!this.crashHooksBound) { this.crashHooksBound = true; process.on("uncaughtException", this.onUncaughtException); process.on("unhandledRejection", this.onUnhandledRejection); }
    this.electron.app.setAsDefaultProtocolClient("fdb");
    this.electron.app.on("second-instance", (_e: unknown, argv: string[]) => { this.showMainWindow(); const link = extractFDBDeepLinkFromArgv(argv); if (link) void this.handleDeepLink(link); });
    this.electron.app.on("open-url", (ev: ElectronEvent, url: string) => { ev.preventDefault(); void this.handleDeepLink(url); });
    this.electron.app.on("before-quit", () => { this.isQuitting = true; void this.shutdown(); });
    this.electron.app.on("window-all-closed", () => { if (process.platform !== "darwin" && !this.state.preferences.minimizeToTray) void this.quitCleanly(); });
    void this.electron.app.whenReady().then(() => this.onReady());
    return true;
  }

  private async onReady(): Promise<void> {
    this.registerShellProtocol();
    this.registerIpcHandlers();
    this.electron.nativeTheme?.on?.("updated", () => {
      const bg = resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors);
      this.baseWindow?.setBackgroundColor?.(bg);
      if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) this.quickCaptureWindow.setBackgroundColor?.(bg);
      this.pushChromeState();
    });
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
    try { await this.edgeSupervisor.start(); if (this.isQuitting) return; this.bindEdgeEvents(); await this.syncStateToEdge(); }
    catch (err) { this.logger.error("Failed to start fdbase-edge sidecar:", err); }
  }

  private async syncStateToEdge(): Promise<void> {
    const edge = this.runningEdge;
    if (!edge) return;
    const tasks: Promise<unknown>[] = this.state.servers.map((srv) => this.syncServerToEdge(edge, srv).catch(() => {}));
    tasks.push(edge.setLocalCapabilities(this.state.capabilities).catch(() => {}));
    if (this.state.allowedRoots.length > 0) tasks.push(edge.setAllowedRoots(this.state.allowedRoots).catch(() => {}));
    if (typeof edge.updateDiagnosticsPreferences === "function") tasks.push(edge.updateDiagnosticsPreferences({ crashReportingEnabled: this.state.preferences.crashReportingEnabled !== false, telemetryEnabled: this.state.preferences.telemetryEnabled !== false, offlineMode: this.isOfflineUpdateMode() }).catch(() => {}));
    await Promise.all(tasks);
    await this.drainFallbackCrashes(edge);
    if (typeof edge.flushTelemetry === "function") void edge.flushTelemetry({ server_count: this.state.servers.length }).catch(() => {});
  }

  private pendingCrashesFallbackDir(): string { return path.join(this.userDataDir, "pending-crashes"); }
  async recordDesktopCrash(input: T.RecordCrashInputIPC): Promise<T.PendingCrashReportIPC | null> {
    if (this.state.preferences.crashReportingEnabled === false) return null;
    const ver = this.electron.app.getVersion(), payload: T.RecordCrashInputIPC = { ...input, appVersion: input.appVersion || ver };
    const edge = this.runningEdge;
    if (edge && typeof edge.recordCrash === "function") {
      try { return (await edge.recordCrash(payload)).crash; } catch { /* fall back to local 0600 file */ }
    }
    const dir = this.pendingCrashesFallbackDir(), crashId = crypto.randomUUID();
    const msg = sanitizeFallbackText(String(input.message || "unexpected desktop error")).slice(0, 4096);
    const stack = input.stackTrace ? sanitizeFallbackText(String(input.stackTrace)).slice(0, 65_536) : undefined;
    const fingerprint = crypto.createHash("sha256").update(`${input.source}\n${msg.split("\n", 1)[0] ?? ""}`).digest("hex").slice(0, 16);
    const rep: T.PendingCrashReportIPC = { crashId, fingerprint, source: input.source || "electron_main", appVersion: ver, os: process.platform, arch: process.arch, message: msg, ...(stack ? { stackTrace: stack } : {}), occurredAt: new Date().toISOString(), ...(input.metadata ? { metadata: Object.fromEntries(Object.entries(input.metadata).slice(0, 16).map(([k, v]) => [k, sanitizeFallbackText(String(v)).slice(0, 512)])) } : {}) };
    try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); fs.writeFileSync(path.join(dir, `pending-${crashId}.json`), JSON.stringify(rep, null, 2), { mode: 0o600 }); } catch { /* ignore */ }
    return rep;
  }
  private readFallbackCrashes(): T.PendingCrashReportIPC[] {
    const dir = this.pendingCrashesFallbackDir();
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter((f) => f.startsWith("pending-") && f.endsWith(".json")).flatMap((f) => { const p = path.join(dir, f); try { return fs.lstatSync(p).isFile() ? [JSON.parse(fs.readFileSync(p, "utf8")) as T.PendingCrashReportIPC] : []; } catch { return []; } }).sort((a, b) => b.occurredAt.localeCompare(a.occurredAt));
  }
  private async drainFallbackCrashes(edge: EdgeSupervisor): Promise<void> {
    if (typeof edge.recordCrash !== "function") return;
    const dir = this.pendingCrashesFallbackDir();
    if (!fs.existsSync(dir)) return;
    for (const f of fs.readdirSync(dir).filter((n) => n.startsWith("pending-") && n.endsWith(".json"))) {
      const p = path.join(dir, f);
      try {
        if (!fs.lstatSync(p).isFile()) continue;
        const rep = JSON.parse(fs.readFileSync(p, "utf8")) as Partial<T.PendingCrashReportIPC>;
        await edge.recordCrash({ source: rep.source || "electron_main", message: rep.message || "unexpected crash", ...(rep.stackTrace ? { stackTrace: rep.stackTrace } : {}), ...(rep.appVersion ? { appVersion: rep.appVersion } : {}), ...(rep.metadata ? { metadata: rep.metadata } : {}) });
        fs.unlinkSync(p);
      } catch { /* retry next startup */ }
    }
  }

  private bindEdgeEvents(): void {
    if (!this.edgeSupervisor) return;
    runCleanup(this.unsubEdge);
    this.unsubEdge = [
      this.edgeSupervisor.onAudioLevel((frame: T.RecordingLevelFrame) => this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_RECORDING_LEVEL, frame)),
      this.edgeSupervisor.onLocalRunEvent((ev: T.LocalRunEvent) => this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_EVENT, ev)),
      this.edgeSupervisor.onEvent((ev: EdgeEventMessage) => {
        if (ev.kind === "compute_node_state" && isPlainObj(ev.payload)) {
          this.applyComputeSnapshot(ev.payload as Partial<T.ComputeNodeSnapshot>);
          this.trayController.update(this.buildTrayState()); this.pushChromeState();
          for (const view of this.serverViews.values()) this.sendTo(view, REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, this.computeSnapshot);
        } else if ((ev.kind === "audio_recording_state" || ev.kind === "recording_state") && isPlainObj(ev.payload)) {
          if (ev.payload["active"]) this.isRecordingActive = true; else this.handleRecordingStopped();
        } else if (ev.kind === "audio_segment_ready" && isPlainObj(ev.payload)) {
          this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_AUDIO_SEGMENT_READY, ev.payload);
        } else if (ev.kind === "meeting_detected" && isPlainObj(ev.payload)) {
          // PIPL redline: non-intrusive prompt ONLY — NEVER auto-start recording!
          const safeSess = { ...ev.payload, autoRecordStarted: false as const };
          this.activeServerWc()?.send(REMOTE_IPC_CHANNELS.EVENT_MEETING_DETECTED, safeSess);
          if (!this.isRecordingActive && this.electron.Notification && this.state.preferences.notificationsEnabled !== false && this.state.preferences.notifyMeetings !== false) {
            const title = this.isZhLocale() ? "检测到腾讯会议正在进行" : "Active Tencent Meeting Detected";
            const body = this.isZhLocale() ? "点击打开会议中心，确认合规告知后手动开始录音（不会自动静默录音）。" : "Click to open Meetings and confirm before recording (silent auto-recording is disabled).";
            const n = new this.electron.Notification({ title, body });
            n.on("click", () => { this.showMainWindow(); void this.navigateActiveServer("/meetings"); });
            n.show();
          }
        }
      }),
    ];
  }

  private applyComputeSnapshot(patch: Partial<T.ComputeNodeSnapshot>): void {
    const next: T.ComputeNodeSnapshot = { ...this.computeSnapshot, ...patch };
    this.computeSnapshot = patch.state !== undefined && patch.wsState === undefined ? { ...next, wsState: undefined } : next;
  }
  private resolveChromeWsState(): T.WsStateKind {
    const raw = this.computeSnapshot.wsState ?? this.computeSnapshot.state;
    if (raw === "connected" || raw === "connecting" || raw === "backoff" || raw === "closing" || raw === "disconnected") return raw;
    return raw === "reconnecting" ? "backoff" : raw === "running" ? "connected" : "disconnected";
  }

  private setUpdateState(patch: Partial<T.DesktopUpdateState>): void {
    this.updateState = { ...this.updateState, ...patch, currentVersion: this.electron.app.getVersion(), autoUpdateEnabled: this.state.preferences.autoUpdateEnabled !== false, offlineMode: this.isOfflineUpdateMode() };
    for (const v of [this.shellView, this.chromeView, ...this.serverViews.values()]) this.sendTo(v, SHELL_IPC_CHANNELS.EVENT_UPDATE_STATE, this.updateState);
    this.trayController.update(this.buildTrayState());
  }
  private setUpdateError(err?: unknown): void { this.setUpdateState({ status: "error", errorCode: "UPDATE_FAILED", rawDetail: err instanceof Error ? err.message : String(err ?? ""), error: undefined }); }

  private bindAutoUpdaterEvents(): void {
    const au = this.autoUpdater;
    if (!au) return;
    au.autoDownload = false; au.autoInstallOnAppQuit = false;
    if (typeof au.on !== "function") return;
    const notes = (raw: unknown): string | undefined => typeof raw === "string" ? raw.trim() || undefined : Array.isArray(raw) ? raw.map((x: any) => x?.note || "").filter(Boolean).join("\n") || undefined : undefined;
    const bind = (ev: string, fn: (...a: any[]) => void) => { au.on!(ev, fn); this.unsubUpdater.push(() => au.removeListener?.(ev, fn)); };
    bind("checking-for-update", () => this.setUpdateState({ status: "checking", ...CLEAR_UPDATE_ERR, lastCheckedAt: new Date().toISOString() }));
    bind("update-available", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) => this.setUpdateState({ status: "available", availableVersion: i?.version, releaseDate: i?.releaseDate, releaseNotes: notes(i?.releaseNotes), ...CLEAR_UPDATE_ERR }));
    bind("update-not-available", () => this.setUpdateState({ status: "not_available", availableVersion: undefined, progressPercent: undefined, ...CLEAR_UPDATE_ERR }));
    bind("download-progress", (p?: { percent?: number; bytesPerSecond?: number; transferred?: number; total?: number }) => this.setUpdateState({ status: "downloading", progressPercent: Math.round((p?.percent ?? 0) * 10) / 10, bytesPerSecond: p?.bytesPerSecond, transferredBytes: p?.transferred, totalBytes: p?.total }));
    bind("update-downloaded", (i?: { version?: string; releaseDate?: string; releaseNotes?: unknown }) => this.setUpdateState({ status: "downloaded", availableVersion: i?.version ?? this.updateState.availableVersion, releaseDate: i?.releaseDate ?? this.updateState.releaseDate, releaseNotes: notes(i?.releaseNotes) ?? this.updateState.releaseNotes, progressPercent: 100, ...CLEAR_UPDATE_ERR }));
    bind("error", (err?: unknown) => this.setUpdateError(err));
  }

  applyUpdateFeedUrl(overrideUrl?: string, sourceHint?: "server" | "custom"): void {
    const feedOpts = { allowLoopbackHttp: this.allowLoopbackFeed() }, active = this.getActiveServer();
    let override = normalizeUpdateFeedUrl(overrideUrl, feedOpts);
    if (override && sourceHint === "server" && active && !isAllowedServerFeedUrl(override, active.url, feedOpts)) override = undefined;
    const custom = normalizeUpdateFeedUrl(this.state.preferences.customUpdateFeedUrl, feedOpts);
    const serverFeed = active ? this.serverFeedUrls.get(active.url) : undefined;
    const url = override ?? custom ?? serverFeed;
    const feedSource: T.DesktopUpdateState["feedSource"] = override ? (sourceHint ?? ([...this.serverFeedUrls.values()].includes(override) ? "server" : "custom")) : custom ? "custom" : serverFeed ? "server" : "default";
    if (url && url !== this.appliedFeedUrl) { this.autoUpdater?.setFeedURL?.({ provider: "generic", url }); this.appliedFeedUrl = url; }
    if (this.updateState.feedUrl !== url || this.updateState.feedSource !== feedSource) this.setUpdateState({ feedUrl: url, feedSource });
  }

  private async runUpdateAction(patch: Partial<T.DesktopUpdateState>, run: () => Promise<unknown> | undefined): Promise<T.DesktopUpdateState> {
    if (this.isUpdateDisabled()) { this.setUpdateState({ status: "disabled", ...CLEAR_UPDATE_ERR }); return this.getUpdateState(); }
    this.setUpdateState({ ...patch, ...CLEAR_UPDATE_ERR });
    try { await run(); } catch (err) { this.setUpdateError(err); }
    return this.getUpdateState();
  }
  async checkForUpdates(opts?: T.UpdateCheckOptions): Promise<T.DesktopUpdateState> {
    if (!this.isUpdateDisabled()) this.applyUpdateFeedUrl(opts?.feedUrl);
    return this.runUpdateAction({ status: "checking", lastCheckedAt: new Date().toISOString() }, () => this.autoUpdater?.checkForUpdates?.() ?? this.autoUpdater?.checkForUpdatesAndNotify?.());
  }
  async downloadUpdate(): Promise<T.DesktopUpdateState> {
    if (!this.isUpdateDisabled() && this.updateState.status === "downloaded") return this.getUpdateState();
    return this.runUpdateAction({ status: "downloading", progressPercent: this.updateState.progressPercent ?? 0 }, () => this.autoUpdater?.downloadUpdate?.());
  }
  private async isMeetingRecordingActive(): Promise<boolean> {
    const edge = this.runningEdge;
    if (edge && typeof edge.getAudioStatus === "function") { try { this.isRecordingActive = Boolean((await edge.getAudioStatus())?.active); return this.isRecordingActive; } catch { /* fallback */ } }
    return this.isRecordingActive;
  }
  private handleRecordingStopped(): void { this.isRecordingActive = false; if (this.updateState.deferredByRecording) this.setUpdateState({ status: "downloaded", deferredByRecording: false }); }

  async installDownloadedUpdate(): Promise<T.UpdateInstallResult> {
    if (await this.isMeetingRecordingActive()) { this.setUpdateState({ status: "deferred_recording", deferredByRecording: true }); return { ok: false, deferred: true, reason: "RECORDING_ACTIVE" }; }
    this.setUpdateState({ status: "installing", deferredByRecording: false }); this.isQuitting = true;
    await this.shutdown();
    this.autoUpdater?.quitAndInstall(false, true);
    return { ok: true };
  }
  async quitCleanly(): Promise<void> { this.isQuitting = true; await this.shutdown(); this.electron.app.quit(); }
  async shutdown(): Promise<void> {
    if (this.crashHooksBound) { this.crashHooksBound = false; process.removeListener("uncaughtException", this.onUncaughtException); process.removeListener("unhandledRejection", this.onUnhandledRejection); }
    this.oidcManager.cancelAll("Application shutting down");
    this.electron.globalShortcut?.unregister(QUICK_CAPTURE_ACCELERATOR);
    runCleanup(this.unsubEdge); runCleanup(this.unsubUpdater);
    this.trayController.destroy();
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) this.quickCaptureWindow.destroy();
    this.quickCaptureWindow = null;
    if (this.edgeSupervisor) await this.edgeSupervisor.shutdown();
  }

  async exchangeWebSessionTicket(serverId: string, desktopBearerToken: string): Promise<boolean> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    if (!srv) return false;
    const fetcher = this.partitionFetch(srv.id);
    const mintRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket`, { method: "POST", redirect: "error", headers: { Authorization: `Bearer ${desktopBearerToken}`, Accept: "application/json" } });
    if (!mintRes.ok || (mintRes.url && !isAllowedNavigation(mintRes.url, srv.url))) return false;
    const { ticket } = (await mintRes.json()) as { ticket?: string };
    if (!ticket) return false;
    const exRes = await fetcher(`${srv.url}/api/v1/auth/web-ticket/exchange`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Origin: srv.url }, body: JSON.stringify({ ticket }) });
    return exRes.ok && (!exRes.url || isAllowedNavigation(exRes.url, srv.url));
  }

  private ensureBaseWindow(): BaseWindow {
    if (this.baseWindow && !this.baseWindow.isDestroyed()) return this.baseWindow;
    const win = new this.electron.BaseWindow({ width: 1360, height: 860, minWidth: 960, minHeight: 620, title: "FDBase", backgroundColor: resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors), ...(process.platform === "darwin" ? { titleBarStyle: "hiddenInset" as const } : {}) });
    this.baseWindow = win;
    win.on("resize", () => this.syncViewBounds());
    win.on("close", (ev: ElectronEvent) => { if (!this.isQuitting && this.state.preferences.minimizeToTray) { ev.preventDefault(); win.hide(); } });
    return win;
  }
  private showMainWindow(): void { const win = this.ensureBaseWindow(); if (win.isMinimized()) win.restore(); win.show(); win.focus(); }
  private hardenWebContents(wc: WebContentsLike, allowOrigin: (u: string) => boolean): void {
    wc.setWindowOpenHandler((d) => { void this.openExternalSafe(d.url); return { action: "deny" }; });
    wc.on("will-attach-webview", (ev: ElectronEvent) => ev.preventDefault());
    wc.on("will-navigate", (ev: ElectronEvent, u: string) => { if (!allowOrigin(u)) { ev.preventDefault(); void this.openExternalSafe(u); } });
    wc.on("will-redirect", (ev: ElectronEvent, u: string) => { if (!allowOrigin(u)) ev.preventDefault(); });
    wc.on("render-process-gone", (_ev: unknown, d?: { reason?: string; exitCode?: number }) => { if (d?.reason && d.reason !== "clean-exit") void this.recordDesktopCrash({ source: "electron_renderer", message: `Renderer process terminated (${d.reason})`, metadata: { reason: d.reason, exitCode: String(d.exitCode ?? "") } }); });
  }
  private createShellView(pathname: string): WebContentsView {
    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(this.opts.shellPreloadPath ?? path.join(moduleDir(), "preload-shell.cjs"), "fdbase-shell") });
    const wc = view.webContents as WebContentsLike;
    this.hardenWebContents(wc, isShellAppOrigin);
    void wc.loadURL(`${SHELL_APP_ORIGIN}${pathname}`);
    return view;
  }
  private ensureShellView(): WebContentsView { return this.liveWc(this.shellView) ? this.shellView! : (this.shellView = this.createShellView("/")); }
  private ensureChromeView(): WebContentsView | null { return this.state.preferences.showTopChrome === false ? null : (this.liveWc(this.chromeView) ? this.chromeView! : (this.chromeView = this.createShellView("/chrome.html"))); }

  private collectServerPins(srv: T.ServerSummary): T.PinnedOriginEntry[] { return [...(srv.pinnedCertSpkiSha256 ? [{ origin: srv.url, spkiSha256: srv.pinnedCertSpkiSha256 }] : []), ...(srv.extraPinnedOrigins ?? [])]; }
  private attachPartitionTlsPinning(server: T.ServerSummary): void {
    const part = this.electron.session?.fromPartition(serverPartitionForId(server.id)), sid = server.id;
    part?.setCertificateVerifyProc?.((req, cb) => { const cur = this.state.servers.find((s) => s.id === sid); cb(cur ? verifyPinnedCertificate(this.collectServerPins(cur), { hostname: req.hostname, port: req.port, certData: req.certificate?.data ?? "" }) : -3); });
  }

  private disposeServerView(serverId: string, view: WebContentsView): void {
    this.serverViews.delete(serverId);
    const wc = view.webContents as WebContentsLike;
    if (typeof wc.id === "number") this.wcToServerId.delete(wc.id);
    if (this.activeAttachedView === view && this.baseWindow && !this.baseWindow.isDestroyed()) { this.removeChildViewSafe(this.baseWindow, view); this.activeAttachedView = null; }
    try { wc.close?.(); } catch { /* ignore */ }
  }
  private evictOverflowServerViews(keepServerId?: string): void {
    for (const [id, view] of [...this.serverViews.entries()]) {
      if (this.serverViews.size <= this.maxActiveServerViews) break;
      if (id !== keepServerId && view !== this.activeAttachedView) this.disposeServerView(id, view);
    }
  }

  private ensureServerView(server: T.ServerSummary): WebContentsView {
    const existing = this.serverViews.get(server.id);
    if (this.liveWc(existing)) { this.serverViews.delete(server.id); this.serverViews.set(server.id, existing!); return existing!; }
    if (existing) this.disposeServerView(server.id, existing);
    const partition = serverPartitionForId(server.id), part = this.electron.session?.fromPartition(partition);
    part?.setPermissionRequestHandler?.((_wc, perm, cb, details) => {
      if (!details?.requestingUrl || !isAllowedNavigation(details.requestingUrl, server.url)) { cb(false); return; }
      if (ALLOWED_PERMISSIONS.has(perm)) { cb(true); return; }
      if (perm === "media") { void this.confirmRemoteAction("Allow Camera or Microphone", `${this.serverTitle(server)} requested camera or microphone access.`).then(cb, () => cb(false)); return; }
      cb(false);
    });
    part?.setPermissionCheckHandler?.((_wc, perm, origin, details) => Boolean((details?.requestingUrl || origin) && isAllowedNavigation(details?.requestingUrl || origin, server.url) && ALLOWED_PERMISSIONS.has(perm)));
    this.attachPartitionTlsPinning(server);

    const view = new this.electron.WebContentsView({ webPreferences: buildSecureWebPreferences(this.opts.remotePreloadPath ?? path.join(moduleDir(), "preload-remote.cjs"), partition) });
    const wc = view.webContents as WebContentsLike;
    if (typeof wc.id === "number") this.wcToServerId.set(wc.id, server.id);
    this.hardenWebContents(wc, (u) => isAllowedNavigation(u, server.url));
    wc.on("certificate-error", (ev: ElectronEvent, url: string, _err: string, cert: { readonly data?: string }, cb: (ok: boolean) => void) => {
      const cur = this.state.servers.find((s) => s.id === server.id), ok = Boolean(cur && cert?.data && verifyPinnedCertificate(this.collectServerPins(cur), { url, certData: cert.data }) === 0);
      if (ok) ev.preventDefault(); cb(ok);
    });
    wc.on("did-fail-load", (_e: unknown, code: number, desc: string, _u: string, main: boolean) => {
      if (main && code !== -3) { this.offlineState = { serverId: server.id, serverName: this.serverTitle(server), serverUrl: server.url, errorCode: code, errorDescription: desc, failedAt: new Date().toISOString() }; this.openShellRoute("/offline"); }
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
    this.activeViewMode = mode; this.syncViewBounds(); this.pushChromeState();
  }
  private syncViewBounds(): void {
    if (!this.baseWindow || this.baseWindow.isDestroyed() || !this.activeAttachedView) return;
    const b = this.baseWindow.getContentBounds();
    const showChrome = this.activeViewMode === "server" && this.state.preferences.showTopChrome !== false && Boolean(this.chromeView);
    const top = showChrome ? TOP_CHROME_HEIGHT : 0;
    if (showChrome && this.chromeView) this.chromeView.setBounds({ x: 0, y: 0, width: b.width, height: TOP_CHROME_HEIGHT });
    this.activeAttachedView.setBounds({ x: 0, y: top, width: b.width, height: Math.max(0, b.height - top) });
  }
  private async activateServerView(server: T.ServerSummary): Promise<void> {
    this.offlineState = null;
    this.attachView(this.ensureServerView(server), "server");
    this.evictOverflowServerViews(server.id);
    this.baseWindow?.setTitle(this.serverTitle(server));
    this.applyUpdateFeedUrl();
    this.trayController.update(this.buildTrayState());
  }
  private async activateActiveServer(): Promise<boolean> { const a = this.getActiveServer(); if (!a) return false; await this.activateServerView(a); return true; }
  private openShellRoute(route: T.ShellRoutePath, tab?: string, toggle?: boolean, modal?: "feedback"): void { const v = this.ensureShellView(); const canToggle = Boolean(toggle && this.activeViewMode === "shell"); this.attachView(v, "shell"); this.sendTo(v, SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, { path: route, ...(tab ? { tab } : {}), ...(canToggle ? { toggle: true } : {}), ...(modal ? { modal } : {}) }); }
  private openFeedbackModal(): void { this.showMainWindow(); this.openShellRoute("/", undefined, false, "feedback"); }
  private async navigateActiveServer(routePath: string): Promise<void> {
    const active = this.getActiveServer();
    if (!active) return;
    const target = new URL(routePath, active.url).toString();
    if (!isAllowedNavigation(target, active.url)) return;
    const view = this.ensureServerView(active); this.attachView(view, "server");
    await (view.webContents as WebContentsLike).loadURL(target);
  }

  async handleDeepLink(rawUrl: string): Promise<ParsedFDBDeepLink | null> {
    try {
      const c = classifyFDBDeepLink(rawUrl);
      if (c.kind === "pair") {
        const pairBase: T.PendingPairState = { origin: c.pair.origin, ...(c.pair.code ? { code: c.pair.code } : {}), ...(c.pair.fingerprint ? { fingerprint: c.pair.fingerprint } : {}), receivedAt: new Date().toISOString() };
        this.pendingPair = c.pair.code ? { ...pairBase, ...(await this.previewPairCode(c.pair.origin, c.pair.code)) } : pairBase;
        this.showMainWindow(); this.openShellRoute("/confirm-pair"); return null;
      }
      if (c.kind === "auth-callback") { await this.oidcManager.handleDeepLinkCallback(c.authCallback.origin, c.authCallback.code); return null; }
      const active = this.getActiveServer();
      if (!active) return null;
      const { parsed, url } = resolveDeepLinkUrl(active.url, rawUrl);
      const view = this.ensureServerView(active); this.attachView(view, "server");
      const wc = view.webContents as WebContentsLike;
      await wc.loadURL(url); wc.send(REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK, parsed);
      return parsed;
    } catch { return null; }
  }

  private syncQuickCaptureShortcut(): void {
    const gs = this.electron.globalShortcut;
    if (!gs) return;
    gs.unregister(QUICK_CAPTURE_ACCELERATOR);
    if (this.state.preferences.quickCaptureEnabled !== false) gs.register(QUICK_CAPTURE_ACCELERATOR, () => void this.toggleQuickCapture());
  }
  private readClipboard(): T.QuickCaptureClipboardIPC {
    const clip = this.electron.clipboard;
    if (!clip) return {};
    const text = clip.readText()?.trim() || undefined, img = clip.readImage(), imageDataUrl = img && !img.isEmpty() ? img.toDataURL() : undefined;
    return { ...(text ? { text } : {}), ...(imageDataUrl ? { imageDataUrl } : {}) };
  }
  private buildQuickCaptureContext(): T.QuickCaptureContextIPC {
    const active = this.getActiveServer(), clip = this.readClipboard();
    return { serverName: active ? this.serverTitle(active) : "FDBase", serverOrigin: active?.url ?? "", ...this.uiThemeMeta(), hasClipboardText: Boolean(clip.text), hasClipboardImage: Boolean(clip.imageDataUrl) };
  }
  async openQuickCapture(): Promise<boolean> {
    const bg = resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors);
    if (!this.quickCaptureWindow || this.quickCaptureWindow.isDestroyed()) {
      const win = new this.electron.BrowserWindow({ width: 580, height: 220, frame: false, resizable: false, alwaysOnTop: true, skipTaskbar: true, show: false, backgroundColor: bg, webPreferences: buildSecureWebPreferences(this.opts.quickCapturePreloadPath ?? path.join(moduleDir(), "preload-quick-capture.cjs"), "fdbase-shell") });
      this.hardenWebContents(win.webContents as unknown as WebContentsLike, isShellAppOrigin);
      win.on("blur", () => win.hide());
      void win.loadURL(`${SHELL_APP_ORIGIN}/quick-capture.html`);
      this.quickCaptureWindow = win;
    } else {
      this.quickCaptureWindow.setBackgroundColor?.(bg);
      if (this.quickCaptureWindow.isMinimized?.()) this.quickCaptureWindow.restore?.();
    }
    this.quickCaptureWindow.show(); this.quickCaptureWindow.focus();
    this.quickCaptureWindow.webContents.send(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, this.buildQuickCaptureContext());
    return true;
  }
  async toggleQuickCapture(): Promise<boolean> {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed() && this.quickCaptureWindow.isVisible()) { this.quickCaptureWindow.hide(); return false; }
    return this.openQuickCapture();
  }
  private missingPluginMessage(slug: string, labelEn: string, labelZh: string): string {
    return this.isZhLocale()
      ? `当前服务器未安装${labelZh}插件（${slug}），请先在插件市场安装后重试。`
      : `${labelEn} plugin (${slug}) is not installed on this server. Install it to use this feature.`;
  }
  private async fetchUiManifest(srv: T.ServerSummary): Promise<{ readonly status: number; readonly manifest: UiManifestLike | null }> {
    try {
      const res = await this.partitionFetch(srv.id)(`${srv.url}/api/v1/extensions/ui-manifest`, { headers: { Accept: "application/json", Origin: srv.url }, signal: AbortSignal.timeout(4_000) });
      if (res.url && !isAllowedNavigation(res.url, srv.url)) return { status: 0, manifest: null };
      if (!res.ok) return { status: res.status, manifest: null };
      const body = (await res.json().catch(() => null)) as unknown;
      return { status: res.status, manifest: isPlainObj(body) ? (body as UiManifestLike) : null };
    } catch { return { status: 0, manifest: null }; }
  }
  private async openMeetingsFromTray(): Promise<void> {
    this.showMainWindow();
    const active = this.getActiveServer();
    if (!active) return;
    const { manifest } = await this.fetchUiManifest(active);
    const target = resolveUiManifestTarget(manifest, "meetings");
    if (target.route) { await this.navigateActiveServer(target.route); return; }
    if (this.electron.Notification && this.state.preferences.notificationsEnabled !== false) {
      new this.electron.Notification({ title: this.isZhLocale() ? "未安装会议插件" : "Meetings Plugin Not Installed", body: this.missingPluginMessage("workspace-meetings", "Meetings", "会议") }).show();
    }
    await this.navigateActiveServer("/spaces");
  }
  private async handleQuickCaptureSubmit(input: T.QuickCaptureSubmitInput): Promise<T.QuickCaptureSubmitResult> {
    const active = this.getActiveServer();
    if (!active) return { ok: false, errorCode: "NO_ACTIVE_SERVER" };
    if (input.mode === "note") {
      try {
        const slug = input.spaceSlug?.trim() || "personal", title = input.title?.trim();
        const safeStem = (title || input.text.trim().split(/\r?\n/, 1)[0] || "").slice(0, 48).replace(/[\\/:*?"<>|\u0000-\u001f\u007f]+/g, "-").replace(/\.+/g, "-").replace(/\s+/g, "-").replace(/^-+|-+$/g, "") || "quick-note";
        const notePath = `notes/${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}-${safeStem}.md`;
        const res = await this.partitionFetch(active.id)(`${active.url}/api/v1/spaces/${encodeURIComponent(slug)}/file`, { method: "PUT", headers: { "Content-Type": "application/json", Origin: active.url, Referer: `${active.url}/` }, body: JSON.stringify({ path: notePath, content: title ? `# ${title}\n\n${input.text}` : input.text }) });
        if (res.ok) { this.quickCaptureWindow?.hide(); return { ok: true, code: "SAVED" }; }
      } catch { /* fall through */ }
    }
    let route = "/spaces", message: string | undefined;
    if (input.mode === "agent" || input.mode === "task") {
      const { manifest } = await this.fetchUiManifest(active);
      const target = resolveUiManifestTarget(manifest, input.mode);
      if (target.route) route = appendRouteQuery(target.route, input.mode === "agent" ? "prompt" : "quickTask", input.text);
      else message = input.mode === "agent" ? this.missingPluginMessage("workspace-hub-chat", "Workspace Hub Chat", "协作对话") : this.missingPluginMessage("workspace-projects", "Workspace Projects", "项目管理");
    }
    this.quickCaptureWindow?.hide(); this.showMainWindow(); await this.navigateActiveServer(route);
    return { ok: true, code: "OPENED", ...(message ? { message } : {}) };
  }

  private registerShellProtocol(): void {
    const rawDir = path.resolve(this.opts.launcherDir ?? path.join(moduleDir(), "launcher"));
    const launcherRoot = fs.existsSync(rawDir) ? fs.realpathSync(rawDir) : rawDir;
    const rootPrefix = launcherRoot.endsWith(path.sep) ? launcherRoot : `${launcherRoot}${path.sep}`;
    const handler = (request: Request): Response => {
      if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method Not Allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
      if (!isShellAppOrigin(request.url)) return new Response("Forbidden", { status: 403 });
      let decodedPath: string;
      try { decodedPath = decodeURIComponent(new URL(request.url).pathname); } catch { return new Response("Forbidden", { status: 403 }); }
      if (CONTROL_CHAR_RE.test(decodedPath) || decodedPath.includes("\\")) return new Response("Forbidden", { status: 403 });
      const rel = SHELL_SPA_ROUTES.has(decodedPath) ? "index.html" : decodedPath.replace(/^\/+/, "");
      if (!rel || rel.split("/").some((s) => s === "..") || rel.includes("..")) return new Response("Forbidden", { status: 403 });
      const candidate = path.resolve(launcherRoot, rel);
      if (!candidate.startsWith(rootPrefix)) return new Response("Forbidden", { status: 403 });
      let realFile: string;
      try { realFile = fs.realpathSync(candidate); } catch { return new Response("Not Found", { status: 404 }); }
      if (!realFile.startsWith(rootPrefix)) return new Response("Forbidden", { status: 403 });
      if (!fs.statSync(realFile).isFile()) return new Response("Not Found", { status: 404 });
      return new Response(request.method === "HEAD" ? null : fs.readFileSync(realFile), {
        status: 200,
        headers: { "Content-Type": MIME_TYPES[path.extname(realFile).toLowerCase()] ?? "application/octet-stream", "Content-Security-Policy": SHELL_CSP_HEADER, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin" },
      });
    };
    this.electron.protocol?.handle?.(SHELL_APP_SCHEME, handler);
    const shellSession = this.electron.session?.fromPartition("fdbase-shell");
    shellSession?.protocol?.handle?.(SHELL_APP_SCHEME, handler);
    lockPartitionDenyAll(shellSession);
    lockPartitionDenyAll(this.electron.session?.defaultSession);
  }

  private assertMainFrame(ev: T.IpcMainInvokeEventLike): void { if (ev.sender?.mainFrame !== undefined && (!ev.senderFrame || ev.senderFrame !== ev.sender.mainFrame)) throw new Error("IPC restricted to main frame"); }
  private assertShellSender(ev: T.IpcMainInvokeEventLike): void { this.assertMainFrame(ev); if (!isShellAppOrigin(senderUrl(ev))) throw new Error("IPC restricted to fdb-app://shell"); }
  private resolveRemoteServer(ev: T.IpcMainInvokeEventLike): T.ServerSummary {
    this.assertMainFrame(ev);
    const srvId = typeof ev.sender?.id === "number" ? this.wcToServerId.get(ev.sender.id) : this.state.activeServerId;
    const srv = this.state.servers.find((s) => s.id === srvId);
    if (!srv || !isAllowedNavigation(senderUrl(ev), srv.url)) throw new Error("IPC caller origin mismatch");
    return srv;
  }
  private assertTrustedSender(ev: T.IpcMainInvokeEventLike): "shell" | T.ServerSummary { this.assertMainFrame(ev); return isShellAppOrigin(senderUrl(ev)) ? "shell" : this.resolveRemoteServer(ev); }
  private async confirmRemoteAction(title: string, message: string): Promise<boolean> {
    if (!this.electron.dialog?.showMessageBox) return false;
    return (await this.electron.dialog.showMessageBox({ type: "warning", buttons: ["Allow", "Cancel"], defaultId: 1, cancelId: 1, title, message })).response === 0;
  }
  private async requireRemoteConfirm(srv: T.ServerSummary, title: string, detail: string): Promise<void> {
    if (!(await this.confirmRemoteAction(title, `${this.serverTitle(srv)} ${detail}`))) throw ipcErr("PERMISSION_DENIED", "confirmation_required");
  }

  private registerIpcHandlers(): void {
    const h = this.electron.ipcMain.handle.bind(this.electron.ipcMain);
    const sh = (ch: string, fn: (...args: unknown[]) => unknown) => h(ch, (ev, ...args) => { this.assertShellSender(ev); return fn(...args); });
    const rm = (ch: string, fn: (srv: T.ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.resolveRemoteServer(ev), ...args));
    const sr = (ch: string, fn: (caller: "shell" | T.ServerSummary, ...args: unknown[]) => unknown) => h(ch, (ev, ...args) => fn(this.assertTrustedSender(ev), ...args));
    const S = SHELL_IPC_CHANNELS, R = REMOTE_IPC_CHANNELS, Q = QUICK_CAPTURE_IPC_CHANNELS;

    sr(R.GET_APP_INFO, (): T.DesktopAppInfo => { const a = this.getActiveServer(); return { version: this.electron.app.getVersion(), platform: process.platform, arch: process.arch, shellMode: "thin-rust-edge-shell", hostname: os.hostname(), deviceId: this.state.deviceId, serverId: a?.id ?? null, serverAlias: a ? this.serverTitle(a) : null, serverOrigin: a?.url ?? null, trustLevel: a?.trustLevel ?? "standard", hasTopChrome: this.state.preferences.showTopChrome !== false, edgeSidecarVersion: this.edgeSupervisor?.sidecarVersion }; });
    sr(R.GET_ACTIVE_SERVER, () => this.getActiveServer());
    sr(R.OPEN_SERVER_LAUNCHER, () => { this.openShellRoute("/"); return true; });
    sr(R.OPEN_DESKTOP_PREFERENCES, () => { this.openShellRoute("/preferences"); return true; });
    sr(R.OPEN_EXTERNAL, (_c, u) => this.openExternalSafe(u));
    sr(R.GET_UPDATE_STATE, () => this.getUpdateState());
    sr(R.UPDATE_CHECK, async (caller, o) => {
      const rawFeed = isPlainObj(o) ? o["feedUrl"] : undefined;
      if (rawFeed === undefined) return this.checkForUpdates();
      if (typeof rawFeed !== "string") throw ipcErr("INVALID_URL", "invalid_update_feed_url");
      const norm = normalizeUpdateFeedUrl(rawFeed, { allowLoopbackHttp: this.allowLoopbackFeed() });
      if (!norm) throw ipcErr("INVALID_URL", "invalid_update_feed_url");
      if (caller !== "shell" && !isTrustedReleaseFeedUrl(norm)) {
        if (!isAllowedNavigation(norm, caller.url)) throw ipcErr("PERMISSION_DENIED", "untrusted_update_feed");
        await this.requireRemoteConfirm(caller, "Use Custom Update Feed", `requested checking desktop updates from ${norm}.`);
      }
      return this.checkForUpdates({ feedUrl: norm });
    });
    sr(R.UPDATE_DOWNLOAD, () => this.downloadUpdate());
    sr(R.UPDATE_INSTALL, async (caller) => caller !== "shell" && !(await this.confirmRemoteAction("Install FDBase Update", `${this.serverTitle(caller)} requested installing the downloaded desktop update.`)) ? { ok: false, reason: "USER_CANCELLED" } : this.installDownloadedUpdate());

    sh(S.LIST_SERVERS, () => [...this.state.servers]);
    sh(S.ADD_SERVER, async (i) => { const inp = i as T.AddServerInput; const srv = await this.addServer(inp); if (inp?.setActive) await this.activateServerView(srv); return srv; });
    sh(S.UPDATE_SERVER, (id, p) => this.updateServer(reqCleanStr(id, 128, "serverId"), p as T.UpdateServerInput));
    sh(S.REMOVE_SERVER, (id) => this.removeServer(reqCleanStr(id, 128, "serverId")));
    sh(S.SWITCH_SERVER, (id) => this.switchServer(reqCleanStr(id, 128, "serverId")));
    sh(S.PROBE_SERVER, (t, o) => this.probeServer(reqCleanStr(t, 2048, "target"), o as T.ProbeServerOptions | undefined));
    sh(S.INSPECT_SERVER_CERT, (o) => { if (!this.edgeSupervisor) throw ipcErr("EDGE_UNAVAILABLE"); return this.edgeSupervisor.inspectCert(normalizeServerOrigin(reqCleanStr(o, 2048, "origin"))); });
    sh(S.RETURN_TO_SERVER, () => this.activateActiveServer());
    sh(S.GET_PENDING_PAIR, () => this.pendingPair);
    sh(S.OPEN_PAIR_LINK, async (u) => { await this.handleDeepLink(reqCleanStr(u, 2048, "rawFdbUrl")); return true; });
    sh(S.CONFIRM_PAIR, async () => this.confirmPendingPair());
    sh(S.CANCEL_PAIR, () => { this.pendingPair = null; return true; });
    sh(S.GET_OFFLINE_STATE, () => this.offlineState);
    sh(S.RETRY_ACTIVE_SERVER, () => this.activateActiveServer());
    sh(S.SET_SERVER_LOCAL_CAPABILITIES, (_sid, p) => this.updateLocalCapabilities(sanitizeCapabilities(p)));
    sh(S.SELECT_SERVER_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    sh(S.REMOVE_SERVER_ALLOWED_ROOT, (_sid, d) => this.removeAllowedRoot(reqCleanStr(d, 4096, "dirPath")));
    sh(S.GET_SERVER_CAPABILITIES, (sid) => this.getServerCapabilities(reqCleanStr(sid, 128, "serverId")));
    sh(S.SET_SERVER_COMPUTE_ENABLED, (sid, e) => this.setServerComputeEnabled(reqCleanStr(sid, 128, "serverId"), Boolean(e)));
    sh(S.GET_SERVERS_COMPUTE_SUMMARY, () => this.getServersComputeSummary());
    sh(S.DETECT_LOCAL_DEV_SERVERS, () => this.detectLocalDevServers());
    sh(S.DETECT_LOCAL_RUNTIME, () => this.detectLocalRuntime());
    sh(S.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    sh(S.LIST_WATCH_FOLDERS, (sid) => this.listWatchFoldersSafe(sid));
    sh(S.ADD_WATCH_FOLDER, async (raw): Promise<T.AddWatchFolderShellResult> => {
      if (!isPlainObj(raw)) throw ipcErr("INVALID_INPUT", "watch_folder");
      const i = raw as unknown as T.AddWatchFolderShellInput;
      let localDir = typeof i.localDir === "string" && i.localDir.trim() ? reqCleanStr(i.localDir, 4096, "localDir") : undefined;
      if (!localDir && this.electron.dialog) { const picked = await this.electron.dialog.showOpenDialog({ properties: ["openDirectory"] }); if (picked.canceled || !picked.filePaths[0]) return { canceled: true, folders: await this.listWatchFoldersSafe() }; localDir = picked.filePaths[0]; }
      const edge = this.runningEdge;
      if (!localDir || !edge) return { canceled: true, folders: [] };
      const folder = await edge.addWatchFolder({ serverId: reqCleanStr(i.serverId, 128, "serverId"), spaceSlug: reqCleanStr(i.spaceSlug, 64, "spaceSlug"), localDir, ...(typeof i.remotePrefix === "string" ? { remotePrefix: i.remotePrefix } : {}), ...(i.syncMode === "all_files" || i.syncMode === "audio_import" ? { syncMode: i.syncMode } : {}), ...(typeof i.stabilityWindowMs === "number" && Number.isFinite(i.stabilityWindowMs) && i.stabilityWindowMs >= 0 ? { stabilityWindowMs: Math.floor(i.stabilityWindowMs) } : {}), ...(i.enabled !== undefined ? { enabled: Boolean(i.enabled) } : {}) });
      return { canceled: false, folder, folders: (await edge.listWatchFolders()).folders };
    });
    sh(S.REMOVE_WATCH_FOLDER, (id) => this.withEdgeOr(async (e) => (await e.deleteWatchFolder(reqCleanStr(id, 128, "id"))).deleted, false));
    sh(S.SYNC_WATCH_FOLDER_NOW, (id) => this.requireEdge().syncWatchFolder(reqCleanStr(id, 128, "id")));
    sh(S.TOGGLE_WATCH_FOLDER, (id, e) => this.requireEdge().toggleWatchFolder(reqCleanStr(id, 128, "id"), Boolean(e)));
    sh(S.GET_TENCENT_MEETING_WATCH_PRESET, async (): Promise<T.WatchFolderPreset | null> => {
      const edge = this.runningEdge;
      if (edge && typeof edge.getTencentMeetingWatchPreset === "function") { try { return await edge.getTencentMeetingWatchPreset(); } catch { /* fallback below */ } }
      const localDir = path.join(os.homedir(), "Documents", "TencentMeeting", "Recordings");
      return { id: "tencent_meeting_recordings", label: "Tencent Meeting Recordings", localDir, exists: fs.existsSync(localDir) && fs.statSync(localDir).isDirectory(), defaultRemotePrefix: "meetings/tencent-recordings", syncMode: "audio_import", stabilityWindowMs: 3000 };
    });
    sh(S.COPY_COMPLIANCE_NOTICE, (loc): T.ComplianceNoticeResult => this.copyComplianceNotice(typeof loc === "string" ? loc : undefined));
    sh(S.GET_COMPANION_CONFIG, () => this.getCompanionConfig());
    sh(S.SET_COMPANION_POLICY, (m, l) => { this.state.companionMode = m === "locked" ? "locked" : "follow_active"; this.state.companionLockedServerId = typeof l === "string" ? l : null; this.saveState(); return this.getCompanionConfig(); });
    sh(S.SYNC_COMPANION, (sid) => this.syncCompanion({ ...(typeof sid === "string" && sid.trim() ? { serverId: sid.trim() } : {}) }));
    sh(S.UNSYNC_COMPANION, () => this.unsyncCompanion());
    sh(S.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    sh(S.CLEAR_FILE_CACHE, () => this.clearFileCache());
    sh(S.SEND_TEST_NOTIFICATION, () => { if (!this.electron.Notification) return false; new this.electron.Notification({ title: "FDBase", body: this.isZhLocale() ? "桌面通知已正常开启。" : "Desktop notifications are active." }).show(); return true; });
    sh(S.GET_DIAGNOSTICS, () => ({ generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), ...(this.edgeSupervisor?.sidecarVersion ? { sidecarVersion: this.edgeSupervisor.sidecarVersion } : {}), recentEvents: this.edgeSupervisor?.getRecentLogs?.() ?? [] }));
    sh(S.EXPORT_DIAGNOSTICS, async () => {
      const snap = { generatedAt: new Date().toISOString(), appVersion: this.electron.app.getVersion(), sidecarVersion: this.edgeSupervisor?.sidecarVersion, platform: process.platform, arch: process.arch, serverCount: this.state.servers.length, recentEvents: this.edgeSupervisor?.getRecentLogs?.() ?? [] };
      const res = await this.electron.dialog?.showSaveDialog?.({ defaultPath: "fdbase-diagnostics.json" });
      if (!res || res.canceled || !res.filePath) return { canceled: true };
      fs.writeFileSync(res.filePath, JSON.stringify(snap, null, 2), { mode: 0o600 });
      return { canceled: false, path: res.filePath };
    });
    sh(S.GET_DIAGNOSTICS_PREFERENCES, async (): Promise<T.DiagnosticsPreferencesIPC> => {
      const edge = this.runningEdge;
      if (edge && typeof edge.getDiagnosticsPreferences === "function") return edge.getDiagnosticsPreferences();
      return { installId: this.state.deviceId, crashReportingEnabled: this.state.preferences.crashReportingEnabled !== false, telemetryEnabled: this.state.preferences.telemetryEnabled !== false, offlineMode: this.isOfflineUpdateMode(), ingestUrl: process.env["FDBASE_INGEST_URL"] || "https://ingest.fdbase.com" };
    });
    sh(S.UPDATE_DIAGNOSTICS_PREFERENCES, async (raw): Promise<T.DiagnosticsPreferencesIPC> => {
      const p = isPlainObj(raw) ? (raw as T.DiagnosticsPreferencesPatchIPC) : {};
      const prefPatch: T.DesktopAppPreferencesPatch = { ...(typeof p.crashReportingEnabled === "boolean" ? { crashReportingEnabled: p.crashReportingEnabled } : {}), ...(typeof p.telemetryEnabled === "boolean" ? { telemetryEnabled: p.telemetryEnabled } : {}), ...(typeof p.offlineMode === "boolean" ? { offlineMode: p.offlineMode } : {}) };
      if (Object.keys(prefPatch).length > 0) { this.state.preferences = { ...this.state.preferences, ...prefPatch }; this.saveState(); if (this.isUpdateDisabled()) this.setUpdateState({ status: "disabled" }); else if (this.updateState.status === "disabled") this.setUpdateState({ status: "idle" }); }
      const edge = this.runningEdge;
      if (edge && typeof edge.updateDiagnosticsPreferences === "function") return edge.updateDiagnosticsPreferences(p);
      return { installId: this.state.deviceId, crashReportingEnabled: this.state.preferences.crashReportingEnabled !== false, telemetryEnabled: this.state.preferences.telemetryEnabled !== false, offlineMode: this.isOfflineUpdateMode(), ingestUrl: p.ingestUrl || process.env["FDBASE_INGEST_URL"] || "https://ingest.fdbase.com" };
    });
    sh(S.RESET_DIAGNOSTICS_ID, () => this.requireEdge().resetDiagnosticsId());
    sh(S.LIST_PENDING_CRASHES, async (): Promise<T.PendingCrashReportIPC[]> => {
      const edge = this.runningEdge;
      if (edge && typeof edge.listPendingCrashes === "function") { await this.drainFallbackCrashes(edge); return (await edge.listPendingCrashes()).crashes; }
      return this.readFallbackCrashes();
    });
    sh(S.SUBMIT_PENDING_CRASH, (id, raw) => {
      if (this.isOfflineUpdateMode()) throw ipcErr("OFFLINE_MODE", "offline_mode_active");
      const crashId = reqCleanStr(id, 80, "crashId"), inp = isPlainObj(raw) ? (raw as T.SubmitCrashInputIPC) : undefined;
      return this.requireEdge().submitPendingCrash(crashId, inp);
    });
    sh(S.DISMISS_PENDING_CRASH, async (id): Promise<boolean> => {
      const crashId = reqCleanStr(id, 80, "crashId");
      if (!/^[A-Za-z0-9_-]{1,80}$/.test(crashId)) throw ipcErr("INVALID_INPUT", "crashId");
      const localFile = path.join(this.pendingCrashesFallbackDir(), `pending-${crashId}.json`);
      let localRemoved = false;
      if (fs.existsSync(localFile)) { try { fs.unlinkSync(localFile); localRemoved = true; } catch { /* ignore */ } }
      const edge = this.runningEdge;
      return edge && typeof edge.dismissPendingCrash === "function" ? Boolean((await edge.dismissPendingCrash(crashId)).dismissed || localRemoved) : localRemoved;
    });
    sh(S.SUBMIT_FEEDBACK, async (raw): Promise<T.FeedbackSubmitResultIPC> => {
      if (!isPlainObj(raw)) throw ipcErr("INVALID_INPUT", "feedback");
      const message = reqCleanStr(raw["message"], 32_768, "message"), category = typeof raw["category"] === "string" && raw["category"].trim() ? raw["category"].trim() : "bug";
      const contact = typeof raw["contact"] === "string" && raw["contact"].trim() ? raw["contact"].trim().slice(0, 256) : undefined, includeDiagnostics = raw["includeDiagnostics"] !== false;
      const logTail = includeDiagnostics ? (this.edgeSupervisor?.getRecentLogs?.() ?? []).slice(-80).map((l) => `${l.timestamp} [${l.level}] ${l.message}`) : [];
      const screenshots = Array.isArray(raw["screenshots"]) ? (raw["screenshots"] as T.FeedbackScreenshotIPC[]).slice(0, 3) : [];
      let exportPath = typeof raw["exportPath"] === "string" && raw["exportPath"].trim() ? raw["exportPath"].trim() : undefined;
      if (this.isOfflineUpdateMode() && !exportPath) {
        const picked = await this.electron.dialog?.showSaveDialog?.({ defaultPath: "fdbase-feedback-bundle.json" });
        if (!picked || picked.canceled || !picked.filePath) return { ok: false, canceled: true, errorCode: "OFFLINE_MODE" };
        exportPath = picked.filePath;
      }
      const edge = this.runningEdge;
      if (edge && typeof edge.submitFeedback === "function") return edge.submitFeedback({ category, message, ...(contact ? { contact } : {}), includeDiagnostics, screenshots, logTail, ...(exportPath ? { exportPath } : {}) });
      if (this.isOfflineUpdateMode() && exportPath) {
        const bundle = { bundleKind: "fdbase_offline_feedback_bundle", wireVersion: "v1", generatedAt: new Date().toISOString(), feedbackId: crypto.randomUUID(), category, message: sanitizeFallbackText(message), ...(contact ? { contact } : {}), includeDiagnostics, ...(includeDiagnostics ? { diagnosticsSummary: { appVersion: this.electron.app.getVersion(), os: process.platform, arch: process.arch }, recentCrashes: this.readFallbackCrashes().slice(0, 5), logTail: logTail.map(sanitizeFallbackText) } : {}) };
        fs.writeFileSync(exportPath, JSON.stringify(bundle, null, 2), { mode: 0o600 });
        return { ok: true, feedbackId: bundle.feedbackId, offlineExported: true, exportedPath: exportPath };
      }
      throw ipcErr(this.isOfflineUpdateMode() ? "OFFLINE_MODE" : "EDGE_UNAVAILABLE");
    });
    sh(S.GET_APP_PREFERENCES, () => ({ ...this.state.preferences }));
    sh(S.SET_APP_PREFERENCES, (p) => {
      const patch = sanitizePreferencesPatch(p, this.allowLoopbackFeed());
      this.state.preferences = { ...this.state.preferences, ...patch };
      if (this.electron.nativeTheme && this.state.preferences.themeSource) this.electron.nativeTheme.themeSource = this.state.preferences.themeSource;
      if (patch.launchAtLogin !== undefined) this.electron.app.setLoginItemSettings?.({ openAtLogin: patch.launchAtLogin });
      if (patch.crashReportingEnabled !== undefined || patch.telemetryEnabled !== undefined || patch.offlineMode !== undefined) void this.runningEdge?.updateDiagnosticsPreferences?.({ crashReportingEnabled: this.state.preferences.crashReportingEnabled !== false, telemetryEnabled: this.state.preferences.telemetryEnabled !== false, offlineMode: this.isOfflineUpdateMode() }).catch(() => {});
      this.syncQuickCaptureShortcut(); this.saveState(); this.syncViewBounds(); this.pushChromeState();
      if (this.isUpdateDisabled()) this.setUpdateState({ status: "disabled" });
      else if (this.updateState.status === "disabled") this.setUpdateState({ status: "idle" });
      else this.applyUpdateFeedUrl();
      return { ...this.state.preferences };
    });
    sh(S.OPEN_DATA_DIR, async () => { await this.electron.shell.openPath?.(this.userDataDir); return true; });
    sh(S.REVEAL_PATH, (p) => {
      if (typeof p !== "string") return false;
      const target = p.trim();
      if (!target || target.length > 4096 || CONTROL_CHAR_RE.test(target) || !path.isAbsolute(target) || target.split(/[\\/]+/).includes("..")) return false;
      this.electron.shell.showItemInFolder?.(path.resolve(target)); return true;
    });
    sh(S.GET_CHROME_STATE, () => this.buildChromeState());
    sh(S.CHROME_ACTION, async (i) => {
      if (!isPlainObj(i)) return false;
      const action = i["action"] as T.ChromeActionInput["action"], serverId = typeof i["serverId"] === "string" ? i["serverId"] : undefined, wc = this.activeServerWc();
      const ops: Record<T.ChromeActionInput["action"], () => unknown> = { back: () => wcGoBack(wc), forward: () => wcGoForward(wc), reload: () => wc?.reload?.(), "force-reload": () => wc?.reloadIgnoringCache?.(), "open-launcher": () => this.openShellRoute("/"), "open-prefs": () => this.openShellRoute("/preferences"), "open-quick-capture": () => this.openQuickCapture(), "open-feedback": () => this.openFeedbackModal(), "switch-server": () => (serverId ? this.switchServer(serverId) : undefined) };
      if (Object.hasOwn(ops, action)) await ops[action]();
      return true;
    });
    sh(Q.GET_CONTEXT, () => this.buildQuickCaptureContext());
    sh(Q.READ_CLIPBOARD, () => this.readClipboard());
    sh(Q.SUBMIT, (i) => this.handleQuickCaptureSubmit(i as T.QuickCaptureSubmitInput));
    sh(Q.HIDE, () => { this.quickCaptureWindow?.hide(); return true; });

    rm(R.GET_SERVER_META, (srv): T.ServerMetaIPC => ({ serverId: srv.id, serverOrigin: srv.url, serverAlias: this.serverTitle(srv), ...(srv.envColor ? { envColor: srv.envColor } : {}), trustLevel: srv.trustLevel, hasPinnedCert: Boolean(srv.pinnedCertSpkiSha256 || srv.extraPinnedOrigins?.length) }));
    rm(R.START_OIDC_LOGIN, (srv, slug): Promise<T.OidcLoginResult> => this.oidcManager.startLogin({
      serverId: srv.id, origin: srv.url, providerSlug: String(slug),
      openExternal: async (u) => { if (!(await this.openExternalSafe(u))) throw ipcErr("INVALID_URL", "unsafe_external_url"); },
      exchangeCode: async ({ serverId, origin, code, codeVerifier }) => {
        const res = await this.partitionFetch(serverId)(`${origin}/api/v1/auth/oidc/desktop/exchange`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Origin: origin }, body: JSON.stringify({ code, code_verifier: codeVerifier }) });
        if (res.url && !isAllowedNavigation(res.url, origin)) return { ok: false, errorCode: "ORIGIN_MISMATCH" };
        if (!res.ok) return { ok: false, errorCode: `HTTP_${res.status}` as T.DesktopErrorCode };
        const data = (await res.json().catch(() => ({}))) as { desktop_token?: string };
        if (data.desktop_token) await this.exchangeWebSessionTicket(serverId, data.desktop_token);
        return { ok: true };
      },
    }));
    rm(R.REDEEM_OIDC_CODE, (srv, code) => this.oidcManager.redeemManualCode(srv.id, String(code)));
    rm(R.GET_COMPUTE_STATUS, async () => { const snap = await this.runningEdge?.getNodeStatus().catch(() => null); return snap?.computeNode && isPlainObj(snap.computeNode) ? { ...this.computeSnapshot, ...(snap.computeNode as Partial<T.ComputeNodeSnapshot>) } : this.computeSnapshot; });
    rm(R.SET_COMPUTE_ENABLED, async (srv, e) => { const enabled = Boolean(e); if (enabled) await this.requireRemoteConfirm(srv, "Enable Local Compute Node", "requested enabling local compute execution on this device."); return this.setComputeNodeEnabled(enabled); });
    rm(R.GET_LOCAL_CAPABILITIES, () => ({ ...this.state.capabilities }));
    rm(R.SET_LOCAL_CAPABILITIES, async (srv, raw) => { const p = sanitizeCapabilities(raw); if ((Object.keys(p) as Array<keyof T.LocalCapabilities>).some((k) => p[k] === true && !this.state.capabilities[k])) await this.requireRemoteConfirm(srv, "Allow Local Capabilities", "requested enabling local workstation capabilities."); return this.updateLocalCapabilities(p); });
    rm(R.LIST_ALLOWED_ROOTS, () => this.allowedRootsSnapshot());
    rm(R.SELECT_ALLOWED_ROOT, () => this.selectAllowedRootViaDialog());
    rm(R.REMOVE_ALLOWED_ROOT, (_srv, d) => this.removeAllowedRoot(reqCleanStr(d, 4096, "dirPath")));
    rm(R.DISCOVER_LOCAL_INTELLIGENCE, () => this.discoverLocalIntelligence());
    rm(R.BIND_NODE_CREDENTIALS, async (srv, raw): Promise<T.NodeBindingStatus> => {
      if (!isPlainObj(raw)) throw ipcErr("INVALID_INPUT", "bind_credentials");
      const slug = reqCleanStr(raw["slug"], 128, "slug"), nodeToken = reqCleanStr(raw["nodeToken"], 2048, "nodeToken");
      await this.requireRemoteConfirm(srv, "Bind Local Compute Node", "requested binding local compute node credentials on this device.");
      return this.withEdgeOr((e) => e.bindNode({ serverId: srv.id, serverUrl: srv.url, slug, nodeToken, ...(srv.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: srv.pinnedCertSpkiSha256 } : {}) }), unboundStatus(srv.id));
    });
    rm(R.GET_NODE_BINDING_STATUS, (srv): Promise<T.NodeBindingStatus> => this.withEdgeOr((e) => e.getNodeBinding(srv.id), unboundStatus(srv.id)));
    rm(R.START_LOCAL_RUN, async (srv, raw) => {
      if (!this.state.capabilities.localCliAgents) throw ipcErr("PERMISSION_DENIED", "local_cli_agents_disabled");
      const edge = this.requireEdge();
      if (!isPlainObj(raw)) throw ipcErr("INVALID_INPUT", "run_input");
      const i = raw as unknown as T.LocalRunStartInput & { workDir?: string };
      const runId = reqCleanStr(i.runId, 128, "runId"), engine = typeof i.engine === "string" ? i.engine.trim() : "";
      if (!engine || !RE_ENGINE_ID.test(engine)) throw ipcErr("INVALID_INPUT", "invalid_engine");
      if (typeof i.prompt !== "string" || i.prompt.length > 262_144) throw ipcErr("INVALID_INPUT", "invalid_prompt");
      if (i.billingMode !== undefined && !VALID_BILLING_MODES.has(i.billingMode)) throw ipcErr("INVALID_INPUT", "invalid_billing_mode");
      if (i.timeoutMs !== undefined && (!Number.isFinite(i.timeoutMs) || i.timeoutMs <= 0)) throw ipcErr("INVALID_INPUT", "invalid_timeout");
      if (i.args !== undefined && (!Array.isArray(i.args) || i.args.length > 64 || i.args.some((a) => typeof a !== "string" || a.length > 8192 || a.includes("\0")))) throw ipcErr("INVALID_INPUT", "too_many_args");
      const workDir = typeof i.cwd === "string" ? i.cwd.trim() : typeof i.workDir === "string" ? i.workDir.trim() : "";
      if (!workDir || !this.state.allowedRoots.some((r) => isPathWithinRoot(workDir, r))) throw ipcErr("INVALID_INPUT", "cwd_outside_allowed_roots");
      if (srv.trustLevel !== "trusted") await this.requireRemoteConfirm(srv, "Start Local CLI Agent", `requested running local agent "${engine}" in ${workDir}.`);
      return edge.startLocalRun({ ...i, runId, engine, cwd: workDir });
    });
    rm(R.STEER_LOCAL_RUN, (_srv, id, p) => { const runId = reqCleanStr(id, 128, "runId"); if (typeof p !== "string" || !p.trim() || p.length > 65_536) throw ipcErr("INVALID_INPUT", "prompt"); return this.withEdgeOr(async (e) => (await e.steerLocalRun(runId, p)).ok, false); });
    rm(R.CANCEL_LOCAL_RUN, (_srv, id, reason) => this.withEdgeOr(async (e) => (await e.cancelLocalRun(reqCleanStr(id, 128, "runId"), typeof reason === "string" ? reason.slice(0, 512) : undefined)).ok, false));
    rm(R.RESPOND_LOCAL_PERMISSION, (_srv, raw) => { if (!isPlainObj(raw)) throw ipcErr("INVALID_INPUT", "permission"); reqCleanStr(raw["runId"], 128, "runId"); reqCleanStr(raw["requestId"], 128, "requestId"); return this.withEdgeOr(async (e) => (await e.respondLocalPermission(raw as unknown as T.LocalPermissionResponseInput)).ok, false); });
    rm(R.GET_COMPANION_STATUS, async (srv) => (await this.getCompanionConfig(srv.id)).status);
    rm(R.SYNC_COMPANION, async (srv, raw) => { await this.requireRemoteConfirm(srv, "Sync Companion Config", "requested writing local companion MCP configuration files."); const inp = isPlainObj(raw) ? (raw as T.CompanionSyncInput) : {}; return this.syncCompanion({ serverId: srv.id, ...(Array.isArray(inp.targets) ? { targets: inp.targets.filter((x): x is string => typeof x === "string") } : {}), ...(typeof inp.patToken === "string" ? { patToken: inp.patToken } : {}), ...(typeof inp.tokenId === "string" ? { tokenId: inp.tokenId } : {}) }); });
    rm(R.UNSYNC_COMPANION, (_srv, targets) => this.unsyncCompanion(Array.isArray(targets) ? targets.filter((x): x is string => typeof x === "string") : undefined));
    rm(R.CACHE_AND_OPEN_FILE, (srv, raw) => this.cacheAndOpenFile(srv, raw as T.CacheOpenFileInput));
    rm(R.GET_FILE_CACHE_STATS, () => this.getFileCacheStats());
    rm(R.CLEAR_FILE_CACHE, () => this.clearFileCache());
    rm(R.GET_AUDIO_DEVICES, () => this.withEdgeOr(async (e) => (await e.listAudioDevices()).devices, []));
    rm(R.LIST_MEETING_SESSIONS, () => this.withEdgeOr((e) => e.listMeetingSessions(), { sessions: [], autoRecordStarted: false as const }));
    rm(R.COPY_COMPLIANCE_NOTICE, (_srv, loc): T.ComplianceNoticeResult => this.copyComplianceNotice(typeof loc === "string" ? loc : undefined));
    rm(R.START_NATIVE_RECORDING, async (srv, i) => {
      const raw = isPlainObj(i) ? (i as Record<string, unknown>) : {};
      if (raw["enableCrossMeetingVoiceprint"] === true) throw ipcErr("PERMISSION_DENIED", "voiceprint_hard_locked_false");
      if (raw["consentMode"] !== undefined && (typeof raw["consentMode"] !== "string" || !VALID_AUDIO_CONSENT_MODES.has(raw["consentMode"] as T.AudioConsentMode))) throw ipcErr("INVALID_INPUT", "invalid_consent_mode");
      const consentMode = (raw["consentMode"] as T.AudioConsentMode | undefined) ?? "explicit_banner";
      await this.requireRemoteConfirm(srv, "Start Native Audio Recording", "requested starting native microphone/system audio recording.");
      const st = await this.requireEdge("AUDIO_UNAVAILABLE").startNativeRecording(srv.id, { ...(raw as T.NativeRecordingStartInput), consentMode, enableCrossMeetingVoiceprint: false });
      if (st?.active) this.isRecordingActive = true;
      return st;
    });
    rm(R.STOP_NATIVE_RECORDING, async () => { const edge = this.requireEdge("AUDIO_UNAVAILABLE"); try { return await edge.stopNativeRecording(); } finally { this.handleRecordingStopped(); } });
    rm(R.LIST_SPOOLED_AUDIO, (srv) => this.withEdgeOr(async (e) => (await e.listSpooledAudio(srv.id)).entries, []));
    rm(R.RETRY_SPOOLED_AUDIO, (srv, id) => this.retrySpooledAudio(srv, String(id)));
    rm(R.DELETE_SPOOLED_AUDIO, (srv, id) => this.withEdgeOr(async (e) => (await e.deleteSpooledAudio(srv.id, reqCleanStr(id, 128, "id"))).deleted, false));
    rm(R.NOTIFY_NATIVE, (_srv, raw) => {
      if (!this.electron.Notification || this.state.preferences.notificationsEnabled === false || !isPlainObj(raw)) return false;
      const title = typeof raw["title"] === "string" ? raw["title"].replace(CONTROL_CHAR_RE, "").trim().slice(0, 200) : "";
      const body = typeof raw["body"] === "string" ? raw["body"].replace(CONTROL_CHAR_RE, "").trim().slice(0, 1000) : "";
      if (!title || !body) return false;
      const routePath = typeof raw["routePath"] === "string" && raw["routePath"].startsWith("/") && !raw["routePath"].startsWith("//") && !CONTROL_CHAR_RE.test(raw["routePath"]) ? raw["routePath"] : undefined;
      const n = new this.electron.Notification({ title, body });
      n.on("click", () => { this.showMainWindow(); if (routePath) void this.navigateActiveServer(routePath); });
      n.show(); return true;
    });
  }

  private getActiveServer(): T.ServerSummary | null { return this.state.servers.find((s) => s.id === this.state.activeServerId) ?? null; }
  private discoverLocalIntelligence() { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor.discoverLocalIntelligence() : Promise.resolve({ discovered_at: new Date().toISOString(), installed_agents: [], cli_agents: [], local_models: [] }); }
  private async listWatchFoldersSafe(serverId?: unknown) { const f = await this.withEdgeOr(async (e) => (await e.listWatchFolders()).folders, []); return typeof serverId === "string" && serverId.trim() ? f.filter((x) => x.serverId === serverId.trim()) : f; }

  async addServer(input: T.AddServerInput): Promise<T.ServerSummary> {
    if (!isPlainObj(input)) throw ipcErr("INVALID_INPUT", "server");
    const url = normalizeServerOrigin(input.url), now = new Date().toISOString(), id = input.id?.trim() || crypto.randomUUID();
    const pin = input.pinnedCertSpkiSha256 ? sanitizePin(input.pinnedCertSpkiSha256) : undefined;
    const extraPins = input.extraPinnedOrigins !== undefined ? sanitizeExtraPins(input.extraPinnedOrigins, true) : undefined;
    const srv: T.ServerSummary = {
      id, name: input.name.trim() || new URL(url).host, url, trustLevel: input.trustLevel && VALID_TRUST_LEVELS.has(input.trustLevel) ? input.trustLevel : "standard",
      hasToken: Boolean(input.apiToken), ...(input.alias ? { alias: input.alias.trim() } : {}),
      ...(input.envColor && VALID_ENV_COLORS.has(input.envColor) ? { envColor: input.envColor } : {}), ...(pin ? { pinnedCertSpkiSha256: pin } : {}), ...(extraPins?.length ? { extraPinnedOrigins: extraPins } : {}),
      ...(input.brandName ? { brandName: input.brandName } : {}), ...(input.serverVersion ? { serverVersion: input.serverVersion } : {}), createdAt: now, updatedAt: now,
    };
    if (this.edgeSupervisor) {
      if (!this.edgeSupervisor.isRunning && this.edgeStartupPromise) await this.edgeStartupPromise;
      if (input.apiToken && !this.edgeSupervisor.isRunning) throw ipcErr("EDGE_UNAVAILABLE", "edge_sidecar_not_ready");
      if (this.edgeSupervisor.isRunning) { const p = this.syncServerToEdge(this.edgeSupervisor, srv, input.apiToken); if (input.apiToken) await p; else await p.catch(() => {}); }
    }
    this.state.servers = [...this.state.servers.filter((s) => s.id !== id), srv];
    if (input.setActive || !this.state.activeServerId) this.state.activeServerId = id;
    this.saveState(); this.attachPartitionTlsPinning(srv); this.trayController.update(this.buildTrayState()); return srv;
  }

  async updateServer(serverId: string, patch: T.UpdateServerInput): Promise<T.ServerSummary> {
    const idx = this.state.servers.findIndex((s) => s.id === serverId);
    if (idx < 0) throw ipcErr("SERVER_NOT_FOUND", serverId);
    const cur = this.state.servers[idx]!;
    const nextExtra = patch.extraPinnedOrigins === undefined ? undefined : patch.extraPinnedOrigins ? sanitizeExtraPins(patch.extraPinnedOrigins, true) : [];
    const next: T.ServerSummary = {
      ...cur, ...(patch.name ? { name: patch.name.trim() } : {}), ...(patch.alias !== undefined ? { alias: patch.alias.trim() || undefined } : {}),
      ...(patch.url ? { url: normalizeServerOrigin(patch.url) } : {}),
      ...(patch.envColor !== undefined ? { envColor: patch.envColor && VALID_ENV_COLORS.has(patch.envColor) ? patch.envColor : undefined } : {}),
      ...(patch.trustLevel && VALID_TRUST_LEVELS.has(patch.trustLevel) ? { trustLevel: patch.trustLevel } : {}),
      ...(patch.pinnedCertSpkiSha256 !== undefined ? { pinnedCertSpkiSha256: patch.pinnedCertSpkiSha256 ? sanitizePin(patch.pinnedCertSpkiSha256) : undefined } : {}),
      ...(nextExtra !== undefined ? { extraPinnedOrigins: nextExtra.length ? nextExtra : undefined } : {}),
      updatedAt: new Date().toISOString(),
    };
    this.state.servers[idx] = next; this.saveState(); this.attachPartitionTlsPinning(next);
    if (this.edgeSupervisor?.isRunning) await this.syncServerToEdge(this.edgeSupervisor, next).catch(() => {});
    this.trayController.update(this.buildTrayState()); return next;
  }

  async removeServer(serverId: string): Promise<boolean> {
    const before = this.state.servers.length;
    this.state.servers = this.state.servers.filter((s) => s.id !== serverId);
    if (this.state.activeServerId === serverId) this.state.activeServerId = this.state.servers[0]?.id ?? null;
    this.saveState();
    const view = this.serverViews.get(serverId);
    if (view) this.disposeServerView(serverId, view);
    const part = this.electron.session?.fromPartition(serverPartitionForId(serverId));
    part?.setCertificateVerifyProc?.(null); part?.setPermissionRequestHandler?.(null); part?.setPermissionCheckHandler?.(null);
    await part?.clearStorageData?.().catch(() => {});
    if (this.edgeSupervisor?.isRunning) await this.edgeSupervisor.deleteServer(serverId).catch(() => {});
    this.trayController.update(this.buildTrayState()); return this.state.servers.length < before;
  }

  private async previewPairCode(origin: string, code: string): Promise<{ preview?: T.PendingPairPreview; previewError?: T.DesktopErrorCode }> {
    try {
      const res = await this.fetchFn(`${origin}/api/v1/auth/pair-codes/preview`, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify({ code }), signal: AbortSignal.timeout(5_000) });
      if (res.url && !isAllowedNavigation(res.url, origin)) return { previewError: "ORIGIN_MISMATCH" };
      if (!res.ok) return { previewError: `HTTP_${res.status}` as T.DesktopErrorCode };
      const b = (await res.json().catch(() => ({}))) as { org_name?: string; username?: string; display_name?: string; origin?: string; expires_at?: string };
      return { preview: { ...(b.org_name ? { orgName: b.org_name } : {}), ...(b.username ? { username: b.username } : {}), ...(b.display_name ? { displayName: b.display_name } : {}), ...(b.origin ? { origin: b.origin } : {}), ...(b.expires_at ? { expiresAt: b.expires_at } : {}) } };
    } catch { return { previewError: "SERVER_UNREACHABLE" }; }
  }

  private async confirmPendingPair(): Promise<T.ServerSummary | null> {
    const p = this.pendingPair;
    if (!p) return null;
    const existing = this.state.servers.find((s) => s.url === p.origin);
    const srv = await this.addServer({
      ...(existing ? { id: existing.id } : {}),
      name: existing?.name || p.preview?.orgName || new URL(p.origin).host,
      url: p.origin,
      ...(p.preview?.orgName ? { brandName: p.preview.orgName } : {}),
      ...(p.fingerprint ? { pinnedCertSpkiSha256: p.fingerprint } : {}),
      setActive: true,
    });
    if (p.code && (p.preview || p.fingerprint || p.previewError !== "SERVER_UNREACHABLE")) {
      const res = await this.partitionFetch(srv.id)(`${srv.url}/api/v1/auth/pair-codes/redeem`, {
        method: "POST", redirect: "error",
        headers: { "Content-Type": "application/json", Accept: "application/json", Origin: srv.url },
        body: JSON.stringify({ code: p.code, device_name: os.hostname(), device_id: this.state.deviceId }),
        signal: AbortSignal.timeout(10_000),
      });
      if (res.url && !isAllowedNavigation(res.url, srv.url)) throw ipcErr("ORIGIN_MISMATCH", "pair_redeem_redirect");
      if (!res.ok) throw ipcErr(`HTTP_${res.status}` as T.DesktopErrorCode, `pair_redeem_http_${res.status}`);
      const data = (await res.json().catch(() => ({}))) as { desktop_token?: string };
      if (data.desktop_token) {
        if (this.edgeSupervisor?.isRunning) await this.syncServerToEdge(this.edgeSupervisor, { ...srv, hasToken: true }, data.desktop_token).catch(() => {});
        await this.exchangeWebSessionTicket(srv.id, data.desktop_token).catch(() => false);
      }
    }
    this.pendingPair = null;
    await this.activateServerView(srv);
    return srv;
  }

  async switchServer(serverId: string): Promise<T.ServerSummary> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    if (!srv) throw ipcErr("SERVER_NOT_FOUND", serverId);
    this.state.activeServerId = srv.id; this.saveState(); await this.activateServerView(srv); return srv;
  }

  async probeServer(target: string, opts?: T.ProbeServerOptions): Promise<T.ServerProbeResult> {
    const found = this.state.servers.find((s) => s.id === target);
    const url = normalizeServerOrigin(found ? found.url : target), t0 = Date.now(), timeoutMs = opts?.timeoutMs ?? 5_000;
    try {
      let res = await this.fetchFn(`${url}/api/v1/capabilities`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) res = await this.fetchFn(`${url}/api/v1/health`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (res.url && !isAllowedNavigation(res.url, url)) return { ok: false, reachable: false, healthy: false, url, latencyMs: Date.now() - t0, errorCode: "ORIGIN_MISMATCH", rawDetail: "redirect_origin_mismatch" };
      const b = (await res.json().catch(() => ({}))) as { server_version?: string; version?: string; brand_name?: string; min_desktop_version?: string; hard_block_below?: string; desktop_update_feed_url?: string };
      const serverVersion = b.server_version || b.version, minDesktopVersion = b.min_desktop_version?.trim() || undefined, hardBlockBelow = b.hard_block_below?.trim() || undefined;
      const feedOpts = { allowLoopbackHttp: this.allowLoopbackFeed() }, rawFeed = normalizeUpdateFeedUrl(b.desktop_update_feed_url, feedOpts);
      const desktopUpdateFeedUrl = rawFeed && isAllowedServerFeedUrl(rawFeed, url, feedOpts) ? rawFeed : undefined;
      if (res.ok && desktopUpdateFeedUrl) { this.serverFeedUrls.set(url, desktopUpdateFeedUrl); if (this.getActiveServer()?.url === url) this.applyUpdateFeedUrl(desktopUpdateFeedUrl, "server"); }
      const versionSkew = res.ok ? classifyVersionSkew(this.electron.app.getVersion(), minDesktopVersion, hardBlockBelow) : undefined;
      return {
        ok: res.ok, reachable: true, healthy: res.ok, url, status: res.status, latencyMs: Date.now() - t0,
        ...(b.brand_name ? { brandName: b.brand_name } : {}), ...(serverVersion ? { version: serverVersion, serverVersion } : {}),
        ...(minDesktopVersion ? { minDesktopVersion } : {}), ...(hardBlockBelow ? { hardBlockBelow } : {}),
        ...(desktopUpdateFeedUrl ? { desktopUpdateFeedUrl } : {}), ...(versionSkew ? { versionSkew } : {}),
        ...(!res.ok ? { errorCode: `HTTP_${res.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${res.status}` } : {}),
      };
    } catch (err) {
      const e = err as { message?: string; code?: string; cause?: { code?: string; message?: string; errors?: Array<{ code?: string; message?: string }> } };
      const nested = [e?.code, e?.message, e?.cause?.code, e?.cause?.message, ...(e?.cause?.errors ?? []).flatMap((x) => [x?.code, x?.message])].filter(Boolean).join(" ");
      const msg = e?.cause?.message || (err instanceof Error ? err.message : String(err));
      const certError = /cert|tls|ssl|self[- ]signed|unable to verify|DEPTH_ZERO_SELF_SIGNED|ERR_TLS/i.test(nested);
      const errorCode: T.DesktopErrorCode = certError ? "CERT_SELF_SIGNED" : /ECONNREFUSED/i.test(nested) ? "ECONNREFUSED" : /ENOTFOUND|EAI_AGAIN/i.test(nested) ? "ENOTFOUND" : /timeout|abort|ETIMEDOUT/i.test(nested) ? "TIMEOUT" : "SERVER_UNREACHABLE";
      return { ok: false, reachable: false, healthy: false, url, latencyMs: Date.now() - t0, errorCode, rawDetail: msg, certError };
    }
  }

  private async setComputeNodeEnabled(enabled: boolean, serverId?: string): Promise<T.ComputeNodeSnapshot> {
    if (this.edgeSupervisor?.isRunning) this.applyComputeSnapshot((await this.edgeSupervisor.setNodeEnabled(enabled, serverId ?? this.state.activeServerId ?? undefined)) as Partial<T.ComputeNodeSnapshot>);
    else this.applyComputeSnapshot({ enabled, state: enabled ? "running" : "stopped" });
    this.trayController.update(this.buildTrayState()); this.pushChromeState(); return this.computeSnapshot;
  }
  private async getServerCapabilities(serverId: string): Promise<T.ServerCapabilitiesIPC> {
    const srv = this.state.servers.find((s) => s.id === serverId);
    const binding = this.edgeSupervisor?.isRunning ? await this.edgeSupervisor.getNodeBinding(serverId).catch(() => null) : null;
    const secureOrigin = srv ? srv.url.startsWith("https://") || /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(srv.url) : true;
    return { serverId, bound: Boolean(binding?.bound), ...(binding?.nodeSlug ? { nodeSlug: binding.nodeSlug } : {}), wsState: binding?.wsState ?? "disconnected", computeEnabled: this.computeSnapshot.enabled && Boolean(binding?.bound), ...(!binding?.bound ? { computeError: "NODE_UNBOUND" } : !secureOrigin ? { computeError: "INSECURE_ORIGIN" } : {}), secureOrigin, localCapabilities: { ...this.state.capabilities }, allowedRoots: [...this.state.allowedRoots] };
  }
  private async setServerComputeEnabled(serverId: string, enabled: boolean): Promise<T.ServerCapabilitiesIPC> { await this.setComputeNodeEnabled(enabled, serverId).catch(() => {}); return this.getServerCapabilities(serverId); }
  private getServersComputeSummary(): Promise<T.ServerComputeSummaryIPC[]> { return Promise.all(this.state.servers.map(async (s) => { const c = await this.getServerCapabilities(s.id); return { serverId: s.id, bound: c.bound, computeEnabled: c.computeEnabled, wsState: c.wsState, activeSlots: this.computeSnapshot.activeSlots }; })); }
  private async detectLocalDevServers(): Promise<T.ServerProbeResult[]> { return (await Promise.all(["http://127.0.0.1:8080", "http://127.0.0.1:18080"].map((u) => this.probeServer(u, { timeoutMs: 800 })))).filter((r) => r.ok); }
  private hasBinOnHost(bin: string): boolean {
    const isWin = process.platform === "win32", exts = isWin ? [".exe", ".cmd", ".bat", ""] : [""], home = os.homedir();
    const dirs = [...(process.env["PATH"] || "").split(path.delimiter), ...(!isWin ? ["/opt/homebrew/bin", "/usr/local/bin", path.join(home, ".orbstack/bin"), path.join(home, ".local/bin")] : [])].filter(Boolean);
    for (const d of dirs) for (const ext of exts) { try { fs.accessSync(path.join(d, bin + ext), isWin ? fs.constants.F_OK : fs.constants.X_OK); return true; } catch { /* next */ } }
    return false;
  }
  private async detectLocalRuntime(): Promise<T.LocalRuntimeProbeResult> {
    const containerRuntime = this.hasBinOnHost("orbctl") ? "orbstack" : this.hasBinOnHost("docker") ? "docker" : this.hasBinOnHost("podman") ? "podman" : null;
    return { containerRuntime, fdbaseCliFound: this.hasBinOnHost("fdbase"), localServers: await this.detectLocalDevServers() };
  }
  private async getCompanionConfig(serverId?: string): Promise<T.CompanionConfigIPC> {
    const mode: T.CompanionPolicyMode = this.state.companionMode === "locked" ? "locked" : "follow_active";
    const targetId = serverId ?? (mode === "locked" ? this.state.companionLockedServerId : this.state.activeServerId) ?? undefined;
    const status = this.edgeSupervisor?.isRunning ? await this.edgeSupervisor.getCompanionStatus(targetId).catch(() => ({ activeServerUrl: null, activeServerName: null, targets: [] })) : { activeServerUrl: this.getActiveServer()?.url ?? null, activeServerName: this.getActiveServer()?.name ?? null, targets: [] };
    return { mode, lockedServerId: this.state.companionLockedServerId ?? null, status };
  }
  private syncCompanion(input?: T.CompanionSyncInput) { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor.syncCompanion(input) : Promise.resolve({ ok: false, errorCode: "EDGE_UNAVAILABLE" as const, targets: [] }); }
  private unsyncCompanion(targets?: readonly string[]) { return this.edgeSupervisor?.isRunning ? this.edgeSupervisor.unsyncCompanion(targets) : Promise.resolve({ ok: false, errorCode: "EDGE_UNAVAILABLE" as const, targets: [] }); }

  private fileCacheDir(): string { return path.join(this.userDataDir, "file-cache"); }
  private listFileCacheEntries(dir = this.fileCacheDir()) {
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).flatMap((f) => { const p = path.join(dir, f); try { const st = fs.lstatSync(p); return st.isFile() ? [{ p, size: st.size, mtimeMs: st.mtimeMs }] : []; } catch { return []; } });
  }
  private getFileCacheStats(): T.FileCacheStats { const cacheDir = this.fileCacheDir(), entries = this.listFileCacheEntries(cacheDir); return { fileCount: entries.length, totalBytes: entries.reduce((s, e) => s + e.size, 0), maxBytes: this.maxFileCacheBytes, cacheDir }; }
  private clearFileCache() { const entries = this.listFileCacheEntries(); let freedBytes = 0; for (const e of entries) { try { fs.unlinkSync(e.p); freedBytes += e.size; } catch { /* ignore */ } } return { ok: true, clearedFiles: entries.length, freedBytes }; }
  private evictFileCacheBudget(cacheDir: string, keepPath: string): void {
    const entries = this.listFileCacheEntries(cacheDir); let total = entries.reduce((sum, e) => sum + e.size, 0);
    if (total <= this.maxFileCacheBytes) return;
    for (const e of entries.sort((a, b) => a.mtimeMs - b.mtimeMs)) { if (total <= this.maxFileCacheBytes) break; if (e.p !== keepPath) { try { fs.unlinkSync(e.p); total -= e.size; } catch { /* ignore */ } } }
  }

  private async cacheAndOpenFile(srv: T.ServerSummary, input: T.CacheOpenFileInput): Promise<T.CacheOpenFileResult> {
    if (!isPlainObj(input) || typeof input.url !== "string" || typeof input.filename !== "string") return { ok: false, errorCode: "INVALID_INPUT" };
    if (!isAllowedNavigation(input.url, srv.url)) return { ok: false, errorCode: "ORIGIN_MISMATCH" };
    if (input.sha256 !== undefined && !SHA256_HEX_RE.test(input.sha256)) return { ok: false, errorCode: "INVALID_INPUT", rawDetail: "invalid_sha256" };
    const expectedSha = input.sha256?.toLowerCase(), rawCacheDir = path.resolve(this.fileCacheDir());
    fs.mkdirSync(rawCacheDir, { recursive: true, mode: 0o700 });
    const cacheDir = fs.realpathSync(rawCacheDir), safeName = path.basename(input.filename).replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "") || "download";
    const localPath = path.resolve(cacheDir, `${(expectedSha ?? crypto.createHash("sha256").update(input.url).digest("hex")).slice(0, 16)}-${safeName}`);
    if (!isPathWithinRoot(localPath, cacheDir) || path.dirname(localPath) !== cacheDir) return { ok: false, errorCode: "INVALID_INPUT", rawDetail: "path_traversal" };
    let fromCache = fs.existsSync(localPath);
    if (fromCache && fs.lstatSync(localPath).isSymbolicLink()) return { ok: false, errorCode: "INVALID_INPUT", rawDetail: "symlink_forbidden" };
    if (fromCache && expectedSha && crypto.createHash("sha256").update(fs.readFileSync(localPath)).digest("hex") !== expectedSha) { fs.unlinkSync(localPath); fromCache = false; }
    if (!fromCache) {
      const res = await this.partitionFetch(srv.id)(input.url, { signal: AbortSignal.timeout(60_000) });
      if (!res.ok) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: `HTTP_${res.status}` };
      if (res.url && !isAllowedNavigation(res.url, srv.url)) { void res.body?.cancel?.(); return { ok: false, errorCode: "ORIGIN_MISMATCH" }; }
      const cl = Number(res.headers?.get?.("content-length") ?? "");
      if (Number.isFinite(cl) && cl > this.maxCacheFileBytes) { void res.body?.cancel?.(); return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" }; }
      const tmpPath = `${localPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`, hasher = expectedSha ? crypto.createHash("sha256") : null;
      let fd: number | null = null, written = 0;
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

  private copyComplianceNotice(locale?: string): T.ComplianceNoticeResult {
    const text = complianceNoticeText(locale || this.electron.app.getLocale?.() || "en");
    this.electron.clipboard?.writeText?.(text);
    return { ok: true, text };
  }

  private async retrySpooledAudio(srv: T.ServerSummary, rawId: string): Promise<{ ok: boolean; id: string; meeting?: unknown; segmentsUploaded?: number; errorCode?: T.DesktopErrorCode; rawDetail?: string; message?: string }> {
    const id = rawId.trim();
    if (!id || !/^[A-Za-z0-9_-]{1,128}$/.test(id)) return { ok: false, id, errorCode: "INVALID_INPUT" };
    const edge = this.runningEdge;
    if (!edge) return { ok: false, id, errorCode: "EDGE_UNAVAILABLE" };
    try {
      const entry = (await edge.listSpooledAudio(srv.id)).entries.find((e) => e.id === id);
      if (!entry) return { ok: false, id, errorCode: "SERVER_NOT_FOUND", rawDetail: "spooled_audio_not_found" };
      const recordingsRoot = path.resolve(edge.dataDir || path.join(this.userDataDir, "edge"), "recordings");
      const spoolRoot = path.resolve(recordingsRoot, "spool"), chunksRoot = path.resolve(recordingsRoot, "chunks");
      const safeSrvDir = path.basename(entry.serverId || srv.id), safeFile = path.basename(entry.filename), audioPath = path.resolve(spoolRoot, safeSrvDir, safeFile);
      if (safeSrvDir !== (entry.serverId || srv.id) || safeSrvDir === "." || safeSrvDir === ".." || safeFile !== entry.filename || !isPathWithinRoot(audioPath, spoolRoot) || !fs.existsSync(audioPath) || !fs.statSync(audioPath).isFile()) return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "spooled_audio_missing" };
      const slug = entry.spaceSlug?.trim() || "personal", title = entry.title?.trim() || safeFile, mime = entry.mimeType || "audio/wav", statSize = fs.statSync(audioPath).size;
      const consentMode: T.AudioConsentMode = entry.consentMode && VALID_AUDIO_CONSENT_MODES.has(entry.consentMode) ? entry.consentMode : "announced_notice";
      const retentionPolicy = consentMode === "local_private" ? "burn_24h" : "keep";
      const pFetch = this.partitionFetch(srv.id), { status: mStatus, manifest } = await this.fetchUiManifest(srv), mtg = resolveUiManifestTarget(manifest, "meetings");
      if (mtg.provider === "plugin") {
        const hdrs = { "Content-Type": "application/json", Accept: "application/json", Origin: srv.url, Referer: `${srv.url}/` };
        const createRes = await pFetch(`${srv.url}/api/v1/ext/routes/workspace-meetings/meetings`, { method: "POST", headers: hdrs, body: JSON.stringify({ space_slug: slug, title, source: "audio_ingest", consent_ack: true, consent_mode: consentMode, enable_cross_meeting_voiceprint: false, retention_policy: retentionPolicy, audio_filename: safeFile, audio_mime_type: mime, audio_size_bytes: statSize }) });
        if (createRes.url && !isAllowedNavigation(createRes.url, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
        if (createRes.status === 404) return { ok: false, id, errorCode: "PLUGIN_NOT_INSTALLED", rawDetail: "workspace_meetings_not_installed", message: this.missingPluginMessage("workspace-meetings", "Meetings", "会议") };
        if (!createRes.ok) return { ok: false, id, errorCode: `HTTP_${createRes.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${createRes.status}` };
        const meeting = await createRes.json().catch(() => undefined);
        const meetingId = isPlainObj(meeting) && typeof meeting["id"] === "string" ? meeting["id"].trim() : "";
        if (!meetingId) return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "missing_meeting_id" };
        let streamUrl = "";
        const ticketRes = await pFetch(`${srv.url}/api/v1/ext/routes/workspace-meetings/meetings/${encodeURIComponent(meetingId)}/audio/ticket`, { method: "POST", headers: hdrs, body: JSON.stringify({ operation: "audio_upload", mime_type: mime }) });
        if (ticketRes.url && !isAllowedNavigation(ticketRes.url, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
        if (ticketRes.ok) {
          const td = await ticketRes.json().catch(() => null);
          if (isPlainObj(td)) streamUrl = (typeof td["stream_url"] === "string" && td["stream_url"]) || (isPlainObj(td["attachment"]) && typeof td["attachment"]["stream_url"] === "string" && td["attachment"]["stream_url"]) || (typeof td["ticket"] === "string" && td["ticket"] ? `/api/v1/ext/vfs-stream/${encodeURIComponent(td["ticket"])}` : "");
        }
        if (!streamUrl) {
          const hostTicketRes = await pFetch(`${srv.url}/api/v1/spaces/${encodeURIComponent(slug)}/files/scoped-ticket`, { method: "POST", headers: hdrs, body: JSON.stringify({ rel_path: `meetings/${meetingId}/${safeFile}`, plugin_id: "workspace-meetings", mode: "write" }) });
          if (hostTicketRes.url && !isAllowedNavigation(hostTicketRes.url, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
          if (!hostTicketRes.ok) return { ok: false, id, errorCode: `HTTP_${hostTicketRes.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${hostTicketRes.status}` };
          const hd = await hostTicketRes.json().catch(() => null);
          if (isPlainObj(hd)) streamUrl = (typeof hd["stream_url"] === "string" && hd["stream_url"]) || (typeof hd["ticket"] === "string" && hd["ticket"] ? `/api/v1/ext/vfs-stream/${encodeURIComponent(hd["ticket"])}` : "");
        }
        if (!streamUrl) return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "scoped_ticket_missing_stream_url" };
        const uploadUrl = new URL(streamUrl, srv.url).toString();
        if (!isAllowedNavigation(uploadUrl, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
        const putRes = await pFetch(uploadUrl, { method: "PUT", headers: { "Content-Type": mime, Origin: srv.url, Referer: `${srv.url}/` }, body: await fs.openAsBlob(audioPath, { type: mime }) });
        if (putRes.url && !isAllowedNavigation(putRes.url, srv.url)) return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
        if (!putRes.ok) return { ok: false, id, errorCode: `HTTP_${putRes.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${putRes.status}` };
        await edge.deleteSpooledAudio(srv.id, id).catch(() => {});
        return { ok: true, id, ...(meeting !== undefined ? { meeting } : {}) };
      }
      if (mtg.provider === "builtin" || mStatus === 404 || mStatus === 501) {
        const endpoint = `${srv.url}/api/v1/spaces/${encodeURIComponent(slug)}/meetings/transcribe`;
        const postBlob = async (filePath: string, fileName: string, fileMime: string, extra?: Record<string, string>) => {
          const form = new FormData();
          form.append("file", await fs.openAsBlob(filePath, { type: fileMime }), fileName);
          for (const [k, v] of [["title", title], ["filename", fileName], ["mime_type", fileMime], ["source", "audio_ingest"], ["consent_ack", "true"], ["consent_mode", consentMode], ["enable_cross_meeting_voiceprint", "false"], ["retention_policy", retentionPolicy], ["auto_enhance", "true"], ["async", "true"], ...Object.entries(extra ?? {})] as const) form.append(k, v);
          const res = await pFetch(endpoint, { method: "POST", headers: { Origin: srv.url, Referer: `${srv.url}/` }, body: form });
          if (res.url && !isAllowedNavigation(res.url, srv.url)) return { ok: false as const, errorCode: "ORIGIN_MISMATCH" as T.DesktopErrorCode };
          if (res.status === 404) return { ok: false as const, errorCode: "PLUGIN_NOT_INSTALLED" as T.DesktopErrorCode, rawDetail: "workspace_meetings_not_installed", message: this.missingPluginMessage("workspace-meetings", "Meetings", "会议") };
          if (!res.ok) return { ok: false as const, errorCode: `HTTP_${res.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${res.status}` };
          return { ok: true as const, meeting: await res.json().catch(() => undefined) };
        };
        if (statSize > this.audioChunkThresholdBytes && typeof edge.chunkSpooledAudio === "function") {
          const { segments } = await edge.chunkSpooledAudio(srv.id, id);
          if (!Array.isArray(segments) || segments.length === 0) return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "streaming_chunker_empty" };
          let lastMeeting: unknown;
          for (const seg of segments) {
            const segPath = path.resolve(seg.path);
            if (!isPathWithinRoot(segPath, chunksRoot) || !fs.existsSync(segPath) || !fs.statSync(segPath).isFile()) return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: "segment_missing" };
            const r = await postBlob(segPath, path.basename(segPath), seg.mimeType || "audio/flac", { segment_seq: String(seg.segmentSeq), total_segments: String(segments.length), offset_start_ms: String(seg.startMs), offset_end_ms: String(seg.endMs) });
            if (!r.ok) return { ok: false, id, errorCode: r.errorCode, ...(r.rawDetail ? { rawDetail: r.rawDetail } : {}), ...(r.message ? { message: r.message } : {}) };
            lastMeeting = r.meeting;
          }
          for (const seg of segments) { try { fs.unlinkSync(path.resolve(seg.path)); } catch { /* ignore */ } }
          await edge.deleteSpooledAudio(srv.id, id).catch(() => {});
          return { ok: true, id, segmentsUploaded: segments.length, ...(lastMeeting !== undefined ? { meeting: lastMeeting } : {}) };
        }
        const single = await postBlob(audioPath, safeFile, mime);
        if (!single.ok) return { ok: false, id, errorCode: single.errorCode, ...(single.rawDetail ? { rawDetail: single.rawDetail } : {}), ...(single.message ? { message: single.message } : {}) };
        await edge.deleteSpooledAudio(srv.id, id).catch(() => {});
        return { ok: true, id, ...(single.meeting !== undefined ? { meeting: single.meeting } : {}) };
      }
      if (mStatus >= 500 || mStatus === 0) return { ok: false, id, errorCode: (mStatus > 0 ? `HTTP_${mStatus}` : "UPLOAD_FAILED") as T.DesktopErrorCode, rawDetail: mStatus > 0 ? `HTTP ${mStatus}` : "ui_manifest_unreachable" };
      return { ok: false, id, errorCode: "PLUGIN_NOT_INSTALLED", rawDetail: "workspace_meetings_not_installed", message: this.missingPluginMessage("workspace-meetings", "Meetings", "会议") };
    } catch (err) { return { ok: false, id, errorCode: "UPLOAD_FAILED", rawDetail: err instanceof Error ? err.message : String(err) }; }
  }

  private async updateLocalCapabilities(patch: T.LocalCapabilitiesPatch): Promise<T.LocalCapabilities> { this.state.capabilities = { ...this.state.capabilities, ...patch }; this.saveState(); await this.runningEdge?.setLocalCapabilities(this.state.capabilities).catch(() => {}); return { ...this.state.capabilities }; }
  private allowedRootsSnapshot(): T.AllowedRootsSnapshot { return { allowedRoots: [...this.state.allowedRoots], count: this.state.allowedRoots.length, failClosed: this.state.allowedRoots.length === 0 }; }
  private async saveAllowedRoots(next: string[]): Promise<T.AllowedRootsSnapshot> { this.state.allowedRoots = next; this.saveState(); await this.runningEdge?.setAllowedRoots(next).catch(() => {}); return this.allowedRootsSnapshot(); }
  private async selectAllowedRootViaDialog(): Promise<T.SelectAllowedRootResult> {
    const picked = await this.electron.dialog?.showOpenDialog({ properties: ["openDirectory"] });
    if (!picked || picked.canceled || !picked.filePaths[0]) return { canceled: true, snapshot: this.allowedRootsSnapshot() };
    const dir = picked.filePaths[0];
    return { canceled: false, selectedPath: dir, snapshot: this.state.allowedRoots.includes(dir) ? this.allowedRootsSnapshot() : await this.saveAllowedRoots([...this.state.allowedRoots, dir]) };
  }
  private removeAllowedRoot(dirPath: string): Promise<T.AllowedRootsSnapshot> { return this.saveAllowedRoots(this.state.allowedRoots.filter((r) => r !== dirPath)); }

  private buildTrayState() { return { brandName: "FDBase", servers: this.state.servers, activeServerId: this.state.activeServerId, computeNode: this.computeSnapshot, updateState: this.updateState, locale: this.electron.app.getLocale?.() ?? "en" }; }
  private buildChromeState(): T.ChromeStateIPC {
    const a = this.getActiveServer(), wc = this.activeServerWc();
    return { serverId: a?.id ?? null, serverTitle: a ? this.serverTitle(a) : "FDBase", serverOrigin: a?.url ?? null, ...(a?.envColor ? { envColor: a.envColor } : {}), hasPinnedCert: Boolean(a?.pinnedCertSpkiSha256 || a?.extraPinnedOrigins?.length), canGoBack: wcCanGoBack(wc), canGoForward: wcCanGoForward(wc), isLoading: Boolean(wc?.isLoading?.()), computeEnabled: this.computeSnapshot.enabled, wsState: this.resolveChromeWsState(), activeSlots: this.computeSnapshot.activeSlots, ...this.uiThemeMeta(), platform: process.platform };
  }
  private pushChromeState(): void { this.sendTo(this.chromeView, SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, this.buildChromeState()); }

  private installAppMenu(): void {
    if (!this.electron.Menu.setApplicationMenu) return;
    const isZh = this.isZhLocale();
    const tpl: MenuItemConstructorOptions[] = [
      { label: "FDBase", submenu: [
        { label: isZh ? "偏好设置…" : "Preferences…", accelerator: "CmdOrCtrl+,", click: () => this.openShellRoute("/preferences", undefined, true) },
        { label: isZh ? "检查更新…" : "Check for Updates…", click: () => { this.showMainWindow(); this.openShellRoute("/preferences", "general"); void this.checkForUpdates(); } },
        { label: isZh ? "切换工作台…" : "Switch Workspace…", accelerator: "CmdOrCtrl+Shift+S", click: () => this.openShellRoute("/") },
        { type: "separator" },
        { label: isZh ? "退出 FDBase" : "Quit FDBase", accelerator: "CmdOrCtrl+Q", click: () => void this.quitCleanly() },
      ] },
      { label: isZh ? "文件" : "File", submenu: [
        { id: "quick-capture", label: isZh ? "快速速记" : "Quick Capture", accelerator: QUICK_CAPTURE_ACCELERATOR, registerAccelerator: false, click: () => void this.openQuickCapture() },
        { type: "separator" },
        { role: "close" },
      ] },
      { role: "editMenu" }, { role: "viewMenu" }, { role: "windowMenu" },
      { label: isZh ? "帮助" : "Help", submenu: [
        { id: "open-feedback", label: isZh ? "帮助与问题反馈…" : "Help & Feedback…", click: () => this.openFeedbackModal() },
      ] },
    ];
    this.electron.Menu.setApplicationMenu(this.electron.Menu.buildFromTemplate(tpl));
  }

  private loadState(): PersistedShellState {
    const defPrefs: T.DesktopAppPreferences = { launchAtLogin: false, minimizeToTray: true, crashReportingEnabled: true, telemetryEnabled: true, showTopChrome: true, quickCaptureEnabled: true, autoUpdateEnabled: true, offlineMode: false };
    try {
      const r = JSON.parse(fs.readFileSync(this.statePath, "utf8")) as unknown;
      if (!isPlainObj(r)) throw new Error("corrupt_state");
      const servers = Array.isArray(r["servers"]) ? r["servers"].filter((s): s is T.ServerSummary => isPlainObj(s) && typeof s["id"] === "string" && Boolean(s["id"].trim()) && typeof s["url"] === "string" && Boolean(s["url"].trim())).map((s) => { const { extraPinnedOrigins: rawExtra, ...rest } = s as T.ServerSummary & { extraPinnedOrigins?: unknown }; const extra = sanitizeExtraPins(rawExtra, false); return extra.length ? { ...rest, extraPinnedOrigins: extra } : rest; }) : [];
      const activeServerId = typeof r["activeServerId"] === "string" && servers.some((s) => s.id === r["activeServerId"]) ? r["activeServerId"] : null;
      const allowedRoots = Array.isArray(r["allowedRoots"]) ? r["allowedRoots"].filter((x): x is string => typeof x === "string" && Boolean(x.trim())) : [];
      return { deviceId: typeof r["deviceId"] === "string" && r["deviceId"].trim() ? r["deviceId"] : crypto.randomBytes(8).toString("hex"), activeServerId, servers, preferences: { ...defPrefs, ...sanitizePreferencesPatch(r["preferences"], this.allowLoopbackFeed()) }, capabilities: { ...DEFAULT_LOCAL_CAPABILITY_FLAGS, ...sanitizeCapabilities(r["capabilities"]) }, allowedRoots, companionMode: r["companionMode"] === "locked" ? "locked" : r["companionMode"] === "follow_active" ? "follow_active" : undefined, companionLockedServerId: typeof r["companionLockedServerId"] === "string" ? r["companionLockedServerId"] : null };
    } catch { return { deviceId: crypto.randomBytes(8).toString("hex"), activeServerId: null, servers: [], preferences: defPrefs, capabilities: { ...DEFAULT_LOCAL_CAPABILITY_FLAGS }, allowedRoots: [] }; }
  }
  private saveState(): void {
    fs.mkdirSync(this.userDataDir, { recursive: true, mode: 0o700 });
    const tmp = `${this.statePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.statePath);
  }
}

export const SHELL_PRIVILEGED_SCHEME = {
  scheme: SHELL_APP_SCHEME,
  privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true },
} as const;

export interface BootstrapElectronDeps {
  readonly isElectronMain?: () => boolean;
  readonly loadElectronSync?: () => ElectronRuntimeLike;
  readonly loadAsyncDeps?: () => Promise<{ readonly logger: DesktopLoggerLike & { initialize?(): void }; readonly autoUpdater: AutoUpdaterLike }>;
  readonly createApp?: (electron: ElectronRuntimeLike, opts: FDBaseDesktopAppOptions) => Pick<FDBaseDesktopApp, "start">;
}

const isElectronMainProcess = (): boolean => {
  const proc = process as NodeJS.Process & { type?: string };
  return typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && proc.type === "browser";
};

export async function bootstrapElectronMain(deps?: BootstrapElectronDeps): Promise<FDBaseDesktopApp | null> {
  if (!(deps?.isElectronMain ?? isElectronMainProcess)()) return null;
  // Register privileged scheme and app name synchronously before any `await` so slow
  // dynamic imports (electron-updater / electron-log) can never race past app ready.
  const electron = deps?.loadElectronSync ? deps.loadElectronSync() : (createRequire(import.meta.url)("electron") as ElectronRuntimeLike);
  electron.app.setName("FDBase");
  electron.protocol?.registerSchemesAsPrivileged?.([SHELL_PRIVILEGED_SCHEME]);
  const { logger, autoUpdater } = deps?.loadAsyncDeps
    ? await deps.loadAsyncDeps()
    : await Promise.all([import("electron-log/main.js"), import("electron-updater")]).then(([{ default: log }, { default: electronUpdater }]) => ({
        logger: log as DesktopLoggerLike & { initialize?(): void },
        autoUpdater: electronUpdater.autoUpdater as AutoUpdaterLike,
      }));
  logger.initialize?.();
  const app = (deps?.createApp ?? ((e, o) => new FDBaseDesktopApp(e, o)))(electron, { logger, autoUpdater });
  app.start();
  return app as FDBaseDesktopApp;
}

void bootstrapElectronMain().catch((err) => { console.error("FDBase Electron bootstrap failed:", err); process.exitCode = 1; });
