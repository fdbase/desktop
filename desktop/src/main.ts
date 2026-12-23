import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type {
  BaseWindow,
  BaseWindowConstructorOptions,
  BrowserWindow,
  BrowserWindowConstructorOptions,
  Event as ElectronEvent,
  HandlerDetails,
  MenuItemConstructorOptions,
  WebContentsView,
  WindowOpenHandlerResponse,
} from "electron";
import {
  MeetingAudioSpool,
  type RetrySpooledAudioResult,
  type SaveSpooledAudioInput,
  type SpooledAudioEntry,
} from "./audio-spool.js";
import { SharedCredentialStore } from "./companion/credentials.js";
import {
  ALL_COMPANION_TARGET_IDS,
  COMPANION_TARGET_SPECS,
  CompanionSyncManager,
  type CompanionTargetId,
} from "./companion/sync.js";
import {
  ComputeNodeDaemon,
  ComputeNodeWSClient,
  isSecureOriginForLocalTools,
  type ComputeNodeSnapshot,
  type ComputeNodeWSClientOptions,
  type WSClientLifecycleState,
  type WSPermissionResponse,
} from "./compute-node.js";
import { getLoginShellEnvDiagnostics, resolveLoginShellEnv } from "./env-path.js";
import { LocalHarnessManager } from "./harness/registry.js";
import { LocalRunSyncReplayer, type ServerPartitionFetch } from "./harness/sync-replayer.js";
import type {
  LocalHarnessEngineId,
  LocalHarnessEvent,
  PermissionDecision,
} from "./harness/types.js";
import {
  DEFAULT_LOCAL_CAPABILITY_FLAGS,
  type AddWatchFolderShellInput,
  type AddWatchFolderShellResult,
  type BindNodeCredentialsInput,
  type ChromeActionInput,
  type ChromeStateIPC,
  type CompanionStatusIPC,
  type CompanionSyncMode,
  type CompanionSyncResultIPC,
  type DesktopAppPreferences,
  type DesktopAppPreferencesPatch,
  type DesktopDiagnosticsSnapshot,
  type DiagnosticEventEntry,
  type ExportDiagnosticsResult,
  type FindInPageOptions,
  type FindInPageResultIPC,
  type IpcMainInvokeEventLike,
  type LocalIntelligenceDiscoveryResult,
  type LocalRunEventIPC,
  type LocalCapabilities,
  type LocalCapabilitiesPatch,
  type NodeBindingStatus,
  type NotifyNativeInput,
  type OfflineShellState,
  type OidcLoginResult,
  type PairPreviewInfo,
  type PendingPairState,
  type ProbeServerOptions,
  type QuickCaptureClipboardIPC,
  type QuickCaptureContextIPC,
  type QuickCaptureSubmitInput,
  type QuickCaptureSubmitResult,
  type RespondLocalPermissionInput,
  type SelectAllowedRootResult,
  type ServerCapabilitiesConfigIPC,
  type ServerCertInspectionResult,
  type ServerComputeSummaryIPC,
  type ServerMetaIPC,
  type ShellRoutePath,
  type StartLocalRunRequest,
  type StartLocalRunResult,
  type SyncCompanionInput,
  type TaskExecutorStatusIPC,
  type ThemeSourcePreference,
} from "./ipc-types.js";
import { discoverLocalIntelligence } from "./local-discovery.js";
import { DesktopOidcLoopbackManager } from "./oidc-loopback.js";
import { IPC_CHANNELS, type DesktopAppInfo } from "./preload.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "./preload-quick-capture.js";
import { SHELL_IPC_CHANNELS, type ShellCompanionConfigIPC } from "./preload-shell.js";
import {
  buildSecureWebPreferences,
  classifyFDBDeepLink,
  extractFDBDeepLinkFromArgv,
  isAllowedNavigation,
  isSafeExternalUrl,
  isShellAppOrigin,
  resolveDeepLinkUrl,
  SHELL_APP_ORIGIN,
  SHELL_APP_SCHEME,
  type ParsedFDBDeepLink,
  type ParsedFDBPairDeepLink,
} from "./security.js";
import {
  computeCertSpkiSha256,
  createSecretStore,
  createSpkiPinnedFetch,
  inspectServerTlsCertificate,
  normalizeSpkiFingerprint,
  ServerManager,
  type AddServerInput,
  type FetchLike,
  type ServerSummary,
  type UpdateServerInput,
} from "./servers.js";
import { LocalFileCache } from "./file-cache.js";
import { LocalTaskExecutor } from "./task-executor.js";
import {
  DesktopTrayController,
  type MenuApiLike,
  type NativeImageLike,
  type TrayDiscoverySummary,
  type TrayLike,
} from "./tray.js";
import {
  uploadFileToSpaceVFS,
  WATCH_FOLDERS_FILENAME,
  WatchFolderManager,
  type SpaceUploadFetchLike,
  type WatchFolderConfig,
  type WatchFolderSyncResult,
} from "./watch-folder.js";

export { createSpkiPinnedFetch };

export const FDB_PROTOCOL_SCHEME = "fdb";
export const DESKTOP_VERSION = "0.2.0";
export const TONE_WINDOW_BG_LIGHT = "#ffffff";
export const TONE_WINDOW_BG_DARK = "#0a0a0b";
export const SERVER_VIEW_LRU_MAX = 3;
export const SHELL_VIEW_PARTITION = "fdbase-shell-ephemeral";
export const TOP_CHROME_HEIGHT = 36;
const FIND_OVERLAY_WIDTH = 340;
const FIND_OVERLAY_HEIGHT = 48;
const DEFAULT_WINDOW_WIDTH = 1360;
const DEFAULT_WINDOW_HEIGHT = 860;
const MIN_WINDOW_WIDTH = 960;
const MIN_WINDOW_HEIGHT = 640;
const MIN_ZOOM_FACTOR = 0.5;
const MAX_ZOOM_FACTOR = 2.0;
const MAX_DIAGNOSTIC_EVENTS = 200;
const QUICK_CAPTURE_ACCELERATOR = "Alt+Space";
const QUICK_CAPTURE_WIDTH = 580;
const QUICK_CAPTURE_HEIGHT = 220;
const DEFAULT_NOTIFICATION_RATE_LIMIT_MS = 5_000;
const CONTROL_CHAR_STRIP_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const ALLOWED_SERVER_PERMISSIONS = new Set([
  "notifications",
  "clipboard-sanitized-write",
  "media",
]);

export function resolveWindowBackgroundColor(shouldUseDarkColors = false): string {
  return shouldUseDarkColors ? TONE_WINDOW_BG_DARK : TONE_WINDOW_BG_LIGHT;
}

export function serverPartitionForId(serverId: string): string {
  return `persist:fdbase-srv-${serverId}`;
}

interface MenuLikeWithPopup {
  popup?(options?: { window?: unknown }): void;
}

export interface NativeThemeLike {
  readonly shouldUseDarkColors: boolean;
  themeSource?: ThemeSourcePreference;
  on?(event: "updated", listener: () => void): void;
}

export interface DisplayWorkAreaLike {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export interface DisplayLike {
  readonly workArea: DisplayWorkAreaLike;
}

export interface ScreenApiLike {
  getPrimaryDisplay(): DisplayLike;
  getAllDisplays(): DisplayLike[];
}

export interface WebContentsLike {
  readonly id?: number;
  loadURL(url: string): Promise<void>;
  getURL(): string;
  send(channel: string, ...args: unknown[]): void;
  setWindowOpenHandler(handler: (details: HandlerDetails) => WindowOpenHandlerResponse): void;
  on(event: string, listener: (...args: any[]) => void): unknown;
  once?(event: string, listener: (...args: any[]) => void): unknown;
  isDestroyed?(): boolean;
  close?(): void;
  reload?(): void;
  reloadIgnoringCache?(): void;
  canGoBack?(): boolean;
  canGoForward?(): boolean;
  goBack?(): void;
  goForward?(): void;
  isLoading?(): boolean;
  setZoomFactor?(factor: number): void;
  getZoomFactor?(): number;
  findInPage?(text: string, options?: FindInPageOptions): number;
  stopFindInPage?(action: "clearSelection" | "keepSelection" | "activateSelection"): void;
  toggleDevTools?(): void;
  isDevToolsOpened?(): boolean;
  focus?(): void;
  cut?(): void;
  copy?(): void;
  paste?(): void;
  selectAll?(): void;
}

export interface CertificateVerifyRequestLike {
  readonly hostname: string;
  readonly certificate: { readonly data: string };
}

export interface SessionPartitionLike {
  readonly protocol?: ProtocolApiLike;
  clearStorageData?(): Promise<void>;
  fetch?(input: string, init?: RequestInit): Promise<Response>;
  preconnect?(options: { readonly url: string; readonly numSockets?: number }): void;
  setCertificateVerifyProc?(
    proc:
      | ((
          request: CertificateVerifyRequestLike,
          callback: (verificationResult: number) => void,
        ) => void)
      | null,
  ): void;
  setPermissionRequestHandler?(
    handler:
      | ((
          webContents: unknown,
          permission: string,
          callback: (permissionGranted: boolean) => void,
          details?: { readonly requestingUrl?: string },
        ) => void)
      | null,
  ): void;
  setPermissionCheckHandler?(
    handler:
      | ((
          webContents: unknown,
          permission: string,
          requestingOrigin: string,
          details?: unknown,
        ) => boolean)
      | null,
  ): void;
  setDisplayMediaRequestHandler?(
    handler:
      | ((
          request: {
            readonly frame?: { readonly url?: string } | null;
            readonly audioRequested?: boolean;
            readonly videoRequested?: boolean;
          },
          callback: (streams: {
            readonly video?: unknown;
            readonly audio?: "loopback" | "loopbackWithMute" | unknown;
          }) => void,
        ) => void)
      | null,
    options?: { readonly useSystemPicker?: boolean },
  ): void;
}

export interface SessionApiLike {
  fromPartition(partition: string): SessionPartitionLike;
}

export interface ProtocolApiLike {
  registerSchemesAsPrivileged?(
    customSchemes: Array<{
      scheme: string;
      privileges?: {
        standard?: boolean;
        secure?: boolean;
        supportFetchAPI?: boolean;
        corsEnabled?: boolean;
      };
    }>,
  ): void;
  handle?(scheme: string, handler: (request: Request) => Response | Promise<Response>): void;
}

export interface PowerSaveBlockerLike {
  start(type: "prevent-app-suspension" | "prevent-display-sleep"): number;
  stop(id: number): void;
  isStarted(id: number): boolean;
}

export interface PowerMonitorLike {
  on(event: "suspend" | "resume", listener: () => void): unknown;
}

export interface GlobalShortcutApiLike {
  register(accelerator: string, callback: () => void): boolean;
  unregister(accelerator: string): void;
  unregisterAll?(): void;
  isRegistered?(accelerator: string): boolean;
}

export interface DesktopCapturerSourceLike {
  readonly id: string;
  readonly name: string;
}

export interface DesktopCapturerApiLike {
  getSources(options: {
    readonly types: readonly ("screen" | "window")[];
    readonly thumbnailSize?: { readonly width: number; readonly height: number };
  }): Promise<readonly DesktopCapturerSourceLike[]>;
}

export interface NotificationLike {
  on(event: "click" | "close" | "show" | "action", listener: (...args: unknown[]) => void): unknown;
  show(): void;
  close?(): void;
}

export interface NotificationConstructorLike {
  new (options: {
    readonly title: string;
    readonly body: string;
    readonly silent?: boolean;
    readonly actions?: readonly { readonly type: "button"; readonly text: string }[];
  }): NotificationLike;
  isSupported?(): boolean;
}

export interface ClipboardImageLike {
  isEmpty(): boolean;
  toDataURL(): string;
}

export interface ElectronRuntimeLike {
  readonly app: {
    requestSingleInstanceLock(): boolean;
    setAsDefaultProtocolClient(protocol: string, path?: string, args?: string[]): boolean;
    whenReady(): Promise<void>;
    getPath(name: "userData" | "appData" | "temp" | "home"): string;
    getVersion(): string;
    getLocale?(): string;
    setName(name: string): void;
    setLoginItemSettings?(settings: { openAtLogin: boolean }): void;
    quit(): void;
    on(event: string, listener: (...args: any[]) => void): unknown;
  };
  readonly BrowserWindow: new (options?: BrowserWindowConstructorOptions) => BrowserWindow;
  readonly BaseWindow?: new (options?: BaseWindowConstructorOptions) => BaseWindow;
  readonly WebContentsView?: new (options?: {
    webPreferences?: import("electron").WebPreferences;
  }) => WebContentsView;
  readonly protocol?: ProtocolApiLike;
  readonly session?: SessionApiLike;
  readonly powerSaveBlocker?: PowerSaveBlockerLike;
  readonly powerMonitor?: PowerMonitorLike;
  readonly Menu: MenuApiLike & {
    setApplicationMenu?(menu: unknown): void;
  };
  readonly Tray: new (image: any) => TrayLike;
  readonly nativeImage: {
    createEmpty(): NativeImageLike;
    createFromDataURL(dataURL: string): NativeImageLike;
    createFromPath(imagePath: string): NativeImageLike;
    createFromBuffer?(
      buffer: Buffer,
      options?: { width?: number; height?: number; scaleFactor?: number },
    ): NativeImageLike & {
      addRepresentation?(opts: { scaleFactor: number; buffer: Buffer }): void;
    };
  };
  readonly nativeTheme?: NativeThemeLike;
  readonly screen?: ScreenApiLike;
  readonly globalShortcut?: GlobalShortcutApiLike;
  readonly desktopCapturer?: DesktopCapturerApiLike;
  readonly Notification?: NotificationConstructorLike;
  readonly clipboard?: {
    writeText(text: string): void;
    readText?(): string;
    readImage?(): ClipboardImageLike | null;
  };
  readonly safeStorage: {
    isEncryptionAvailable(): boolean;
    encryptString(plainText: string): Buffer;
    decryptString(encrypted: Buffer): string;
  };
  readonly shell: {
    openExternal(url: string): Promise<void>;
    openPath?(fullPath: string): Promise<string>;
    showItemInFolder?(fullPath: string): void;
  };
  readonly ipcMain: {
    handle(
      channel: string,
      listener: (event: IpcMainInvokeEventLike, ...args: any[]) => unknown | Promise<unknown>,
    ): void;
    removeHandler(channel: string): void;
  };
  readonly dialog?: {
    showOpenDialog(
      windowOrOptions: any,
      options?: any,
    ): Promise<{ canceled: boolean; filePaths: string[] }>;
    showSaveDialog?(
      windowOrOptions: any,
      options?: any,
    ): Promise<{ canceled: boolean; filePath?: string }>;
    showMessageBox(windowOrOptions: any, options?: any): Promise<{ response: number }>;
  };
}

export interface NativePermissionPromptContext {
  readonly serverId: string;
  readonly serverLabel: string;
  readonly origin: string;
  readonly runId: string;
  readonly requestId: string;
  readonly toolName: string;
  readonly title?: string;
  readonly detail?: string;
  readonly input?: unknown;
}

export interface DesktopAppOptions {
  readonly userDataDir?: string;
  readonly homeDir?: string;
  readonly preloadPath?: string;
  readonly shellPreloadPath?: string;
  readonly remotePreloadPath?: string;
  readonly quickCapturePreloadPath?: string;
  readonly launcherDir?: string;
  readonly audioSpoolMaxBytes?: number;
  readonly watchFolderDebounceMs?: number;
  readonly notificationRateLimitMs?: number;
  /** @deprecated Legacy HTTP daemon is disabled; single outbound Reverse WS is controlled per server. */
  readonly autoStartComputeNode?: boolean;
  readonly seedDefaultLocalServer?: boolean;
  readonly preferAesGcmFallback?: boolean;
  readonly brandName?: string;
  readonly platform?: NodeJS.Platform;
  readonly argv?: readonly string[];
  readonly discoveryProvider?: (options?: {
    readonly force?: boolean;
  }) => Promise<LocalIntelligenceDiscoveryResult>;
  readonly envProvider?: () => Promise<NodeJS.ProcessEnv>;
  readonly fetchImpl?: FetchLike;
  readonly harnessManager?: LocalHarnessManager;
  readonly companionSyncManager?: CompanionSyncManager;
  readonly sharedCredentialStore?: SharedCredentialStore;
  readonly wsClientFactory?: (options: ComputeNodeWSClientOptions) => ComputeNodeWSClient;
  readonly syncReplayerOptions?: {
    readonly checkpointIntervalMs?: number;
    readonly initialBackoffMs?: number;
    readonly maxBackoffMs?: number;
  };
  readonly confirmToolGroupEnable?: (
    enablingGroups: readonly ("localCliAgents" | "localModelBridge")[],
    origin: string,
  ) => Promise<boolean> | boolean;
  readonly confirmLocalPermission?: (
    context: NativePermissionPromptContext,
  ) => Promise<boolean> | boolean;
}

export type DeepLinkHandleResult =
  | { readonly kind: "resource"; readonly parsed: ParsedFDBDeepLink }
  | { readonly kind: "pair"; readonly parsed: ParsedFDBPairDeepLink };

interface PendingPermissionNonce {
  readonly serverId: string;
  readonly runId: string;
  readonly requestId: string;
  readonly nonce: string;
  readonly createdAt: number;
}

function loadOrCreateDeviceId(userDataDir: string): string {
  const filePath = path.join(userDataDir, "device-id");
  try {
    if (fs.existsSync(filePath)) {
      const existing = fs.readFileSync(filePath, "utf8").trim();
      if (/^[a-z0-9-]{6,64}$/i.test(existing)) {
        return existing;
      }
    }
  } catch {
    // Regenerate below.
  }
  const generated = crypto.randomBytes(6).toString("hex");
  try {
    fs.mkdirSync(userDataDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(filePath, `${generated}\n`, { encoding: "utf8", mode: 0o600 });
  } catch {
    // Non-fatal in read-only test fixtures.
  }
  return generated;
}

function timingSafeNonceEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface PersistedWindowBounds {
  readonly x?: number;
  readonly y?: number;
  readonly width: number;
  readonly height: number;
  readonly isMaximized?: boolean;
}

export interface PersistedShellState {
  readonly version: 1;
  readonly windowBounds?: PersistedWindowBounds;
  readonly themeSource: ThemeSourcePreference;
  readonly showTopChrome: boolean;
  readonly zoomFactor: number;
}

const DEFAULT_SHELL_STATE: PersistedShellState = Object.freeze({
  version: 1,
  themeSource: "system",
  showTopChrome: true,
  zoomFactor: 1,
});

function normalizeThemeSource(raw: unknown): ThemeSourcePreference {
  if (raw === "light" || raw === "dark" || raw === "system") {
    return raw;
  }
  return "system";
}

function clampZoomFactor(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) {
    return 1;
  }
  const rounded = Math.round(raw * 100) / 100;
  return Math.max(MIN_ZOOM_FACTOR, Math.min(MAX_ZOOM_FACTOR, rounded));
}

export function loadShellState(filePath: string): PersistedShellState {
  try {
    if (!fs.existsSync(filePath)) {
      return { ...DEFAULT_SHELL_STATE };
    }
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
    const rawBounds = parsed["windowBounds"] as Record<string, unknown> | undefined;
    let windowBounds: PersistedWindowBounds | undefined;
    if (
      rawBounds &&
      typeof rawBounds === "object" &&
      typeof rawBounds["width"] === "number" &&
      Number.isFinite(rawBounds["width"]) &&
      typeof rawBounds["height"] === "number" &&
      Number.isFinite(rawBounds["height"])
    ) {
      windowBounds = {
        ...(typeof rawBounds["x"] === "number" && Number.isFinite(rawBounds["x"])
          ? { x: Math.round(rawBounds["x"]) }
          : {}),
        ...(typeof rawBounds["y"] === "number" && Number.isFinite(rawBounds["y"])
          ? { y: Math.round(rawBounds["y"]) }
          : {}),
        width: Math.max(MIN_WINDOW_WIDTH, Math.round(rawBounds["width"])),
        height: Math.max(MIN_WINDOW_HEIGHT, Math.round(rawBounds["height"])),
        ...(typeof rawBounds["isMaximized"] === "boolean"
          ? { isMaximized: rawBounds["isMaximized"] }
          : {}),
      };
    }
    return {
      version: 1,
      ...(windowBounds ? { windowBounds } : {}),
      themeSource: normalizeThemeSource(parsed["themeSource"]),
      showTopChrome:
        typeof parsed["showTopChrome"] === "boolean" ? parsed["showTopChrome"] : true,
      zoomFactor: clampZoomFactor(parsed["zoomFactor"]),
    };
  } catch {
    return { ...DEFAULT_SHELL_STATE };
  }
}

export function saveShellStateAtomic(filePath: string, state: PersistedShellState): void {
  try {
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Non-fatal in read-only test fixtures.
  }
}

export function clampWindowBounds(
  saved: PersistedWindowBounds | undefined,
  displays: readonly DisplayLike[],
  primary?: DisplayLike,
): PersistedWindowBounds {
  const baseWidth = Math.max(MIN_WINDOW_WIDTH, Math.round(saved?.width ?? DEFAULT_WINDOW_WIDTH));
  const baseHeight = Math.max(MIN_WINDOW_HEIGHT, Math.round(saved?.height ?? DEFAULT_WINDOW_HEIGHT));

  if (!displays.length) {
    return {
      ...(saved?.x !== undefined ? { x: saved.x } : {}),
      ...(saved?.y !== undefined ? { y: saved.y } : {}),
      width: baseWidth,
      height: baseHeight,
      ...(saved?.isMaximized ? { isMaximized: true } : {}),
    };
  }

  const fallbackArea = (primary ?? displays[0]!).workArea;
  const clampedW = Math.min(baseWidth, Math.max(MIN_WINDOW_WIDTH, fallbackArea.width));
  const clampedH = Math.min(baseHeight, Math.max(MIN_WINDOW_HEIGHT, fallbackArea.height));

  if (saved?.x !== undefined && saved?.y !== undefined) {
    const x = saved.x;
    const y = saved.y;
    const visibleOnAny = displays.some(({ workArea: area }) => {
      const overlapX = Math.min(x + baseWidth, area.x + area.width) - Math.max(x, area.x);
      const overlapY = Math.min(y + baseHeight, area.y + area.height) - Math.max(y, area.y);
      return overlapX >= 80 && overlapY >= 80;
    });
    if (visibleOnAny) {
      return {
        x,
        y,
        width: baseWidth,
        height: baseHeight,
        ...(saved.isMaximized ? { isMaximized: true } : {}),
      };
    }
  }

  return {
    x: Math.round(fallbackArea.x + Math.max(0, (fallbackArea.width - clampedW) / 2)),
    y: Math.round(fallbackArea.y + Math.max(0, (fallbackArea.height - clampedH) / 2)),
    width: clampedW,
    height: clampedH,
    ...(saved?.isMaximized ? { isMaximized: true } : {}),
  };
}

export function sanitizeDiagnosticMessage(raw: string): string {
  return raw
    .replace(/(bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]")
    .replace(
      /([?&](?:token|api_token|node_token|access_token|refresh_token|code|secret|password|key|auth)=)[^&\s]+/gi,
      "$1[REDACTED]",
    )
    .replace(/\b(fdbnode_[A-Za-z0-9_-]{4,}|fdb_pat_[A-Za-z0-9_-]{4,}|sk-[A-Za-z0-9_-]{8,})\b/g, "[REDACTED]")
    .slice(0, 400);
}

/**
 * Main-process orchestrator for FDBase Desktop (Client-Server Master Architecture):
 * - Zero embedded database server or container daemon
 * - Zero-trust boundary: remote JS has NO `ADD_ALLOWED_ROOT`; per-server `standard`/`trusted` HITL
 * - Strict `run.serverId` event & WS routing (zero cross-server leakage)
 * - Main-process durable `LocalRunSyncReplayer` + transient NDJSON spool deleted ONLY on 200 ACK
 * - Single outbound `ComputeNodeWSClient` per server (legacy HTTP daemon removed) + 3s auth kill switch
 * - RFC 8252 system-browser OIDC Loopback PKCE + real `fdb://pair` preview/redeem
 * - Offline-accessible Domain A Preferences (`fdb-app://shell/preferences`)
 */
export class FDBaseDesktopApp {
  private readonly electron: ElectronRuntimeLike;
  private readonly options: DesktopAppOptions;
  private readonly userDataDir: string;
  private readonly effectiveHomeDir: string;
  private readonly launcherDir: string;
  private readonly shellStatePath: string;
  private shellState: PersistedShellState;
  private readonly deviceId: string;
  private readonly fetchImpl: FetchLike;
  private readonly serverManager: ServerManager;
  /** Local state holder for taskExecutor, localCapabilities, and local intelligence discovery (NEVER starts HTTP heartbeat). */
  private readonly computeNode: ComputeNodeDaemon;
  private readonly harnessManager: LocalHarnessManager;
  private readonly syncReplayer: LocalRunSyncReplayer;
  private readonly oidcManager: DesktopOidcLoopbackManager;
  private readonly companionSync: CompanionSyncManager;
  private readonly sharedCredentials: SharedCredentialStore;
  private readonly fileCache: LocalFileCache;
  private readonly audioSpool: MeetingAudioSpool;
  private readonly watchFolderManager: WatchFolderManager;
  private readonly trayController: DesktopTrayController;
  private readonly notificationRateLimitMs: number;
  private readonly notificationLastShownAt = new Map<string, number>();

  private mainWindow: BrowserWindow | null = null;
  private quickCaptureWindow: BrowserWindow | null = null;
  private quickCaptureShortcutRegistered = false;
  private baseWindow: BaseWindow | null = null;
  private shellView: WebContentsView | null = null;
  private chromeView: WebContentsView | null = null;
  private chromeAttached = false;
  private findView: WebContentsView | null = null;
  private findVisible = false;
  private lastFindQuery = "";
  private isFullScreen = false;
  private readonly serverViews = new Map<string, WebContentsView>();
  private activeAttachedView: WebContentsView | null = null;
  private activeViewMode: "shell" | "server" = "shell";
  private initialRevealTimer: ReturnType<typeof setTimeout> | null = null;
  private boundsSaveTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly wsClients = new Map<string, ComputeNodeWSClient>();
  private readonly wsStates = new Map<string, WSClientLifecycleState>();
  private readonly computeEnabledByServer = new Map<string, boolean>();
  private readonly computeErrorByServer = new Map<string, string>();
  private readonly wsDispatchedRunIds = new Set<string>();
  private readonly pendingPermissionNonces = new Map<string, PendingPermissionNonce>();
  private readonly diagnosticEvents: DiagnosticEventEntry[] = [];
  private powerSaveBlockerId: number | null = null;

  private pendingDeepLink: string | null = null;
  private pendingPair: PendingPairState | null = null;
  private offlineState: OfflineShellState | null = null;
  private appReady = false;
  private isQuitting = false;
  private protocolHandled = false;

  constructor(electron: ElectronRuntimeLike, options: DesktopAppOptions = {}) {
    this.electron = electron;
    this.options = options;
    this.userDataDir = options.userDataDir ?? electron.app.getPath("userData");
    this.effectiveHomeDir =
      options.homeDir ??
      (options.userDataDir ? path.join(this.userDataDir, "home") : os.homedir());
    this.launcherDir = options.launcherDir ?? defaultLauncherDir();
    this.shellStatePath = path.join(this.userDataDir, "shell-state.json");
    this.shellState = loadShellState(this.shellStatePath);
    if (this.electron.nativeTheme) {
      try {
        this.electron.nativeTheme.themeSource = this.shellState.themeSource;
      } catch {
        // Read-only mock nativeTheme in unit tests.
      }
    }
    this.deviceId = loadOrCreateDeviceId(this.userDataDir);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;

    const secretStore = createSecretStore({
      safeStorage: electron.safeStorage,
      fallbackKeyFilePath: path.join(this.userDataDir, "secret.key"),
      ...(options.preferAesGcmFallback ? { preferAesGcmFallback: true } : {}),
    });

    this.serverManager = new ServerManager({
      configPath: path.join(this.userDataDir, "servers.json"),
      secretStore,
      fetchImpl: this.fetchImpl,
      desktopVersion: DESKTOP_VERSION,
      seedDefaultLocalServer: options.seedDefaultLocalServer === true,
    });

    const envProvider = options.envProvider ?? (() => resolveLoginShellEnv());
    const effectiveHomeDir = this.effectiveHomeDir;

    const initialServer = this.serverManager.getActiveServer();
    const initialUrl = initialServer?.url ?? "http://127.0.0.1:8080";
    const initialToken = initialServer ? this.serverManager.getApiToken(initialServer.id) : null;
    const initialAllowedRoots = initialServer
      ? this.serverManager.getServerAllowedRoots(initialServer.id)
      : [];
    const initialToolGroups =
      (initialServer ? this.serverManager.getServerLocalCapabilities(initialServer.id) : null) ??
      DEFAULT_LOCAL_CAPABILITY_FLAGS;

    const taskExecutor = new LocalTaskExecutor({
      allowedRoots: initialAllowedRoots,
      onSnapshotChange: (snapshot) => {
        this.broadcastTaskExecutorState(snapshot);
      },
    });

    this.computeNode = new ComputeNodeDaemon({
      serverUrl: initialUrl,
      apiToken: initialToken,
      taskExecutor,
      localCapabilities: initialToolGroups,
      discoveryProvider:
        options.discoveryProvider ??
        ((discoveryOpts) =>
          discoverLocalIntelligence({
            resolveEnvImpl: envProvider,
            ...(discoveryOpts?.force ? { force: true } : {}),
          })),
      onStateChange: () => {
        this.refreshTray();
      },
    });

    this.harnessManager =
      options.harnessManager ??
      new LocalHarnessManager({
        allowedRoots: (serverId?: string) =>
          serverId
            ? this.serverManager.getServerAllowedRoots(serverId)
            : this.computeNode.getAllowedRootsSnapshot().allowedRoots,
        spoolDir: path.join(this.userDataDir, "spool"),
        envProvider,
        homeDir: effectiveHomeDir,
        onEvent: (event) => {
          this.handleLocalHarnessEvent(event);
        },
      });

    const spool = this.harnessManager.getSpool();
    this.syncReplayer = new LocalRunSyncReplayer({
      spool:
        spool ??
        new LocalHarnessManager({ spoolDir: path.join(this.userDataDir, "spool") }).getSpool()!,
      getServerOrigin: (serverId) => this.serverManager.getServer(serverId)?.url ?? null,
      fetchForServer: this.createPartitionFetchAdapter(),
      isRunActive: (runId) => this.harnessManager.getRunStatus(runId) !== null,
      onSyncStatus: (status) => {
        this.sendToServerView(status.serverId, IPC_CHANNELS.EVENT_LOCAL_RUN_SYNC_STATUS, status);
      },
      onLeaseStale: (_serverId, runId) => {
        void this.harnessManager.cancelRun(runId, "Lease superseded on another device");
      },
      ...(options.syncReplayerOptions ?? {}),
    });

    this.oidcManager = new DesktopOidcLoopbackManager();

    this.companionSync =
      options.companionSyncManager ??
      new CompanionSyncManager({
        homeDir: effectiveHomeDir,
        envProvider,
      });

    this.sharedCredentials =
      options.sharedCredentialStore ??
      new SharedCredentialStore({
        homeDir: effectiveHomeDir,
        useMacKeychain:
          process.platform === "darwin" && !options.userDataDir && !options.preferAesGcmFallback,
        ...(options.preferAesGcmFallback ? { preferFileFallback: true } : {}),
      });

    this.fileCache = new LocalFileCache({
      baseDir: path.join(this.userDataDir, "file-cache"),
    });

    this.audioSpool = new MeetingAudioSpool({
      baseDir: path.join(this.userDataDir, "audio-spool"),
      ...(options.audioSpoolMaxBytes ? { maxRecordingBytes: options.audioSpoolMaxBytes } : {}),
    });

    this.watchFolderManager = new WatchFolderManager({
      configPath: path.join(this.userDataDir, WATCH_FOLDERS_FILENAME),
      uploader: async (serverId, spaceSlug, relPath, _filename, buffer, mimeType) => {
        const srv = this.serverManager.getServer(serverId);
        if (!srv) {
          throw new Error(`Server "${serverId}" not found`);
        }
        await uploadFileToSpaceVFS({
          serverOrigin: srv.url,
          spaceSlug,
          relPath,
          buffer,
          mimeType,
          fetchImpl: this.createSpaceUploadFetchAdapter(serverId),
        });
      },
      ...(options.watchFolderDebounceMs !== undefined
        ? { debounceMs: options.watchFolderDebounceMs }
        : {}),
      logger: (level, message) => {
        this.recordDiagnosticEvent(level, "watch-folder", message);
      },
    });

    this.notificationRateLimitMs = Math.max(
      0,
      Math.floor(options.notificationRateLimitMs ?? DEFAULT_NOTIFICATION_RATE_LIMIT_MS),
    );

    if (this.electron.nativeTheme) {
      try {
        this.electron.nativeTheme.themeSource = this.getEffectiveThemeSource();
      } catch {
        // Read-only mock nativeTheme in unit tests.
      }
    }

    this.trayController = new DesktopTrayController(
      {
        TrayClass: electron.Tray,
        MenuApi: electron.Menu,
        createIcon: () => this.createTrayIcon(),
        platform: options.platform ?? process.platform,
      },
      {
        onOpenWorkbench: () => this.showOrCreateWindow(),
        onOpenQuickCapture: () => {
          void this.openQuickCapture();
        },
        onStartMeetingRecording: () => {
          void this.startMeetingRecording();
        },
        onOpenServerLauncher: () => {
          void this.openServerLauncher("/");
        },
        onOpenPreferences: () => {
          void this.openServerLauncher("/preferences");
        },
        onOpenLocalDiscovery: () => {
          void this.openServerLauncher("/preferences", "engines");
        },
        onOpenDataDir: () => {
          void this.openUserDataDir();
        },
        onExportDiagnostics: () => {
          void this.exportDiagnosticsReport();
        },
        onSwitchServer: (serverId) => {
          void this.switchServer(serverId);
        },
        onToggleComputeNode: (enable) => {
          void this.setComputeNodeEnabled(enable);
        },
        onQuit: () => {
          this.isQuitting = true;
          this.electron.app.quit();
        },
      },
    );

    const startupDeepLink = extractFDBDeepLinkFromArgv(options.argv ?? process.argv);
    if (startupDeepLink) {
      this.pendingDeepLink = startupDeepLink;
    }
  }

  /**
   * Acquires single-instance lock, registers `fdb://` & `fdb-app://` protocols & IPC,
   * and boots the window + tray once Electron is ready.
   */
  start(): boolean {
    const gotLock = this.electron.app.requestSingleInstanceLock();
    if (!gotLock) {
      this.electron.app.quit();
      return false;
    }

    this.registerProtocol();
    this.registerAppEvents();
    this.registerIpcHandlers();

    void this.electron.app.whenReady().then(async () => {
      this.appReady = true;
      this.registerShellAppProtocolHandler();
      this.attachShellPartitionPermissions();
      this.installApplicationMenu();

      const active = this.serverManager.getActiveServer();
      if (active) {
        this.attachPartitionTlsPinning(active);
        this.attachServerPartitionPermissions(active);
        // Pre-warm DNS/TCP/TLS sockets before view loadURL to cut cold paint latency.
        try {
          const partSession = this.electron.session?.fromPartition(serverPartitionForId(active.id));
          partSession?.preconnect?.({ url: active.url, numSockets: 2 });
        } catch {
          // Optional Electron 35 preconnect hint.
        }
      }

      this.trayController.init(this.getTrayState());
      this.showOrCreateWindow();
      this.syncQuickCaptureShortcut();

      // Defer non-paint-critical background services until after the initial window starts painting.
      const deferBg = setTimeout(() => {
        if (this.isQuitting) return;
        this.watchFolderManager.startAll();
        const current = this.serverManager.getActiveServer();
        if (current) {
          void this.syncCompanionActiveServer(current);
          void this.connectReverseWsForServer(current.id);
          void this.probeServerWithPartition(current.id).then(() => this.refreshTray());
          void this.syncReplayer.replayPending(current.id);
        }
      }, 120);
      deferBg.unref();

      if (this.pendingDeepLink) {
        const queued = this.pendingDeepLink;
        this.pendingDeepLink = null;
        await this.handleDeepLink(queued);
      }
    });

    return true;
  }

  getServerManager(): ServerManager {
    return this.serverManager;
  }

  getLocalHarnessManager(): LocalHarnessManager {
    return this.harnessManager;
  }

  getSyncReplayer(): LocalRunSyncReplayer {
    return this.syncReplayer;
  }

  getOidcManager(): DesktopOidcLoopbackManager {
    return this.oidcManager;
  }

  getAudioSpool(): MeetingAudioSpool {
    return this.audioSpool;
  }

  getWatchFolderManager(): WatchFolderManager {
    return this.watchFolderManager;
  }

  getDeviceId(): string {
    return this.deviceId;
  }

  getActiveServerOrigin(): string | null {
    return this.serverManager.getActiveServer()?.url ?? null;
  }

  getPendingPairState(): PendingPairState | null {
    return this.pendingPair;
  }

  getOfflineState(): OfflineShellState | null {
    return this.offlineState;
  }

  /**
   * Creates or focuses the hardened main window (`BaseWindow + WebContentsView` on real Electron 35,
   * or `BrowserWindow` fallback when running under lightweight unit-test mocks).
   */
  showOrCreateWindow(): BrowserWindow | BaseWindow {
    if (this.useMultiViewArchitecture()) {
      return this.showOrCreateBaseWindow();
    }
    return this.showOrCreateLegacyBrowserWindow();
  }

  async openServerLauncher(
    subPath: ShellRoutePath = "/",
    tab?: string,
  ): Promise<boolean> {
    const targetUrl = `${SHELL_APP_ORIGIN}${subPath}`;
    const shellTitle = this.shellWindowTitle(subPath);
    this.closeFindBar();
    if (this.useMultiViewArchitecture()) {
      const win = this.showOrCreateBaseWindow();
      win.setTitle(shellTitle);
      const shellView = this.ensureShellView();
      this.attachView(shellView, "shell");
      await shellView.webContents.loadURL(targetUrl);
      if (tab) {
        shellView.webContents.send(SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, {
          path: subPath,
          tab,
        });
      }
      return true;
    }
    const win = this.showOrCreateLegacyBrowserWindow();
    win.setTitle(shellTitle);
    this.activeViewMode = "shell";
    await win.loadURL(targetUrl);
    return true;
  }

  async returnToActiveServer(): Promise<boolean> {
    const active = this.serverManager.getActiveServer();
    if (!active) {
      return false;
    }
    if (this.useMultiViewArchitecture()) {
      const win = this.showOrCreateBaseWindow();
      win.setTitle(this.serverWindowTitle(active));
      const view = this.getOrCreateServerView(active);
      this.attachView(view, "server");
      this.broadcastChromeState();
      return true;
    }
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      this.mainWindow.setTitle(this.serverWindowTitle(active));
      this.activeViewMode = "server";
      await this.mainWindow.loadURL(active.url);
      return true;
    }
    return false;
  }

  async addAndActivateServer(input: AddServerInput): Promise<ServerSummary> {
    const existing = this.serverManager.findServerByOrigin(input.url);
    if (existing) {
      return this.switchServer(existing.id);
    }
    const created = this.serverManager.addServer({
      ...input,
      setActive: input.setActive ?? true,
    });
    this.attachPartitionTlsPinning(created);
    this.attachServerPartitionPermissions(created);
    this.recordDiagnosticEvent("info", "server", `Added server ${created.id} (${created.url})`);
    if (input.setActive !== false) {
      await this.activateServerRuntime(created);
    }
    this.installApplicationMenu();
    this.refreshTray();
    this.broadcastChromeState();
    return created;
  }

  async removeServer(serverId: string): Promise<boolean> {
    const target = this.serverManager.getServer(serverId);
    const wasActive = this.serverManager.getActiveServer()?.id === serverId;
    const removed = this.serverManager.removeServer(serverId);
    if (!removed) {
      return false;
    }

    this.recordDiagnosticEvent("info", "server", `Removed server ${serverId}`);
    await this.harnessManager.cancelRunsByServer(serverId, "Server removed");
    this.syncReplayer.clearServer(serverId);
    this.watchFolderManager.stopForServer(serverId);
    this.audioSpool.clearServer(serverId);
    this.disconnectReverseWsForServer(serverId);
    this.computeEnabledByServer.delete(serverId);
    this.computeErrorByServer.delete(serverId);
    if (target) {
      this.sharedCredentials.deleteToken(target.url);
    }

    // Evict cached WebContentsView and wipe isolated persistent storage partition (ADR-02).
    const cachedView = this.serverViews.get(serverId);
    if (cachedView) {
      this.detachViewIfActive(cachedView);
      this.destroyView(cachedView);
      this.serverViews.delete(serverId);
    }
    try {
      const partSession = this.electron.session?.fromPartition(serverPartitionForId(serverId));
      partSession?.setCertificateVerifyProc?.(null);
      partSession?.setPermissionRequestHandler?.(null);
      partSession?.setPermissionCheckHandler?.(null);
      partSession?.setDisplayMediaRequestHandler?.(null);
      await partSession?.clearStorageData?.();
    } catch {
      // Non-fatal in test mocks.
    }

    if (wasActive) {
      const nextActive = this.serverManager.getActiveServer();
      if (nextActive) {
        await this.activateServerRuntime(nextActive);
      } else {
        this.computeNode.setAllowedRoots([]);
        this.computeNode.setLocalCapabilities(DEFAULT_LOCAL_CAPABILITY_FLAGS);
        await this.openServerLauncher("/");
      }
    }

    this.installApplicationMenu();
    this.refreshTray();
    this.broadcastChromeState();
    return true;
  }

  async switchServer(serverId: string): Promise<ServerSummary> {
    const selected = this.serverManager.setActiveServer(serverId);
    this.recordDiagnosticEvent("info", "server", `Switched active server to ${selected.id}`);
    await this.activateServerRuntime(selected);
    this.installApplicationMenu();
    this.refreshTray();
    this.broadcastChromeState();
    void this.probeServerWithPartition(selected.id).then(() => this.refreshTray());
    return selected;
  }

  /**
   * Controls the SINGLE outbound Reverse WS connection for the target server (no HTTP daemon split).
   * Fail-closed with an explicit error code if node credentials are not bound or origin is insecure HTTP.
   */
  async setComputeNodeEnabled(enabled: boolean, serverId?: string): Promise<ComputeNodeSnapshot> {
    const targetId = serverId ?? this.serverManager.getActiveServer()?.id ?? null;
    if (targetId) {
      if (enabled) {
        const srv = this.serverManager.getServer(targetId);
        const creds = srv ? this.serverManager.getNodeCredentials(targetId) : null;
        if (!srv || !creds) {
          this.computeEnabledByServer.set(targetId, false);
          this.computeErrorByServer.set(targetId, "NODE_UNBOUND");
        } else if (!isSecureOriginForLocalTools(srv.url)) {
          this.computeEnabledByServer.set(targetId, false);
          this.computeErrorByServer.set(targetId, "INSECURE_ORIGIN");
        } else {
          this.computeErrorByServer.delete(targetId);
          this.computeEnabledByServer.set(targetId, true);
          this.connectReverseWsForServer(targetId);
        }
      } else {
        this.computeErrorByServer.delete(targetId);
        this.computeEnabledByServer.set(targetId, false);
        this.disconnectReverseWsForServer(targetId);
      }
    }
    const snapshot = this.getComputeSnapshotForServer(targetId);
    this.refreshTray();
    if (targetId) {
      this.sendToServerView(targetId, IPC_CHANNELS.EVENT_COMPUTE_STATE, snapshot);
    }
    return snapshot;
  }

  /**
   * Handles incoming `fdb://` deep links:
   * - `fdb://pair?...` -> preview + route to `fdb-app://shell/confirm-pair` (human confirmation; ADR-04)
   * - `fdb://auth-callback?origin=...&code=...` -> Desktop OIDC PKCE exchange
   * - `fdb://<space>/<provider>/<kind>/<id>[#<anchor>]` -> resolved against active server origin
   */
  async handleDeepLink(rawFdbUrl: string): Promise<ParsedFDBDeepLink | null> {
    let classified;
    try {
      classified = classifyFDBDeepLink(rawFdbUrl);
    } catch {
      return null;
    }

    if (classified.kind === "pair") {
      const basePending: PendingPairState = {
        origin: classified.pair.origin,
        ...(classified.pair.code ? { code: classified.pair.code } : {}),
        ...(classified.pair.fingerprint ? { fingerprint: classified.pair.fingerprint } : {}),
        receivedAt: new Date().toISOString(),
      };
      this.pendingPair = basePending;

      if (classified.pair.code) {
        const previewOutcome = await this.fetchPairCodePreview(
          classified.pair.origin,
          classified.pair.code,
          classified.pair.fingerprint,
        );
        if (this.pendingPair && this.pendingPair.origin === classified.pair.origin) {
          this.pendingPair = {
            ...basePending,
            ...(previewOutcome.preview ? { preview: previewOutcome.preview } : {}),
            ...(previewOutcome.error ? { previewError: previewOutcome.error } : {}),
          };
        }
      }

      await this.openServerLauncher("/confirm-pair");
      return null;
    }

    if (classified.kind === "auth-callback") {
      await this.oidcManager.handleDeepLinkCallback(
        classified.authCallback.origin,
        classified.authCallback.code,
      );
      return null;
    }

    const origin = this.getActiveServerOrigin();
    if (!origin) {
      await this.openServerLauncher("/");
      return null;
    }

    let resolved: { parsed: ParsedFDBDeepLink; url: string };
    try {
      resolved = resolveDeepLinkUrl(origin, rawFdbUrl);
    } catch {
      return null;
    }

    const active = this.serverManager.getActiveServer();
    if (this.useMultiViewArchitecture() && active) {
      this.showOrCreateBaseWindow();
      const view = this.getOrCreateServerView(active);
      this.attachView(view, "server");
      await view.webContents.loadURL(resolved.url);
      view.webContents.send(IPC_CHANNELS.EVENT_DEEP_LINK, resolved.parsed);
      return resolved.parsed;
    }

    const win = this.showOrCreateLegacyBrowserWindow();
    this.activeViewMode = "server";
    await win.loadURL(resolved.url);
    win.webContents.send(IPC_CHANNELS.EVENT_DEEP_LINK, resolved.parsed);
    return resolved.parsed;
  }

  async confirmPendingPair(): Promise<ServerSummary | null> {
    const pending = this.pendingPair;
    if (!pending) {
      return null;
    }

    const existingServer = this.serverManager.findServerByOrigin(pending.origin);
    const createdNewServer = !existingServer;
    const previousFingerprint = existingServer?.pinnedCertSpkiSha256;
    const previousActiveId = this.serverManager.getActiveServer()?.id ?? null;

    let server = existingServer;
    if (!server) {
      const probeFetch =
        pending.fingerprint && pending.origin.startsWith("https://")
          ? createSpkiPinnedFetch(pending.origin, pending.fingerprint)
          : undefined;
      const probe = await this.serverManager
        .probeServer(pending.origin, probeFetch ? { fetchImpl: probeFetch } : {})
        .catch(() => null);
      let fallbackHost = pending.origin;
      try {
        fallbackHost = new URL(pending.origin).host;
      } catch {
        // Keep origin as fallback name.
      }
      const displayBrand =
        probe?.brandName && probe.brandName !== "FDBase" ? probe.brandName : fallbackHost;
      server = this.serverManager.addServer({
        name: pending.preview?.orgName || displayBrand,
        url: pending.origin,
        ...(pending.fingerprint ? { pinnedCertSpkiSha256: pending.fingerprint } : {}),
        ...(probe?.brandName ? { brandName: probe.brandName } : {}),
        ...(probe?.version ? { serverVersion: probe.version } : {}),
        setActive: true,
      });
    } else {
      if (pending.fingerprint) {
        server = this.serverManager.updateServer(server.id, {
          pinnedCertSpkiSha256: pending.fingerprint,
        });
      }
      server = this.serverManager.setActiveServer(server.id);
    }

    this.attachPartitionTlsPinning(server);

    if (pending.code) {
      const redeemUrl = `${pending.origin}/api/v1/auth/pair-codes/redeem`;
      let resp: { readonly ok: boolean; readonly status: number; text?(): Promise<string> };
      try {
        resp = await this.fetchForServerPartition(server.id, redeemUrl, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            code: pending.code,
            device_name: os.hostname(),
            device_id: this.deviceId,
            enroll_node: true,
          }),
        });
      } catch (err) {
        this.rollbackFailedPair(server.id, createdNewServer, previousFingerprint, previousActiveId);
        throw err;
      }
      if (!resp.ok) {
        const errText = await resp.text?.().catch(() => "");
        this.rollbackFailedPair(server.id, createdNewServer, previousFingerprint, previousActiveId);
        throw new Error(
          `Pairing redeem failed (HTTP ${resp.status})${errText ? `: ${errText.slice(0, 140)}` : ""}`,
        );
      }
      try {
        const text = (await resp.text?.()) ?? "";
        if (text) {
          const body = JSON.parse(text) as {
            node?: { slug?: string };
            node_slug?: string;
            node_token?: string;
          };
          const nodeSlug = body.node?.slug?.trim() || body.node_slug?.trim();
          const nodeToken = body.node_token?.trim();
          if (nodeSlug && nodeToken) {
            this.serverManager.setNodeCredentials(server.id, { nodeSlug, nodeToken });
          }
        }
      } catch {
        // Session cookie was still established even if response body had no node_token.
      }
    }

    // Clear pendingPair ONLY after redeem succeeds so transient errors can be cleanly retried.
    this.pendingPair = null;
    this.recordDiagnosticEvent("info", "pair", `Paired server ${server.id} (${server.url})`);
    await this.activateServerRuntime(server);
    this.installApplicationMenu();
    this.refreshTray();
    this.broadcastChromeState();
    return this.serverManager.getServer(server.id) ?? server;
  }

  private rollbackFailedPair(
    serverId: string,
    createdNewServer: boolean,
    previousFingerprint: string | undefined,
    previousActiveId: string | null,
  ): void {
    try {
      if (createdNewServer) {
        this.serverManager.removeServer(serverId);
        this.electron.session
          ?.fromPartition(serverPartitionForId(serverId))
          ?.setCertificateVerifyProc?.(null);
      } else {
        this.serverManager.updateServer(serverId, {
          pinnedCertSpkiSha256: previousFingerprint ?? null,
        });
        const restored = this.serverManager.getServer(serverId);
        if (restored) {
          this.attachPartitionTlsPinning(restored);
        }
      }
      if (previousActiveId && this.serverManager.getServer(previousActiveId)) {
        this.serverManager.setActiveServer(previousActiveId);
      }
    } catch {
      // Best-effort rollback.
    }
  }

  cancelPendingPair(): boolean {
    const had = this.pendingPair !== null;
    this.pendingPair = null;
    return had;
  }

  async bindNodeCredentialsForServer(
    serverId: string,
    input: BindNodeCredentialsInput,
  ): Promise<NodeBindingStatus> {
    const srv = this.serverManager.getServer(serverId);
    if (!srv) {
      throw new Error(`Server "${serverId}" not found`);
    }
    this.serverManager.setNodeCredentials(srv.id, {
      nodeSlug: input.slug,
      nodeToken: input.nodeToken,
    });
    this.computeErrorByServer.delete(srv.id);
    this.computeEnabledByServer.set(srv.id, true);
    this.connectReverseWsForServer(srv.id);
    return this.getNodeBindingStatus(srv.id);
  }

  async bindNodeCredentialsForActiveServer(
    input: BindNodeCredentialsInput,
  ): Promise<NodeBindingStatus> {
    const active = this.serverManager.getActiveServer();
    if (!active) {
      throw new Error("No active server configured");
    }
    return this.bindNodeCredentialsForServer(active.id, input);
  }

  getNodeBindingStatus(serverId?: string): NodeBindingStatus {
    const target = serverId
      ? this.serverManager.getServer(serverId)
      : this.serverManager.getActiveServer();
    if (!target) {
      return {
        bound: false,
        serverId: null,
        wsState: "disconnected",
      };
    }
    const creds = this.serverManager.getNodeCredentials(target.id);
    return {
      bound: Boolean(creds),
      serverId: target.id,
      ...(creds ? { nodeSlug: creds.nodeSlug } : {}),
      wsState: this.wsStates.get(target.id) ?? "disconnected",
    };
  }

  /**
   * 3-Second Offboarding Kill Switch triggered by Reverse WS 401/403/4401/4403 revocation:
   * 1. Kills all active local harness runs for `serverId` (<= 1s process-group Kill Switch)
   * 2. Stops & removes the server's WS client (terminal; never reconnects)
   * 3. Wipes `nodeToken` in SecretStore & Companion PAT in shared OS Keychain
   * 4. Clears partition session cookies/storage
   * 5. Reloads the server view cleanly onto `LoginView` while preserving the server URL profile
   */
  async handleServerAuthRevoked(serverId: string, _code: number, _reason: string): Promise<void> {
    const server = this.serverManager.getServer(serverId);
    await this.harnessManager.cancelRunsByServer(serverId, "Authentication revoked");
    this.clearPendingNoncesForServer(serverId);
    this.syncReplayer.clearServer(serverId);
    this.watchFolderManager.stopForServer(serverId);
    this.disconnectReverseWsForServer(serverId);
    this.computeEnabledByServer.set(serverId, false);
    this.syncPowerSaveBlocker();

    if (server) {
      try {
        this.serverManager.clearNodeCredentials(serverId);
        this.serverManager.setApiToken(serverId, null);
        this.serverManager.updateServer(serverId, { companionTokenId: null });
      } catch {
        // Server may have been removed concurrently.
      }
      this.sharedCredentials.deleteToken(server.url);
    }

    try {
      const partSession = this.electron.session?.fromPartition(serverPartitionForId(serverId));
      await partSession?.clearStorageData?.();
    } catch {
      // Non-fatal in test mocks.
    }

    if (server) {
      const wc = this.getWebContentsForServer(serverId);
      if (wc) {
        try {
          await wc.loadURL(server.url);
        } catch {
          // Ignore reload failure if view was destroyed.
        }
      }
    }
    this.refreshTray();
  }

  async shutdown(): Promise<void> {
    this.isQuitting = true;
    if (this.initialRevealTimer) {
      clearTimeout(this.initialRevealTimer);
      this.initialRevealTimer = null;
    }
    if (this.boundsSaveTimer) {
      clearTimeout(this.boundsSaveTimer);
      this.boundsSaveTimer = null;
      this.captureAndPersistWindowBounds();
    }
    this.oidcManager.cancelAll("FDBase Desktop shutting down");
    this.syncReplayer.dispose();
    this.watchFolderManager.stopAll();
    this.unregisterQuickCaptureShortcut();
    this.destroyQuickCaptureWindow();
    this.releasePowerSaveBlocker();
    for (const serverId of [...this.wsClients.keys()]) {
      this.disconnectReverseWsForServer(serverId);
    }
    await this.harnessManager.cancelAll("FDBase Desktop shutting down");
    if (this.chromeView) {
      this.destroyView(this.chromeView);
      this.chromeView = null;
      this.chromeAttached = false;
    }
    if (this.findView) {
      this.destroyView(this.findView);
      this.findView = null;
      this.findVisible = false;
    }
    this.trayController.destroy();
  }

  // --- Window & View Lifecycle (BaseWindow + WebContentsView LRU=3 & BrowserWindow fallback) ---

  private useMultiViewArchitecture(): boolean {
    return Boolean(this.electron.BaseWindow && this.electron.WebContentsView);
  }

  private serverWindowTitle(server: ServerSummary | null): string {
    return (
      server?.alias ||
      (server?.brandName && server.brandName !== "FDBase" ? server.brandName : server?.name) ||
      this.options.brandName ||
      "FDBase"
    );
  }

  private shellWindowTitle(subPath: ShellRoutePath): string {
    const isZh = this.isZhLocale();
    const brand = this.options.brandName || "FDBase";
    switch (subPath) {
      case "/preferences":
        return isZh ? `${brand} — 偏好设置` : `${brand} — Preferences`;
      case "/confirm-pair":
        return isZh ? `${brand} — 确认配对` : `${brand} — Confirm Pairing`;
      case "/offline":
        return isZh ? `${brand} — 无法连接` : `${brand} — Offline`;
      case "/":
      default:
        return brand;
    }
  }

  private getEffectiveThemeSource(): ThemeSourcePreference {
    const pref = this.serverManager.getAppPreferences().themeSource;
    return pref ?? this.shellState.themeSource ?? "system";
  }

  private getEffectiveShowTopChrome(): boolean {
    const pref = this.serverManager.getAppPreferences().showTopChrome;
    return typeof pref === "boolean" ? pref : this.shellState.showTopChrome;
  }

  private updateShellState(patch: Partial<PersistedShellState>): void {
    this.shellState = {
      ...this.shellState,
      ...patch,
      version: 1,
    };
    saveShellStateAtomic(this.shellStatePath, this.shellState);
  }

  private resolveInitialWindowBounds(): PersistedWindowBounds {
    const displays = this.electron.screen?.getAllDisplays?.() ?? [];
    const primary = this.electron.screen?.getPrimaryDisplay?.();
    return clampWindowBounds(this.shellState.windowBounds, displays, primary);
  }

  private captureAndPersistWindowBounds(): void {
    const win =
      this.baseWindow && !this.baseWindow.isDestroyed()
        ? (this.baseWindow as BaseWindow & {
            getBounds?(): { x: number; y: number; width: number; height: number };
            isMaximized?(): boolean;
            isFullScreen?(): boolean;
          })
        : this.mainWindow && !this.mainWindow.isDestroyed()
          ? (this.mainWindow as BrowserWindow & {
              getBounds?(): { x: number; y: number; width: number; height: number };
              isMaximized?(): boolean;
              isFullScreen?(): boolean;
            })
          : null;
    if (!win || !win.getBounds) {
      return;
    }
    if (win.isMinimized?.() || win.isFullScreen?.() || this.isFullScreen) {
      return;
    }
    const isMaximized = Boolean(win.isMaximized?.());
    if (isMaximized) {
      this.updateShellState({
        windowBounds: {
          ...(this.shellState.windowBounds ?? {
            width: DEFAULT_WINDOW_WIDTH,
            height: DEFAULT_WINDOW_HEIGHT,
          }),
          isMaximized: true,
        },
      });
      return;
    }
    const b = win.getBounds();
    if (
      typeof b?.width === "number" &&
      typeof b?.height === "number" &&
      b.width >= MIN_WINDOW_WIDTH &&
      b.height >= MIN_WINDOW_HEIGHT
    ) {
      this.updateShellState({
        windowBounds: {
          x: Math.round(b.x),
          y: Math.round(b.y),
          width: Math.round(b.width),
          height: Math.round(b.height),
          isMaximized: false,
        },
      });
    }
  }

  private scheduleSaveWindowBounds(): void {
    if (this.boundsSaveTimer) {
      clearTimeout(this.boundsSaveTimer);
    }
    this.boundsSaveTimer = setTimeout(() => {
      this.boundsSaveTimer = null;
      this.captureAndPersistWindowBounds();
    }, 250);
    this.boundsSaveTimer.unref();
  }

  private hasLauncherAsset(filename: string): boolean {
    return fs.existsSync(path.join(this.launcherDir, filename));
  }

  private shouldShowTopChrome(): boolean {
    return (
      this.useMultiViewArchitecture() &&
      this.activeViewMode === "server" &&
      this.getEffectiveShowTopChrome() &&
      !this.isFullScreen &&
      this.hasLauncherAsset("chrome.html")
    );
  }

  private getActiveWebContents(): WebContentsLike | null {
    if (this.useMultiViewArchitecture()) {
      const wc = this.activeAttachedView?.webContents as unknown as WebContentsLike | undefined;
      if (wc && !wc.isDestroyed?.()) {
        return wc;
      }
      return null;
    }
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      return this.mainWindow.webContents as unknown as WebContentsLike;
    }
    return null;
  }

  private applyZoomFactor(nextFactor: number): void {
    const clamped = clampZoomFactor(nextFactor);
    this.updateShellState({ zoomFactor: clamped });
    const wc = this.getActiveWebContents();
    wc?.setZoomFactor?.(clamped);
  }

  private adjustZoom(delta: number): void {
    const wc = this.getActiveWebContents();
    const current = wc?.getZoomFactor?.() ?? this.shellState.zoomFactor ?? 1;
    this.applyZoomFactor(current + delta);
  }

  private recordDiagnosticEvent(
    level: "info" | "warn" | "error",
    category: string,
    message: string,
  ): void {
    this.diagnosticEvents.push({
      timestamp: new Date().toISOString(),
      level,
      category,
      message: sanitizeDiagnosticMessage(message),
    });
    if (this.diagnosticEvents.length > MAX_DIAGNOSTIC_EVENTS) {
      this.diagnosticEvents.splice(0, this.diagnosticEvents.length - MAX_DIAGNOSTIC_EVENTS);
    }
  }

  private showOrCreateBaseWindow(): BaseWindow {
    if (this.baseWindow && !this.baseWindow.isDestroyed()) {
      if (this.baseWindow.isMinimized()) {
        this.baseWindow.restore();
      }
      this.baseWindow.show();
      this.baseWindow.focus();
      return this.baseWindow;
    }

    const active = this.serverManager.getActiveServer();
    const BaseWindowCtor = this.electron.BaseWindow!;
    const restoredBounds = this.resolveInitialWindowBounds();
    const platform = this.options.platform ?? process.platform;

    const baseOpts: BaseWindowConstructorOptions = {
      width: restoredBounds.width,
      height: restoredBounds.height,
      ...(restoredBounds.x !== undefined ? { x: restoredBounds.x } : {}),
      ...(restoredBounds.y !== undefined ? { y: restoredBounds.y } : {}),
      minWidth: MIN_WINDOW_WIDTH,
      minHeight: MIN_WINDOW_HEIGHT,
      title: active ? this.serverWindowTitle(active) : this.shellWindowTitle("/"),
      show: false,
      autoHideMenuBar: true,
      backgroundColor: this.getWindowBackgroundColor(),
      ...(platform === "darwin"
        ? {
            titleBarStyle: "hiddenInset",
            trafficLightPosition: { x: 14, y: 11 },
          }
        : {}),
    };

    const win = new BaseWindowCtor(baseOpts);
    this.baseWindow = win;
    this.isFullScreen = false;

    const revealOnce = (() => {
      let revealed = false;
      return () => {
        if (revealed || this.baseWindow !== win || win.isDestroyed()) {
          return;
        }
        revealed = true;
        if (this.initialRevealTimer) {
          clearTimeout(this.initialRevealTimer);
          this.initialRevealTimer = null;
        }
        if (restoredBounds.isMaximized) {
          (win as BaseWindow & { maximize?: () => void }).maximize?.();
        }
        win.show();
      };
    })();

    win.on("resize", () => {
      this.syncActiveViewBounds();
      this.scheduleSaveWindowBounds();
    });
    win.on("move", () => {
      this.scheduleSaveWindowBounds();
    });
    win.on("maximize", () => {
      this.syncActiveViewBounds();
      this.scheduleSaveWindowBounds();
    });
    win.on("unmaximize", () => {
      this.syncActiveViewBounds();
      this.scheduleSaveWindowBounds();
    });
    win.on("enter-full-screen", () => {
      this.isFullScreen = true;
      this.syncActiveViewBounds();
      this.broadcastChromeState();
    });
    win.on("leave-full-screen", () => {
      this.isFullScreen = false;
      this.syncActiveViewBounds();
      this.broadcastChromeState();
    });
    win.on("close", (event: ElectronEvent) => {
      this.captureAndPersistWindowBounds();
      const minimizeToTray = this.serverManager.getAppPreferences().minimizeToTray;
      if (!this.isQuitting && minimizeToTray) {
        event.preventDefault();
        win.hide();
      }
    });
    win.on("closed", () => {
      if (this.baseWindow === win) {
        this.baseWindow = null;
        this.activeAttachedView = null;
        this.chromeAttached = false;
        this.findVisible = false;
      }
    });

    let initialWc: WebContentsLike;
    if (active) {
      const view = this.getOrCreateServerView(active);
      this.attachView(view, "server");
      initialWc = view.webContents as unknown as WebContentsLike;
    } else {
      const shellView = this.ensureShellView();
      this.attachView(shellView, "shell");
      void shellView.webContents.loadURL(`${SHELL_APP_ORIGIN}/`);
      initialWc = shellView.webContents as unknown as WebContentsLike;
    }

    if (typeof initialWc.once === "function") {
      initialWc.once("did-finish-load", revealOnce);
      initialWc.once("did-fail-load", revealOnce);
    }
    this.initialRevealTimer = setTimeout(revealOnce, 350);
    this.initialRevealTimer.unref();

    return win;
  }

  private showOrCreateLegacyBrowserWindow(): BrowserWindow {
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      if (this.mainWindow.isMinimized()) {
        this.mainWindow.restore();
      }
      this.mainWindow.show();
      this.mainWindow.focus();
      return this.mainWindow;
    }

    const active = this.serverManager.getActiveServer();
    const restoredBounds = this.resolveInitialWindowBounds();
    const platform = this.options.platform ?? process.platform;
    const preloadPath =
      this.options.preloadPath ??
      (active
        ? this.options.remotePreloadPath ?? defaultRemotePreloadPath()
        : this.options.shellPreloadPath ?? defaultShellPreloadPath());

    const windowOpts: BrowserWindowConstructorOptions = {
      width: restoredBounds.width,
      height: restoredBounds.height,
      ...(restoredBounds.x !== undefined ? { x: restoredBounds.x } : {}),
      ...(restoredBounds.y !== undefined ? { y: restoredBounds.y } : {}),
      minWidth: MIN_WINDOW_WIDTH,
      minHeight: MIN_WINDOW_HEIGHT,
      title: active ? this.serverWindowTitle(active) : this.shellWindowTitle("/"),
      show: true,
      autoHideMenuBar: true,
      backgroundColor: this.getWindowBackgroundColor(),
      ...(platform === "darwin"
        ? {
            titleBarStyle: "hiddenInset",
            trafficLightPosition: { x: 14, y: 11 },
          }
        : {}),
      webPreferences: buildSecureWebPreferences(
        preloadPath,
        active ? serverPartitionForId(active.id) : undefined,
      ),
    };

    const win = new this.electron.BrowserWindow(windowOpts);
    this.mainWindow = win;
    this.attachSecurityNavigationGuards(win.webContents, () => this.getActiveServerOrigin());
    this.attachContextMenu(win.webContents as unknown as WebContentsLike);

    win.on("resize", () => this.scheduleSaveWindowBounds());
    win.on("move", () => this.scheduleSaveWindowBounds());
    win.on("close", (event: ElectronEvent) => {
      this.captureAndPersistWindowBounds();
      const minimizeToTray = this.serverManager.getAppPreferences().minimizeToTray;
      if (!this.isQuitting && minimizeToTray) {
        event.preventDefault();
        win.hide();
      }
    });
    win.on("closed", () => {
      if (this.mainWindow === win) {
        this.mainWindow = null;
      }
    });

    if (active) {
      this.attachPartitionTlsPinning(active);
      this.attachServerPartitionPermissions(active);
      this.activeViewMode = "server";
      void win.loadURL(active.url);
    } else {
      this.activeViewMode = "shell";
      void win.loadURL(`${SHELL_APP_ORIGIN}/`);
    }
    return win;
  }

  private ensureShellView(): WebContentsView {
    if (this.shellView && !this.shellView.webContents.isDestroyed()) {
      return this.shellView;
    }
    const ViewCtor = this.electron.WebContentsView!;
    const preloadPath = this.options.shellPreloadPath ?? defaultShellPreloadPath();
    const view = new ViewCtor({
      webPreferences: buildSecureWebPreferences(preloadPath, SHELL_VIEW_PARTITION),
    });
    view.setBackgroundColor?.(this.getWindowBackgroundColor());
    const wc = view.webContents as unknown as WebContentsLike;
    this.attachShellNavigationGuards(wc);
    this.attachContextMenu(wc);
    this.attachFindResultListener(wc);
    view.webContents.on(
      "did-fail-load",
      (_event: ElectronEvent, errorCode: number, errorDescription: string, validatedURL: string) => {
        if (errorCode !== -3) {
          this.recordDiagnosticEvent(
            "error",
            "shell",
            `shellView failed to load ${validatedURL}: (${errorCode}) ${errorDescription}`,
          );
          console.error(
            `[fdbase-desktop] shellView failed to load ${validatedURL}: (${errorCode}) ${errorDescription}`,
          );
        }
      },
    );
    this.shellView = view;
    return view;
  }

  private ensureChromeView(): WebContentsView {
    if (this.chromeView && !this.chromeView.webContents.isDestroyed()) {
      return this.chromeView;
    }
    const ViewCtor = this.electron.WebContentsView!;
    const preloadPath = this.options.shellPreloadPath ?? defaultShellPreloadPath();
    const view = new ViewCtor({
      webPreferences: buildSecureWebPreferences(preloadPath, SHELL_VIEW_PARTITION, {
        spellcheck: false,
        backgroundThrottling: true,
      }),
    });
    view.setBackgroundColor?.(this.getWindowBackgroundColor());
    const wc = view.webContents as unknown as WebContentsLike;
    this.attachShellNavigationGuards(wc);
    wc.on("did-finish-load", () => {
      this.broadcastChromeState();
    });
    void wc.loadURL(`${SHELL_APP_ORIGIN}/chrome`);
    this.chromeView = view;
    return view;
  }

  private ensureFindView(): WebContentsView {
    if (this.findView && !this.findView.webContents.isDestroyed()) {
      return this.findView;
    }
    const ViewCtor = this.electron.WebContentsView!;
    const preloadPath = this.options.shellPreloadPath ?? defaultShellPreloadPath();
    const view = new ViewCtor({
      webPreferences: buildSecureWebPreferences(preloadPath, SHELL_VIEW_PARTITION, {
        spellcheck: false,
        backgroundThrottling: true,
      }),
    });
    view.setBackgroundColor?.(this.getWindowBackgroundColor());
    const wc = view.webContents as unknown as WebContentsLike;
    this.attachShellNavigationGuards(wc);
    void wc.loadURL(`${SHELL_APP_ORIGIN}/find`);
    this.findView = view;
    return view;
  }

  private getOrCreateServerView(server: ServerSummary): WebContentsView {
    const existing = this.serverViews.get(server.id);
    if (existing && !existing.webContents.isDestroyed()) {
      this.serverViews.delete(server.id);
      this.serverViews.set(server.id, existing);
      return existing;
    }

    this.attachPartitionTlsPinning(server);
    this.attachServerPartitionPermissions(server);

    const ViewCtor = this.electron.WebContentsView!;
    const preloadPath =
      this.options.remotePreloadPath ?? this.options.preloadPath ?? defaultRemotePreloadPath();
    const view = new ViewCtor({
      webPreferences: buildSecureWebPreferences(preloadPath, serverPartitionForId(server.id), {
        v8CacheOptions: "bypassHeatCheck",
        backgroundThrottling: true,
      }),
    });
    view.setBackgroundColor?.(this.getWindowBackgroundColor());
    const wc = view.webContents as unknown as WebContentsLike;
    this.attachSecurityNavigationGuards(
      wc,
      () => this.serverManager.getServer(server.id)?.url ?? server.url,
      server.id,
    );
    this.attachContextMenu(wc);
    this.attachFindResultListener(wc);

    const onChromeAffectingEvent = () => {
      if (this.serverManager.getActiveServer()?.id === server.id && this.activeViewMode === "server") {
        this.broadcastChromeState();
      }
    };
    wc.on("did-start-loading", onChromeAffectingEvent);
    wc.on("did-stop-loading", () => {
      if (this.shellState.zoomFactor !== 1) {
        wc.setZoomFactor?.(this.shellState.zoomFactor);
      }
      onChromeAffectingEvent();
    });
    wc.on("did-navigate", onChromeAffectingEvent);
    wc.on("did-navigate-in-page", onChromeAffectingEvent);

    this.serverViews.set(server.id, view);
    this.evictExcessServerViews();

    void view.webContents.loadURL(server.url);
    return view;
  }

  private attachFindResultListener(wc: WebContentsLike): void {
    wc.on("found-in-page", (_event: ElectronEvent, result: FindInPageResultIPC) => {
      if (!this.findView || this.findView.webContents.isDestroyed()) {
        return;
      }
      this.findView.webContents.send(SHELL_IPC_CHANNELS.EVENT_FIND_RESULT, {
        activeMatchOrdinal: result?.activeMatchOrdinal ?? 0,
        matches: result?.matches ?? 0,
        finalUpdate: Boolean(result?.finalUpdate),
      });
    });
  }

  private attachContextMenu(wc: WebContentsLike): void {
    wc.on(
      "context-menu",
      (
        _event: ElectronEvent,
        params: {
          readonly isEditable?: boolean;
          readonly selectionText?: string;
          readonly linkURL?: string;
          readonly editFlags?: {
            readonly canCut?: boolean;
            readonly canCopy?: boolean;
            readonly canPaste?: boolean;
            readonly canSelectAll?: boolean;
          };
        },
      ) => {
        const isZh = this.isZhLocale();
        const items: MenuItemConstructorOptions[] = [];
        const hasSelection = Boolean(params?.selectionText?.trim());
        const editFlags = params?.editFlags;

        if (params?.isEditable) {
          items.push(
            {
              label: isZh ? "剪切" : "Cut",
              enabled: editFlags?.canCut ?? hasSelection,
              click: () => wc.cut?.(),
            },
            {
              label: isZh ? "复制" : "Copy",
              enabled: editFlags?.canCopy ?? hasSelection,
              click: () => wc.copy?.(),
            },
            {
              label: isZh ? "粘贴" : "Paste",
              enabled: editFlags?.canPaste ?? true,
              click: () => wc.paste?.(),
            },
            { type: "separator" },
            {
              label: isZh ? "全选" : "Select All",
              enabled: editFlags?.canSelectAll ?? true,
              click: () => wc.selectAll?.(),
            },
          );
        } else if (hasSelection) {
          items.push(
            {
              label: isZh ? "复制" : "Copy",
              click: () => wc.copy?.(),
            },
            {
              label: isZh ? "全选" : "Select All",
              click: () => wc.selectAll?.(),
            },
          );
        }

        if (params?.linkURL && isSafeExternalUrl(params.linkURL)) {
          if (items.length > 0) {
            items.push({ type: "separator" });
          }
          const safeLink = params.linkURL;
          items.push(
            {
              label: isZh ? "在浏览器中打开链接" : "Open Link in Browser",
              click: () => {
                void this.electron.shell.openExternal(safeLink);
              },
            },
            {
              label: isZh ? "复制链接地址" : "Copy Link Address",
              click: () => {
                this.electron.clipboard?.writeText(safeLink);
              },
            },
          );
        }

        if (items.length === 0) {
          return;
        }
        try {
          const menu = this.electron.Menu.buildFromTemplate(items) as MenuLikeWithPopup;
          const parentWin =
            this.baseWindow && !this.baseWindow.isDestroyed()
              ? this.baseWindow
              : this.mainWindow && !this.mainWindow.isDestroyed()
                ? this.mainWindow
                : undefined;
          menu.popup?.(parentWin ? { window: parentWin } : undefined);
        } catch {
          // Ignore in headless test mocks.
        }
      },
    );
  }

  private attachShellPartitionPermissions(): void {
    const shellSession = this.electron.session?.fromPartition(SHELL_VIEW_PARTITION);
    if (!shellSession) {
      return;
    }
    shellSession.setPermissionRequestHandler?.((_wc, _permission, callback) => {
      callback(false);
    });
    shellSession.setPermissionCheckHandler?.(() => false);
  }

  private attachServerPartitionPermissions(server: ServerSummary): void {
    const partSession = this.electron.session?.fromPartition(serverPartitionForId(server.id));
    if (!partSession) {
      return;
    }
    const serverId = server.id;
    const isPermitted = (permission: string, requestingUrlOrOrigin?: string): boolean => {
      if (!ALLOWED_SERVER_PERMISSIONS.has(permission)) {
        return false;
      }
      const current = this.serverManager.getServer(serverId);
      if (!current || !isSecureOriginForLocalTools(current.url)) {
        return false;
      }
      if (!requestingUrlOrOrigin) {
        return false;
      }
      return isAllowedNavigation(requestingUrlOrOrigin, current.url);
    };

    partSession.setPermissionRequestHandler?.((_wc, permission, callback, details) => {
      callback(isPermitted(permission, details?.requestingUrl));
    });
    partSession.setPermissionCheckHandler?.((_wc, permission, requestingOrigin) => {
      return isPermitted(permission, requestingOrigin);
    });
    if (partSession.setDisplayMediaRequestHandler && this.electron.desktopCapturer) {
      const desktopCapturer = this.electron.desktopCapturer;
      const platform = this.options.platform ?? process.platform;
      partSession.setDisplayMediaRequestHandler((request, callback) => {
        const current = this.serverManager.getServer(serverId);
        const frameUrl = request?.frame?.url ?? "";
        if (
          !current ||
          !isSecureOriginForLocalTools(current.url) ||
          !frameUrl ||
          !isAllowedNavigation(frameUrl, current.url)
        ) {
          callback({});
          return;
        }
        void desktopCapturer
          .getSources({ types: ["screen"] })
          .then((sources) => {
            const primary = sources[0];
            if (!primary) {
              callback({});
              return;
            }
            if (platform === "darwin") {
              callback({ video: primary, audio: "loopback" });
            } else {
              callback({ video: primary });
            }
          })
          .catch(() => {
            callback({});
          });
      });
    }
  }

  private attachPartitionTlsPinning(server: ServerSummary): void {
    const partSession = this.electron.session?.fromPartition(serverPartitionForId(server.id));
    if (!partSession?.setCertificateVerifyProc) {
      return;
    }
    const serverId = server.id;
    partSession.setCertificateVerifyProc((request, callback) => {
      const current = this.serverManager.getServer(serverId);
      const pinned = current?.pinnedCertSpkiSha256;
      if (!current || !pinned) {
        // Default Chromium TLS verification (NEVER disable globally).
        callback(-3);
        return;
      }
      let expectedHost = "";
      try {
        expectedHost = new URL(current.url).hostname.toLowerCase();
      } catch {
        callback(-3);
        return;
      }
      if (request.hostname.toLowerCase() !== expectedHost) {
        // Pin applies strictly to the exact server host; all other hosts use default Chromium TLS.
        callback(-3);
        return;
      }
      try {
        const actual = computeCertSpkiSha256(request.certificate.data);
        callback(actual === normalizeSpkiFingerprint(pinned) ? 0 : -2);
      } catch {
        callback(-2);
      }
    });
  }

  private evictExcessServerViews(): void {
    while (this.serverViews.size > SERVER_VIEW_LRU_MAX) {
      const oldestKey = this.serverViews.keys().next().value;
      if (!oldestKey) {
        break;
      }
      const oldestView = this.serverViews.get(oldestKey);
      this.serverViews.delete(oldestKey);
      if (oldestView && oldestView !== this.activeAttachedView) {
        this.destroyView(oldestView);
      }
    }
  }

  private attachView(view: WebContentsView, mode: "shell" | "server"): void {
    const win = this.baseWindow;
    if (!win || win.isDestroyed()) {
      return;
    }
    if (this.activeAttachedView && this.activeAttachedView !== view) {
      try {
        win.contentView.removeChildView(this.activeAttachedView);
      } catch {
        // Ignore if already detached.
      }
    }
    if (this.activeAttachedView !== view) {
      win.contentView.addChildView(view);
      this.activeAttachedView = view;
    }
    this.activeViewMode = mode;
    this.syncActiveViewBounds();
  }

  private detachViewIfActive(view: WebContentsView): void {
    if (this.activeAttachedView === view && this.baseWindow && !this.baseWindow.isDestroyed()) {
      try {
        this.baseWindow.contentView.removeChildView(view);
      } catch {
        // Ignore.
      }
      this.activeAttachedView = null;
    }
  }

  private destroyView(view: WebContentsView): void {
    try {
      const wc = view.webContents as unknown as { close?: () => void; isDestroyed?: () => boolean };
      if (!wc.isDestroyed?.()) {
        wc.close?.();
      }
    } catch {
      // Ignore cleanup errors.
    }
  }

  private syncActiveViewBounds(): void {
    const win = this.baseWindow;
    if (!win || win.isDestroyed() || !this.activeAttachedView) {
      return;
    }
    const bounds = win.getContentBounds();
    const showChrome = this.shouldShowTopChrome();

    if (showChrome) {
      const chrome = this.ensureChromeView();
      if (!this.chromeAttached) {
        win.contentView.addChildView(chrome);
        this.chromeAttached = true;
      }
      chrome.setBounds({
        x: 0,
        y: 0,
        width: bounds.width,
        height: TOP_CHROME_HEIGHT,
      });
      this.activeAttachedView.setBounds({
        x: 0,
        y: TOP_CHROME_HEIGHT,
        width: bounds.width,
        height: Math.max(0, bounds.height - TOP_CHROME_HEIGHT),
      });
    } else {
      if (this.chromeAttached && this.chromeView) {
        try {
          win.contentView.removeChildView(this.chromeView);
        } catch {
          // Ignore if already detached.
        }
        this.chromeAttached = false;
      }
      this.activeAttachedView.setBounds({
        x: 0,
        y: 0,
        width: bounds.width,
        height: bounds.height,
      });
    }

    if (this.activeViewMode === "server" && this.activeAttachedView) {
      const wc = this.activeAttachedView.webContents as unknown as WebContentsLike | undefined;
      if (wc && !wc.isDestroyed?.()) {
        try {
          wc.send(IPC_CHANNELS.EVENT_TOP_CHROME_STATE, {
            hasTopChrome: showChrome,
            isFullScreen: this.isFullScreen,
          });
        } catch {
          // Ignore if renderer is closing.
        }
      }
    }

    if (this.findVisible && this.findView && !this.findView.webContents.isDestroyed()) {
      // Ensure find overlay sits on top in z-order.
      try {
        win.contentView.removeChildView(this.findView);
      } catch {
        // Ignore if not yet attached.
      }
      win.contentView.addChildView(this.findView);
      const overlayWidth = Math.min(FIND_OVERLAY_WIDTH, Math.max(200, bounds.width - 24));
      this.findView.setBounds({
        x: Math.max(12, bounds.width - overlayWidth - 16),
        y: showChrome ? TOP_CHROME_HEIGHT + 8 : 12,
        width: overlayWidth,
        height: FIND_OVERLAY_HEIGHT,
      });
    }
  }

  private buildChromeState(): ChromeStateIPC {
    const active = this.serverManager.getActiveServer();
    const activeView = active ? this.serverViews.get(active.id) : undefined;
    const wc = activeView && !activeView.webContents.isDestroyed()
      ? (activeView.webContents as unknown as WebContentsLike)
      : null;
    const wsState = active ? this.wsStates.get(active.id) ?? "disconnected" : "disconnected";
    const computeEnabled = active
      ? this.computeEnabledByServer.get(active.id) ?? this.wsClients.has(active.id)
      : false;
    const activeSlots = active ? this.harnessManager.getActiveRunIdsForServer(active.id).length : 0;
    return {
      serverId: active?.id ?? null,
      serverTitle: this.serverWindowTitle(active),
      serverOrigin: active?.url ?? null,
      ...(active?.envColor ? { envColor: active.envColor } : {}),
      hasPinnedCert: Boolean(active?.pinnedCertSpkiSha256),
      canGoBack: Boolean(wc?.canGoBack?.()),
      canGoForward: Boolean(wc?.canGoForward?.()),
      isLoading: Boolean(wc?.isLoading?.()),
      computeEnabled,
      wsState,
      activeSlots,
      themeSource: this.getEffectiveThemeSource(),
      shouldUseDarkColors: this.electron.nativeTheme?.shouldUseDarkColors ?? false,
      locale: this.electron.app.getLocale?.() ?? "en",
      platform: this.options.platform ?? process.platform,
    };
  }

  private broadcastChromeState(): void {
    if (!this.chromeView || this.chromeView.webContents.isDestroyed()) {
      return;
    }
    this.chromeView.webContents.send(SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, this.buildChromeState());
  }

  openFindBar(): boolean {
    if (!this.useMultiViewArchitecture() || !this.baseWindow || this.baseWindow.isDestroyed()) {
      return false;
    }
    if (!this.hasLauncherAsset("find.html")) {
      return false;
    }
    const findView = this.ensureFindView();
    this.findVisible = true;
    this.syncActiveViewBounds();
    const wc = findView.webContents as unknown as WebContentsLike;
    wc.focus?.();
    wc.send(SHELL_IPC_CHANNELS.EVENT_FIND_FOCUS, {
      ...(this.lastFindQuery ? { lastQuery: this.lastFindQuery } : {}),
      themeSource: this.getEffectiveThemeSource(),
      shouldUseDarkColors: this.electron.nativeTheme?.shouldUseDarkColors ?? false,
      locale: this.electron.app.getLocale?.() ?? "en",
    });
    return true;
  }

  closeFindBar(): boolean {
    const activeWc = this.getActiveWebContents();
    activeWc?.stopFindInPage?.("clearSelection");
    if (!this.findVisible) {
      return false;
    }
    this.findVisible = false;
    if (this.findView && this.baseWindow && !this.baseWindow.isDestroyed()) {
      try {
        this.baseWindow.contentView.removeChildView(this.findView);
      } catch {
        // Ignore.
      }
    }
    activeWc?.focus?.();
    return true;
  }

  private async activateServerRuntime(selected: ServerSummary): Promise<void> {
    this.offlineState = null;
    this.attachPartitionTlsPinning(selected);

    // 1. Restore per-server isolated allowedRoots & localCapabilities (ADR-02).
    const savedRoots = this.serverManager.getServerAllowedRoots(selected.id);
    const savedGroups =
      this.serverManager.getServerLocalCapabilities(selected.id) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS;
    this.computeNode.setAllowedRoots(savedRoots);
    this.computeNode.setLocalCapabilities(savedGroups);

    const token = this.serverManager.getApiToken(selected.id);
    await this.computeNode.updateTarget({
      serverUrl: selected.url,
      apiToken: token,
    });

    // 2. Ensure single outbound Reverse WS is connected for this server (without flapping an already-connected tunnel).
    const existingWs = this.wsClients.get(selected.id);
    if (
      this.computeEnabledByServer.get(selected.id) !== false &&
      (!existingWs ||
        (existingWs.lifecycleState !== "connected" && existingWs.lifecycleState !== "connecting"))
    ) {
      this.connectReverseWsForServer(selected.id);
    }

    // 3. Replay any pending unsynced local run spools for this server.
    void this.syncReplayer.replayPending(selected.id);

    // 4. Update `~/.fdbase/desktop-active.json` respecting Companion Sync mode (`follow_active` | `locked`).
    void this.syncCompanionActiveServer(selected);

    // 5. Switch active window/view cleanly (<50ms hot swap for cached LRU views).
    const title = this.serverWindowTitle(selected);
    if (this.useMultiViewArchitecture()) {
      const win = this.showOrCreateBaseWindow();
      win.setTitle(title);
      const view = this.getOrCreateServerView(selected);
      this.attachView(view, "server");
    } else if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      this.mainWindow.setTitle(title);
      this.activeViewMode = "server";
      await this.mainWindow.loadURL(selected.url);
    }
  }

  private getWebContentsForServer(serverId: string): WebContentsLike | null {
    if (this.useMultiViewArchitecture()) {
      const view = this.serverViews.get(serverId);
      if (view && !view.webContents.isDestroyed()) {
        return view.webContents as unknown as WebContentsLike;
      }
      return null;
    }
    if (
      this.activeViewMode === "server" &&
      this.serverManager.getActiveServer()?.id === serverId &&
      this.mainWindow &&
      !this.mainWindow.isDestroyed()
    ) {
      return this.mainWindow.webContents as unknown as WebContentsLike;
    }
    return null;
  }

  private sendToServerView(serverId: string, channel: string, payload: unknown): void {
    const wc = this.getWebContentsForServer(serverId);
    if (wc) {
      wc.send(channel, payload);
    }
  }

  private resolveServerForEvent(event: IpcMainInvokeEventLike): ServerSummary | null {
    if (event.sender) {
      for (const [serverId, view] of this.serverViews.entries()) {
        const wc = view.webContents as unknown as WebContentsLike;
        if (
          wc === event.sender ||
          (typeof wc.id === "number" &&
            typeof event.sender.id === "number" &&
            wc.id === event.sender.id)
        ) {
          return this.serverManager.getServer(serverId);
        }
      }
    }

    const senderUrl = event.senderFrame?.url ?? "";
    if (!senderUrl) {
      return null;
    }
    const active = this.serverManager.getActiveServer();
    if (active && isAllowedNavigation(senderUrl, active.url)) {
      return active;
    }
    for (const srv of this.serverManager.listServers()) {
      if (isAllowedNavigation(senderUrl, srv.url)) {
        return srv;
      }
    }
    return null;
  }

  // --- Navigation & Protocol Guards ---

  private attachShellNavigationGuards(wc: WebContentsLike): void {
    const guard = (event: ElectronEvent, targetUrl: string) => {
      if (isShellAppOrigin(targetUrl)) {
        return;
      }
      event.preventDefault();
      if (isSafeExternalUrl(targetUrl)) {
        void this.electron.shell.openExternal(targetUrl);
      }
    };
    wc.on("will-navigate", guard);
    wc.on("will-redirect", guard);
    wc.setWindowOpenHandler(({ url }) => {
      if (isSafeExternalUrl(url)) {
        void this.electron.shell.openExternal(url);
      }
      return { action: "deny" };
    });
  }

  private attachSecurityNavigationGuards(
    wc: WebContentsLike,
    getOrigin: () => string | null,
    serverIdContext?: string,
  ): void {
    const guardNavigation = (event: ElectronEvent, targetUrl: string) => {
      // Only permit fdb-app://shell navigation on legacy single-BrowserWindow fallback (never on a dedicated remote server WebContentsView).
      if (!serverIdContext && this.activeViewMode === "shell" && isShellAppOrigin(targetUrl)) {
        return;
      }
      const origin = getOrigin();
      if (origin && isAllowedNavigation(targetUrl, origin)) {
        return;
      }
      event.preventDefault();
      if (isSafeExternalUrl(targetUrl)) {
        void this.electron.shell.openExternal(targetUrl);
      }
    };

    wc.on("will-navigate", guardNavigation);
    wc.on("will-redirect", guardNavigation);

    wc.on(
      "did-fail-load",
      (
        _event: ElectronEvent,
        errorCode: number,
        errorDescription: string,
        validatedURL: string,
        isMainFrame?: boolean,
      ) => {
        if (errorCode === -3 || isMainFrame === false || isShellAppOrigin(validatedURL)) {
          return;
        }
        const activeSrv = this.serverManager.getActiveServer();
        // Background LRU-cached server views or views while user is on shell/preferences MUST NOT hijack the foreground with /offline!
        if (serverIdContext) {
          if (this.activeViewMode !== "server" || activeSrv?.id !== serverIdContext) {
            return;
          }
        }
        const srv = serverIdContext
          ? this.serverManager.getServer(serverIdContext)
          : activeSrv;

        // P0 resilience: NEVER overwrite the view with `/offline` while a local run is in progress!
        if (srv && this.harnessManager.getActiveRunIdsForServer(srv.id).length > 0) {
          return;
        }

        const serverUrl = srv?.url ?? validatedURL;
        this.recordDiagnosticEvent(
          "error",
          "navigation",
          `did-fail-load ${serverUrl}: (${errorCode}) ${errorDescription}`,
        );
        this.offlineState = {
          serverId: srv?.id ?? null,
          serverName: srv ? this.serverWindowTitle(srv) : serverUrl,
          serverUrl,
          errorCode,
          errorDescription,
          failedAt: new Date().toISOString(),
        };
        void this.openServerLauncher("/offline");
      },
    );

    wc.setWindowOpenHandler(({ url }) => {
      const origin = getOrigin();
      if (origin && isAllowedNavigation(url, origin)) {
        void wc.loadURL(url);
      } else if (isSafeExternalUrl(url)) {
        void this.electron.shell.openExternal(url);
      }
      return { action: "deny" };
    });
  }

  private registerProtocol(): void {
    this.electron.app.setAsDefaultProtocolClient(FDB_PROTOCOL_SCHEME);
  }

  private isZhLocale(): boolean {
    const raw = this.electron.app.getLocale?.();
    return typeof raw === "string" && raw.toLowerCase().startsWith("zh");
  }

  private installApplicationMenu(): void {
    if (!this.electron.Menu.setApplicationMenu) {
      return;
    }
    const isMac = (this.options.platform ?? process.platform) === "darwin";
    const isZh = this.isZhLocale();
    const prefsLabel = isZh ? "偏好设置…" : "Preferences…";
    const switchLabel = isZh ? "切换服务器…" : "Switch Server…";
    const quitMacLabel = isZh ? "退出 FDBase" : "Quit FDBase";
    const quitLabel = isZh ? "退出" : "Quit";
    const fileLabel = isZh ? "文件" : "File";
    const servers = this.serverManager.listServers();
    const activeServer = this.serverManager.getActiveServer();

    const serverQuickItems: MenuItemConstructorOptions[] =
      servers.length > 0
        ? servers.slice(0, 9).map((srv, idx) => ({
            id: `menu-server:${srv.id}`,
            label: this.serverWindowTitle(srv),
            type: "radio" as const,
            checked: srv.id === activeServer?.id,
            accelerator: `CommandOrControl+${idx + 1}`,
            click: () => {
              void this.switchServer(srv.id);
            },
          }))
        : [
            {
              id: "menu-server:empty",
              label: isZh ? "尚未配置服务器" : "No Servers Configured",
              enabled: false,
            },
          ];

    const template: MenuItemConstructorOptions[] = [
      ...(isMac
        ? [
            {
              label: "FDBase",
              submenu: [
                {
                  id: "app-preferences",
                  label: prefsLabel,
                  accelerator: "CommandOrControl+,",
                  click: () => {
                    void this.openServerLauncher("/preferences");
                  },
                },
                {
                  id: "app-switch-server",
                  label: switchLabel,
                  accelerator: "CommandOrControl+Shift+S",
                  click: () => {
                    void this.openServerLauncher("/");
                  },
                },
                { type: "separator" as const },
                { role: "hide" as const },
                { role: "hideOthers" as const },
                { type: "separator" as const },
                {
                  id: "app-quit",
                  label: quitMacLabel,
                  accelerator: "CommandOrControl+Q",
                  click: () => {
                    this.isQuitting = true;
                    this.electron.app.quit();
                  },
                },
              ],
            },
          ]
        : [
            {
              label: fileLabel,
              submenu: [
                {
                  id: "app-preferences",
                  label: prefsLabel,
                  accelerator: "CommandOrControl+,",
                  click: () => {
                    void this.openServerLauncher("/preferences");
                  },
                },
                {
                  id: "app-switch-server",
                  label: switchLabel,
                  accelerator: "CommandOrControl+Shift+S",
                  click: () => {
                    void this.openServerLauncher("/");
                  },
                },
                { type: "separator" as const },
                {
                  id: "app-quit",
                  label: quitLabel,
                  accelerator: "CommandOrControl+Q",
                  click: () => {
                    this.isQuitting = true;
                    this.electron.app.quit();
                  },
                },
              ],
            },
          ]),
      { role: "editMenu" },
      {
        id: "menu-view",
        label: isZh ? "视图" : "View",
        submenu: [
          {
            id: "view-reload",
            label: isZh ? "重新加载" : "Reload",
            accelerator: "CommandOrControl+R",
            click: () => {
              this.getActiveWebContents()?.reload?.();
            },
          },
          {
            id: "view-force-reload",
            label: isZh ? "强制重新加载" : "Force Reload",
            accelerator: "CommandOrControl+Shift+R",
            click: () => {
              this.getActiveWebContents()?.reloadIgnoringCache?.();
            },
          },
          { type: "separator" as const },
          {
            id: "view-reset-zoom",
            label: isZh ? "实际大小" : "Actual Size",
            accelerator: "CommandOrControl+0",
            click: () => {
              this.applyZoomFactor(1);
            },
          },
          {
            id: "view-zoom-in",
            label: isZh ? "放大" : "Zoom In",
            accelerator: "CommandOrControl+=",
            click: () => {
              this.adjustZoom(0.1);
            },
          },
          {
            id: "view-zoom-out",
            label: isZh ? "缩小" : "Zoom Out",
            accelerator: "CommandOrControl+-",
            click: () => {
              this.adjustZoom(-0.1);
            },
          },
          { type: "separator" as const },
          {
            id: "view-find",
            label: isZh ? "在页面中查找…" : "Find in Page…",
            accelerator: "CommandOrControl+F",
            click: () => {
              this.openFindBar();
            },
          },
          {
            id: "view-toggle-chrome",
            label: isZh ? "切换顶部导航栏" : "Toggle Top Navigation Bar",
            accelerator: "CommandOrControl+Shift+B",
            click: () => {
              const next = !this.getEffectiveShowTopChrome();
              this.serverManager.setAppPreferences({ showTopChrome: next });
              this.updateShellState({ showTopChrome: next });
              this.syncActiveViewBounds();
              this.broadcastChromeState();
            },
          },
          { type: "separator" as const },
          { role: "togglefullscreen" as const },
          {
            id: "view-devtools",
            label: isZh ? "切换开发者工具" : "Toggle Developer Tools",
            accelerator: isMac ? "Alt+Command+I" : "Control+Shift+I",
            click: () => {
              this.getActiveWebContents()?.toggleDevTools?.();
            },
          },
        ],
      },
      {
        id: "menu-history",
        label: isZh ? "历史" : "History",
        submenu: [
          {
            id: "history-back",
            label: isZh ? "后退" : "Back",
            accelerator: "CommandOrControl+[",
            click: () => {
              const wc = this.getActiveWebContents();
              if (wc?.canGoBack?.()) {
                wc.goBack?.();
              }
            },
          },
          {
            id: "history-forward",
            label: isZh ? "前进" : "Forward",
            accelerator: "CommandOrControl+]",
            click: () => {
              const wc = this.getActiveWebContents();
              if (wc?.canGoForward?.()) {
                wc.goForward?.();
              }
            },
          },
          { type: "separator" as const },
          {
            id: "history-copy-url",
            label: isZh ? "复制当前地址" : "Copy Current URL",
            click: () => {
              const currentUrl =
                this.getActiveWebContents()?.getURL() || this.getActiveServerOrigin() || "";
              if (currentUrl && isSafeExternalUrl(currentUrl)) {
                this.electron.clipboard?.writeText(currentUrl);
              }
            },
          },
          {
            id: "history-open-browser",
            label: isZh ? "在系统浏览器中打开" : "Open in Browser",
            click: () => {
              const currentUrl =
                this.getActiveWebContents()?.getURL() || this.getActiveServerOrigin() || "";
              if (currentUrl && isSafeExternalUrl(currentUrl)) {
                void this.electron.shell.openExternal(currentUrl);
              }
            },
          },
        ],
      },
      {
        id: "menu-servers",
        label: isZh ? "服务器" : "Servers",
        submenu: [
          {
            id: "servers-open-launcher",
            label: switchLabel,
            accelerator: "CommandOrControl+L",
            click: () => {
              void this.openServerLauncher("/");
            },
          },
          { type: "separator" as const },
          ...serverQuickItems,
          { type: "separator" as const },
          {
            id: "servers-export-diagnostics",
            label: isZh ? "导出脱敏诊断报告…" : "Export Redacted Diagnostics…",
            click: () => {
              void this.exportDiagnosticsReport();
            },
          },
        ],
      },
      { role: "windowMenu" },
    ];
    try {
      const menu = this.electron.Menu.buildFromTemplate(template);
      this.electron.Menu.setApplicationMenu(menu);
    } catch {
      // Ignore menu errors in headless test mocks.
    }
  }

  private registerShellAppProtocolHandler(): void {
    if (this.protocolHandled) {
      return;
    }
    const defaultProtocol = this.electron.protocol;
    const shellPartitionProtocol =
      this.electron.session?.fromPartition(SHELL_VIEW_PARTITION)?.protocol;
    if (!defaultProtocol?.handle && !shellPartitionProtocol?.handle) {
      return;
    }
    this.protocolHandled = true;
    const launcherDir = this.launcherDir;

    const handler = (request: Request): Response => {
      let parsed: URL;
      try {
        parsed = new URL(request.url);
      } catch {
        return new Response("Bad Request", { status: 400 });
      }
      if (parsed.hostname !== "shell") {
        return new Response("Not Found", { status: 404 });
      }

      const cleanPath = parsed.pathname.replace(/\/+$/, "") || "/";
      let filePath: string;
      let contentType: string;

      if (
        cleanPath === "/" ||
        cleanPath === "/index.html" ||
        cleanPath === "/confirm-pair" ||
        cleanPath === "/offline" ||
        cleanPath === "/preferences"
      ) {
        filePath = path.join(launcherDir, "index.html");
        contentType = "text/html; charset=utf-8";
      } else if (cleanPath === "/launcher.js") {
        filePath = path.join(launcherDir, "launcher.js");
        contentType = "application/javascript; charset=utf-8";
      } else if (cleanPath === "/launcher.css") {
        filePath = path.join(launcherDir, "launcher.css");
        contentType = "text/css; charset=utf-8";
      } else if (cleanPath === "/find" || cleanPath === "/find.html") {
        filePath = path.join(launcherDir, "find.html");
        contentType = "text/html; charset=utf-8";
      } else if (cleanPath === "/find.js") {
        filePath = path.join(launcherDir, "find.js");
        contentType = "application/javascript; charset=utf-8";
      } else if (cleanPath === "/chrome" || cleanPath === "/chrome.html") {
        filePath = path.join(launcherDir, "chrome.html");
        contentType = "text/html; charset=utf-8";
      } else if (cleanPath === "/chrome.js") {
        filePath = path.join(launcherDir, "chrome.js");
        contentType = "application/javascript; charset=utf-8";
      } else if (cleanPath === "/quick-capture" || cleanPath === "/quick-capture.html") {
        filePath = path.join(launcherDir, "quick-capture.html");
        contentType = "text/html; charset=utf-8";
      } else if (cleanPath === "/quick-capture.js") {
        filePath = path.join(launcherDir, "quick-capture.js");
        contentType = "application/javascript; charset=utf-8";
      } else {
        return new Response("Not Found", { status: 404 });
      }

      const resolved = path.resolve(filePath);
      const resolvedRoot = path.resolve(launcherDir);
      if (!resolved.startsWith(resolvedRoot + path.sep) && resolved !== resolvedRoot) {
        return new Response("Forbidden", { status: 403 });
      }
      if (!fs.existsSync(resolved)) {
        return new Response("Not Found", { status: 404 });
      }

      const body = fs.readFileSync(resolved);
      return new Response(body, {
        status: 200,
        headers: {
          "Content-Type": contentType,
          "Cache-Control": "no-store",
        },
      });
    };

    defaultProtocol?.handle?.(SHELL_APP_SCHEME, handler);
    if (shellPartitionProtocol && shellPartitionProtocol !== defaultProtocol) {
      shellPartitionProtocol.handle?.(SHELL_APP_SCHEME, handler);
    }
  }

  // --- Partition-Isolated Fetch Helpers (Sync, OIDC Exchange, Pair Preview/Redeem) ---

  private createPartitionFetchAdapter(): ServerPartitionFetch {
    return (serverId, url, init) => this.fetchForServerPartition(serverId, url, init);
  }

  private createSpaceUploadFetchAdapter(serverId: string): SpaceUploadFetchLike {
    return async (url, init) => {
      const partSession = this.electron.session?.fromPartition(serverPartitionForId(serverId));
      const reqInit: RequestInit = {
        method: init?.method ?? "GET",
        credentials: "include",
        ...(init?.headers ? { headers: init.headers } : {}),
        ...(init?.body !== undefined
          ? {
              body: typeof init.body === "string" ? init.body : new Uint8Array(init.body),
            }
          : {}),
      };
      const resp = partSession?.fetch
        ? await partSession.fetch(url, reqInit)
        : await this.fetchImpl(url, reqInit);
      return {
        ok: resp.ok,
        status: resp.status,
        text: () => resp.text(),
        json: () => resp.json(),
      };
    };
  }

  private async fetchForServerPartition(
    serverId: string,
    url: string,
    init: {
      readonly method: string;
      readonly credentials?: "include";
      readonly headers?: Record<string, string>;
      readonly body?: string;
    },
  ): Promise<{ readonly ok: boolean; readonly status: number; text?(): Promise<string> }> {
    const partSession = this.electron.session?.fromPartition(serverPartitionForId(serverId));
    if (partSession?.fetch) {
      return partSession.fetch(url, init);
    }
    return this.fetchImpl(url, init);
  }

  private async probeServerWithPartition(
    serverIdOrUrl: string,
    options?: ProbeServerOptions,
  ) {
    const cleanOpts: ProbeServerOptions = {
      ...(options?.pinnedCertSpkiSha256
        ? { pinnedCertSpkiSha256: options.pinnedCertSpkiSha256 }
        : {}),
      ...(options?.force !== undefined ? { force: Boolean(options.force) } : {}),
      ...(typeof options?.timeoutMs === "number" && Number.isFinite(options.timeoutMs)
        ? { timeoutMs: options.timeoutMs }
        : {}),
    };
    const matched =
      this.serverManager.getServer(serverIdOrUrl) ??
      this.serverManager.findServerByOrigin(serverIdOrUrl);
    if (!matched) {
      return this.serverManager.probeServer(serverIdOrUrl, cleanOpts);
    }
    const partSession = this.electron.session?.fromPartition(serverPartitionForId(matched.id));
    if (partSession?.fetch && !cleanOpts.pinnedCertSpkiSha256) {
      const partFetch: FetchLike = (input, init) =>
        partSession.fetch!(typeof input === "string" ? input : input.toString(), init);
      return this.serverManager.probeServer(matched.id, { ...cleanOpts, fetchImpl: partFetch });
    }
    return this.serverManager.probeServer(matched.id, cleanOpts);
  }

  private async fetchPairCodePreview(
    origin: string,
    code: string,
    fingerprint?: string,
  ): Promise<{ preview?: PairPreviewInfo; error?: string }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5_000);
    timer.unref();
    try {
      const activeFetch =
        fingerprint && origin.startsWith("https://")
          ? createSpkiPinnedFetch(origin, fingerprint)
          : this.fetchImpl;
      const resp = await activeFetch(`${origin}/api/v1/auth/pair-codes/preview`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ code }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        return { error: `Preview unavailable (HTTP ${resp.status})` };
      }
      const text = await resp.text();
      if (!text) {
        return {};
      }
      const body = JSON.parse(text) as Record<string, unknown>;
      const preview: PairPreviewInfo = {
        ...(typeof body["org_name"] === "string" && body["org_name"].trim()
          ? { orgName: body["org_name"].trim() }
          : {}),
        ...(typeof body["username"] === "string" && body["username"].trim()
          ? { username: body["username"].trim() }
          : {}),
        ...(typeof body["display_name"] === "string" && body["display_name"].trim()
          ? { displayName: body["display_name"].trim() }
          : {}),
        ...(typeof body["origin"] === "string" && body["origin"].trim()
          ? { origin: body["origin"].trim() }
          : {}),
        ...(typeof body["expires_at"] === "string" && body["expires_at"].trim()
          ? { expiresAt: body["expires_at"].trim() }
          : {}),
      };
      return { preview };
    } catch (err) {
      return { error: err instanceof Error ? err.message : String(err) };
    } finally {
      clearTimeout(timer);
    }
  }

  // --- Single Outbound Reverse WS per Server + Harness + Zero-Trust HITL ---

  private connectReverseWsForServer(serverId: string): void {
    this.disconnectReverseWsForServer(serverId);
    const server = this.serverManager.getServer(serverId);
    const creds = this.serverManager.getNodeCredentials(serverId);
    if (!server || !creds) {
      return;
    }
    if (!isSecureOriginForLocalTools(server.url)) {
      return;
    }

    const wsOpts: ComputeNodeWSClientOptions = {
      serverUrl: server.url,
      slug: creds.nodeSlug,
      nodeToken: creds.nodeToken,
      ...(server.pinnedCertSpkiSha256
        ? { pinnedCertSpkiSha256: server.pinnedCertSpkiSha256 }
        : {}),
      getLocalCapabilities: () =>
        this.serverManager.getServerLocalCapabilities(serverId) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS,
      getAllowedRoots: () => this.serverManager.getServerAllowedRoots(serverId),
      getDiscoverySnapshot: () => this.computeNode.getLastDiscovery(),
      getActiveSlots: () => this.harnessManager.getActiveRunIdsForServer(serverId).length,
      onStateChange: (next) => {
        this.wsStates.set(serverId, next);
        this.recordDiagnosticEvent("info", "ws", `Server ${serverId} WS state -> ${next}`);
        if (next === "connected") {
          this.computeErrorByServer.delete(serverId);
        }
        this.refreshTray();
        this.broadcastChromeState();
        this.sendToServerView(
          serverId,
          IPC_CHANNELS.EVENT_COMPUTE_STATE,
          this.getComputeSnapshotForServer(serverId),
        );
        if (next === "connected") {
          void this.syncReplayer.replayPending(serverId);
        }
      },
      onError: (info) => {
        this.computeErrorByServer.set(serverId, info.code);
        this.recordDiagnosticEvent(
          "error",
          "ws",
          `Server ${serverId} WS error (${info.code}): ${info.message}`,
        );
        this.refreshTray();
        this.broadcastChromeState();
      },
      onAuthRevoked: (info) => {
        this.recordDiagnosticEvent(
          "warn",
          "auth",
          `Server ${serverId} auth revoked (${info.code}): ${info.reason}`,
        );
        void this.handleServerAuthRevoked(serverId, info.code, info.reason);
      },
      onRunDispatch: async (params, signal, emitEvent) => {
        this.acquirePowerSaveBlocker();
        this.wsDispatchedRunIds.add(params.run_id);
        const onAbort = () => {
          void this.harnessManager.cancelRun(params.run_id, "Cancelled by remote control plane");
        };
        signal.addEventListener("abort", onAbort, { once: true });
        try {
          const managed = await this.harnessManager.startRun(
            {
              runId: params.run_id,
              serverId,
              engine: params.engine as LocalHarnessEngineId,
              prompt: params.prompt ?? "",
              cwd: params.cwd,
              ...(params.args.length > 0 ? { args: params.args } : {}),
              ...(params.env ? { env: params.env } : {}),
              ...(params.timeout_ms ? { timeoutMs: params.timeout_ms } : {}),
            },
            {
              onEvent: (ev) => {
                emitEvent(ev.type, ev);
                if (ev.type === "permission_request") {
                  if (!this.isMainWindowFocused()) {
                    const isZh = this.isZhLocale();
                    this.showNativeNotification(serverId, {
                      title: isZh ? "FDBase · 本地工具待审批" : "FDBase · Local Approval Needed",
                      body: ev.title ?? ev.description ?? ev.toolName,
                      routePath: "/approvals",
                      tag: `hitl-${ev.runId}`,
                      category: "agent",
                    });
                  }
                  void client
                    .sendPermissionRequest({
                      run_id: ev.runId,
                      request_id: ev.requestId,
                      summary: ev.title ?? ev.description ?? ev.toolName,
                      title: ev.title ?? ev.toolName,
                      ...(ev.description ? { detail: ev.description } : {}),
                      tool_name: ev.toolName,
                      ...(ev.input !== undefined ? { payload: ev.input } : {}),
                    })
                    .then((resp) => {
                      const decision = resolvePermissionDecisionFromWSResponse(resp, ev.requestId);
                      return this.harnessManager.respondPermission(ev.runId, decision);
                    })
                    .catch(() => {
                      return this.harnessManager.respondPermission(ev.runId, {
                        requestId: ev.requestId,
                        behavior: "deny",
                        reason: "Remote approval failed or timed out",
                      });
                    });
                }
              },
            },
          );
          await managed.waitForExit();
          return { run_id: params.run_id, status: "completed" };
        } finally {
          signal.removeEventListener("abort", onAbort);
          this.wsDispatchedRunIds.delete(params.run_id);
          this.syncPowerSaveBlocker();
        }
      },
      onRunCancel: async (params) => {
        return this.harnessManager.cancelRun(params.run_id, params.reason);
      },
    };

    let client: ComputeNodeWSClient;
    try {
      client = this.options.wsClientFactory
        ? this.options.wsClientFactory(wsOpts)
        : new ComputeNodeWSClient(wsOpts);
      this.wsClients.set(serverId, client);
      this.computeEnabledByServer.set(serverId, true);
      client.connect();
    } catch {
      this.wsStates.set(serverId, "disconnected");
    }
  }

  private disconnectReverseWsForServer(serverId: string): void {
    const existing = this.wsClients.get(serverId);
    if (existing) {
      existing.disconnect();
      this.wsClients.delete(serverId);
    }
    this.wsStates.set(serverId, "disconnected");
  }

  private getComputeSnapshotForServer(serverId: string | null): ComputeNodeSnapshot {
    const base = this.computeNode.getSnapshot();
    if (!serverId) {
      return {
        ...base,
        enabled: false,
        state: "stopped",
        status: "offline",
        activeSlots: 0,
      };
    }
    const server = this.serverManager.getServer(serverId);
    const wsState = this.wsStates.get(serverId) ?? "disconnected";
    const enabled = this.computeEnabledByServer.get(serverId) ?? this.wsClients.has(serverId);
    const computeError = this.computeErrorByServer.get(serverId);
    const activeSlots = this.harnessManager.getActiveRunIdsForServer(serverId).length;
    const mappedState: ComputeNodeSnapshot["state"] = !enabled
      ? "stopped"
      : wsState === "connected"
        ? "running"
        : wsState === "backoff"
          ? "backoff"
          : wsState === "connecting"
            ? "starting"
            : "stopped";

    return {
      ...base,
      enabled,
      state: mappedState,
      status: wsState === "connected" ? "online" : "offline",
      serverUrl: server?.url ?? base.serverUrl,
      slug: server?.nodeSlug ?? base.slug,
      activeSlots,
      ...(computeError ? { lastError: computeError } : {}),
      localCapabilities:
        this.serverManager.getServerLocalCapabilities(serverId) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS,
    };
  }

  /**
   * Routes local harness events STRICTLY to the owning `run.serverId` (NEVER `activeServerWebContents`
   * or another server's Reverse WS), feeds Main-process `LocalRunSyncReplayer`, and enforces
   * per-server `standard` (native OS dialog) vs `trusted` (cryptographic single-use nonce) HITL.
   */
  private handleLocalHarnessEvent(event: LocalHarnessEvent): void {
    // 1. Feed durable Main-process sync accumulator & spool replayer.
    this.syncReplayer.onEvent(event);

    // Runs dispatched remotely over Reverse WS already emit via `onRunDispatch`'s `callbacks.onEvent`.
    if (this.wsDispatchedRunIds.has(event.runId)) {
      if (event.type === "done" || event.type === "error") {
        this.syncPowerSaveBlocker();
      }
      return;
    }

    const meta = this.harnessManager.getRunMeta(event.runId);
    const serverId = event.serverId ?? meta?.serverId;
    if (!serverId) {
      // Fail-closed: refuse to broadcast an unowned run event.
      return;
    }
    const conversationId = event.conversationId ?? meta?.conversationId;
    const server = this.serverManager.getServer(serverId);

    let ipcEvent = mapHarnessEventToIPC(event);
    if (conversationId && !ipcEvent.conversationId) {
      ipcEvent = { ...ipcEvent, conversationId };
    }

    // 2. Zero-trust HITL permission arbitration.
    if (event.type === "permission_request") {
      if (!this.isMainWindowFocused()) {
        const isZh = this.isZhLocale();
        this.showNativeNotification(serverId, {
          title: isZh ? "FDBase · 本地工具待审批" : "FDBase · Local Approval Needed",
          body: event.title ?? event.description ?? event.toolName,
          routePath: "/approvals",
          tag: `hitl-${event.runId}`,
          category: "agent",
        });
      }
      const trustLevel = server?.trustLevel ?? "standard";
      if (trustLevel === "standard") {
        // Standard mode: Electron Main arbitrates natively via OS dialog (NEVER auto-approved by remote JS!).
        void this.arbitrateNativeLocalPermission(server, serverId, event);
        // Send read-only notification to owning server view WITHOUT any nonce so remote JS cannot respond.
        this.sendToServerView(serverId, IPC_CHANNELS.EVENT_LOCAL_RUN, ipcEvent);
      } else {
        // Trusted mode: attach cryptographic single-use nonce bound to `{ serverId, runId, requestId }`.
        const nonce = crypto.randomBytes(16).toString("hex");
        const key = `${event.runId}:${event.requestId}`;
        this.pendingPermissionNonces.set(key, {
          serverId,
          runId: event.runId,
          requestId: event.requestId,
          nonce,
          createdAt: Date.now(),
        });
        ipcEvent = { ...ipcEvent, nonce, permissionNonce: nonce };
        this.sendToServerView(serverId, IPC_CHANNELS.EVENT_LOCAL_RUN, ipcEvent);
      }
    } else {
      // Strictly route to owning server's WebContentsView ONLY!
      this.sendToServerView(serverId, IPC_CHANNELS.EVENT_LOCAL_RUN, ipcEvent);
    }

    // 3. Mirror process events strictly over the owning server's Reverse WS (including conversation_id!).
    const wsClient = this.wsClients.get(serverId);
    if (wsClient && wsClient.lifecycleState === "connected") {
      wsClient.sendRunEvent({
        run_id: event.runId,
        ...(conversationId ? { conversation_id: conversationId } : {}),
        seq: event.seq,
        kind: event.type,
        payload: ipcEvent,
        timestamp: event.timestamp,
      });
    }

    if (event.type === "done" || event.type === "error") {
      this.clearPendingNoncesForRun(event.runId);
      this.syncPowerSaveBlocker();
      const isZh = this.isZhLocale();
      this.showNativeNotification(serverId, {
        title:
          event.type === "done"
            ? isZh
              ? "FDBase · AI 员工任务已完成"
              : "FDBase · AI Agent Task Done"
            : isZh
              ? "FDBase · AI 员工任务异常"
              : "FDBase · AI Agent Task Error",
        body:
          event.type === "done"
            ? isZh
              ? "后台本地任务已执行完毕，点击查看结果"
              : "Local agent run completed. Click to view."
            : event.message || (isZh ? "任务执行中断，点击查看详情" : "Agent run failed"),
        routePath: "/hub",
        tag: `agent-${event.runId}`,
        category: "agent",
      });
    }
  }

  private async arbitrateNativeLocalPermission(
    server: ServerSummary | null,
    serverId: string,
    event: Extract<LocalHarnessEvent, { type: "permission_request" }>,
  ): Promise<void> {
    const serverLabel = server ? this.serverWindowTitle(server) : serverId;
    const origin = server?.url ?? serverId;
    const inputSummary =
      event.input !== undefined
        ? typeof event.input === "string"
          ? event.input
          : JSON.stringify(event.input).slice(0, 400)
        : undefined;
    const detailParts = [
      `Server: ${serverLabel} (${origin})`,
      `Tool: ${event.toolName}`,
      ...(event.description ? [`Detail: ${event.description}`] : []),
      ...(inputSummary ? [`Command/Path: ${inputSummary}`] : []),
    ];

    let allowed = false;
    try {
      if (this.options.confirmLocalPermission) {
        allowed = Boolean(
          await this.options.confirmLocalPermission({
            serverId,
            serverLabel,
            origin,
            runId: event.runId,
            requestId: event.requestId,
            toolName: event.toolName,
            ...(event.title ? { title: event.title } : {}),
            ...(event.description ? { detail: event.description } : {}),
            ...(event.input !== undefined ? { input: event.input } : {}),
          }),
        );
      } else if (this.electron.dialog) {
        const isZh = this.isZhLocale();
        const msgOpts = {
          type: "warning" as const,
          title: isZh ? "本机工具权限请求" : "Local Tool Permission Request",
          message:
            event.title ||
            (isZh
              ? `是否允许在此设备上执行「${event.toolName}」？`
              : `Allow "${event.toolName}" on this machine?`),
          detail: detailParts.join("\n"),
          buttons: isZh ? ["拒绝", "仅本次允许"] : ["Deny", "Allow Once"],
          defaultId: 0,
          cancelId: 0,
        };
        const parentWin =
          this.baseWindow && !this.baseWindow.isDestroyed()
            ? this.baseWindow
            : this.mainWindow && !this.mainWindow.isDestroyed()
              ? this.mainWindow
              : null;
        const res = parentWin
          ? await this.electron.dialog.showMessageBox(parentWin, msgOpts)
          : await this.electron.dialog.showMessageBox(msgOpts);
        allowed = res.response === 1;
      }
    } catch {
      allowed = false;
    }

    try {
      await this.harnessManager.respondPermission(event.runId, {
        requestId: event.requestId,
        behavior: allowed ? "allow" : "deny",
        scope: "once",
        ...(allowed ? {} : { reason: "Denied in native desktop confirmation dialog" }),
      });
    } catch {
      // Run may have terminated while dialog was open.
    }
  }

  private clearPendingNoncesForRun(runId: string): void {
    for (const [key, rec] of this.pendingPermissionNonces.entries()) {
      if (rec.runId === runId) {
        this.pendingPermissionNonces.delete(key);
      }
    }
  }

  private clearPendingNoncesForServer(serverId: string): void {
    for (const [key, rec] of this.pendingPermissionNonces.entries()) {
      if (rec.serverId === serverId) {
        this.pendingPermissionNonces.delete(key);
      }
    }
  }

  private acquirePowerSaveBlocker(): void {
    if (!this.electron.powerSaveBlocker) {
      return;
    }
    if (
      this.powerSaveBlockerId !== null &&
      this.electron.powerSaveBlocker.isStarted(this.powerSaveBlockerId)
    ) {
      return;
    }
    this.powerSaveBlockerId = this.electron.powerSaveBlocker.start("prevent-app-suspension");
  }

  private syncPowerSaveBlocker(): void {
    if (this.harnessManager.getActiveRunIds().length === 0) {
      this.releasePowerSaveBlocker();
    }
  }

  private releasePowerSaveBlocker(): void {
    if (this.powerSaveBlockerId !== null && this.electron.powerSaveBlocker) {
      try {
        if (this.electron.powerSaveBlocker.isStarted(this.powerSaveBlockerId)) {
          this.electron.powerSaveBlocker.stop(this.powerSaveBlockerId);
        }
      } catch {
        // Ignore cleanup error.
      }
      this.powerSaveBlockerId = null;
    }
  }

  private async syncCompanionActiveServer(activeServer: ServerSummary): Promise<void> {
    try {
      const policy = this.serverManager.getCompanionSyncPolicy();
      const effectiveServer =
        policy.mode === "locked" && policy.lockedServerId
          ? this.serverManager.getServer(policy.lockedServerId) ?? activeServer
          : activeServer;
      await this.companionSync.writeActiveServer({
        serverUrl: effectiveServer.url,
        serverName: this.serverWindowTitle(effectiveServer),
      });
    } catch {
      // Non-fatal: active pointer file update should never block server switching.
    }
  }

  // --- App Lifecycle & Theme ---

  private registerAppEvents(): void {
    this.electron.app.on("second-instance", (_event: ElectronEvent, argv: string[]) => {
      const deepLink = extractFDBDeepLinkFromArgv(argv);
      if (deepLink) {
        void this.handleDeepLink(deepLink);
      } else {
        this.showOrCreateWindow();
      }
    });

    this.electron.app.on("open-url", (event: ElectronEvent, url: string) => {
      event.preventDefault();
      if (this.appReady) {
        void this.handleDeepLink(url);
      } else {
        this.pendingDeepLink = url;
      }
    });

    this.electron.app.on("activate", () => {
      this.showOrCreateWindow();
    });

    this.electron.app.on("window-all-closed", () => {
      const minimizeToTray = this.serverManager.getAppPreferences().minimizeToTray;
      const platform = this.options.platform ?? process.platform;
      if (!minimizeToTray && platform !== "darwin") {
        this.isQuitting = true;
        this.electron.app.quit();
      }
    });

    this.electron.app.on("before-quit", (event: ElectronEvent) => {
      if (this.wsClients.size > 0 || this.harnessManager.getActiveRunIds().length > 0) {
        event.preventDefault();
        void this.shutdown().finally(() => {
          this.electron.app.quit();
        });
        return;
      }
      this.isQuitting = true;
      this.syncReplayer.dispose();
      this.watchFolderManager.stopAll();
      this.unregisterQuickCaptureShortcut();
      this.destroyQuickCaptureWindow();
      this.oidcManager.cancelAll();
      this.trayController.destroy();
    });

    this.electron.app.on("will-quit", () => {
      this.watchFolderManager.stopAll();
      this.unregisterQuickCaptureShortcut();
    });

    this.electron.nativeTheme?.on?.("updated", () => {
      this.syncWindowBackgroundColor();
    });

    this.electron.powerMonitor?.on("suspend", () => {
      for (const [serverId] of this.wsClients.entries()) {
        if (this.harnessManager.getActiveRunIdsForServer(serverId).length === 0) {
          this.disconnectReverseWsForServer(serverId);
        }
      }
    });

    this.electron.powerMonitor?.on("resume", () => {
      const active = this.serverManager.getActiveServer();
      if (active && this.computeEnabledByServer.get(active.id) !== false) {
        this.connectReverseWsForServer(active.id);
      }
      void this.syncReplayer.replayPending();
    });
  }

  private getWindowBackgroundColor(): string {
    return resolveWindowBackgroundColor(this.electron.nativeTheme?.shouldUseDarkColors ?? false);
  }

  private syncWindowBackgroundColor(): void {
    const color = this.getWindowBackgroundColor();
    if (this.baseWindow && !this.baseWindow.isDestroyed()) {
      this.baseWindow.setBackgroundColor(color);
      this.shellView?.setBackgroundColor?.(color);
      this.chromeView?.setBackgroundColor?.(color);
      this.findView?.setBackgroundColor?.(color);
      for (const view of this.serverViews.values()) {
        view.setBackgroundColor?.(color);
      }
    }
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      const winWithBg = this.mainWindow as BrowserWindow & {
        setBackgroundColor?: (c: string) => void;
      };
      winWithBg.setBackgroundColor?.(color);
    }
    this.broadcastChromeState();
  }

  private createTrayIcon(): NativeImageLike | string {
    const platform = this.options.platform ?? process.platform;
    if (platform === "darwin") {
      const icon1x = defaultBuildAssetPath("trayTemplate.png");
      const icon2x = defaultBuildAssetPath("trayTemplate@2x.png");
      if (fs.existsSync(icon1x)) {
        try {
          if (this.electron.nativeImage.createFromBuffer) {
            const img = this.electron.nativeImage.createFromBuffer(fs.readFileSync(icon1x), {
              scaleFactor: 1,
            });
            if (img && !img.isEmpty()) {
              if (fs.existsSync(icon2x)) {
                img.addRepresentation?.({
                  scaleFactor: 2,
                  buffer: fs.readFileSync(icon2x),
                });
              }
              img.setTemplateImage?.(true);
              return img;
            }
          }
          const img = this.electron.nativeImage.createFromPath(icon1x);
          if (img && !img.isEmpty()) {
            img.setTemplateImage?.(true);
            return img;
          }
        } catch {
          // Fall through to generic candidates.
        }
      }
    }

    const candidates =
      platform === "darwin"
        ? [defaultBuildAssetPath("trayTemplate.png"), defaultBuildAssetPath("icon.png")]
        : [defaultBuildAssetPath("icon.png"), defaultBuildAssetPath("trayTemplate.png")];

    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        try {
          const img = this.electron.nativeImage.createFromPath(candidate);
          if (img && !img.isEmpty()) {
            if (platform === "darwin" && candidate.endsWith("trayTemplate.png")) {
              img.setTemplateImage?.(true);
            }
            return img;
          }
        } catch {
          // Fall through to next candidate.
        }
      }
    }
    return this.electron.nativeImage.createEmpty();
  }

  // --- Strictly Origin-Gated IPC Handlers ---

  private registerIpcHandlers(): void {
    const assertShellSender = (event: IpcMainInvokeEventLike): void => {
      const senderUrl = event.senderFrame?.url ?? "";
      if (!isShellAppOrigin(senderUrl)) {
        throw new Error("IPC call rejected: unauthorized renderer origin");
      }
    };

    const assertServerSender = (event: IpcMainInvokeEventLike): ServerSummary => {
      const srv = this.resolveServerForEvent(event);
      if (!srv) {
        throw new Error("IPC call rejected: unauthorized renderer origin");
      }
      return srv;
    };

    const assertShellOrServerSender = (event: IpcMainInvokeEventLike): ServerSummary | null => {
      const senderUrl = event.senderFrame?.url ?? "";
      if (isShellAppOrigin(senderUrl)) {
        return this.serverManager.getActiveServer();
      }
      const srv = this.resolveServerForEvent(event);
      if (srv) {
        return srv;
      }
      throw new Error("IPC call rejected: unauthorized renderer origin");
    };

    // --- Shared read-only metadata ---
    this.electron.ipcMain.handle(IPC_CHANNELS.GET_APP_INFO, (event): DesktopAppInfo => {
      const srv = assertShellOrServerSender(event);
      return {
        version: DESKTOP_VERSION,
        platform: process.platform,
        arch: process.arch,
        shellMode: "hardened-light-shell",
        hostname: os.hostname(),
        deviceId: this.deviceId,
        serverId: srv?.id ?? null,
        serverOrigin: srv?.url ?? null,
        serverAlias: srv ? this.serverWindowTitle(srv) : null,
        trustLevel: srv?.trustLevel ?? "standard",
        hasTopChrome: this.shouldShowTopChrome(),
        isFullScreen: this.isFullScreen,
      };
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.GET_ACTIVE_SERVER, (event) => {
      assertShellOrServerSender(event);
      return this.serverManager.getActiveServer();
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.GET_SERVER_META, (event): ServerMetaIPC | null => {
      const srv = assertServerSender(event);
      return {
        serverId: srv.id,
        serverOrigin: srv.url,
        serverAlias: this.serverWindowTitle(srv),
        ...(srv.envColor ? { envColor: srv.envColor } : {}),
        trustLevel: srv.trustLevel,
        hasPinnedCert: Boolean(srv.pinnedCertSpkiSha256),
      };
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.OPEN_EXTERNAL, async (event, rawUrl) => {
      assertShellOrServerSender(event);
      if (typeof rawUrl !== "string" || !isSafeExternalUrl(rawUrl)) {
        return false;
      }
      await this.electron.shell.openExternal(rawUrl);
      return true;
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.CACHE_AND_OPEN_FILE,
      async (event, rawInput) => {
        const srv = assertServerSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          return { ok: false, error: "Invalid cacheAndOpenFile payload" };
        }
        const obj = rawInput as {
          url?: unknown;
          filename?: unknown;
          sha256?: unknown;
          revealOnly?: unknown;
        };
        const url = typeof obj.url === "string" ? obj.url.trim() : "";
        const filename = typeof obj.filename === "string" ? obj.filename.trim() : "";
        if (!url || !filename) {
          return { ok: false, error: "Missing url or filename" };
        }
        try {
          const partSession = this.electron.session?.fromPartition(serverPartitionForId(srv.id));
          const cached = await this.fileCache.ensureCached(
            srv.id,
            srv.url,
            {
              url,
              filename,
              ...(typeof obj.sha256 === "string" && obj.sha256.trim()
                ? { sha256: obj.sha256.trim() }
                : {}),
              ...(obj.revealOnly ? { revealOnly: true } : {}),
            },
            async (safeUrl) => {
              const res = partSession?.fetch
                ? await partSession.fetch(safeUrl, { method: "GET", credentials: "include" })
                : await (this.fetchImpl as unknown as (u: string, i?: RequestInit) => Promise<Response>)(
                    safeUrl,
                    { method: "GET", credentials: "include" },
                  );
              const arrBuf = await res.arrayBuffer();
              return {
                ok: res.ok,
                status: res.status,
                buffer: Buffer.from(arrBuf),
              };
            },
          );
          if (obj.revealOnly && this.electron.shell.showItemInFolder) {
            this.electron.shell.showItemInFolder(cached.localPath);
          } else if (this.electron.shell.openPath) {
            const openErr = await this.electron.shell.openPath(cached.localPath);
            if (openErr) {
              return { ok: false, localPath: cached.localPath, error: openErr };
            }
          }
          return {
            ok: true,
            localPath: cached.localPath,
            fromCache: cached.fromCache,
            sizeBytes: cached.sizeBytes,
          };
        } catch (err) {
          return {
            ok: false,
            error: err instanceof Error ? err.message : "Failed to cache and open file",
          };
        }
      },
    );

    this.electron.ipcMain.handle(IPC_CHANNELS.GET_FILE_CACHE_STATS, (event) => {
      const srv = assertShellOrServerSender(event);
      const senderUrl = event.senderFrame?.url ?? "";
      return this.fileCache.getStats(isShellAppOrigin(senderUrl) ? undefined : srv?.id);
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.CLEAR_FILE_CACHE, (event) => {
      const srv = assertShellOrServerSender(event);
      const senderUrl = event.senderFrame?.url ?? "";
      return this.fileCache.clear(isShellAppOrigin(senderUrl) ? undefined : srv?.id);
    });

    // --- Meeting Audio Spool & Native Notification Center (Remote Server IPC) ---
    this.electron.ipcMain.handle(
      IPC_CHANNELS.SPOOL_MEETING_AUDIO,
      async (event, rawInput): Promise<SpooledAudioEntry> => {
        const srv = assertServerSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          throw new Error("Invalid spoolMeetingAudio payload");
        }
        return this.audioSpool.saveRecordingAsync(srv.id, rawInput as SaveSpooledAudioInput);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.LIST_SPOOLED_AUDIO,
      (event): readonly SpooledAudioEntry[] => {
        const srv = assertServerSender(event);
        return this.audioSpool.listRecordings(srv.id);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
      async (event, rawId): Promise<RetrySpooledAudioResult> => {
        const srv = assertServerSender(event);
        if (typeof rawId !== "string" || !rawId.trim()) {
          return { ok: false, id: "", error: "Invalid recording id" };
        }
        return this.retrySpooledAudioForServer(srv, rawId.trim());
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.DELETE_SPOOLED_AUDIO,
      (event, rawId): boolean => {
        const srv = assertServerSender(event);
        if (typeof rawId !== "string" || !rawId.trim()) {
          return false;
        }
        return this.audioSpool.deleteRecording(srv.id, rawId.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SEND_TEST_NOTIFICATION,
      (event): boolean => {
        assertShellSender(event);
        const active = this.serverManager.getActiveServer();
        const isZh = this.isZhLocale();
        return this.showNativeNotification(active?.id ?? "shell", {
          title: isZh ? "FDBase 桌面通知已就绪" : "FDBase Notifications Ready",
          body: isZh
            ? "待我拍板、AI 员工、会议转写与热目录异常将通过系统通知直达。"
            : "Approvals, AI Agent completions, meeting transcripts, and sync alerts will appear here.",
          routePath: "/approvals",
          tag: `test-${Date.now()}`,
          category: "general",
          force: true,
        });
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.NOTIFY_NATIVE,
      (event, rawPayload): boolean => {
        const srv = assertServerSender(event);
        if (!rawPayload || typeof rawPayload !== "object") {
          return false;
        }
        return this.showNativeNotification(srv.id, rawPayload as NotifyNativeInput);
      },
    );

    // --- Watch Folder Shell IPC (Domain A privileged shell only) ---
    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.LIST_WATCH_FOLDERS,
      (event, serverId): WatchFolderConfig[] => {
        assertShellSender(event);
        return this.watchFolderManager.list(
          typeof serverId === "string" && serverId.trim() ? serverId.trim() : undefined,
        );
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.ADD_WATCH_FOLDER,
      async (event, rawInput): Promise<AddWatchFolderShellResult> => {
        assertShellSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          throw new Error("Invalid watch folder input");
        }
        const input = rawInput as AddWatchFolderShellInput;
        const serverId = typeof input.serverId === "string" ? input.serverId.trim() : "";
        const spaceSlug = typeof input.spaceSlug === "string" ? input.spaceSlug.trim() : "";
        if (!serverId || !this.serverManager.getServer(serverId)) {
          throw new Error(`Server "${serverId}" not found`);
        }
        if (!spaceSlug) {
          throw new Error("spaceSlug is required");
        }
        let localDir = typeof input.localDir === "string" && input.localDir.trim()
          ? input.localDir.trim()
          : "";
        if (!localDir) {
          if (!this.electron.dialog) {
            return { canceled: true, folders: this.watchFolderManager.list(serverId) };
          }
          const isZh = this.isZhLocale();
          const dialogOpts = {
            title: isZh ? "选择热同步目录" : "Select Watch Folder",
            properties: ["openDirectory" as const],
          };
          const parentWin =
            this.baseWindow && !this.baseWindow.isDestroyed()
              ? this.baseWindow
              : this.mainWindow && !this.mainWindow.isDestroyed()
                ? this.mainWindow
                : null;
          const picked = parentWin
            ? await this.electron.dialog.showOpenDialog(parentWin, dialogOpts)
            : await this.electron.dialog.showOpenDialog(dialogOpts);
          const selected = !picked.canceled ? picked.filePaths[0]?.trim() : "";
          if (!selected) {
            return { canceled: true, folders: this.watchFolderManager.list(serverId) };
          }
          localDir = selected;
        }
        const folder = this.watchFolderManager.add({
          serverId,
          localDir,
          spaceSlug,
          ...(typeof input.remotePrefix === "string" && input.remotePrefix.trim()
            ? { remotePrefix: input.remotePrefix.trim() }
            : {}),
          ...(input.enabled !== undefined ? { enabled: Boolean(input.enabled) } : {}),
        });
        return {
          canceled: false,
          folder,
          folders: this.watchFolderManager.list(serverId),
        };
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.REMOVE_WATCH_FOLDER,
      (event, id): boolean => {
        assertShellSender(event);
        if (typeof id !== "string" || !id.trim()) {
          throw new Error("Invalid watch folder id");
        }
        return this.watchFolderManager.remove(id.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER,
      (event, id, enabled): WatchFolderConfig => {
        assertShellSender(event);
        if (typeof id !== "string" || !id.trim()) {
          throw new Error("Invalid watch folder id");
        }
        const updated = this.watchFolderManager.setEnabled(id.trim(), Boolean(enabled));
        if (!updated) {
          throw new Error(`Watch folder "${id.trim()}" not found`);
        }
        return updated;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SYNC_WATCH_FOLDER_NOW,
      async (event, id): Promise<WatchFolderSyncResult> => {
        assertShellSender(event);
        if (typeof id !== "string" || !id.trim()) {
          throw new Error("Invalid watch folder id");
        }
        return this.watchFolderManager.syncNow(id.trim());
      },
    );

    // --- Global Quick Capture Floating Window IPC (Domain A shell origin only) ---
    this.electron.ipcMain.handle(
      QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT,
      (event): QuickCaptureContextIPC => {
        assertShellSender(event);
        return this.buildQuickCaptureContext();
      },
    );

    this.electron.ipcMain.handle(
      QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD,
      (event): QuickCaptureClipboardIPC => {
        assertShellSender(event);
        return this.readQuickCaptureClipboard();
      },
    );

    this.electron.ipcMain.handle(
      QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
      async (event, rawInput): Promise<QuickCaptureSubmitResult> => {
        assertShellSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          return { ok: false, error: "Invalid quick capture payload" };
        }
        return this.handleQuickCaptureSubmit(rawInput as QuickCaptureSubmitInput);
      },
    );

    this.electron.ipcMain.handle(
      QUICK_CAPTURE_IPC_CHANNELS.HIDE,
      (event): boolean => {
        assertShellSender(event);
        return this.hideQuickCapture();
      },
    );

    // --- Shell-only server CRUD, pairing, offline recovery & Domain A Preferences ---
    this.electron.ipcMain.handle(IPC_CHANNELS.LIST_SERVERS, (event) => {
      assertShellSender(event);
      return this.serverManager.listServers();
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.ADD_SERVER, async (event, input) => {
      assertShellSender(event);
      if (!input || typeof input !== "object") {
        throw new Error("Invalid server input");
      }
      return this.addAndActivateServer(input as AddServerInput);
    });

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.UPDATE_SERVER,
      async (event, serverId, rawPatch) => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        const cleanId = serverId.trim();
        const before = this.serverManager.getServer(cleanId);
        const patch = (rawPatch && typeof rawPatch === "object" ? rawPatch : {}) as UpdateServerInput;
        const updated = this.serverManager.updateServer(cleanId, patch);
        this.attachPartitionTlsPinning(updated);
        this.attachServerPartitionPermissions(updated);
        if (before && before.url !== updated.url) {
          const cachedView = this.serverViews.get(cleanId);
          if (cachedView) {
            this.detachViewIfActive(cachedView);
            this.destroyView(cachedView);
            this.serverViews.delete(cleanId);
          }
          if (this.wsClients.has(cleanId)) {
            this.connectReverseWsForServer(cleanId);
          }
        }
        if (this.serverManager.getActiveServer()?.id === cleanId) {
          const title = this.serverWindowTitle(updated);
          if (this.baseWindow && !this.baseWindow.isDestroyed()) {
            this.baseWindow.setTitle(title);
          } else if (this.mainWindow && !this.mainWindow.isDestroyed()) {
            this.mainWindow.setTitle(title);
          }
        }
        this.installApplicationMenu();
        this.refreshTray();
        this.broadcastChromeState();
        return updated;
      },
    );

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.REMOVE_SERVER, async (event, serverId) => {
      assertShellSender(event);
      if (typeof serverId !== "string" || !serverId.trim()) {
        throw new Error("Invalid serverId");
      }
      return this.removeServer(serverId.trim());
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.SWITCH_SERVER, async (event, serverId) => {
      assertShellSender(event);
      if (typeof serverId !== "string" || !serverId.trim()) {
        throw new Error("Invalid serverId");
      }
      return this.switchServer(serverId.trim());
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.PROBE_SERVER,
      async (event, serverIdOrUrl, rawOptions) => {
        assertShellSender(event);
        if (typeof serverIdOrUrl !== "string" || !serverIdOrUrl.trim()) {
          throw new Error("Invalid serverIdOrUrl");
        }
        const options =
          rawOptions && typeof rawOptions === "object"
            ? (rawOptions as ProbeServerOptions)
            : undefined;
        const res = await this.probeServerWithPartition(serverIdOrUrl.trim(), options);
        this.refreshTray();
        return res;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.INSPECT_SERVER_CERT,
      async (event, rawOrigin): Promise<ServerCertInspectionResult> => {
        assertShellSender(event);
        if (typeof rawOrigin !== "string" || !rawOrigin.trim()) {
          throw new Error("Invalid origin");
        }
        const inspected = await inspectServerTlsCertificate(rawOrigin.trim());
        this.recordDiagnosticEvent(
          "info",
          "tls",
          `Inspected TLS certificate for ${inspected.origin} (selfSigned=${inspected.selfSigned})`,
        );
        return inspected;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_SERVERS_COMPUTE_SUMMARY,
      (event): ServerComputeSummaryIPC[] => {
        assertShellSender(event);
        return this.serverManager.listServers().map((srv) => {
          const wsState = this.wsStates.get(srv.id) ?? "disconnected";
          const computeEnabled =
            this.computeEnabledByServer.get(srv.id) ?? this.wsClients.has(srv.id);
          const bound = Boolean(this.serverManager.getNodeCredentials(srv.id));
          const activeSlots = this.harnessManager.getActiveRunIdsForServer(srv.id).length;
          const lastError = this.computeErrorByServer.get(srv.id);
          return {
            serverId: srv.id,
            computeEnabled,
            wsState,
            bound,
            activeSlots,
            ...(lastError ? { lastError } : {}),
          };
        });
      },
    );

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.DETECT_LOCAL_DEV_SERVERS, async (event) => {
      assertShellSender(event);
      return this.serverManager.detectLocalDevServers();
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.GET_PENDING_PAIR, (event) => {
      assertShellSender(event);
      return this.pendingPair;
    });

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.OPEN_PAIR_LINK,
      async (event, rawFdbUrl): Promise<boolean> => {
        assertShellSender(event);
        if (typeof rawFdbUrl !== "string" || !rawFdbUrl.trim()) {
          throw new Error("Invalid pairing link");
        }
        const trimmed = rawFdbUrl.trim();
        const classified = classifyFDBDeepLink(trimmed);
        if (classified.kind !== "pair") {
          throw new Error("Only fdb://pair?... links are accepted");
        }
        await this.handleDeepLink(trimmed);
        return true;
      },
    );

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.CONFIRM_PAIR, async (event) => {
      assertShellSender(event);
      return this.confirmPendingPair();
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.CANCEL_PAIR, (event) => {
      assertShellSender(event);
      return this.cancelPendingPair();
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.GET_OFFLINE_STATE, (event) => {
      assertShellSender(event);
      return this.offlineState;
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.RETRY_ACTIVE_SERVER, async (event) => {
      assertShellSender(event);
      const offlineTarget = this.offlineState?.serverId
        ? this.serverManager.getServer(this.offlineState.serverId)
        : null;
      const target = offlineTarget ?? this.serverManager.getActiveServer();
      if (!target) {
        return false;
      }
      this.offlineState = null;
      if (this.serverManager.getActiveServer()?.id !== target.id) {
        this.serverManager.setActiveServer(target.id);
      }
      this.attachPartitionTlsPinning(target);
      if (this.useMultiViewArchitecture()) {
        const view = this.getOrCreateServerView(target);
        this.attachView(view, "server");
        await view.webContents.loadURL(target.url);
      } else if (this.mainWindow && !this.mainWindow.isDestroyed()) {
        this.activeViewMode = "server";
        await this.mainWindow.loadURL(target.url);
      }
      void this.syncReplayer.replayPending(target.id);
      return true;
    });

    this.electron.ipcMain.handle(SHELL_IPC_CHANNELS.RETURN_TO_SERVER, async (event) => {
      assertShellSender(event);
      return this.returnToActiveServer();
    });

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_SERVER_CAPABILITIES,
      (event, serverId): ServerCapabilitiesConfigIPC => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        return this.getServerCapabilitiesConfig(serverId.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SET_SERVER_COMPUTE_ENABLED,
      async (event, serverId, enabled): Promise<ServerCapabilitiesConfigIPC> => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        await this.setComputeNodeEnabled(Boolean(enabled), serverId.trim());
        return this.getServerCapabilitiesConfig(serverId.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SET_SERVER_LOCAL_CAPABILITIES,
      async (event, serverId, rawPatch): Promise<LocalCapabilities> => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        return this.updateLocalCapabilities(sanitizeToolGroupsPatchInput(rawPatch), serverId.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT,
      async (event, serverId): Promise<SelectAllowedRootResult> => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        return this.selectAllowedRootNative(serverId.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.REMOVE_SERVER_ALLOWED_ROOT,
      (event, serverId, dirPath) => {
        assertShellSender(event);
        if (typeof serverId !== "string" || !serverId.trim()) {
          throw new Error("Invalid serverId");
        }
        if (typeof dirPath !== "string" || !dirPath.trim()) {
          throw new Error("Invalid dirPath");
        }
        return this.removeAllowedRootForServer(serverId.trim(), dirPath.trim());
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
      async (event, rawOptions): Promise<LocalIntelligenceDiscoveryResult> => {
        assertShellSender(event);
        const force = Boolean(
          rawOptions &&
            typeof rawOptions === "object" &&
            (rawOptions as { force?: unknown }).force === true,
        );
        const result = await this.computeNode.refreshLocalIntelligence(force ? { force: true } : undefined);
        this.refreshTray();
        return result;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_COMPANION_CONFIG,
      async (event): Promise<ShellCompanionConfigIPC> => {
        assertShellSender(event);
        return this.buildShellCompanionConfig();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SET_COMPANION_POLICY,
      async (event, mode, lockedServerId): Promise<ShellCompanionConfigIPC> => {
        assertShellSender(event);
        const cleanMode: CompanionSyncMode = mode === "locked" ? "locked" : "follow_active";
        this.serverManager.setCompanionSyncPolicy(
          cleanMode,
          typeof lockedServerId === "string" ? lockedServerId : null,
        );
        const active = this.serverManager.getActiveServer();
        if (active) {
          await this.syncCompanionActiveServer(active);
        }
        return this.buildShellCompanionConfig();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SYNC_COMPANION,
      async (event, serverId): Promise<CompanionSyncResultIPC> => {
        assertShellSender(event);
        const target =
          typeof serverId === "string" && serverId.trim()
            ? this.serverManager.getServer(serverId.trim())
            : this.serverManager.getActiveServer();
        if (!target) {
          throw new Error("No server configured for companion sync");
        }
        return this.runCompanionSync(target, {});
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.UNSYNC_COMPANION,
      async (event): Promise<CompanionSyncResultIPC> => {
        assertShellSender(event);
        return this.runCompanionUnsync(this.serverManager.getActiveServer(), undefined);
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_APP_PREFERENCES,
      (event): DesktopAppPreferences => {
        assertShellSender(event);
        return this.serverManager.getAppPreferences();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.SET_APP_PREFERENCES,
      (event, rawPatch): DesktopAppPreferences => {
        assertShellSender(event);
        const patch = (
          rawPatch && typeof rawPatch === "object" ? rawPatch : {}
        ) as DesktopAppPreferencesPatch;
        const updated = this.serverManager.setAppPreferences(patch);
        const statePatch: { themeSource?: ThemeSourcePreference; showTopChrome?: boolean } = {};
        if (updated.themeSource) {
          statePatch.themeSource = updated.themeSource;
          if (this.electron.nativeTheme) {
            try {
              this.electron.nativeTheme.themeSource = updated.themeSource;
            } catch {
              // Read-only mock nativeTheme in unit tests.
            }
          }
        }
        if (typeof updated.showTopChrome === "boolean") {
          statePatch.showTopChrome = updated.showTopChrome;
        }
        if (Object.keys(statePatch).length > 0) {
          this.updateShellState(statePatch);
        }
        this.syncWindowBackgroundColor();
        this.syncActiveViewBounds();
        this.broadcastChromeState();
        this.syncQuickCaptureShortcut();
        try {
          this.electron.app.setLoginItemSettings?.({ openAtLogin: updated.launchAtLogin });
        } catch {
          // Non-fatal on unsupported platforms.
        }
        return updated;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_DIAGNOSTICS,
      async (event): Promise<DesktopDiagnosticsSnapshot> => {
        assertShellSender(event);
        return this.buildDiagnosticsSnapshot();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.EXPORT_DIAGNOSTICS,
      async (event): Promise<ExportDiagnosticsResult> => {
        assertShellSender(event);
        return this.exportDiagnosticsReport();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.OPEN_DATA_DIR,
      async (event): Promise<boolean> => {
        assertShellSender(event);
        return this.openUserDataDir();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.REVEAL_PATH,
      (event, rawTargetPath): boolean => {
        assertShellSender(event);
        if (typeof rawTargetPath !== "string" || !rawTargetPath.trim()) {
          throw new Error("Invalid targetPath");
        }
        const cleanPath = path.resolve(rawTargetPath.trim());
        if (!this.isRevealPathAllowed(cleanPath)) {
          throw new Error("Path reveal rejected: path outside allowlist");
        }
        if (this.electron.shell.showItemInFolder) {
          this.electron.shell.showItemInFolder(cleanPath);
          return true;
        }
        return false;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.FIND_IN_PAGE,
      (event, rawText, rawOptions): boolean => {
        assertShellSender(event);
        if (typeof rawText !== "string") {
          throw new Error("Invalid search text");
        }
        const wc = this.getActiveWebContents();
        if (!wc) {
          return false;
        }
        const query = rawText;
        this.lastFindQuery = query;
        if (!query) {
          wc.stopFindInPage?.("clearSelection");
          return true;
        }
        const opts =
          rawOptions && typeof rawOptions === "object"
            ? (rawOptions as FindInPageOptions)
            : undefined;
        wc.findInPage?.(query, {
          ...(opts?.forward !== undefined ? { forward: Boolean(opts.forward) } : {}),
          ...(opts?.findNext !== undefined ? { findNext: Boolean(opts.findNext) } : {}),
          ...(opts?.matchCase !== undefined ? { matchCase: Boolean(opts.matchCase) } : {}),
        });
        return true;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.STOP_FIND_IN_PAGE,
      (event): boolean => {
        assertShellSender(event);
        this.closeFindBar();
        return true;
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.GET_CHROME_STATE,
      (event): ChromeStateIPC => {
        assertShellSender(event);
        return this.buildChromeState();
      },
    );

    this.electron.ipcMain.handle(
      SHELL_IPC_CHANNELS.CHROME_ACTION,
      async (event, rawInput): Promise<boolean> => {
        assertShellSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          throw new Error("Invalid chrome action");
        }
        const input = rawInput as ChromeActionInput;
        const wc = this.getActiveWebContents();
        switch (input.action) {
          case "back":
            if (wc?.canGoBack?.()) {
              wc.goBack?.();
              this.broadcastChromeState();
              return true;
            }
            return false;
          case "forward":
            if (wc?.canGoForward?.()) {
              wc.goForward?.();
              this.broadcastChromeState();
              return true;
            }
            return false;
          case "reload":
            wc?.reload?.();
            return true;
          case "force-reload":
            wc?.reloadIgnoringCache?.();
            return true;
          case "open-launcher":
            return this.openServerLauncher("/");
          case "open-prefs":
            return this.openServerLauncher("/preferences");
          case "open-find":
            return this.openFindBar();
          case "switch-server":
            if (typeof input.serverId === "string" && input.serverId.trim()) {
              await this.switchServer(input.serverId.trim());
              return true;
            }
            return false;
          default:
            throw new Error(`Unsupported chrome action: ${String((input as { action?: unknown }).action)}`);
        }
      },
    );

    // --- Remote server renderer channels (strictly server origin; ZERO `ADD_ALLOWED_ROOT`!) ---
    this.electron.ipcMain.handle(IPC_CHANNELS.OPEN_SERVER_LAUNCHER, async (event) => {
      assertServerSender(event);
      return this.openServerLauncher("/");
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.OPEN_DESKTOP_PREFERENCES, async (event) => {
      assertServerSender(event);
      return this.openServerLauncher("/preferences");
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.START_OIDC_LOGIN,
      async (event, providerSlug): Promise<OidcLoginResult> => {
        const srv = assertServerSender(event);
        if (typeof providerSlug !== "string" || !providerSlug.trim()) {
          return { ok: false, error: "providerSlug must be a non-empty string" };
        }
        return this.startDesktopOidcLogin(srv, providerSlug.trim());
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.REDEEM_OIDC_CODE,
      async (event, code): Promise<OidcLoginResult> => {
        const srv = assertServerSender(event);
        if (typeof code !== "string" || !code.trim()) {
          return { ok: false, error: "code must be a non-empty string" };
        }
        return this.oidcManager.redeemManualCode(srv.id, code.trim());
      },
    );

    this.electron.ipcMain.handle(IPC_CHANNELS.GET_COMPUTE_STATUS, (event) => {
      const srv = assertServerSender(event);
      return this.getComputeSnapshotForServer(srv.id);
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.SET_COMPUTE_ENABLED, async (event, enabled) => {
      const srv = assertServerSender(event);
      return this.setComputeNodeEnabled(Boolean(enabled), srv.id);
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.GET_TASK_EXECUTOR_STATUS,
      (event): TaskExecutorStatusIPC => {
        assertServerSender(event);
        return this.computeNode.getTaskExecutorStatus();
      },
    );

    this.electron.ipcMain.handle(IPC_CHANNELS.LIST_ALLOWED_ROOTS, (event) => {
      const srv = assertServerSender(event);
      const roots = this.serverManager.getServerAllowedRoots(srv.id);
      return {
        allowedRoots: roots,
        count: roots.length,
        failClosed: roots.length === 0,
      };
    });

    this.electron.ipcMain.handle(IPC_CHANNELS.REMOVE_ALLOWED_ROOT, (event, dirPath) => {
      const srv = assertServerSender(event);
      if (typeof dirPath !== "string" || !dirPath.trim()) {
        throw new Error("Invalid dirPath");
      }
      return this.removeAllowedRootForServer(srv.id, dirPath.trim());
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.SELECT_ALLOWED_ROOT,
      async (event): Promise<SelectAllowedRootResult> => {
        const srv = assertServerSender(event);
        return this.selectAllowedRootNative(srv.id);
      },
    );

    this.electron.ipcMain.handle(IPC_CHANNELS.GET_LOCAL_CAPABILITIES, (event): LocalCapabilities => {
      const srv = assertServerSender(event);
      return this.serverManager.getServerLocalCapabilities(srv.id) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS;
    });

    this.electron.ipcMain.handle(
      IPC_CHANNELS.SET_LOCAL_CAPABILITIES,
      async (event, rawPatch): Promise<LocalCapabilities> => {
        const srv = assertServerSender(event);
        return this.updateLocalCapabilities(sanitizeToolGroupsPatchInput(rawPatch), srv.id);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
      async (event): Promise<LocalIntelligenceDiscoveryResult> => {
        assertServerSender(event);
        return this.computeNode.refreshLocalIntelligence();
      },
    );

    // --- Node credential silent binding ---
    this.electron.ipcMain.handle(
      IPC_CHANNELS.BIND_NODE_CREDENTIALS,
      async (event, rawInput): Promise<NodeBindingStatus> => {
        const srv = assertServerSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          throw new Error("Invalid bindNodeCredentials payload");
        }
        return this.bindNodeCredentialsForServer(srv.id, rawInput as BindNodeCredentialsInput);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.GET_NODE_BINDING_STATUS,
      (event): NodeBindingStatus => {
        const srv = assertServerSender(event);
        return this.getNodeBindingStatus(srv.id);
      },
    );

    // --- Local direct-drive Harness execution (strictly bound to sender `serverId`) ---
    this.electron.ipcMain.handle(
      IPC_CHANNELS.START_LOCAL_RUN,
      async (event, rawReq): Promise<StartLocalRunResult> => {
        const srv = assertServerSender(event);
        const groups =
          this.serverManager.getServerLocalCapabilities(srv.id) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS;
        if (!groups.localCliAgents) {
          throw new Error("Local CLI agents tool group is disabled");
        }
        if (!rawReq || typeof rawReq !== "object") {
          throw new Error("Invalid startLocalRun request");
        }
        const req = rawReq as StartLocalRunRequest;
        const allowedRoots = this.serverManager.getServerAllowedRoots(srv.id);
        const effectiveCwd = req.cwd?.trim() || allowedRoots[0] || "";
        const billingMode =
          req.billingMode === "api" || req.billingMode === "byok"
            ? "byok_api"
            : req.billingMode === "byos_local"
              ? "byos_local"
              : "auto";
        const serverBillingMode =
          billingMode === "byok_api"
            ? "byok_api"
            : billingMode === "byos_local"
              ? "byos_subscription"
              : "byos_subscription";

        this.syncReplayer.registerRun({
          runId: req.runId,
          serverId: srv.id,
          ...(req.conversationId ? { conversationId: req.conversationId } : {}),
          engine: req.engine,
          ...(req.leaseEpoch !== undefined ? { leaseEpoch: req.leaseEpoch } : {}),
          ...(req.externalMessageId ? { externalMessageId: req.externalMessageId } : {}),
          billingMode: serverBillingMode,
        });

        this.acquirePowerSaveBlocker();
        try {
          const managed = await this.harnessManager.startRun({
            runId: req.runId,
            serverId: srv.id,
            ...(req.conversationId ? { conversationId: req.conversationId } : {}),
            ...(req.leaseEpoch !== undefined ? { leaseEpoch: req.leaseEpoch } : {}),
            ...(req.externalMessageId ? { externalMessageId: req.externalMessageId } : {}),
            engine: req.engine as LocalHarnessEngineId,
            prompt: req.prompt,
            cwd: effectiveCwd,
            billingMode,
            ...(req.allowPersonalCliOptIn !== undefined
              ? { allowPersonalCliOptIn: Boolean(req.allowPersonalCliOptIn) }
              : {}),
            ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
            ...(req.args ? { args: req.args } : {}),
          });
          void managed.waitForExit().finally(() => {
            this.syncPowerSaveBlocker();
          });
          return {
            runId: managed.runId,
            engine: req.engine,
            cwd: managed.resolvedCwd,
            started: true,
          };
        } catch (err) {
          this.syncPowerSaveBlocker();
          throw err;
        }
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.STEER_LOCAL_RUN,
      async (event, runId, prompt): Promise<boolean> => {
        const srv = assertServerSender(event);
        if (typeof runId !== "string" || typeof prompt !== "string") {
          throw new Error("Invalid steerLocalRun arguments");
        }
        const cleanRunId = runId.trim();
        const meta = this.harnessManager.getRunMeta(cleanRunId);
        if (meta?.serverId && meta.serverId !== srv.id) {
          throw new Error("IPC call rejected: run belongs to another server");
        }
        await this.harnessManager.steerRun(cleanRunId, prompt);
        return true;
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.CANCEL_LOCAL_RUN,
      async (event, runId, reason): Promise<boolean> => {
        const srv = assertServerSender(event);
        if (typeof runId !== "string") {
          throw new Error("Invalid runId");
        }
        const cleanRunId = runId.trim();
        const meta = this.harnessManager.getRunMeta(cleanRunId);
        if (meta?.serverId && meta.serverId !== srv.id) {
          throw new Error("IPC call rejected: run belongs to another server");
        }
        const reasonStr = typeof reason === "string" ? reason : undefined;
        const cancelled = await this.harnessManager.cancelRun(cleanRunId, reasonStr);
        this.clearPendingNoncesForRun(cleanRunId);
        if (cancelled) {
          void this.syncReplayer.finalizeAbortedRun(srv.id, cleanRunId, reasonStr ?? "Cancelled");
        }
        this.syncPowerSaveBlocker();
        return cancelled;
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.RESPOND_LOCAL_PERMISSION,
      async (event, rawInput): Promise<boolean> => {
        const srv = assertServerSender(event);
        if (!rawInput || typeof rawInput !== "object") {
          throw new Error("Invalid respondLocalPermission payload");
        }
        const input = rawInput as RespondLocalPermissionInput;
        const key = `${input.runId}:${input.requestId}`;
        const pending = this.pendingPermissionNonces.get(key);

        // Fail-closed: in `"standard"` mode no nonce is ever issued to remote JS;
        // in `"trusted"` mode the single-use cryptographic nonce & owning serverId MUST match!
        if (!pending || pending.serverId !== srv.id) {
          return false;
        }
        if (typeof input.nonce !== "string" || !timingSafeNonceEqual(input.nonce, pending.nonce)) {
          return false;
        }
        // Consume single-use nonce atomically before resolving.
        this.pendingPermissionNonces.delete(key);

        const decision: PermissionDecision = {
          requestId: input.requestId,
          behavior: input.decision === "deny" ? "deny" : "allow",
          ...(input.decision === "allow_always" ? { scope: "session" } : { scope: "once" }),
          ...(input.reason ? { reason: input.reason } : {}),
        };
        return this.harnessManager.respondPermission(input.runId, decision);
      },
    );

    // --- M2.5 One-Click Companion Sync ---
    this.electron.ipcMain.handle(
      IPC_CHANNELS.GET_COMPANION_STATUS,
      async (event): Promise<CompanionStatusIPC> => {
        const srv = assertServerSender(event);
        return this.buildCompanionStatusIPC(srv);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.SYNC_COMPANION,
      async (event, rawInput): Promise<CompanionSyncResultIPC> => {
        const srv = assertServerSender(event);
        const input = (rawInput && typeof rawInput === "object" ? rawInput : {}) as SyncCompanionInput;
        return this.runCompanionSync(srv, input);
      },
    );

    this.electron.ipcMain.handle(
      IPC_CHANNELS.UNSYNC_COMPANION,
      async (event, rawTargets): Promise<CompanionSyncResultIPC> => {
        const srv = assertServerSender(event);
        const validTargets = Array.isArray(rawTargets)
          ? rawTargets.filter((t): t is CompanionTargetId =>
              (ALL_COMPANION_TARGET_IDS as readonly string[]).includes(t),
            )
          : undefined;
        return this.runCompanionUnsync(srv, validTargets);
      },
    );
  }

  private async startDesktopOidcLogin(
    server: ServerSummary,
    providerSlug: string,
  ): Promise<OidcLoginResult> {
    return this.oidcManager.startLogin({
      serverId: server.id,
      origin: server.url,
      providerSlug,
      openExternal: (url) => this.electron.shell.openExternal(url),
      exchangeCode: async ({ serverId, origin, code, codeVerifier }) => {
        const exchangeUrl = `${origin}/api/v1/auth/desktop/exchange`;
        const resp = await this.fetchForServerPartition(serverId, exchangeUrl, {
          method: "POST",
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            code,
            code_verifier: codeVerifier,
          }),
        });
        if (!resp.ok) {
          const text = (await resp.text?.().catch(() => "")) || `HTTP ${resp.status}`;
          return { ok: false, error: `Desktop OIDC exchange failed: ${text.slice(0, 160)}` };
        }
        // Bring Desktop back to the foreground after external browser sign-in completes;
        // let LoginView's `completeDesktopAuthReload()` handle smooth SPA transition without double reload.
        this.showOrCreateWindow();
        return { ok: true };
      },
    });
  }

  private getServerCapabilitiesConfig(serverId: string): ServerCapabilitiesConfigIPC {
    const srv = this.serverManager.getServer(serverId);
    if (!srv) {
      throw new Error(`Server "${serverId}" not found`);
    }
    const wsState = this.wsStates.get(srv.id) ?? "disconnected";
    const computeEnabled =
      this.computeEnabledByServer.get(srv.id) ?? this.wsClients.has(srv.id);
    const bound = Boolean(this.serverManager.getNodeCredentials(srv.id));
    const secureOrigin = isSecureOriginForLocalTools(srv.url);
    const computeError = this.computeErrorByServer.get(srv.id);
    return {
      serverId: srv.id,
      serverOrigin: srv.url,
      serverAlias: this.serverWindowTitle(srv),
      trustLevel: srv.trustLevel,
      computeEnabled,
      wsState,
      ...(srv.nodeSlug ? { nodeSlug: srv.nodeSlug } : {}),
      bound,
      secureOrigin,
      ...(computeError ? { computeError } : {}),
      localCapabilities:
        this.serverManager.getServerLocalCapabilities(srv.id) ?? DEFAULT_LOCAL_CAPABILITY_FLAGS,
      allowedRoots: this.serverManager.getServerAllowedRoots(srv.id),
    };
  }

  private async selectAllowedRootNative(serverId: string): Promise<SelectAllowedRootResult> {
    const existingRoots = this.serverManager.getServerAllowedRoots(serverId);
    const currentSnapshot = {
      allowedRoots: existingRoots,
      count: existingRoots.length,
      failClosed: existingRoots.length === 0,
    };
    if (!this.electron.dialog) {
      return { canceled: true, snapshot: currentSnapshot };
    }
    const isZh = this.isZhLocale();
    const dialogOpts = {
      title: isZh ? "选择授权工作目录" : "Select Allowed Local Directory",
      properties: ["openDirectory" as const],
    };
    const parentWin =
      this.baseWindow && !this.baseWindow.isDestroyed()
        ? this.baseWindow
        : this.mainWindow && !this.mainWindow.isDestroyed()
          ? this.mainWindow
          : null;
    const result = parentWin
      ? await this.electron.dialog.showOpenDialog(parentWin, dialogOpts)
      : await this.electron.dialog.showOpenDialog(dialogOpts);
    const selected = !result.canceled ? result.filePaths[0]?.trim() : undefined;
    if (!selected) {
      return { canceled: true, snapshot: currentSnapshot };
    }

    const updatedRoots = Array.from(new Set([...existingRoots, selected]));
    this.serverManager.setServerAllowedRoots(serverId, updatedRoots);
    if (this.serverManager.getActiveServer()?.id === serverId) {
      this.computeNode.setAllowedRoots(updatedRoots);
    }
    const ws = this.wsClients.get(serverId);
    if (ws && ws.lifecycleState === "connected") {
      ws.registerCapabilities();
    }
    return {
      canceled: false,
      selectedPath: selected,
      snapshot: {
        allowedRoots: updatedRoots,
        count: updatedRoots.length,
        failClosed: updatedRoots.length === 0,
      },
    };
  }

  private removeAllowedRootForServer(serverId: string, dirPath: string) {
    const existingRoots = this.serverManager.getServerAllowedRoots(serverId);
    const resolvedTarget = path.resolve(dirPath);
    const updatedRoots = existingRoots.filter(
      (r) => r !== dirPath && path.resolve(r) !== resolvedTarget,
    );
    this.serverManager.setServerAllowedRoots(serverId, updatedRoots);
    if (this.serverManager.getActiveServer()?.id === serverId) {
      this.computeNode.setAllowedRoots(updatedRoots);
    }
    const ws = this.wsClients.get(serverId);
    if (ws && ws.lifecycleState === "connected") {
      ws.registerCapabilities();
    }
    return {
      allowedRoots: updatedRoots,
      count: updatedRoots.length,
      failClosed: updatedRoots.length === 0,
    };
  }

  private async buildCompanionStatusIPC(active?: ServerSummary | null): Promise<CompanionStatusIPC> {
    const status = await this.companionSync.getStatus();
    const srv = active ?? this.serverManager.getActiveServer();
    return {
      activeServerUrl: status.activeServer?.server_url ?? srv?.url ?? null,
      activeServerName:
        status.activeServer?.server_name ?? (srv ? this.serverWindowTitle(srv) : null),
      targets: status.targets.map((t) => ({
        id: t.id,
        displayName: t.displayName,
        detected: t.detected,
        synced: t.synced,
        configPath: t.configPath,
        ...(t.configuredServerUrl ? { serverUrl: t.configuredServerUrl } : {}),
        hasBackup: t.hasBackup,
      })),
    };
  }

  private async buildShellCompanionConfig(): Promise<ShellCompanionConfigIPC> {
    const policy = this.serverManager.getCompanionSyncPolicy();
    const status = await this.buildCompanionStatusIPC();
    return {
      mode: policy.mode,
      lockedServerId: policy.lockedServerId,
      status,
    };
  }

  private async runCompanionSync(
    server: ServerSummary,
    input: SyncCompanionInput,
  ): Promise<CompanionSyncResultIPC> {
    const validTargets = Array.isArray(input.targets)
      ? input.targets.filter((t): t is CompanionTargetId =>
          (ALL_COMPANION_TARGET_IDS as readonly string[]).includes(t),
        )
      : undefined;

    if (typeof input.patToken === "string" && input.patToken.trim()) {
      const cleanToken = input.patToken.trim();
      const cleanTokenId =
        typeof input.tokenId === "string" && input.tokenId.trim()
          ? input.tokenId.trim()
          : undefined;
      this.serverManager.setApiToken(server.id, cleanToken);
      this.sharedCredentials.setToken(server.url, cleanToken, cleanTokenId);
    }
    if (typeof input.tokenId === "string" && input.tokenId.trim()) {
      this.serverManager.updateServer(server.id, { companionTokenId: input.tokenId.trim() });
    }

    const result = await this.companionSync.sync({
      serverUrl: server.url,
      serverName: this.serverWindowTitle(server),
      ...(validTargets && validTargets.length > 0 ? { targets: validTargets } : {}),
    });

    const status = await this.companionSync.getStatus();
    const syncedIds = status.targets.filter((t) => t.synced).map((t) => t.id);
    this.serverManager.setServerCompanionTargets(server.id, syncedIds);

    const errors = result.results
      .filter((r) => r.status === "error" && r.error)
      .map((r) => `${r.id}: ${r.error}`);

    return {
      ok: errors.length === 0,
      targets: status.targets.map((t) => ({
        id: t.id,
        displayName: t.displayName,
        detected: t.detected,
        synced: t.synced,
        configPath: t.configPath,
        ...(t.configuredServerUrl ? { serverUrl: t.configuredServerUrl } : {}),
        hasBackup: t.hasBackup,
      })),
      ...(errors.length > 0 ? { errors } : {}),
    };
  }

  private async runCompanionUnsync(
    server: ServerSummary | null,
    validTargets: readonly CompanionTargetId[] | undefined,
  ): Promise<CompanionSyncResultIPC> {
    const result = await this.companionSync.unsync({
      ...(validTargets && validTargets.length > 0 ? { targets: validTargets } : {}),
      restoreBackup: true,
    });

    const status = await this.companionSync.getStatus();
    if (server) {
      const syncedIds = status.targets.filter((t) => t.synced).map((t) => t.id);
      this.serverManager.setServerCompanionTargets(server.id, syncedIds);
    }

    const errors = result.results
      .filter((r) => r.status === "error" && r.error)
      .map((r) => `${r.id}: ${r.error}`);

    return {
      ok: errors.length === 0,
      targets: status.targets.map((t) => ({
        id: t.id,
        displayName: t.displayName,
        detected: t.detected,
        synced: t.synced,
        configPath: t.configPath,
        ...(t.configuredServerUrl ? { serverUrl: t.configuredServerUrl } : {}),
        hasBackup: t.hasBackup,
      })),
      ...(errors.length > 0 ? { errors } : {}),
    };
  }

  async updateLocalCapabilities(
    patch: LocalCapabilitiesPatch,
    serverId?: string,
  ): Promise<LocalCapabilities> {
    const target = serverId
      ? this.serverManager.getServer(serverId)
      : this.serverManager.getActiveServer();
    const current =
      (target ? this.serverManager.getServerLocalCapabilities(target.id) : null) ??
      this.computeNode.getLocalCapabilities();

    const enablingPrivileged: Array<"localCliAgents" | "localModelBridge"> = [];
    if (patch.localCliAgents === true && !current.localCliAgents) {
      enablingPrivileged.push("localCliAgents");
    }
    if (patch.localModelBridge === true && !current.localModelBridge) {
      enablingPrivileged.push("localModelBridge");
    }

    if (enablingPrivileged.length > 0) {
      const origin = target?.url ?? this.getActiveServerOrigin();
      if (!origin || !isSecureOriginForLocalTools(origin)) {
        throw new Error(
          "Enabling localCliAgents or localModelBridge requires HTTPS/tsnet or loopback origin",
        );
      }

      const confirmed = await this.confirmPrivilegedToolGroups(enablingPrivileged, origin);
      if (!confirmed) {
        return current;
      }
    }

    const updated: LocalCapabilities = {
      localFiles: patch.localFiles !== undefined ? Boolean(patch.localFiles) : current.localFiles,
      browserAutomation:
        patch.browserAutomation !== undefined
          ? Boolean(patch.browserAutomation)
          : current.browserAutomation,
      localCliAgents:
        patch.localCliAgents !== undefined ? Boolean(patch.localCliAgents) : current.localCliAgents,
      localModelBridge:
        patch.localModelBridge !== undefined
          ? Boolean(patch.localModelBridge)
          : current.localModelBridge,
    };

    if (target) {
      this.serverManager.setServerLocalCapabilities(target.id, updated);
      if (this.serverManager.getActiveServer()?.id === target.id) {
        this.computeNode.setLocalCapabilities(updated);
      }
      const ws = this.wsClients.get(target.id);
      if (ws && ws.lifecycleState === "connected") {
        ws.registerCapabilities();
      }
    } else {
      this.computeNode.setLocalCapabilities(updated);
    }
    return updated;
  }

  private async confirmPrivilegedToolGroups(
    enablingGroups: readonly ("localCliAgents" | "localModelBridge")[],
    origin: string,
  ): Promise<boolean> {
    if (this.options.confirmToolGroupEnable) {
      return Boolean(await this.options.confirmToolGroupEnable(enablingGroups, origin));
    }
    if (this.electron.dialog) {
      const isZh = this.isZhLocale();
      const labels = enablingGroups.join(", ");
      const msgOpts = {
        type: "warning" as const,
        title: isZh ? "启用本机算力能力" : "Enable Local Compute Capability",
        message: isZh
          ? `是否允许 ${origin} 调用 ${labels}？`
          : `Allow ${origin} to access ${labels}?`,
        detail: isZh
          ? "本机凭据始终保留在当前设备，仅允许白名单 CLI 引擎或本机回环推理端点。"
          : "Local credentials stay on this machine. Only allowlisted binaries or loopback inference endpoints are permitted.",
        buttons: isZh ? ["取消", "允许"] : ["Cancel", "Allow"],
        defaultId: 0,
        cancelId: 0,
      };
      const parentWin =
        this.baseWindow && !this.baseWindow.isDestroyed()
          ? this.baseWindow
          : this.mainWindow && !this.mainWindow.isDestroyed()
            ? this.mainWindow
            : null;
      const res = parentWin
        ? await this.electron.dialog.showMessageBox(parentWin, msgOpts)
        : await this.electron.dialog.showMessageBox(msgOpts);
      return res.response === 1;
    }
    return false;
  }

  async buildDiagnosticsSnapshot(): Promise<DesktopDiagnosticsSnapshot> {
    const active = this.serverManager.getActiveServer();
    const discovery = this.computeNode.getLastDiscovery();
    const syncDiag = await this.syncReplayer.getDiagnostics().catch(() => null);
    const envDiag = getLoginShellEnvDiagnostics();

    const recentEvents: DiagnosticEventEntry[] = [...this.diagnosticEvents];
    if (envDiag?.degraded) {
      recentEvents.push({
        timestamp: envDiag.resolvedAt,
        level: "warn",
        category: "env-path",
        message: `Login shell PATH resolution degraded (${envDiag.resolvedFrom}, entries=${envDiag.pathEntryCount})`,
      });
    }
    if (syncDiag && syncDiag.pendingSpools > 0) {
      recentEvents.push({
        timestamp: new Date().toISOString(),
        level: "info",
        category: "sync-replayer",
        message: `Pending local run spools: ${syncDiag.pendingSpools} (${syncDiag.totalPendingBytes} bytes)`,
      });
    }

    return {
      generatedAt: new Date().toISOString(),
      app: {
        version: DESKTOP_VERSION,
        platform: this.options.platform ?? process.platform,
        arch: process.arch,
        ...(process.versions.electron ? { electronVersion: process.versions.electron } : {}),
        nodeVersion: process.version,
        hostname: os.hostname(),
        deviceId: this.deviceId,
        userDataDir: this.userDataDir,
        locale: this.electron.app.getLocale?.() ?? "en",
        themeSource: this.getEffectiveThemeSource(),
        shouldUseDarkColors: this.electron.nativeTheme?.shouldUseDarkColors ?? false,
        showTopChrome: this.getEffectiveShowTopChrome(),
        zoomFactor: this.shellState.zoomFactor,
      },
      activeServerId: active?.id ?? null,
      servers: this.serverManager.listServers().map((srv) => {
        const wsClient = this.wsClients.get(srv.id);
        const wsDiag = wsClient?.getDiagnostics();
        const wsState = this.wsStates.get(srv.id) ?? "disconnected";
        const computeEnabled =
          this.computeEnabledByServer.get(srv.id) ?? this.wsClients.has(srv.id);
        const bound = Boolean(this.serverManager.getNodeCredentials(srv.id));
        const activeSlots = this.harnessManager.getActiveRunIdsForServer(srv.id).length;
        const lastError = this.computeErrorByServer.get(srv.id) ?? wsDiag?.lastError;
        return {
          id: srv.id,
          name: srv.name,
          ...(srv.alias ? { alias: srv.alias } : {}),
          url: srv.url,
          ...(srv.envColor ? { envColor: srv.envColor } : {}),
          trustLevel: srv.trustLevel,
          hasPinnedCert: Boolean(srv.pinnedCertSpkiSha256),
          bound,
          computeEnabled,
          wsState,
          activeSlots,
          ...(srv.serverVersion ? { serverVersion: srv.serverVersion } : {}),
          ...(lastError ? { lastError: sanitizeDiagnosticMessage(lastError) } : {}),
        };
      }),
      discovery: {
        discoveredAt: discovery?.discovered_at ?? null,
        availableCliCount: discovery
          ? discovery.cli_agents.filter((a) => a.available).length
          : 0,
        readyCliCount: discovery
          ? discovery.cli_agents.filter((a) => a.available && a.auth_ready).length
          : 0,
        onlineModelServers: discovery
          ? discovery.local_models
              .filter((m) => m.status === "online")
              .map((m) => ({
                engine: m.engine,
                baseUrl: m.base_url,
                modelCount: m.models.length,
                ...(m.latency_ms !== undefined ? { latencyMs: m.latency_ms } : {}),
              }))
          : [],
      },
      recentEvents,
    };
  }

  private async exportDiagnosticsReport(): Promise<ExportDiagnosticsResult> {
    if (!this.electron.dialog?.showSaveDialog) {
      return { canceled: true };
    }
    const isZh = this.isZhLocale();
    const dateStamp = new Date().toISOString().slice(0, 10);
    const saveOpts = {
      title: isZh ? "导出脱敏诊断报告" : "Export Redacted Diagnostics",
      defaultPath: path.join(os.homedir(), `fdbase-desktop-diagnostics-${dateStamp}.json`),
      filters: [{ name: "JSON", extensions: ["json"] }],
    };
    const parentWin =
      this.baseWindow && !this.baseWindow.isDestroyed()
        ? this.baseWindow
        : this.mainWindow && !this.mainWindow.isDestroyed()
          ? this.mainWindow
          : null;
    const result = parentWin
      ? await this.electron.dialog.showSaveDialog(parentWin, saveOpts)
      : await this.electron.dialog.showSaveDialog(saveOpts);
    if (result.canceled || !result.filePath) {
      return { canceled: true };
    }
    const snapshot = await this.buildDiagnosticsSnapshot();
    fs.writeFileSync(result.filePath, `${JSON.stringify(snapshot, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    return { canceled: false, filePath: result.filePath };
  }

  private async openUserDataDir(): Promise<boolean> {
    if (!this.electron.shell.openPath) {
      return false;
    }
    fs.mkdirSync(this.userDataDir, { recursive: true, mode: 0o700 });
    const errMsg = await this.electron.shell.openPath(this.userDataDir);
    return errMsg === "";
  }

  private isRevealPathAllowed(resolvedTarget: string): boolean {
    const canonicalTarget = (() => {
      try {
        return fs.realpathSync(resolvedTarget);
      } catch {
        return path.resolve(resolvedTarget);
      }
    })();

    const matchesOrInside = (allowedBase: string): boolean => {
      const canonicalBase = (() => {
        try {
          return fs.realpathSync(allowedBase);
        } catch {
          return path.resolve(allowedBase);
        }
      })();
      return (
        canonicalTarget === canonicalBase ||
        canonicalTarget.startsWith(canonicalBase + path.sep)
      );
    };

    // 1. Any configured server's allowedRoots or watch folders
    for (const srv of this.serverManager.listServers()) {
      for (const root of this.serverManager.getServerAllowedRoots(srv.id)) {
        if (matchesOrInside(root)) {
          return true;
        }
      }
    }
    for (const folder of this.watchFolderManager.list()) {
      if (matchesOrInside(folder.localDir)) {
        return true;
      }
    }

    // 2. Known Companion CLI target config paths & ~/.fdbase/ metadata files
    for (const spec of COMPANION_TARGET_SPECS) {
      const configFullPath = path.resolve(this.effectiveHomeDir, spec.configRelativePath);
      if (canonicalTarget === configFullPath || canonicalTarget === path.dirname(configFullPath)) {
        return true;
      }
    }
    const fdbaseMetaDir = path.resolve(this.effectiveHomeDir, ".fdbase");
    if (
      canonicalTarget === path.join(fdbaseMetaDir, "desktop-active.json") ||
      canonicalTarget === path.join(fdbaseMetaDir, "SKILL.md")
    ) {
      return true;
    }

    // 3. Desktop app data directory itself (and non-secret config files directly inside it)
    const canonicalDataDir = (() => {
      try {
        return fs.realpathSync(this.userDataDir);
      } catch {
        return path.resolve(this.userDataDir);
      }
    })();
    if (
      canonicalTarget === canonicalDataDir ||
      canonicalTarget === path.join(canonicalDataDir, "servers.json") ||
      canonicalTarget === path.join(canonicalDataDir, "shell-state.json")
    ) {
      return true;
    }

    return false;
  }

  private getTrayDiscoverySummary(): TrayDiscoverySummary | undefined {
    const discovery = this.computeNode.getLastDiscovery();
    if (!discovery) {
      return undefined;
    }
    const availableCliCount = discovery.cli_agents.filter((a) => a.available).length;
    const readyCliCount = discovery.cli_agents.filter(
      (a) => a.available && a.auth_ready,
    ).length;
    const onlineServers = discovery.local_models.filter((m) => m.status === "online");
    const onlineModelCount = onlineServers.reduce((acc, m) => acc + m.models.length, 0);
    const primary = onlineServers[0];
    const isZh = this.isZhLocale();
    const engineDisplayName = (engine: string): string => {
      switch (engine) {
        case "ollama":
          return "Ollama";
        case "lm_studio":
          return "LM Studio";
        case "vllm":
          return "vLLM";
        case "mlx":
          return "MLX";
        default:
          return engine;
      }
    };
    const primaryModelLabel = primary
      ? isZh
        ? `${engineDisplayName(primary.engine)}（${primary.models.length} 个模型）`
        : `${engineDisplayName(primary.engine)} (${primary.models.length} model${primary.models.length === 1 ? "" : "s"})`
      : undefined;
    return {
      availableCliCount,
      readyCliCount,
      onlineModelCount,
      ...(primaryModelLabel ? { primaryModelLabel } : {}),
    };
  }

  private getTrayState() {
    const active = this.serverManager.getActiveServer();
    const locale = this.electron.app.getLocale?.();
    const discoverySummary = this.getTrayDiscoverySummary();
    return {
      brandName: active?.brandName || this.options.brandName || "FDBase",
      servers: this.serverManager.listServers(),
      activeServerId: active?.id ?? null,
      computeNode: this.getComputeSnapshotForServer(active?.id ?? null),
      ...(locale ? { locale } : {}),
      ...(discoverySummary ? { discoverySummary } : {}),
    };
  }

  private refreshTray(): void {
    if (!this.trayController) {
      return;
    }
    this.trayController.update(this.getTrayState());
  }

  private broadcastTaskExecutorState(snapshot: TaskExecutorStatusIPC): void {
    const active = this.serverManager.getActiveServer();
    if (active) {
      this.sendToServerView(active.id, IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE, snapshot);
    }
  }

  // --- Native Superpowers: Meeting Audio Spool, Quick Capture, Native Notifications ---

  private isMainWindowFocused(): boolean {
    if (this.baseWindow && !this.baseWindow.isDestroyed()) {
      const bw = this.baseWindow as BaseWindow & { isFocused?: () => boolean };
      return Boolean(bw.isFocused?.());
    }
    if (this.mainWindow && !this.mainWindow.isDestroyed()) {
      const mw = this.mainWindow as BrowserWindow & { isFocused?: () => boolean };
      return Boolean(mw.isFocused?.());
    }
    return false;
  }

  async startMeetingRecording(): Promise<boolean> {
    const active = this.serverManager.getActiveServer();
    if (!active) {
      await this.openServerLauncher("/");
      return false;
    }
    return this.navigateServerViewToHashRoute(active.id, "#/meetings?record=1");
  }

  async navigateServerViewToHashRoute(serverId: string, hashRoute: string): Promise<boolean> {
    const server = this.serverManager.getServer(serverId);
    if (!server) {
      return false;
    }
    const cleanRoute = sanitizeSafeHashRoute(hashRoute);
    if (!cleanRoute) {
      return false;
    }
    const targetUrl = `${server.url}/${cleanRoute}`;
    if (!isAllowedNavigation(targetUrl, server.url)) {
      return false;
    }
    if (this.serverManager.getActiveServer()?.id !== server.id) {
      this.serverManager.setActiveServer(server.id);
    }
    if (this.useMultiViewArchitecture()) {
      const win = this.showOrCreateBaseWindow();
      win.setTitle(this.serverWindowTitle(server));
      const view = this.getOrCreateServerView(server);
      this.attachView(view, "server");
      await view.webContents.loadURL(targetUrl);
      this.broadcastChromeState();
      return true;
    }
    const win = this.showOrCreateLegacyBrowserWindow();
    win.setTitle(this.serverWindowTitle(server));
    this.activeViewMode = "server";
    await win.loadURL(targetUrl);
    return true;
  }

  private isNotificationCategoryAllowed(payload: NotifyNativeInput): boolean {
    if (payload.force) {
      return true;
    }
    const prefs = this.serverManager.getAppPreferences();
    if (prefs.notificationsEnabled === false) {
      return false;
    }
    if (prefs.notifyOnlyWhenUnfocused !== false && this.isMainWindowFocused()) {
      return false;
    }
    switch (payload.category) {
      case "approval":
        return prefs.notifyApprovals !== false;
      case "agent":
        return prefs.notifyAgentEvents !== false;
      case "meeting":
        return prefs.notifyMeetings !== false;
      case "watch_folder":
        return prefs.notifyWatchFolder !== false;
      default:
        return true;
    }
  }

  showNativeNotification(serverId: string, payload: NotifyNativeInput): boolean {
    if (!this.electron.Notification) {
      return false;
    }
    if (
      typeof this.electron.Notification.isSupported === "function" &&
      !this.electron.Notification.isSupported()
    ) {
      return false;
    }
    if (!this.isNotificationCategoryAllowed(payload)) {
      return false;
    }
    const cleanTitle = sanitizeNotificationText(payload?.title, 120);
    const cleanBody = sanitizeNotificationText(payload?.body, 300);
    if (!cleanTitle || !cleanBody) {
      return false;
    }
    const cleanTag = sanitizeNotificationText(payload?.tag, 64);
    const rateKey = `${serverId}:${cleanTag || cleanTitle}`;
    const now = Date.now();
    const lastShown = this.notificationLastShownAt.get(rateKey);
    if (
      !payload.force &&
      this.notificationRateLimitMs > 0 &&
      lastShown !== undefined &&
      now - lastShown < this.notificationRateLimitMs
    ) {
      return false;
    }
    this.notificationLastShownAt.set(rateKey, now);

    const safeRoute = sanitizeSafeHashRoute(payload?.routePath);
    const isZh = this.isZhLocale();
    const platform = this.options.platform ?? process.platform;
    const openTarget = () => {
      if (safeRoute && this.serverManager.getServer(serverId)) {
        void this.navigateServerViewToHashRoute(serverId, safeRoute);
      } else {
        this.showOrCreateWindow();
      }
    };
    try {
      const notif = new this.electron.Notification({
        title: cleanTitle,
        body: cleanBody,
        ...(platform === "darwin" && safeRoute
          ? { actions: [{ type: "button", text: isZh ? "立即查看" : "Open" }] }
          : {}),
      });
      notif.on("click", openTarget);
      notif.on("action", openTarget);
      notif.show();
      return true;
    } catch {
      return false;
    }
  }

  private async resolveDefaultSpaceSlug(serverId: string, serverOrigin: string): Promise<string> {
    try {
      const resp = await this.fetchForServerPartition(serverId, `${serverOrigin}/api/v1/spaces`, {
        method: "GET",
        credentials: "include",
        headers: { Accept: "application/json" },
      });
      if (resp.ok && resp.text) {
        const raw = await resp.text();
        if (raw) {
          const parsed = JSON.parse(raw) as {
            items?: Array<{ slug?: string; kind?: string }>;
          };
          const items = Array.isArray(parsed.items) ? parsed.items : [];
          const personal = items.find(
            (s) => s && s.kind === "personal" && typeof s.slug === "string" && s.slug.trim(),
          );
          if (personal?.slug) {
            return personal.slug.trim();
          }
          const first = items.find((s) => s && typeof s.slug === "string" && s.slug.trim());
          if (first?.slug) {
            return first.slug.trim();
          }
        }
      }
    } catch {
      // Fallback below.
    }
    return "all";
  }

  private async retrySpooledAudioForServer(
    server: ServerSummary,
    recordingId: string,
  ): Promise<RetrySpooledAudioResult> {
    const loaded = await this.audioSpool.readRecordingBytesAsync(server.id, recordingId);
    if (!loaded) {
      return { ok: false, id: recordingId, error: "Spooled recording not found" };
    }
    const { entry, buffer } = loaded;
    const targetSlug =
      entry.spaceSlug && entry.spaceSlug !== "all"
        ? entry.spaceSlug
        : await this.resolveDefaultSpaceSlug(server.id, server.url);
    const uploadUrl = `${server.url}/api/v1/spaces/${encodeURIComponent(targetSlug)}/meetings/transcribe`;
    try {
      const resp = await this.fetchForServerPartition(server.id, uploadUrl, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          title: entry.title,
          filename: entry.filename,
          mime_type: entry.mimeType,
          audio_base64: buffer.toString("base64"),
          source: "audio_ingest",
          consent_ack: true,
          retention_policy: "keep",
          auto_enhance: true,
          async: true,
        }),
      });
      if (!resp.ok) {
        const detail = (await resp.text?.().catch(() => "")) ?? "";
        return {
          ok: false,
          id: entry.id,
          error: `Upload failed (HTTP ${resp.status})${detail ? `: ${detail.slice(0, 160)}` : ""}`,
        };
      }
      let meeting: unknown;
      try {
        const text = (await resp.text?.()) ?? "";
        if (text) {
          const parsed = JSON.parse(text) as { meeting?: unknown };
          meeting = parsed && typeof parsed === "object" && "meeting" in parsed ? parsed.meeting : parsed;
        }
      } catch {
        // 2xx ACK is sufficient even if body is empty.
      }
      this.audioSpool.deleteRecording(server.id, entry.id);
      const isZh = this.isZhLocale();
      this.showNativeNotification(server.id, {
        title: isZh ? "FDBase · 离线录音已上传转写" : "FDBase · Offline Recording Uploaded",
        body: entry.title,
        routePath: "/meetings",
        tag: `spool-ok-${entry.id}`,
        category: "meeting",
      });
      return { ok: true, id: entry.id, ...(meeting !== undefined ? { meeting } : {}) };
    } catch (err) {
      return {
        ok: false,
        id: entry.id,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private isQuickCaptureEnabled(): boolean {
    return this.serverManager.getAppPreferences().quickCaptureEnabled !== false;
  }

  syncQuickCaptureShortcut(): boolean {
    const gs = this.electron.globalShortcut;
    if (!gs) {
      return false;
    }
    const enabled = this.isQuickCaptureEnabled();
    if (!enabled) {
      this.unregisterQuickCaptureShortcut();
      return false;
    }
    if (this.quickCaptureShortcutRegistered && gs.isRegistered?.(QUICK_CAPTURE_ACCELERATOR) !== false) {
      return true;
    }
    try {
      const ok = gs.register(QUICK_CAPTURE_ACCELERATOR, () => {
        void this.toggleQuickCapture();
      });
      this.quickCaptureShortcutRegistered = Boolean(ok);
      return this.quickCaptureShortcutRegistered;
    } catch {
      this.quickCaptureShortcutRegistered = false;
      return false;
    }
  }

  private unregisterQuickCaptureShortcut(): void {
    const gs = this.electron.globalShortcut;
    if (!gs) {
      return;
    }
    if (this.quickCaptureShortcutRegistered || gs.isRegistered?.(QUICK_CAPTURE_ACCELERATOR)) {
      try {
        gs.unregister(QUICK_CAPTURE_ACCELERATOR);
      } catch {
        // Ignore cleanup errors.
      }
    }
    this.quickCaptureShortcutRegistered = false;
  }

  private readQuickCaptureClipboard(): QuickCaptureClipboardIPC {
    const text = this.electron.clipboard?.readText?.() ?? "";
    let imageDataUrl: string | undefined;
    try {
      const img = this.electron.clipboard?.readImage?.();
      if (img && !img.isEmpty()) {
        const dataUrl = img.toDataURL();
        if (typeof dataUrl === "string" && dataUrl.startsWith("data:image/")) {
          imageDataUrl = dataUrl;
        }
      }
    } catch {
      // Ignore clipboard image decode errors.
    }
    return {
      ...(text.trim() ? { text } : {}),
      ...(imageDataUrl ? { imageDataUrl } : {}),
    };
  }

  private buildQuickCaptureContext(): QuickCaptureContextIPC {
    const active = this.serverManager.getActiveServer();
    const clip = this.readQuickCaptureClipboard();
    return {
      serverName: active ? this.serverWindowTitle(active) : "",
      serverOrigin: active?.url ?? "",
      themeSource: this.getEffectiveThemeSource(),
      shouldUseDarkColors: this.electron.nativeTheme?.shouldUseDarkColors ?? false,
      locale: this.electron.app.getLocale?.() ?? "en",
      hasClipboardText: Boolean(clip.text),
      hasClipboardImage: Boolean(clip.imageDataUrl),
    };
  }

  private ensureQuickCaptureWindow(): BrowserWindow {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) {
      return this.quickCaptureWindow;
    }
    const preloadPath = this.options.quickCapturePreloadPath ?? defaultQuickCapturePreloadPath();
    const primaryArea = this.electron.screen?.getPrimaryDisplay?.()?.workArea;
    const x = primaryArea
      ? Math.round(primaryArea.x + Math.max(0, (primaryArea.width - QUICK_CAPTURE_WIDTH) / 2))
      : undefined;
    const y = primaryArea
      ? Math.round(primaryArea.y + Math.max(48, Math.round(primaryArea.height * 0.22)))
      : undefined;

    const win = new this.electron.BrowserWindow({
      width: QUICK_CAPTURE_WIDTH,
      height: QUICK_CAPTURE_HEIGHT,
      ...(x !== undefined ? { x } : {}),
      ...(y !== undefined ? { y } : {}),
      frame: false,
      resizable: false,
      alwaysOnTop: true,
      skipTaskbar: true,
      show: false,
      backgroundColor: this.getWindowBackgroundColor(),
      webPreferences: buildSecureWebPreferences(preloadPath, SHELL_VIEW_PARTITION),
    });
    this.quickCaptureWindow = win;
    this.attachShellNavigationGuards(win.webContents as unknown as WebContentsLike);
    win.on("blur", () => {
      if (this.quickCaptureWindow === win && !win.isDestroyed()) {
        win.hide();
      }
    });
    win.on("closed", () => {
      if (this.quickCaptureWindow === win) {
        this.quickCaptureWindow = null;
      }
    });
    void win.loadURL(`${SHELL_APP_ORIGIN}/quick-capture.html`);
    return win;
  }

  async openQuickCapture(): Promise<boolean> {
    const win = this.ensureQuickCaptureWindow();
    const ctx = this.buildQuickCaptureContext();
    win.show();
    win.focus();
    try {
      win.webContents.send(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, ctx);
    } catch {
      // Ignore if renderer is not ready yet; it also fetches GET_CONTEXT on load.
    }
    return true;
  }

  async toggleQuickCapture(): Promise<boolean> {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) {
      const winWithVis = this.quickCaptureWindow as BrowserWindow & { isVisible?: () => boolean };
      if (winWithVis.isVisible?.()) {
        this.quickCaptureWindow.hide();
        return false;
      }
    }
    return this.openQuickCapture();
  }

  hideQuickCapture(): boolean {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) {
      this.quickCaptureWindow.hide();
      return true;
    }
    return false;
  }

  private destroyQuickCaptureWindow(): void {
    if (this.quickCaptureWindow && !this.quickCaptureWindow.isDestroyed()) {
      try {
        this.quickCaptureWindow.destroy?.();
      } catch {
        this.quickCaptureWindow.hide();
      }
    }
    this.quickCaptureWindow = null;
  }

  private async handleQuickCaptureSubmit(
    input: QuickCaptureSubmitInput,
  ): Promise<QuickCaptureSubmitResult> {
    const isZh = this.isZhLocale();
    const active = this.serverManager.getActiveServer();
    if (!active) {
      return {
        ok: false,
        error: isZh ? "请先连接一个 FDBase 工作台" : "Connect an FDBase workspace first",
      };
    }

    const mode = input.mode;
    const rawText = typeof input.text === "string" ? input.text.trim() : "";
    const includeImage = Boolean(input.includeImage);
    const clip = includeImage ? this.readQuickCaptureClipboard() : {};
    if (!rawText && !clip.imageDataUrl) {
      return {
        ok: false,
        error: isZh ? "请输入内容或附带剪贴板截图" : "Enter text or attach a clipboard screenshot",
      };
    }

    if (mode === "agent") {
      this.hideQuickCapture();
      const promptRoute = `#/hub?prompt=${encodeURIComponent(rawText || (isZh ? "请帮我处理刚捕获的内容" : "Help me process this capture"))}`;
      await this.navigateServerViewToHashRoute(active.id, promptRoute);
      return {
        ok: true,
        message: isZh ? "已发送至 AI 员工" : "Sent to AI Employee",
      };
    }

    const requestedSlug =
      typeof input.spaceSlug === "string" && input.spaceSlug.trim() ? input.spaceSlug.trim() : "";
    const spaceSlug =
      requestedSlug && requestedSlug !== "all"
        ? requestedSlug
        : await this.resolveDefaultSpaceSlug(active.id, active.url);
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, "0");
    const dateStamp = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
    const timeCompact = `${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    const timeDisplay = `${pad(now.getHours())}:${pad(now.getMinutes())}`;

    if (mode === "task") {
      const relPath = `quick-notes/tasks-${dateStamp}.md`;
      const taskLine = `- [ ] ${rawText.replace(/\r?\n/g, " ")} (${timeDisplay})`;
      let existingContent = "";
      try {
        const readUrl = `${active.url}/api/v1/spaces/${encodeURIComponent(spaceSlug)}/file?path=${encodeURIComponent(relPath)}`;
        const readResp = await this.fetchForServerPartition(active.id, readUrl, {
          method: "GET",
          credentials: "include",
          headers: { Accept: "application/json" },
        });
        if (readResp.ok && readResp.text) {
          const parsed = JSON.parse(await readResp.text()) as { content?: string };
          if (typeof parsed.content === "string") {
            existingContent = parsed.content;
          }
        }
      } catch {
        // Start a new daily tasks file.
      }
      const header = `# Quick Tasks (${dateStamp})\n\n`;
      const nextContent = existingContent.trim()
        ? `${existingContent.trimEnd()}\n${taskLine}\n`
        : `${header}${taskLine}\n`;
      const putUrl = `${active.url}/api/v1/spaces/${encodeURIComponent(spaceSlug)}/file`;
      const putResp = await this.fetchForServerPartition(active.id, putUrl, {
        method: "PUT",
        credentials: "include",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ path: relPath, content: nextContent }),
      });
      if (!putResp.ok) {
        const detail = (await putResp.text?.().catch(() => "")) ?? "";
        return {
          ok: false,
          error: `HTTP ${putResp.status}${detail ? `: ${detail.slice(0, 140)}` : ""}`,
        };
      }
      this.hideQuickCapture();
      this.showNativeNotification(active.id, {
        title: isZh ? "FDBase · 待办已记录" : "FDBase · Task Saved",
        body: rawText.slice(0, 160),
        routePath: "/files",
        tag: "quick-capture-task",
      });
      return {
        ok: true,
        message: isZh ? `已保存至 ${relPath}` : `Saved to ${relPath}`,
      };
    }

    // Default: mode === "note" -> save timestamped Markdown note in quick-notes/YYYY-MM-DD-HHmmss.md
    const relPath = `quick-notes/${dateStamp}-${timeCompact}.md`;
    const cleanTitle =
      typeof input.title === "string" && input.title.trim()
        ? input.title.trim()
        : `${isZh ? "快速速记" : "Quick Note"} ${dateStamp} ${timeDisplay}`;
    const lines = [`# ${cleanTitle}`, "", `> Captured at ${now.toISOString()}`, ""];
    if (rawText) {
      lines.push(rawText, "");
    }
    if (clip.imageDataUrl) {
      lines.push(`![Clipboard Screenshot](${clip.imageDataUrl})`, "");
    }
    const content = lines.join("\n");
    const putUrl = `${active.url}/api/v1/spaces/${encodeURIComponent(spaceSlug)}/file`;
    const putResp = await this.fetchForServerPartition(active.id, putUrl, {
      method: "PUT",
      credentials: "include",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ path: relPath, content }),
    });
    if (!putResp.ok) {
      const detail = (await putResp.text?.().catch(() => "")) ?? "";
      return {
        ok: false,
        error: `HTTP ${putResp.status}${detail ? `: ${detail.slice(0, 140)}` : ""}`,
      };
    }
    this.hideQuickCapture();
    return {
      ok: true,
      message: isZh ? `已保存至 ${relPath}` : `Saved to ${relPath}`,
    };
  }
}

function sanitizeToolGroupsPatchInput(rawPatch: unknown): LocalCapabilitiesPatch {
  if (!rawPatch || typeof rawPatch !== "object" || Array.isArray(rawPatch)) {
    throw new Error("Invalid localCapabilities patch");
  }
  const obj = rawPatch as Record<string, unknown>;
  const patch: {
    localFiles?: boolean;
    browserAutomation?: boolean;
    localCliAgents?: boolean;
    localModelBridge?: boolean;
  } = {};
  if (typeof obj["localFiles"] === "boolean") {
    patch.localFiles = obj["localFiles"];
  }
  if (typeof obj["browserAutomation"] === "boolean") {
    patch.browserAutomation = obj["browserAutomation"];
  }
  if (typeof obj["localCliAgents"] === "boolean") {
    patch.localCliAgents = obj["localCliAgents"];
  }
  if (typeof obj["localModelBridge"] === "boolean") {
    patch.localModelBridge = obj["localModelBridge"];
  }
  return patch;
}

/**
 * Fail-closed converter from server `run.permission_request` response (`{ approval_id, approved, note }`
 * or legacy `{ decision, reason }`) to `PermissionDecision`.
 * Only explicit approval (`approved === true` or `decision === "allow" | "allow_once" | "allow_always"`)
 * permits execution; all other responses (including `{ approved: false }`, empty, or malformed) deny.
 */
export function resolvePermissionDecisionFromWSResponse(
  resp: WSPermissionResponse | null | undefined,
  requestId: string,
): PermissionDecision {
  const decisionStr = resp?.decision;
  const explicitlyAllowed =
    resp?.approved === true ||
    decisionStr === "allow" ||
    decisionStr === "allow_once" ||
    decisionStr === "allow_always";
  const reason = resp?.reason ?? resp?.note;
  return {
    requestId,
    behavior: explicitlyAllowed ? "allow" : "deny",
    scope: decisionStr === "allow_always" ? "session" : "once",
    ...(reason ? { reason } : {}),
  };
}

export function mapHarnessEventToIPC(event: LocalHarnessEvent): LocalRunEventIPC {
  const base = {
    runId: event.runId,
    ...(event.conversationId ? { conversationId: event.conversationId } : {}),
    seq: event.seq,
    timestamp: event.timestamp,
  };
  switch (event.type) {
    case "text_delta":
    case "thinking_delta":
      return {
        ...base,
        kind: event.type,
        text: event.text,
      };
    case "tool_call":
      return {
        ...base,
        kind: "tool_call",
        toolCallId: event.toolCallId,
        toolName: event.toolName,
        ...(event.input !== undefined ? { input: event.input } : {}),
      };
    case "tool_result":
      return {
        ...base,
        kind: "tool_result",
        toolCallId: event.toolCallId,
        ...(event.toolName ? { toolName: event.toolName } : {}),
        ...(event.output !== undefined ? { output: event.output } : {}),
        ...(event.isError !== undefined ? { isError: event.isError } : {}),
      };
    case "permission_request":
      return {
        ...base,
        kind: "permission_request",
        requestId: event.requestId,
        toolName: event.toolName,
        ...(event.title ? { permissionTitle: event.title } : {}),
        ...(event.description ? { permissionDetail: event.description } : {}),
        ...(event.input !== undefined ? { input: event.input } : {}),
        payload: event,
      };
    case "artifact":
      return {
        ...base,
        kind: "artifact",
        payload: event,
      };
    case "done":
      return {
        ...base,
        kind: "done",
        ...(event.content ? { text: event.content } : {}),
        ...(event.externalSessionId ? { externalSessionId: event.externalSessionId } : {}),
        payload: event,
      };
    case "error":
      return {
        ...base,
        kind: "error",
        error: event.message,
        payload: event,
      };
  }
}

function currentModuleDir(): string {
  return path.dirname(fileURLToPath(import.meta.url));
}

function defaultShellPreloadPath(): string {
  return path.join(currentModuleDir(), "preload-shell.cjs");
}

function sanitizeNotificationText(raw: unknown, maxLen: number): string {
  if (typeof raw !== "string") {
    return "";
  }
  return raw.replace(CONTROL_CHAR_STRIP_RE, " ").trim().slice(0, maxLen);
}

export function sanitizeSafeHashRoute(rawRoutePath: unknown): string | null {
  if (typeof rawRoutePath !== "string") {
    return null;
  }
  const trimmed = rawRoutePath.trim();
  if (
    !trimmed ||
    trimmed.length > 512 ||
    CONTROL_CHAR_STRIP_RE.test(trimmed) ||
    trimmed.includes("://") ||
    trimmed.includes("..") ||
    trimmed.includes("\\") ||
    /[\s<>"'`]/.test(trimmed)
  ) {
    return null;
  }
  if (trimmed.startsWith("#/")) {
    return trimmed;
  }
  if (trimmed.startsWith("/") && !trimmed.startsWith("//")) {
    return `#${trimmed}`;
  }
  return null;
}

function defaultRemotePreloadPath(): string {
  return path.join(currentModuleDir(), "preload-remote.cjs");
}

function defaultQuickCapturePreloadPath(): string {
  return path.join(currentModuleDir(), "preload-quick-capture.cjs");
}

function defaultLauncherDir(): string {
  return path.join(currentModuleDir(), "launcher");
}

function defaultBuildAssetPath(filename: string): string {
  return path.resolve(currentModuleDir(), "..", "build", filename);
}

function isElectronMainProcess(): boolean {
  const proc = process as NodeJS.Process & { type?: string };
  return (
    typeof process !== "undefined" &&
    Boolean(process.versions && "electron" in process.versions) &&
    proc.type === "browser"
  );
}

function isAdhocOrUnsignedMacApp(): boolean {
  if (process.platform !== "darwin") {
    return false;
  }
  if (process.env["FDBASE_FORCE_KEYCHAIN"] === "1") {
    return false;
  }
  try {
    // `codesign -dv` writes signing metadata to stderr even when exiting 0 (~10ms).
    const res = spawnSync("codesign", ["-dv", process.execPath], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
      timeout: 1500,
    });
    const combined = `${res.stdout ?? ""}\n${res.stderr ?? ""}`;
    if (res.status !== 0) {
      return true;
    }
    return /Signature=adhoc|TeamIdentifier=not set|not signed/i.test(combined);
  } catch {
    return true;
  }
}

/**
 * Entrypoint when launched directly by the Electron binary (`electron dist/main.js`).
 * Registers the `fdb-app://` custom privileged scheme BEFORE `app.whenReady()` (ADR-02).
 */
export async function bootstrapElectronMain(): Promise<FDBaseDesktopApp | null> {
  if (!isElectronMainProcess()) {
    return null;
  }
  const electron = await import("electron");
  electron.app.setName("FDBase");

  // On unsigned / ad-hoc signed macOS builds, prevent Chromium's blocking
  // "Chromium Safe Storage" Keychain password dialog while keeping all FDBase
  // tokens encrypted on disk with AES-256-GCM (0600 key file).
  const adhocMac = isAdhocOrUnsignedMacApp();
  if (adhocMac) {
    electron.app.commandLine.appendSwitch("use-mock-keychain");
  }

  electron.protocol.registerSchemesAsPrivileged([
    {
      scheme: SHELL_APP_SCHEME,
      privileges: {
        standard: true,
        secure: true,
        supportFetchAPI: true,
        corsEnabled: false,
      },
    },
  ]);

  const runtime: ElectronRuntimeLike = {
    app: electron.app,
    BrowserWindow: electron.BrowserWindow,
    BaseWindow: electron.BaseWindow,
    WebContentsView: electron.WebContentsView,
    protocol: electron.protocol,
    session: electron.session as unknown as SessionApiLike,
    powerSaveBlocker: electron.powerSaveBlocker,
    powerMonitor: electron.powerMonitor as unknown as PowerMonitorLike,
    Menu: electron.Menu,
    Tray: electron.Tray,
    nativeImage: electron.nativeImage,
    nativeTheme: electron.nativeTheme,
    screen: electron.screen,
    globalShortcut: electron.globalShortcut,
    desktopCapturer: electron.desktopCapturer,
    Notification: electron.Notification as unknown as NotificationConstructorLike,
    clipboard: electron.clipboard,
    safeStorage: electron.safeStorage,
    shell: electron.shell,
    ipcMain: electron.ipcMain as unknown as ElectronRuntimeLike["ipcMain"],
    dialog: electron.dialog,
  };

  const desktopApp = new FDBaseDesktopApp(runtime, {
    ...(adhocMac ? { preferAesGcmFallback: true } : {}),
  });
  desktopApp.start();
  return desktopApp;
}

export type { MenuItemConstructorOptions };

void bootstrapElectronMain();
