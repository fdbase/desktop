import type {
  AudioCaptureMode,
  RetrySpooledAudioResult,
  SaveSpooledAudioInput,
  SpooledAudioEntry,
} from "./audio-spool.js";
import type {
  DiscoveredCliAgent,
  DiscoveredLocalModelServer,
  LocalCliAgentId,
  LocalCliAgentProtocol,
  LocalIntelligenceDiscoveryResult,
  LocalModelEngineId,
} from "./local-discovery.js";
import type {
  AddWatchFolderInput,
  WatchFolderConfig,
  WatchFolderSyncResult,
} from "./watch-folder.js";

export type {
  AddWatchFolderInput,
  AudioCaptureMode,
  DiscoveredCliAgent,
  DiscoveredLocalModelServer,
  LocalCliAgentId,
  LocalCliAgentProtocol,
  LocalIntelligenceDiscoveryResult,
  LocalModelEngineId,
  RetrySpooledAudioResult,
  SaveSpooledAudioInput,
  SpooledAudioEntry,
  WatchFolderConfig,
  WatchFolderSyncResult,
};

export interface IpcRendererEventLike {
  readonly senderId?: number;
}

export interface IpcMainInvokeEventLike {
  readonly senderFrame: { readonly url: string } | null;
  readonly sender?: { readonly id?: number; getURL?(): string };
}

export interface IpcRendererLike {
  invoke(channel: string, ...args: unknown[]): Promise<unknown>;
  on(channel: string, listener: (event: IpcRendererEventLike, ...args: unknown[]) => void): void;
  removeListener(
    channel: string,
    listener: (event: IpcRendererEventLike, ...args: unknown[]) => void,
  ): void;
}

export interface ContextBridgeLike {
  exposeInMainWorld(apiKey: string, api: unknown): void;
}

/**
 * Fine-grained permission switches for local desktop compute capabilities.
 * Every switch defaults to `false` (fail-closed) and requires explicit user opt-in.
 */
export interface LocalCapabilities {
  readonly localFiles: boolean;
  readonly browserAutomation: boolean;
  readonly localCliAgents: boolean;
  readonly localModelBridge: boolean;
}

export type LocalCapabilitiesPatch = Partial<LocalCapabilities>;

export const DEFAULT_LOCAL_CAPABILITY_FLAGS: LocalCapabilities = Object.freeze({
  localFiles: false,
  browserAutomation: false,
  localCliAgents: false,
  localModelBridge: false,
});

/**
 * Renderer-safe snapshot of read-only allowed root directories for `local_file_read`
 * and local CLI agent `cwd` confinement.
 */
export interface AllowedRootsSnapshot {
  readonly allowedRoots: readonly string[];
  readonly count: number;
  readonly failClosed: boolean;
}

/**
 * Result of native directory picker selection for adding an allowed root.
 */
export interface SelectAllowedRootResult {
  readonly canceled: boolean;
  readonly selectedPath?: string;
  readonly snapshot: AllowedRootsSnapshot;
}

/**
 * Renderer-safe operational snapshot of `LocalTaskExecutor`.
 * Exposes status metrics and read-only whitelist configuration without leaking
 * any raw filesystem handles or Node.js primitives.
 */
export interface TaskExecutorStatusIPC {
  readonly maxSlots: number;
  readonly activeSlots: number;
  readonly runningTaskIds: readonly string[];
  readonly allowedRoots: readonly string[];
  readonly allowedRootCount: number;
  readonly failClosed: boolean;
  readonly ollamaBaseUrl: string;
  readonly maxFileBytes: number;
  readonly defaultTimeoutMs: number;
  readonly completedCount: number;
  readonly failedCount: number;
  readonly rejectedCount: number;
}

// --- Node Credential Binding (Silent Zero-Copy Enrollment) ---

export interface BindNodeCredentialsInput {
  readonly slug: string;
  readonly nodeToken: string;
}

export interface NodeBindingStatus {
  readonly bound: boolean;
  readonly serverId: string | null;
  readonly nodeSlug?: string;
  readonly wsState: "disconnected" | "connecting" | "connected" | "backoff" | "closing";
}

// --- Local Direct-Drive Harness Execution IPC ---

export interface StartLocalRunRequest {
  readonly runId: string;
  readonly conversationId?: string;
  readonly leaseEpoch?: number;
  readonly externalMessageId?: string;
  readonly engine: LocalCliAgentId;
  readonly prompt: string;
  readonly cwd?: string;
  readonly billingMode?: "byos_local" | "byok" | "api";
  readonly allowPersonalCliOptIn?: boolean;
  readonly timeoutMs?: number;
  readonly args?: readonly string[];
}

export interface StartLocalRunResult {
  readonly runId: string;
  readonly engine: LocalCliAgentId;
  readonly cwd: string;
  readonly started: boolean;
}

export interface RespondLocalPermissionInput {
  readonly runId: string;
  readonly requestId: string;
  readonly decision: "allow" | "allow_once" | "allow_always" | "deny";
  readonly reason?: string;
  readonly nonce?: string;
}

export type LocalRunSyncStatusKind = "syncing" | "synced" | "pending_retry";

export interface LocalRunSyncStatusIPC {
  readonly runId: string;
  readonly conversationId?: string;
  readonly serverId: string;
  readonly status: LocalRunSyncStatusKind;
  readonly error?: string;
  readonly updatedAt: string;
}

export type ServerTrustLevel = "standard" | "trusted";
export type ServerEnvColor = "prod" | "personal" | "dev";
export type CompanionSyncMode = "follow_active" | "locked";

export interface ServerMetaIPC {
  readonly serverId: string;
  readonly serverOrigin: string;
  readonly serverAlias: string;
  readonly envColor?: ServerEnvColor;
  readonly trustLevel: ServerTrustLevel;
  readonly hasPinnedCert: boolean;
}

export interface OidcLoginResult {
  readonly ok: boolean;
  readonly error?: string;
}

export type ThemeSourcePreference = "system" | "light" | "dark";

export interface DesktopAppPreferences {
  readonly launchAtLogin: boolean;
  readonly minimizeToTray: boolean;
  readonly themeSource?: ThemeSourcePreference;
  readonly showTopChrome?: boolean;
  readonly quickCaptureEnabled?: boolean;
  readonly notificationsEnabled?: boolean;
  readonly notifyOnlyWhenUnfocused?: boolean;
  readonly notifyApprovals?: boolean;
  readonly notifyAgentEvents?: boolean;
  readonly notifyMeetings?: boolean;
  readonly notifyWatchFolder?: boolean;
}

export type DesktopAppPreferencesPatch = Partial<DesktopAppPreferences>;

export interface ServerCertInspectionResult {
  readonly origin: string;
  readonly hostname: string;
  readonly port: number;
  readonly subject: string;
  readonly issuer: string;
  readonly subjectAltName?: string;
  readonly validFrom: string;
  readonly validTo: string;
  readonly fingerprint256: string;
  readonly spkiSha256: string;
  readonly selfSigned: boolean;
  readonly hostnameMatch: boolean;
}

export interface ProbeServerOptions {
  readonly pinnedCertSpkiSha256?: string;
  readonly force?: boolean;
  readonly timeoutMs?: number;
}

export interface ServerComputeSummaryIPC {
  readonly serverId: string;
  readonly computeEnabled: boolean;
  readonly wsState: "disconnected" | "connecting" | "connected" | "backoff" | "closing";
  readonly bound: boolean;
  readonly activeSlots: number;
  readonly lastError?: string;
}

export interface DiagnosticEventEntry {
  readonly timestamp: string;
  readonly level: "info" | "warn" | "error";
  readonly category: string;
  readonly message: string;
}

export interface DesktopDiagnosticsSnapshot {
  readonly generatedAt: string;
  readonly app: {
    readonly version: string;
    readonly platform: string;
    readonly arch: string;
    readonly electronVersion?: string;
    readonly nodeVersion: string;
    readonly hostname: string;
    readonly deviceId: string;
    readonly userDataDir: string;
    readonly locale: string;
    readonly themeSource: ThemeSourcePreference;
    readonly shouldUseDarkColors: boolean;
    readonly showTopChrome: boolean;
    readonly zoomFactor: number;
  };
  readonly activeServerId: string | null;
  readonly servers: readonly {
    readonly id: string;
    readonly name: string;
    readonly alias?: string;
    readonly url: string;
    readonly envColor?: ServerEnvColor;
    readonly trustLevel: ServerTrustLevel;
    readonly hasPinnedCert: boolean;
    readonly bound: boolean;
    readonly computeEnabled: boolean;
    readonly wsState: "disconnected" | "connecting" | "connected" | "backoff" | "closing";
    readonly activeSlots: number;
    readonly serverVersion?: string;
    readonly lastError?: string;
  }[];
  readonly discovery: {
    readonly discoveredAt: string | null;
    readonly availableCliCount: number;
    readonly readyCliCount: number;
    readonly onlineModelServers: readonly {
      readonly engine: string;
      readonly baseUrl: string;
      readonly modelCount: number;
      readonly latencyMs?: number;
    }[];
  };
  readonly recentEvents: readonly DiagnosticEventEntry[];
}

export interface ExportDiagnosticsResult {
  readonly canceled: boolean;
  readonly filePath?: string;
}

export interface FindInPageOptions {
  readonly forward?: boolean;
  readonly findNext?: boolean;
  readonly matchCase?: boolean;
}

export interface FindInPageResultIPC {
  readonly activeMatchOrdinal: number;
  readonly matches: number;
  readonly finalUpdate: boolean;
}

export interface FindFocusEventIPC {
  readonly lastQuery?: string;
  readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
}

export type ChromeActionKind =
  | "back"
  | "forward"
  | "reload"
  | "force-reload"
  | "open-launcher"
  | "open-prefs"
  | "open-find"
  | "switch-server";

export interface ChromeActionInput {
  readonly action: ChromeActionKind;
  readonly serverId?: string;
}

export interface ChromeStateIPC {
  readonly serverId: string | null;
  readonly serverTitle: string;
  readonly serverOrigin: string | null;
  readonly envColor?: ServerEnvColor;
  readonly hasPinnedCert: boolean;
  readonly canGoBack: boolean;
  readonly canGoForward: boolean;
  readonly isLoading: boolean;
  readonly computeEnabled: boolean;
  readonly wsState: "disconnected" | "connecting" | "connected" | "backoff" | "closing";
  readonly activeSlots: number;
  readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
  readonly platform: string;
}

export type ShellRoutePath = "/" | "/confirm-pair" | "/offline" | "/preferences";

export interface ShellRouteEventIPC {
  readonly path: ShellRoutePath;
  readonly tab?: string;
}

export interface ServerCapabilitiesConfigIPC {
  readonly serverId: string;
  readonly serverOrigin: string;
  readonly serverAlias: string;
  readonly trustLevel: ServerTrustLevel;
  readonly computeEnabled: boolean;
  readonly wsState: "disconnected" | "connecting" | "connected" | "backoff" | "closing";
  readonly nodeSlug?: string;
  readonly bound?: boolean;
  readonly secureOrigin?: boolean;
  readonly computeError?: string;
  readonly localCapabilities: LocalCapabilities;
  readonly allowedRoots: readonly string[];
}

export type LocalRunEventKindIPC =
  | "text_delta"
  | "thinking_delta"
  | "tool_call"
  | "tool_result"
  | "permission_request"
  | "artifact"
  | "done"
  | "error";

export interface LocalRunEventIPC {
  readonly runId: string;
  readonly conversationId?: string;
  readonly seq: number;
  readonly kind: LocalRunEventKindIPC;
  readonly timestamp: string;
  readonly text?: string;
  readonly toolName?: string;
  readonly toolCallId?: string;
  readonly input?: unknown;
  readonly output?: unknown;
  readonly isError?: boolean;
  readonly requestId?: string;
  readonly permissionTitle?: string;
  readonly permissionDetail?: string;
  readonly nonce?: string;
  readonly permissionNonce?: string;
  readonly externalSessionId?: string;
  readonly error?: string;
  readonly payload?: unknown;
}

// --- M2.5 One-Click Companion Sync IPC ---

export interface CompanionTargetStatusIPC {
  readonly id: string;
  readonly displayName: string;
  readonly detected: boolean;
  readonly synced: boolean;
  readonly configPath?: string;
  readonly serverUrl?: string;
  readonly hasBackup?: boolean;
  readonly error?: string;
}

export interface CompanionStatusIPC {
  readonly activeServerUrl: string | null;
  readonly activeServerName: string | null;
  readonly targets: readonly CompanionTargetStatusIPC[];
}

export interface SyncCompanionInput {
  readonly targets?: readonly string[];
  readonly patToken?: string;
  readonly tokenId?: string;
}

export interface CompanionSyncResultIPC {
  readonly ok: boolean;
  readonly targets: readonly CompanionTargetStatusIPC[];
  readonly errors?: readonly string[];
}

// --- Shell Launcher & Pairing State ---

export interface LocalDevServerCandidate {
  readonly url: string;
  readonly port: number;
  readonly brandName?: string;
  readonly version?: string;
  readonly latencyMs: number;
}

export interface PairPreviewInfo {
  readonly orgName?: string;
  readonly username?: string;
  readonly displayName?: string;
  readonly origin?: string;
  readonly expiresAt?: string;
}

export interface PendingPairState {
  readonly origin: string;
  readonly code?: string;
  readonly fingerprint?: string;
  readonly preview?: PairPreviewInfo;
  readonly previewError?: string;
  readonly receivedAt: string;
}

export interface OfflineShellState {
  readonly serverId: string | null;
  readonly serverName: string;
  readonly serverUrl: string;
  readonly errorCode?: number;
  readonly errorDescription?: string;
  readonly failedAt: string;
}

// --- Native Local File Cache & OS Open ---

export interface CacheAndOpenFileInput {
  readonly url: string;
  readonly filename: string;
  readonly sha256?: string;
  readonly revealOnly?: boolean;
}

export interface CacheAndOpenFileResult {
  readonly ok: boolean;
  readonly localPath?: string;
  readonly fromCache?: boolean;
  readonly sizeBytes?: number;
  readonly error?: string;
}

export interface FileCacheStatsIPC {
  readonly fileCount: number;
  readonly totalBytes: number;
  readonly maxBytes: number;
  readonly cacheDir: string;
}

export interface ClearFileCacheResultIPC {
  readonly ok: boolean;
  readonly clearedFiles: number;
  readonly freedBytes: number;
}

// --- Native Notification Center ---

export type NativeNotificationCategory =
  | "approval"
  | "agent"
  | "meeting"
  | "watch_folder"
  | "general";

export interface NotifyNativeInput {
  readonly title: string;
  readonly body: string;
  readonly routePath?: string;
  readonly tag?: string;
  readonly category?: NativeNotificationCategory;
  readonly force?: boolean;
}

// --- Watch Folder Shell IPC ---

export interface AddWatchFolderShellInput {
  readonly serverId: string;
  readonly spaceSlug: string;
  readonly remotePrefix?: string;
  readonly localDir?: string;
  readonly enabled?: boolean;
}

export interface AddWatchFolderShellResult {
  readonly canceled: boolean;
  readonly folder?: WatchFolderConfig;
  readonly folders: readonly WatchFolderConfig[];
}

// --- Global Quick Capture Floating Window IPC ---

export type QuickCaptureMode = "note" | "agent" | "task";

export interface QuickCaptureContextIPC {
  readonly serverName: string;
  readonly serverOrigin: string;
  readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
  readonly hasClipboardText: boolean;
  readonly hasClipboardImage: boolean;
}

export interface QuickCaptureClipboardIPC {
  readonly text?: string;
  readonly imageDataUrl?: string;
}

export interface QuickCaptureSubmitInput {
  readonly mode: QuickCaptureMode;
  readonly text: string;
  readonly title?: string;
  readonly spaceSlug?: string;
  readonly includeImage?: boolean;
}

export interface QuickCaptureSubmitResult {
  readonly ok: boolean;
  readonly message?: string;
  readonly error?: string;
}
