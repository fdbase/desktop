import type {
  BaseWindow, BaseWindowConstructorOptions, BrowserWindow, BrowserWindowConstructorOptions,
  HandlerDetails, MenuItemConstructorOptions, NativeImage, Tray, WebContentsView, WindowOpenHandlerResponse,
} from "electron";

export interface IpcRendererEventLike { readonly senderId?: number; }
export interface IpcMainInvokeEventLike {
  readonly senderFrame: { readonly url: string } | null;
  readonly sender?: { readonly id?: number; readonly mainFrame?: { readonly url: string } | null; getURL?(): string };
}
export interface IpcRendererLike {
  invoke(channel: string, ...args: unknown[]): Promise<any>;
  on(channel: string, listener: (event: IpcRendererEventLike, ...args: unknown[]) => void): void;
  removeListener(channel: string, listener: (event: IpcRendererEventLike, ...args: unknown[]) => void): void;
}
export interface ContextBridgeLike { exposeInMainWorld(apiKey: string, api: unknown): void; }
export interface NativeImageLike { isEmpty(): boolean; setTemplateImage?(option: boolean): void; }
export interface MenuLike { readonly items?: unknown[]; }
export interface TrayLike {
  setToolTip(toolTip: string): void; setContextMenu(menu: MenuLike | null): void;
  on(event: "click" | "double-click", listener: () => void): unknown; destroy(): void;
}
export interface MenuApiLike { buildFromTemplate(template: MenuItemConstructorOptions[]): MenuLike; }
export interface DesktopLoggerLike {
  info(m: string, ...a: unknown[]): void;
  warn(m: string, ...a: unknown[]): void;
  error(m: string, ...a: unknown[]): void;
}
export interface NavigationHistoryLike {
  canGoBack?(): boolean; canGoForward?(): boolean; goBack?(): void; goForward?(): void;
}
export interface WebContentsLike {
  readonly id?: number; readonly navigationHistory?: NavigationHistoryLike;
  loadURL(url: string): Promise<void>; getURL(): string; send(channel: string, ...args: unknown[]): void;
  setWindowOpenHandler(handler: (details: HandlerDetails) => WindowOpenHandlerResponse): void;
  on(event: string, listener: (...args: any[]) => void): unknown;
  isDestroyed?(): boolean; close?(): void; reload?(): void; reloadIgnoringCache?(): void;
  canGoBack?(): boolean; canGoForward?(): boolean; goBack?(): void; goForward?(): void; isLoading?(): boolean;
}
export type CertVerifyRequestLike = {
  readonly hostname: string;
  readonly port?: number | string;
  readonly certificate: { readonly data: string };
};
export type PermissionDetailsLike = { readonly requestingUrl?: string };
export interface SessionPartitionLike {
  readonly protocol?: { handle?(scheme: string, handler: (req: Request) => Response | Promise<Response>): void };
  readonly cookies?: {
    get(filter: { url?: string }): Promise<readonly { readonly name: string; readonly value: string }[]>;
  };
  clearStorageData?(): Promise<void>; fetch?(input: string, init?: RequestInit): Promise<Response>;
  setCertificateVerifyProc?(proc: ((req: CertVerifyRequestLike, cb: (r: number) => void) => void) | null): void;
  setPermissionRequestHandler?(
    h: ((wc: unknown, perm: string, cb: (ok: boolean) => void, details?: PermissionDetailsLike) => void) | null,
  ): void;
  setPermissionCheckHandler?(
    h: ((wc: unknown, perm: string, origin: string, details?: PermissionDetailsLike) => boolean) | null,
  ): void;
}
export interface AutoUpdaterLike {
  autoDownload?: boolean; autoInstallOnAppQuit?: boolean;
  setFeedURL?(options: { provider: "generic"; url: string } | string): void;
  checkForUpdates?(): Promise<unknown>; checkForUpdatesAndNotify?(): Promise<unknown>;
  downloadUpdate?(): Promise<unknown>; quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  on?(event: string, listener: (...args: any[]) => void): unknown;
  removeListener?(event: string, listener: (...args: any[]) => void): unknown;
}
export interface ElectronRuntimeLike {
  readonly app: {
    readonly isPackaged?: boolean; requestSingleInstanceLock(): boolean;
    setAsDefaultProtocolClient(protocol: string): boolean; whenReady(): Promise<void>;
    getPath(name: "userData"): string; getVersion(): string; getLocale?(): string;
    setName(name: string): void; setLoginItemSettings?(s: { openAtLogin: boolean }): void;
    quit(): void; on(event: string, listener: (...args: any[]) => void): unknown;
  };
  readonly BrowserWindow: new (opts?: BrowserWindowConstructorOptions) => BrowserWindow;
  readonly BaseWindow: new (opts?: BaseWindowConstructorOptions) => BaseWindow;
  readonly WebContentsView: new (opts?: { webPreferences?: unknown }) => WebContentsView;
  readonly protocol?: {
    registerSchemesAsPrivileged?(s: unknown[]): void;
    handle?(s: string, h: (r: Request) => Response | Promise<Response>): void;
  };
  readonly session?: { readonly defaultSession?: SessionPartitionLike; fromPartition(p: string): SessionPartitionLike };
  readonly Menu: MenuApiLike & { setApplicationMenu?(menu: unknown): void };
  readonly Tray: new (image: unknown) => TrayLike;
  readonly nativeImage: { createEmpty(): NativeImageLike; createFromPath?(p: string): NativeImageLike };
  readonly nativeTheme?: {
    readonly shouldUseDarkColors: boolean;
    themeSource?: ThemeSourcePreference;
    on?(e: "updated", fn: () => void): void;
  };
  readonly globalShortcut?: { register(acc: string, cb: () => void): boolean; unregister(acc: string): void };
  readonly clipboard?: {
    readText(): string; writeText?(text: string): void; readImage(): { isEmpty(): boolean; toDataURL(): string };
  };
  readonly Notification?: new (o: { title: string; body: string }) => {
    on(e: "click", cb: () => void): void; show(): void;
  };
  readonly shell: {
    openExternal(url: string): Promise<void>; openPath?(p: string): Promise<string>; showItemInFolder?(p: string): void;
  };
  readonly dialog?: {
    showOpenDialog(o: unknown): Promise<{ canceled: boolean; filePaths: string[] }>;
    showSaveDialog?(o: unknown): Promise<{ canceled: boolean; filePath?: string }>;
    showMessageBox?(o: unknown): Promise<{ response: number }>;
  };
  readonly ipcMain: {
    handle(ch: string, fn: (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>): void;
  };
}

export type ServerTrustLevel = "standard" | "trusted";
export type ServerEnvColor = "prod" | "personal" | "dev";
export type ThemeSourcePreference = "system" | "light" | "dark";
export type AudioCaptureMode = "mic" | "system_and_mic";
export type QuickCaptureMode = "note" | "agent" | "task";
export type ShellRoutePath = "/" | "/confirm-pair" | "/offline" | "/preferences";
export type WsStateKind = "disconnected" | "connecting" | "connected" | "backoff" | "closing";
export type CompanionPolicyMode = "follow_active" | "locked";
export type QuickCaptureResultCode = "SAVED" | "OPENED";
export type VersionSkewStatus = "compatible" | "soft_update_recommended" | "hard_blocked";
export type WatchFolderSyncMode = "all_files" | "audio_import";
export type AudioChannelLayout = "mono" | "dual_track_lr";
export type AudioConsentMode = "explicit_banner" | "announced_notice" | "local_private";
export type AudioTapScope = "targeted_process" | "global_system";
export type DesktopUpdateStatus =
  | "idle" | "disabled" | "checking" | "available" | "not_available"
  | "downloading" | "downloaded" | "deferred_recording" | "installing" | "error";
export type DesktopErrorCode =
  | "NO_ACTIVE_SERVER" | "EDGE_UNAVAILABLE" | "AUDIO_UNAVAILABLE" | "SERVER_UNREACHABLE" | "SERVER_NOT_FOUND"
  | "INVALID_INPUT" | "INVALID_URL" | "PAIR_FAILED" | "UPLOAD_FAILED" | "DOWNLOAD_FAILED" | "ORIGIN_MISMATCH"
  | "OIDC_FAILED" | "OIDC_TIMEOUT" | "OIDC_CANCELLED" | "UPDATE_FAILED" | "CERT_SELF_SIGNED" | "CERT_INVALID"
  | "ECONNREFUSED" | "ENOTFOUND" | "TIMEOUT" | "NOT_FDBASE" | "INSECURE_ORIGIN" | "NODE_UNBOUND"
  | "PERMISSION_DENIED" | "OFFLINE_MODE" | "CRASH_NOT_FOUND" | "PLUGIN_NOT_INSTALLED" | `HTTP_${number}`;

export interface DesktopAppInfo {
  readonly version: string; readonly platform: string; readonly arch: string;
  readonly shellMode?: string; readonly hostname?: string; readonly deviceId?: string;
  readonly serverId?: string | null; readonly serverAlias?: string | null; readonly serverOrigin?: string | null;
  readonly trustLevel?: ServerTrustLevel; readonly hasTopChrome?: boolean; readonly isFullScreen?: boolean;
  readonly edgeSidecarVersion?: string;
}
export interface PinnedOriginEntry { readonly origin: string; readonly spkiSha256: string; }
export interface ServerSummary {
  readonly id: string; readonly name: string; readonly alias?: string; readonly url: string;
  readonly envColor?: ServerEnvColor; readonly trustLevel: ServerTrustLevel; readonly pinnedCertSpkiSha256?: string;
  readonly extraPinnedOrigins?: readonly PinnedOriginEntry[]; readonly hasToken: boolean;
  readonly brandName?: string; readonly serverVersion?: string;
  readonly createdAt: string; readonly updatedAt: string;
}
export interface AddServerInput {
  readonly id?: string; readonly name: string; readonly alias?: string; readonly url: string;
  readonly apiToken?: string; readonly envColor?: ServerEnvColor; readonly trustLevel?: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string; readonly extraPinnedOrigins?: readonly PinnedOriginEntry[];
  readonly brandName?: string; readonly serverVersion?: string; readonly setActive?: boolean;
}
export interface UpdateServerInput {
  readonly name?: string; readonly alias?: string; readonly url?: string;
  readonly envColor?: ServerEnvColor | null; readonly trustLevel?: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string | null; readonly extraPinnedOrigins?: readonly PinnedOriginEntry[] | null;
}
export interface ServerMetaIPC {
  readonly serverId: string; readonly serverOrigin: string; readonly serverAlias: string;
  readonly envColor?: ServerEnvColor; readonly trustLevel: ServerTrustLevel; readonly hasPinnedCert: boolean;
}
export interface DesktopUpdateState {
  readonly status: DesktopUpdateStatus; readonly currentVersion: string; readonly availableVersion?: string;
  readonly releaseDate?: string; readonly releaseNotes?: string; readonly progressPercent?: number;
  readonly bytesPerSecond?: number; readonly transferredBytes?: number; readonly totalBytes?: number;
  readonly feedUrl?: string; readonly feedSource: "default" | "server" | "custom";
  readonly autoUpdateEnabled: boolean; readonly offlineMode: boolean; readonly deferredByRecording: boolean;
  readonly lastCheckedAt?: string; readonly errorCode?: DesktopErrorCode; readonly rawDetail?: string;
  readonly error?: string;
}
export interface UpdateCheckOptions { readonly feedUrl?: string; }
export interface UpdateInstallResult { readonly ok: boolean; readonly deferred?: boolean; readonly reason?: string; }
export interface ProbeServerOptions {
  readonly pinnedCertSpkiSha256?: string; readonly force?: boolean; readonly timeoutMs?: number;
}
export interface ServerProbeResult {
  readonly ok: boolean; readonly reachable?: boolean; readonly healthy?: boolean; readonly url: string;
  readonly status?: number; readonly latencyMs: number; readonly brandName?: string; readonly version?: string;
  readonly serverVersion?: string; readonly minDesktopVersion?: string; readonly hardBlockBelow?: string;
  readonly desktopUpdateFeedUrl?: string; readonly versionSkew?: VersionSkewStatus;
  readonly errorCode?: DesktopErrorCode | string; readonly rawDetail?: string; readonly error?: string;
  readonly certError?: boolean;
}
export interface ServerCertInspectionResult {
  readonly origin: string; readonly hostname: string; readonly port: number;
  readonly subject: string; readonly issuer: string; readonly subjectAltName?: string;
  readonly validFrom: string; readonly validTo: string; readonly fingerprint256: string;
  readonly spkiSha256: string; readonly selfSigned: boolean; readonly hostnameMatch: boolean;
}
export interface LocalCapabilities {
  readonly localFiles: boolean; readonly browserAutomation: boolean;
  readonly localCliAgents: boolean; readonly localModelBridge: boolean;
}
export type LocalCapabilitiesPatch = Partial<LocalCapabilities>;
export interface AllowedRootsSnapshot {
  readonly allowedRoots: readonly string[]; readonly count: number; readonly failClosed: boolean;
}
export interface SelectAllowedRootResult {
  readonly canceled: boolean; readonly selectedPath?: string; readonly snapshot: AllowedRootsSnapshot;
}
export interface ComputeNodeSnapshot {
  readonly state: string; readonly enabled: boolean; readonly slug?: string; readonly status?: string;
  readonly wsState?: WsStateKind; readonly maxSlots: number; readonly activeSlots: number; readonly lastError?: string;
}
export interface DiscoveredCliAgent {
  readonly id: string; readonly display_name: string; readonly binary: string; readonly available: boolean;
  readonly version?: string; readonly resolved_path?: string; readonly protocol: string;
  readonly auth_ready: boolean; readonly capabilities: readonly string[];
}
export interface DiscoveredLocalModelServer {
  readonly engine: string; readonly base_url: string; readonly protocol: string; readonly status: string;
  readonly latency_ms?: number; readonly models: readonly string[];
  readonly model_details?: readonly { readonly name: string }[];
}
export interface LocalIntelligenceDiscoveryResult {
  readonly discovered_at: string; readonly installed_agents: readonly DiscoveredCliAgent[];
  readonly cli_agents: readonly DiscoveredCliAgent[]; readonly local_models: readonly DiscoveredLocalModelServer[];
}
export interface LocalRuntimeProbeResult {
  readonly containerRuntime: "orbstack" | "docker" | "podman" | null;
  readonly fdbaseCliFound: boolean; readonly localServers: readonly ServerProbeResult[];
}
export interface BindNodeCredentialsInput { readonly slug: string; readonly nodeToken: string; }
export interface NodeBindingStatus {
  readonly bound: boolean; readonly serverId: string | null; readonly nodeSlug?: string;
  readonly slug?: string; readonly wsState: WsStateKind;
}
export interface CompanionTargetStatus {
  readonly id: string; readonly displayName?: string; readonly name?: string; readonly detected?: boolean;
  readonly synced: boolean; readonly configPath?: string; readonly serverUrl?: string;
  readonly hasBackup?: boolean; readonly error?: string;
}
export interface CompanionStatus {
  readonly activeServerUrl: string | null; readonly activeServerName: string | null;
  readonly fdbaseBinaryFound?: boolean; readonly targets: readonly CompanionTargetStatus[];
}
export interface CompanionConfigIPC {
  readonly mode: CompanionPolicyMode; readonly lockedServerId: string | null; readonly status: CompanionStatus;
}
export interface CompanionSyncInput {
  readonly serverId?: string; readonly targets?: readonly string[];
  readonly patToken?: string; readonly tokenId?: string;
}
export interface CompanionSyncResult {
  readonly ok: boolean; readonly errorCode?: DesktopErrorCode; readonly rawDetail?: string;
  readonly targets: readonly CompanionTargetStatus[]; readonly errors?: readonly string[];
}
export interface LocalRunStartInput {
  readonly runId: string; readonly conversationId?: string; readonly engine: string; readonly prompt: string;
  readonly cwd?: string; readonly billingMode?: "byos_local" | "byok" | "api";
  readonly allowPersonalCliOptIn?: boolean; readonly leaseEpoch?: number; readonly externalMessageId?: string;
  readonly timeoutMs?: number; readonly args?: readonly string[];
}
export interface LocalRunStartResult {
  readonly runId: string; readonly engine?: string; readonly cwd?: string;
  readonly started?: boolean; readonly externalSessionId?: string;
}
export interface LocalRunEvent {
  readonly runId: string; readonly seq?: number; readonly kind?: string; readonly type?: string;
  readonly timestamp?: string; readonly text?: string; readonly delta?: string; readonly content?: string;
  readonly payload?: unknown;
}
export interface LocalPermissionResponseInput {
  readonly runId: string; readonly requestId: string;
  readonly decision: "allow" | "allow_once" | "allow_always" | "deny";
  readonly nonce?: string; readonly reason?: string;
}
export interface LocalRunSyncStatus {
  readonly runId: string; readonly conversationId?: string; readonly status: string; readonly error?: string;
}
export interface FileCacheStats {
  readonly fileCount: number; readonly totalBytes: number; readonly maxBytes: number; readonly cacheDir: string;
}
export interface CacheOpenFileInput {
  readonly url: string; readonly filename: string; readonly sha256?: string; readonly revealOnly?: boolean;
}
export interface CacheOpenFileResult {
  readonly ok: boolean; readonly localPath?: string; readonly safeFilename?: string;
  readonly fromCache?: boolean; readonly sizeBytes?: number; readonly errorCode?: DesktopErrorCode;
  readonly rawDetail?: string; readonly error?: string;
}
export interface ServerCapabilitiesIPC {
  readonly serverId: string; readonly bound: boolean; readonly nodeSlug?: string; readonly wsState: WsStateKind;
  readonly computeEnabled: boolean; readonly computeError?: string; readonly secureOrigin: boolean;
  readonly localCapabilities: LocalCapabilities; readonly allowedRoots: readonly string[];
}
export interface ServerComputeSummaryIPC {
  readonly serverId: string; readonly bound: boolean; readonly computeEnabled: boolean;
  readonly wsState: WsStateKind; readonly activeSlots: number;
}
export interface DiagnosticsSnapshotIPC {
  readonly generatedAt: string; readonly appVersion: string; readonly sidecarVersion?: string;
  readonly recentEvents: readonly {
    readonly timestamp: string; readonly level: string; readonly category: string; readonly message: string;
  }[];
}
export interface DiagnosticsPreferencesIPC {
  readonly installId: string; readonly crashReportingEnabled: boolean; readonly telemetryEnabled: boolean;
  readonly offlineMode: boolean; readonly ingestUrl: string; readonly lastTelemetrySentAt?: string;
}
export interface DiagnosticsPreferencesPatchIPC {
  readonly crashReportingEnabled?: boolean; readonly telemetryEnabled?: boolean;
  readonly offlineMode?: boolean; readonly ingestUrl?: string;
}
export interface PendingCrashReportIPC {
  readonly crashId: string; readonly fingerprint: string; readonly source: string; readonly appVersion: string;
  readonly os: string; readonly arch: string; readonly message: string; readonly stackTrace?: string;
  readonly occurredAt: string; readonly metadata?: Readonly<Record<string, string>>;
}
export interface RecordCrashInputIPC {
  readonly source: string; readonly message: string; readonly stackTrace?: string;
  readonly appVersion?: string; readonly metadata?: Readonly<Record<string, string>>;
}
export interface SubmitCrashInputIPC { readonly userNote?: string; readonly contact?: string; }
export interface SubmitCrashResultIPC {
  readonly ok: boolean; readonly crashId: string; readonly ticketCode?: string; readonly errorCode?: string;
}
export interface FeedbackScreenshotIPC {
  readonly filename?: string; readonly mimeType?: string; readonly dataBase64: string;
}
export interface FeedbackSubmitInputIPC {
  readonly category?: string; readonly message: string; readonly contact?: string;
  readonly includeDiagnostics?: boolean; readonly screenshots?: readonly FeedbackScreenshotIPC[];
  readonly logTail?: readonly string[]; readonly exportPath?: string;
}
export interface FeedbackSubmitResultIPC {
  readonly ok: boolean; readonly feedbackId?: string; readonly ticketCode?: string;
  readonly offlineExported?: boolean; readonly exportedPath?: string; readonly canceled?: boolean;
  readonly errorCode?: string;
}
export interface AudioDeviceInfo {
  readonly id: string; readonly name: string; readonly isDefault: boolean;
  readonly sampleRate: number; readonly channels: number; readonly kind: "input" | "system_loopback";
}
export interface DetectedMeetingSession {
  readonly appId: string; readonly appName: string; readonly processId: number;
  readonly bundleOrExe: string; readonly audioActive: boolean; readonly autoRecordStarted: false;
}
export interface AudioSegmentChunk {
  readonly segmentSeq: number; readonly path: string; readonly mimeType: string;
  readonly channelLayout: AudioChannelLayout; readonly sampleRate: number; readonly channels: number;
  readonly startMs: number; readonly endMs: number; readonly durationMs: number; readonly sizeBytes: number;
}
export interface ComplianceNoticeResult { readonly ok: boolean; readonly text: string; }
export interface NativeRecordingStartInput {
  readonly title?: string; readonly spaceSlug?: string; readonly deviceName?: string;
  readonly captureMode?: AudioCaptureMode; readonly encodeFlac?: boolean; readonly consentMode?: AudioConsentMode;
  readonly enableCrossMeetingVoiceprint?: false; readonly targetProcessBundleId?: string;
}
export interface NativeRecordingStatus {
  readonly active: boolean; readonly sessionId?: string; readonly captureMode?: AudioCaptureMode;
  readonly channelLayout?: AudioChannelLayout; readonly tapScope?: AudioTapScope;
  readonly consentMode?: AudioConsentMode; readonly enableCrossMeetingVoiceprint?: boolean;
  readonly wavPath?: string; readonly tccPermissionSuspected: boolean;
}
export interface NativeRecordingStopResult {
  readonly sessionId: string; readonly wavPath: string; readonly flacPath?: string;
  readonly channelLayout?: AudioChannelLayout; readonly consentMode?: AudioConsentMode;
  readonly enableCrossMeetingVoiceprint?: boolean; readonly segments?: readonly AudioSegmentChunk[];
  readonly durationMs: number; readonly sizeBytes: number; readonly tccPermissionSuspected: boolean;
}
export interface RecordingLevelFrame {
  readonly sessionId: string; readonly rmsLinear: number; readonly rmsDbfs: number; readonly peakLinear: number;
  readonly speechDetected: boolean; readonly consecutiveSilentMs: number;
  readonly tccPermissionSuspected: boolean; readonly timestampMs: number;
}
export interface SpooledAudioEntry {
  readonly id: string; readonly serverId: string; readonly title: string; readonly spaceSlug?: string;
  readonly mimeType: string; readonly filename: string; readonly sizeBytes: number; readonly durationMs?: number;
  readonly captureMode: AudioCaptureMode; readonly consentMode?: AudioConsentMode;
  readonly enableCrossMeetingVoiceprint?: boolean; readonly createdAt: string;
}
export interface EdgeRetrySpooledAudioResult {
  readonly ok: boolean; readonly id: string; readonly meeting?: unknown; readonly segmentsUploaded?: number;
  readonly errorCode?: DesktopErrorCode; readonly rawDetail?: string;
  readonly missingPluginSlug?: string; readonly message?: string;
}
export interface EdgeResolvedUiRoute {
  readonly status: number; readonly route?: string | null; readonly provider: "plugin" | "builtin" | "none";
  readonly missingPluginSlug: string; readonly errorCode?: DesktopErrorCode;
}
export interface EdgeQuickCaptureResult {
  readonly ok: boolean; readonly code?: QuickCaptureResultCode; readonly route?: string;
  readonly notePath?: string; readonly missingPluginSlug?: string;
  readonly errorCode?: DesktopErrorCode; readonly rawDetail?: string;
}
export interface WatchFolderPreset {
  readonly id: string; readonly label: string; readonly localDir: string; readonly exists: boolean;
  readonly defaultRemotePrefix: string; readonly syncMode: WatchFolderSyncMode; readonly stabilityWindowMs: number;
}
export interface WatchFolderConfig {
  readonly id: string; readonly serverId: string; readonly spaceSlug: string; readonly localDir: string;
  readonly remotePrefix?: string; readonly syncMode?: WatchFolderSyncMode; readonly maxFileBytes?: number;
  readonly stabilityWindowMs?: number; readonly enabled: boolean; readonly syncedCount?: number;
  readonly lastSyncedAt?: string; readonly lastError?: string;
}
export interface AddWatchFolderShellInput {
  readonly serverId: string; readonly spaceSlug: string; readonly remotePrefix?: string; readonly localDir?: string;
  readonly syncMode?: WatchFolderSyncMode; readonly maxFileBytes?: number;
  readonly stabilityWindowMs?: number; readonly enabled?: boolean;
}
export interface AddWatchFolderShellResult {
  readonly canceled: boolean; readonly folder?: WatchFolderConfig; readonly folders: readonly WatchFolderConfig[];
}
export interface WatchFolderSyncResult {
  readonly folderId: string; readonly ok?: boolean; readonly uploaded: number; readonly skipped: number;
  readonly failed?: number; readonly deferredUnstable?: number; readonly errors?: readonly string[];
}
export interface OidcLoginResult {
  readonly ok: boolean; readonly errorCode?: DesktopErrorCode; readonly rawDetail?: string; readonly error?: string;
}
export interface DesktopAppPreferences {
  readonly launchAtLogin: boolean; readonly minimizeToTray: boolean;
  readonly crashReportingEnabled: boolean; readonly telemetryEnabled: boolean;
  readonly themeSource?: ThemeSourcePreference; readonly showTopChrome?: boolean;
  readonly quickCaptureEnabled?: boolean; readonly notificationsEnabled?: boolean;
  readonly notifyOnlyWhenUnfocused?: boolean; readonly notifyApprovals?: boolean;
  readonly notifyAgentEvents?: boolean; readonly notifyMeetings?: boolean; readonly notifyWatchFolder?: boolean;
  readonly autoUpdateEnabled?: boolean; readonly offlineMode?: boolean; readonly customUpdateFeedUrl?: string;
}
export type DesktopAppPreferencesPatch = Partial<DesktopAppPreferences>;
export interface ChromeActionInput {
  readonly action:
    | "back" | "forward" | "reload" | "force-reload" | "open-launcher"
    | "open-prefs" | "open-quick-capture" | "open-feedback" | "switch-server";
  readonly serverId?: string;
}
export interface ChromeStateIPC {
  readonly serverId: string | null; readonly serverTitle: string; readonly serverOrigin: string | null;
  readonly envColor?: ServerEnvColor; readonly hasPinnedCert: boolean;
  readonly canGoBack: boolean; readonly canGoForward: boolean; readonly isLoading: boolean;
  readonly computeEnabled: boolean; readonly wsState: WsStateKind; readonly activeSlots: number;
  readonly themeSource: ThemeSourcePreference; readonly shouldUseDarkColors: boolean;
  readonly locale: string; readonly platform: string;
}
export interface ShellRouteEventIPC {
  readonly path: ShellRoutePath; readonly tab?: string; readonly toggle?: boolean; readonly modal?: "feedback";
}
export interface PendingPairPreview {
  readonly orgName?: string; readonly username?: string; readonly displayName?: string;
  readonly origin?: string; readonly expiresAt?: string;
}
export interface PendingPairState {
  readonly origin: string; readonly code?: string; readonly fingerprint?: string; readonly receivedAt: string;
  readonly preview?: PendingPairPreview; readonly previewError?: DesktopErrorCode;
}
export interface OfflineShellState {
  readonly serverId: string | null; readonly serverName: string; readonly serverUrl: string;
  readonly errorCode?: number; readonly errorDescription?: string; readonly failedAt: string;
}
export interface NotifyNativeInput {
  readonly title: string; readonly body: string; readonly routePath?: string;
  readonly tag?: string; readonly force?: boolean;
}
export interface QuickCaptureContextIPC {
  readonly serverName: string; readonly serverOrigin: string; readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean; readonly locale: string;
  readonly hasClipboardText: boolean; readonly hasClipboardImage: boolean;
}
export interface QuickCaptureClipboardIPC { readonly text?: string; readonly imageDataUrl?: string; }
export interface QuickCaptureSubmitInput {
  readonly mode: QuickCaptureMode; readonly text: string; readonly title?: string;
  readonly spaceSlug?: string; readonly includeImage?: boolean;
}
export interface QuickCaptureSubmitResult {
  readonly ok: boolean; readonly code?: QuickCaptureResultCode; readonly errorCode?: DesktopErrorCode;
  readonly rawDetail?: string; readonly message?: string; readonly error?: string;
}
export interface TrayMenuState {
  readonly brandName: string; readonly servers: readonly ServerSummary[]; readonly activeServerId: string | null;
  readonly computeNode: ComputeNodeSnapshot; readonly updateState?: DesktopUpdateState; readonly locale?: string;
}
export interface TrayMenuActions {
  readonly onOpenWorkbench: () => void; readonly onOpenQuickCapture?: () => void;
  readonly onStartMeetingRecording?: () => void; readonly onOpenServerLauncher?: () => void;
  readonly onOpenPreferences?: () => void; readonly onOpenFeedback?: () => void;
  readonly onCheckForUpdates?: () => void; readonly onInstallUpdate?: () => void;
  readonly onSwitchServer: (serverId: string) => void; readonly onToggleComputeNode: (enable: boolean) => void;
  readonly onQuit: () => void;
}
export interface TrayRuntimeDeps {
  readonly TrayClass: new (image: unknown) => Tray | TrayLike;
  readonly MenuApi: MenuApiLike;
  readonly createIcon: () => NativeImage | NativeImageLike | string;
  readonly platform?: NodeJS.Platform;
}
export interface PkcePair { readonly codeVerifier: string; readonly codeChallenge: string; }
export interface DesktopOidcExchangeInput {
  readonly serverId: string; readonly origin: string; readonly code: string; readonly codeVerifier: string;
}
export interface StartDesktopOidcOptions {
  readonly serverId: string; readonly origin: string; readonly providerSlug: string; readonly timeoutMs?: number;
  readonly openExternal: (url: string) => Promise<void>;
  readonly exchangeCode: (input: DesktopOidcExchangeInput) => Promise<OidcLoginResult>;
}
export type OidcLoopbackErrorKind =
  | "expired" | "missing_params" | "invalid_origin" | "origin_mismatch" | "exchange_failed";
export interface ParsedFDBDeepLink {
  readonly raw: string; readonly canonicalUri: string; readonly space: string; readonly provider: string;
  readonly kind: string; readonly id: string; readonly anchor?: string; readonly routePath: string;
}
export interface ParsedFDBPairDeepLink {
  readonly raw: string; readonly origin: string; readonly code?: string; readonly fingerprint?: string;
}
export interface ParsedFDBAuthCallbackDeepLink { readonly raw: string; readonly origin: string; readonly code: string; }
export type ClassifiedFDBDeepLink =
  | { readonly kind: "pair"; readonly pair: ParsedFDBPairDeepLink }
  | { readonly kind: "auth-callback"; readonly authCallback: ParsedFDBAuthCallbackDeepLink }
  | { readonly kind: "resource"; readonly resource: ParsedFDBDeepLink };
export interface EdgeReadyAnnouncement {
  readonly ready: boolean; readonly ipc: string; readonly protocol_version: number;
  readonly app_version: string; readonly sidecar_version: string;
}
export interface EdgeHealthResponse {
  readonly status: string; readonly protocol_version: number; readonly app_version: string;
  readonly sidecar_version: string; readonly tls_provider: string; readonly credential_backend: string;
}
export interface EdgeEventMessage {
  readonly eventSeq?: number; readonly kind: string; readonly timestamp: string; readonly payload: unknown;
}
export interface EdgeLogEntry {
  readonly timestamp: string; readonly level: "info" | "warn" | "error";
  readonly category: string; readonly message: string;
}
export interface EdgeUnexpectedExitInfo {
  readonly code: number | null; readonly signal: NodeJS.Signals | null; readonly recentLogs: readonly EdgeLogEntry[];
}
export interface EdgeSupervisorOptions {
  readonly appVersion: string; readonly dataDir: string; readonly fileCacheDir?: string;
  readonly ipcPath?: string; readonly binaryPath?: string; readonly fileKeystore?: boolean;
  readonly strictVersionCheck?: boolean; readonly readyTimeoutMs?: number; readonly shutdownTimeoutMs?: number;
  readonly ipcMaxSockets?: number; readonly audioLevelThrottleMs?: number; readonly localRunEventBatchMs?: number;
  readonly isPackaged?: boolean; readonly autoRestartOnCrash?: boolean; readonly maxCrashRestarts?: number;
  readonly crashBackoffBaseMs?: number; readonly sseReconnectBaseMs?: number;
  readonly maxIpcResponseBytes?: number; readonly maxSseBufferBytes?: number;
  readonly onRestarted?: () => void | Promise<void>;
  readonly onUnexpectedExit?: (info: EdgeUnexpectedExitInfo) => void;
  readonly logger?: DesktopLoggerLike;
}
export interface PersistedShellState {
  deviceId: string; activeServerId: string | null; servers: ServerSummary[];
  preferences: DesktopAppPreferences; capabilities: LocalCapabilities; allowedRoots: string[];
  companionMode?: CompanionPolicyMode; companionLockedServerId?: string | null;
}
export interface FDBaseDesktopAppOptions {
  readonly userDataDir?: string; readonly shellPreloadPath?: string; readonly remotePreloadPath?: string;
  readonly quickCapturePreloadPath?: string; readonly launcherDir?: string; readonly edgeSupervisor?: unknown;
  readonly autoUpdater?: AutoUpdaterLike; readonly logger?: DesktopLoggerLike; readonly disableEdgeSidecar?: boolean;
  readonly seedDefaultLocalServer?: boolean; readonly maxActiveServerViews?: number;
  readonly maxCacheFileBytes?: number; readonly maxFileCacheBytes?: number;
  readonly audioChunkThresholdBytes?: number; readonly fetchFn?: typeof globalThis.fetch;
}
