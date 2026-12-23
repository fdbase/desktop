export interface IpcRendererEventLike { readonly senderId?: number; }
export interface IpcMainInvokeEventLike {
  readonly senderFrame: { readonly url: string } | null;
  readonly sender?: { readonly id?: number; getURL?(): string };
}
export interface IpcRendererLike {
  invoke(channel: string, ...args: unknown[]): Promise<unknown>;
  on(channel: string, listener: (event: IpcRendererEventLike, ...args: unknown[]) => void): void;
  removeListener(channel: string, listener: (event: IpcRendererEventLike, ...args: unknown[]) => void): void;
}
export interface ContextBridgeLike { exposeInMainWorld(apiKey: string, api: unknown): void; }

export type ServerTrustLevel = "standard" | "trusted";
export type ServerEnvColor = "prod" | "personal" | "dev";
export type ThemeSourcePreference = "system" | "light" | "dark";
export type AudioCaptureMode = "mic" | "system_and_mic";
export type QuickCaptureMode = "note" | "agent" | "task";
export type ShellRoutePath = "/" | "/confirm-pair" | "/offline" | "/preferences";
export type WsStateKind = "disconnected" | "connecting" | "connected" | "backoff" | "closing";

export interface DesktopAppInfo {
  readonly version: string;
  readonly platform: string;
  readonly arch: string;
  readonly shellMode?: string;
  readonly hostname?: string;
  readonly deviceId?: string;
  readonly serverId?: string | null;
  readonly serverAlias?: string | null;
  readonly serverOrigin?: string | null;
  readonly trustLevel?: ServerTrustLevel;
  readonly hasTopChrome?: boolean;
  readonly isFullScreen?: boolean;
  readonly edgeSidecarVersion?: string;
}

export interface ServerSummary {
  readonly id: string;
  readonly name: string;
  readonly alias?: string;
  readonly url: string;
  readonly envColor?: ServerEnvColor;
  readonly trustLevel: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string;
  readonly hasToken: boolean;
  readonly brandName?: string;
  readonly serverVersion?: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AddServerInput {
  readonly id?: string;
  readonly name: string;
  readonly alias?: string;
  readonly url: string;
  readonly apiToken?: string;
  readonly envColor?: ServerEnvColor;
  readonly trustLevel?: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string;
  readonly brandName?: string;
  readonly serverVersion?: string;
  readonly setActive?: boolean;
}

export interface UpdateServerInput {
  readonly name?: string;
  readonly alias?: string;
  readonly url?: string;
  readonly envColor?: ServerEnvColor | null;
  readonly trustLevel?: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string | null;
}

export interface ServerMetaIPC {
  readonly serverId: string;
  readonly serverOrigin: string;
  readonly serverAlias: string;
  readonly envColor?: ServerEnvColor;
  readonly trustLevel: ServerTrustLevel;
  readonly hasPinnedCert: boolean;
}

export interface ProbeServerOptions {
  readonly pinnedCertSpkiSha256?: string;
  readonly force?: boolean;
  readonly timeoutMs?: number;
}

export interface ServerProbeResult {
  readonly ok: boolean;
  readonly url: string;
  readonly status?: number;
  readonly latencyMs: number;
  readonly brandName?: string;
  readonly serverVersion?: string;
  readonly error?: string;
  readonly certError?: boolean;
}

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

export interface AllowedRootsSnapshot {
  readonly allowedRoots: readonly string[];
  readonly count: number;
  readonly failClosed: boolean;
}
export interface SelectAllowedRootResult {
  readonly canceled: boolean;
  readonly selectedPath?: string;
  readonly snapshot: AllowedRootsSnapshot;
}
export interface ComputeNodeSnapshot {
  readonly state: string;
  readonly enabled: boolean;
  readonly slug?: string;
  readonly status?: string;
  readonly maxSlots: number;
  readonly activeSlots: number;
  readonly lastError?: string;
}

export interface DiscoveredCliAgent {
  readonly id: string;
  readonly display_name: string;
  readonly binary: string;
  readonly available: boolean;
  readonly version?: string;
  readonly protocol: string;
  readonly auth_ready: boolean;
  readonly capabilities: readonly string[];
}
export interface DiscoveredLocalModelServer {
  readonly engine: string;
  readonly base_url: string;
  readonly protocol: string;
  readonly status: string;
  readonly latency_ms?: number;
  readonly models: readonly string[];
}
export interface LocalIntelligenceDiscoveryResult {
  readonly discovered_at: string;
  readonly installed_agents: readonly DiscoveredCliAgent[];
  readonly cli_agents: readonly DiscoveredCliAgent[];
  readonly local_models: readonly DiscoveredLocalModelServer[];
}

export interface BindNodeCredentialsInput { readonly slug: string; readonly nodeToken: string; }
export interface NodeBindingStatus {
  readonly bound: boolean;
  readonly serverId: string | null;
  readonly nodeSlug?: string;
  readonly wsState: WsStateKind;
}

export interface AudioDeviceInfo {
  readonly id: string;
  readonly name: string;
  readonly isDefault: boolean;
  readonly sampleRate: number;
  readonly channels: number;
  readonly kind: "input" | "system_loopback";
}
export interface NativeRecordingStartInput {
  readonly title?: string;
  readonly spaceSlug?: string;
  readonly deviceName?: string;
  readonly captureMode?: AudioCaptureMode;
  readonly encodeFlac?: boolean;
}
export interface NativeRecordingStatus {
  readonly active: boolean;
  readonly sessionId?: string;
  readonly captureMode?: AudioCaptureMode;
  readonly wavPath?: string;
  readonly tccPermissionSuspected: boolean;
}
export interface NativeRecordingStopResult {
  readonly sessionId: string;
  readonly wavPath: string;
  readonly flacPath?: string;
  readonly durationMs: number;
  readonly sizeBytes: number;
  readonly tccPermissionSuspected: boolean;
}
export interface RecordingLevelFrame {
  readonly sessionId: string;
  readonly rmsLinear: number;
  readonly rmsDbfs: number;
  readonly peakLinear: number;
  readonly speechDetected: boolean;
  readonly consecutiveSilentMs: number;
  readonly tccPermissionSuspected: boolean;
  readonly timestampMs: number;
}
export interface SpooledAudioEntry {
  readonly id: string;
  readonly serverId: string;
  readonly title: string;
  readonly spaceSlug?: string;
  readonly mimeType: string;
  readonly filename: string;
  readonly sizeBytes: number;
  readonly durationMs?: number;
  readonly captureMode: AudioCaptureMode;
  readonly createdAt: string;
}

export interface WatchFolderConfig {
  readonly id: string;
  readonly serverId: string;
  readonly spaceSlug: string;
  readonly localDir: string;
  readonly remotePrefix?: string;
  readonly enabled: boolean;
  readonly syncedCount?: number;
}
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
export interface WatchFolderSyncResult {
  readonly folderId: string;
  readonly uploaded: number;
  readonly skipped: number;
  readonly errors?: readonly string[];
}

export interface OidcLoginResult { readonly ok: boolean; readonly error?: string; }
export interface DesktopAppPreferences {
  readonly launchAtLogin: boolean;
  readonly minimizeToTray: boolean;
  readonly themeSource?: ThemeSourcePreference;
  readonly showTopChrome?: boolean;
  readonly quickCaptureEnabled?: boolean;
  readonly notificationsEnabled?: boolean;
}
export type DesktopAppPreferencesPatch = Partial<DesktopAppPreferences>;

export interface ChromeActionInput {
  readonly action: "back" | "forward" | "reload" | "force-reload" | "open-launcher" | "open-prefs" | "switch-server";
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
  readonly wsState: WsStateKind;
  readonly activeSlots: number;
  readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
  readonly platform: string;
}
export interface ShellRouteEventIPC { readonly path: ShellRoutePath; readonly tab?: string; }
export interface PendingPairState { readonly origin: string; readonly code?: string; readonly fingerprint?: string; readonly receivedAt: string; }
export interface OfflineShellState {
  readonly serverId: string | null;
  readonly serverName: string;
  readonly serverUrl: string;
  readonly errorCode?: number;
  readonly errorDescription?: string;
  readonly failedAt: string;
}
export interface NotifyNativeInput { readonly title: string; readonly body: string; readonly routePath?: string; readonly tag?: string; readonly force?: boolean; }
export interface QuickCaptureContextIPC {
  readonly serverName: string;
  readonly serverOrigin: string;
  readonly themeSource: ThemeSourcePreference;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
  readonly hasClipboardText: boolean;
  readonly hasClipboardImage: boolean;
}
export interface QuickCaptureClipboardIPC { readonly text?: string; readonly imageDataUrl?: string; }
export interface QuickCaptureSubmitInput {
  readonly mode: QuickCaptureMode;
  readonly text: string;
  readonly title?: string;
  readonly spaceSlug?: string;
  readonly includeImage?: boolean;
}
export interface QuickCaptureSubmitResult { readonly ok: boolean; readonly message?: string; readonly error?: string; }
