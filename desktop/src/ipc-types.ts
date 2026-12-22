import type {
  DiscoveredCliAgent,
  DiscoveredLocalModelServer,
  LocalCliAgentId,
  LocalCliAgentProtocol,
  LocalIntelligenceDiscoveryResult,
  LocalModelEngineId,
} from "./local-discovery.js";

export type {
  DiscoveredCliAgent,
  DiscoveredLocalModelServer,
  LocalCliAgentId,
  LocalCliAgentProtocol,
  LocalIntelligenceDiscoveryResult,
  LocalModelEngineId,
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

export interface DesktopAppPreferences {
  readonly launchAtLogin: boolean;
  readonly minimizeToTray: boolean;
}

export type DesktopAppPreferencesPatch = Partial<DesktopAppPreferences>;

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
