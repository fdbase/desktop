import type { ComputeNodeSnapshot } from "./compute-node.js";
import type {
  AllowedRootsSnapshot,
  BindNodeCredentialsInput,
  CacheAndOpenFileInput,
  CacheAndOpenFileResult,
  ClearFileCacheResultIPC,
  CompanionStatusIPC,
  CompanionSyncResultIPC,
  ContextBridgeLike,
  FileCacheStatsIPC,
  IpcRendererLike,
  LocalIntelligenceDiscoveryResult,
  LocalRunEventIPC,
  LocalRunSyncStatusIPC,
  LocalCapabilities,
  LocalCapabilitiesPatch,
  NodeBindingStatus,
  NotifyNativeInput,
  OidcLoginResult,
  RespondLocalPermissionInput,
  RetrySpooledAudioResult,
  SaveSpooledAudioInput,
  SelectAllowedRootResult,
  ServerMetaIPC,
  ServerTrustLevel,
  SpooledAudioEntry,
  StartLocalRunRequest,
  StartLocalRunResult,
  SyncCompanionInput,
  TaskExecutorStatusIPC,
} from "./ipc-types.js";
import { createRemotePreloadBridge, REMOTE_IPC_CHANNELS } from "./preload-remote.js";
import type { ParsedFDBDeepLink } from "./security.js";
import type { ServerProbeResult, ServerSummary } from "./servers.js";

/**
 * Strictly allowlisted IPC channels between sandboxed renderers and Electron main process.
 * In production Electron (`sandbox: true`), the shell uses `dist/preload-shell.cjs`
 * (`SHELL_IPC_CHANNELS`) and remote server views use `dist/preload-remote.cjs`
 * (`REMOTE_IPC_CHANNELS`). This module preserves `IPC_CHANNELS`, `createPreloadBridge`,
 * and `exposeDesktopBridge` for backwards compatibility and unit tests.
 */
export const IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: REMOTE_IPC_CHANNELS.GET_APP_INFO,
  LIST_SERVERS: "fdbase:servers:list",
  GET_ACTIVE_SERVER: REMOTE_IPC_CHANNELS.GET_ACTIVE_SERVER,
  GET_SERVER_META: REMOTE_IPC_CHANNELS.GET_SERVER_META,
  SWITCH_SERVER: "fdbase:servers:switch",
  PROBE_SERVER: "fdbase:servers:probe",
  OPEN_SERVER_LAUNCHER: REMOTE_IPC_CHANNELS.OPEN_SERVER_LAUNCHER,
  OPEN_DESKTOP_PREFERENCES: REMOTE_IPC_CHANNELS.OPEN_DESKTOP_PREFERENCES,
  START_OIDC_LOGIN: REMOTE_IPC_CHANNELS.START_OIDC_LOGIN,
  REDEEM_OIDC_CODE: REMOTE_IPC_CHANNELS.REDEEM_OIDC_CODE,
  GET_COMPUTE_STATUS: REMOTE_IPC_CHANNELS.GET_COMPUTE_STATUS,
  SET_COMPUTE_ENABLED: REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED,
  GET_TASK_EXECUTOR_STATUS: REMOTE_IPC_CHANNELS.GET_TASK_EXECUTOR_STATUS,
  LIST_ALLOWED_ROOTS: REMOTE_IPC_CHANNELS.LIST_ALLOWED_ROOTS,
  REMOVE_ALLOWED_ROOT: REMOTE_IPC_CHANNELS.REMOVE_ALLOWED_ROOT,
  SELECT_ALLOWED_ROOT: REMOTE_IPC_CHANNELS.SELECT_ALLOWED_ROOT,
  GET_LOCAL_CAPABILITIES: REMOTE_IPC_CHANNELS.GET_LOCAL_CAPABILITIES,
  SET_LOCAL_CAPABILITIES: REMOTE_IPC_CHANNELS.SET_LOCAL_CAPABILITIES,
  DISCOVER_LOCAL_INTELLIGENCE: REMOTE_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
  BIND_NODE_CREDENTIALS: REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS,
  GET_NODE_BINDING_STATUS: REMOTE_IPC_CHANNELS.GET_NODE_BINDING_STATUS,
  START_LOCAL_RUN: REMOTE_IPC_CHANNELS.START_LOCAL_RUN,
  STEER_LOCAL_RUN: REMOTE_IPC_CHANNELS.STEER_LOCAL_RUN,
  CANCEL_LOCAL_RUN: REMOTE_IPC_CHANNELS.CANCEL_LOCAL_RUN,
  RESPOND_LOCAL_PERMISSION: REMOTE_IPC_CHANNELS.RESPOND_LOCAL_PERMISSION,
  GET_COMPANION_STATUS: REMOTE_IPC_CHANNELS.GET_COMPANION_STATUS,
  SYNC_COMPANION: REMOTE_IPC_CHANNELS.SYNC_COMPANION,
  UNSYNC_COMPANION: REMOTE_IPC_CHANNELS.UNSYNC_COMPANION,
  OPEN_EXTERNAL: REMOTE_IPC_CHANNELS.OPEN_EXTERNAL,
  CACHE_AND_OPEN_FILE: REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE,
  GET_FILE_CACHE_STATS: REMOTE_IPC_CHANNELS.GET_FILE_CACHE_STATS,
  CLEAR_FILE_CACHE: REMOTE_IPC_CHANNELS.CLEAR_FILE_CACHE,
  SPOOL_MEETING_AUDIO: REMOTE_IPC_CHANNELS.SPOOL_MEETING_AUDIO,
  LIST_SPOOLED_AUDIO: REMOTE_IPC_CHANNELS.LIST_SPOOLED_AUDIO,
  RETRY_SPOOLED_AUDIO: REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
  DELETE_SPOOLED_AUDIO: REMOTE_IPC_CHANNELS.DELETE_SPOOLED_AUDIO,
  NOTIFY_NATIVE: REMOTE_IPC_CHANNELS.NOTIFY_NATIVE,
  EVENT_DEEP_LINK: REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK,
  EVENT_COMPUTE_STATE: REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE,
  EVENT_TASK_EXECUTOR_STATE: REMOTE_IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE,
  EVENT_LOCAL_RUN: REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN,
  EVENT_LOCAL_RUN_SYNC_STATUS: REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_SYNC_STATUS,
  EVENT_TOP_CHROME_STATE: REMOTE_IPC_CHANNELS.EVENT_TOP_CHROME_STATE,
} as const);

export interface DesktopAppInfo {
  readonly version: string;
  readonly platform: string;
  readonly arch: string;
  readonly shellMode: "hardened-light-shell";
  readonly hostname: string;
  readonly deviceId: string;
  readonly serverId: string | null;
  readonly serverOrigin: string | null;
  readonly serverAlias: string | null;
  readonly trustLevel: ServerTrustLevel;
  readonly hasTopChrome?: boolean;
  readonly isFullScreen?: boolean;
}

export interface FDBaseDesktopBridge {
  readonly getAppInfo: () => Promise<DesktopAppInfo>;
  readonly listServers: () => Promise<ServerSummary[]>;
  readonly getActiveServer: () => Promise<ServerSummary | null>;
  readonly getServerMeta: () => Promise<ServerMetaIPC | null>;
  readonly switchServer: (serverId: string) => Promise<ServerSummary>;
  readonly probeServer: (serverIdOrUrl: string) => Promise<ServerProbeResult>;
  readonly openServerLauncher: () => Promise<boolean>;
  readonly showServerSwitcher: () => Promise<boolean>;
  readonly openDesktopPreferences: () => Promise<boolean>;
  readonly startOIDCLogin: (providerSlug: string) => Promise<OidcLoginResult>;
  readonly redeemManualOidcCode: (code: string) => Promise<OidcLoginResult>;
  readonly getComputeNodeStatus: () => Promise<ComputeNodeSnapshot>;
  readonly setComputeNodeEnabled: (enabled: boolean) => Promise<ComputeNodeSnapshot>;
  readonly getTaskExecutorStatus: () => Promise<TaskExecutorStatusIPC>;
  readonly listAllowedRoots: () => Promise<AllowedRootsSnapshot>;
  readonly removeAllowedRoot: (dirPath: string) => Promise<AllowedRootsSnapshot>;
  readonly selectAllowedRoot: () => Promise<SelectAllowedRootResult>;
  readonly getLocalCapabilities: () => Promise<LocalCapabilities>;
  readonly setLocalCapabilities: (patch: LocalCapabilitiesPatch) => Promise<LocalCapabilities>;
  readonly discoverLocalIntelligence: () => Promise<LocalIntelligenceDiscoveryResult>;
  readonly bindNodeCredentials: (input: BindNodeCredentialsInput) => Promise<NodeBindingStatus>;
  readonly getNodeBindingStatus: () => Promise<NodeBindingStatus>;
  readonly startLocalRun: (request: StartLocalRunRequest) => Promise<StartLocalRunResult>;
  readonly steerLocalRun: (runId: string, prompt: string) => Promise<boolean>;
  readonly cancelLocalRun: (runId: string, reason?: string) => Promise<boolean>;
  readonly respondLocalPermission: (input: RespondLocalPermissionInput) => Promise<boolean>;
  readonly onLocalRunEvent: (listener: (event: LocalRunEventIPC) => void) => () => void;
  readonly onLocalRunSyncStatus: (
    listener: (status: LocalRunSyncStatusIPC) => void,
  ) => () => void;
  readonly getCompanionStatus: () => Promise<CompanionStatusIPC>;
  readonly syncCompanion: (input?: SyncCompanionInput) => Promise<CompanionSyncResultIPC>;
  readonly unsyncCompanion: (targets?: readonly string[]) => Promise<CompanionSyncResultIPC>;
  readonly openExternal: (url: string) => Promise<boolean>;
  readonly cacheAndOpenFile: (input: CacheAndOpenFileInput) => Promise<CacheAndOpenFileResult>;
  readonly getFileCacheStats: () => Promise<FileCacheStatsIPC>;
  readonly clearFileCache: () => Promise<ClearFileCacheResultIPC>;
  readonly spoolMeetingAudio: (input: SaveSpooledAudioInput) => Promise<SpooledAudioEntry>;
  readonly listSpooledAudio: () => Promise<readonly SpooledAudioEntry[]>;
  readonly retrySpooledAudio: (id: string) => Promise<RetrySpooledAudioResult>;
  readonly deleteSpooledAudio: (id: string) => Promise<boolean>;
  readonly notifyNative: (payload: NotifyNativeInput) => Promise<boolean>;
  readonly onDeepLink: (listener: (link: ParsedFDBDeepLink) => void) => () => void;
  readonly onComputeNodeState: (listener: (snapshot: ComputeNodeSnapshot) => void) => () => void;
  readonly onTaskExecutorState: (listener: (snapshot: TaskExecutorStatusIPC) => void) => () => void;
  readonly onTopChromeChange: (
    listener: (state: { readonly hasTopChrome: boolean; readonly isFullScreen: boolean }) => void,
  ) => () => void;
}

/**
 * Constructs a typed preload bridge object compatible with existing unit tests.
 */
export function createPreloadBridge(ipcRenderer: IpcRendererLike): FDBaseDesktopBridge {
  const remote = createRemotePreloadBridge(ipcRenderer);
  return Object.freeze({
    ...remote,
    listServers: () => ipcRenderer.invoke(IPC_CHANNELS.LIST_SERVERS) as Promise<ServerSummary[]>,
    switchServer: (serverId: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(IPC_CHANNELS.SWITCH_SERVER, serverId.trim()) as Promise<ServerSummary>;
    },
    probeServer: (serverIdOrUrl: string) => {
      if (typeof serverIdOrUrl !== "string" || !serverIdOrUrl.trim()) {
        return Promise.reject(new Error("serverIdOrUrl must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        IPC_CHANNELS.PROBE_SERVER,
        serverIdOrUrl.trim(),
      ) as Promise<ServerProbeResult>;
    },
  });
}

export function exposeDesktopBridge(
  contextBridge: ContextBridgeLike,
  ipcRenderer: IpcRendererLike,
): FDBaseDesktopBridge {
  const bridge = createPreloadBridge(ipcRenderer);
  contextBridge.exposeInMainWorld("fdbaseDesktop", bridge);
  return bridge;
}
