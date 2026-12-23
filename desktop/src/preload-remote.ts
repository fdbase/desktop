/**
 * Sandboxed least-privilege preload script attached ONLY to remote FDBase server
 * `WebContentsView` instances. Compiled as standalone CommonJS (`dist/preload-remote.cjs`)
 * with ZERO local runtime `require()` calls so Electron `sandbox: true` loads it
 * synchronously without ESM failures (ADR-03).
 *
 * Security boundary: NEVER exposes cross-server CRUD/switching write APIs
 * (`addServer`, `removeServer`, `switchServer`, `listServers`, `confirmPair`).
 */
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
  SpooledAudioEntry,
  StartLocalRunRequest,
  StartLocalRunResult,
  SyncCompanionInput,
  TaskExecutorStatusIPC,
} from "./ipc-types.js";
import type { DesktopAppInfo } from "./preload.js";
import type { ParsedFDBDeepLink } from "./security.js";
import type { ServerSummary } from "./servers.js";

const PRELOAD_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

function validateNonEmptyString(val: unknown, name: string): string {
  if (typeof val !== "string" || !val.trim()) {
    throw new Error(`${name} must be a non-empty string`);
  }
  return val.trim();
}

function validateAllowedRootArg(dirPath: string): string {
  const trimmed = validateNonEmptyString(dirPath, "dirPath");
  if (PRELOAD_CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error("dirPath must not contain control characters");
  }
  const segments = trimmed.split(/[\\/]+/);
  if (segments.some((seg) => seg === "..")) {
    throw new Error('dirPath must not contain ".." traversal segments');
  }
  return trimmed;
}

function sanitizeToolGroupsPatch(rawPatch: unknown): LocalCapabilitiesPatch {
  if (!rawPatch || typeof rawPatch !== "object" || Array.isArray(rawPatch)) {
    throw new Error("toolGroups patch must be a plain object");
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

export const REMOTE_IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: "fdbase:app:info",
  GET_ACTIVE_SERVER: "fdbase:servers:active",
  GET_SERVER_META: "fdbase:server:meta",
  OPEN_SERVER_LAUNCHER: "fdbase:servers:open-launcher",
  OPEN_DESKTOP_PREFERENCES: "fdbase:shell:open-preferences",
  START_OIDC_LOGIN: "fdbase:auth:oidc-start",
  REDEEM_OIDC_CODE: "fdbase:auth:oidc-redeem",
  GET_COMPUTE_STATUS: "fdbase:compute:status",
  SET_COMPUTE_ENABLED: "fdbase:compute:set-enabled",
  GET_TASK_EXECUTOR_STATUS: "fdbase:compute:executor-status",
  LIST_ALLOWED_ROOTS: "fdbase:compute:allowed-roots:list",
  REMOVE_ALLOWED_ROOT: "fdbase:compute:allowed-roots:remove",
  SELECT_ALLOWED_ROOT: "fdbase:compute:allowed-roots:select",
  GET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:get",
  SET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:set",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:discover-local-intelligence",
  BIND_NODE_CREDENTIALS: "fdbase:compute:bind-credentials",
  GET_NODE_BINDING_STATUS: "fdbase:compute:binding-status",
  START_LOCAL_RUN: "fdbase:harness:start-run",
  STEER_LOCAL_RUN: "fdbase:harness:steer-run",
  CANCEL_LOCAL_RUN: "fdbase:harness:cancel-run",
  RESPOND_LOCAL_PERMISSION: "fdbase:harness:respond-permission",
  GET_COMPANION_STATUS: "fdbase:companion:status",
  SYNC_COMPANION: "fdbase:companion:sync",
  UNSYNC_COMPANION: "fdbase:companion:unsync",
  OPEN_EXTERNAL: "fdbase:shell:open-external",
  CACHE_AND_OPEN_FILE: "fdbase:files:cache-and-open",
  GET_FILE_CACHE_STATS: "fdbase:files:cache-stats",
  CLEAR_FILE_CACHE: "fdbase:files:cache-clear",
  SPOOL_MEETING_AUDIO: "fdbase:meetings:spool-audio",
  LIST_SPOOLED_AUDIO: "fdbase:meetings:spool-list",
  RETRY_SPOOLED_AUDIO: "fdbase:meetings:spool-retry",
  DELETE_SPOOLED_AUDIO: "fdbase:meetings:spool-delete",
  NOTIFY_NATIVE: "fdbase:notify:native",
  EVENT_DEEP_LINK: "fdbase:event:deep-link",
  EVENT_COMPUTE_STATE: "fdbase:event:compute-state",
  EVENT_TASK_EXECUTOR_STATE: "fdbase:event:executor-state",
  EVENT_LOCAL_RUN: "fdbase:event:local-run",
  EVENT_LOCAL_RUN_SYNC_STATUS: "fdbase:event:local-run-sync-status",
  EVENT_TOP_CHROME_STATE: "fdbase:event:top-chrome-state",
} as const);

export interface FDBaseRemoteDesktopBridge {
  readonly getAppInfo: () => Promise<DesktopAppInfo>;
  readonly getActiveServer: () => Promise<ServerSummary | null>;
  readonly getServerMeta: () => Promise<ServerMetaIPC | null>;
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

export function createRemotePreloadBridge(ipcRenderer: IpcRendererLike): FDBaseRemoteDesktopBridge {
  return Object.freeze({
    getAppInfo: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_APP_INFO) as Promise<DesktopAppInfo>,
    getActiveServer: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_ACTIVE_SERVER) as Promise<ServerSummary | null>,
    getServerMeta: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_SERVER_META) as Promise<ServerMetaIPC | null>,
    openServerLauncher: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    showServerSwitcher: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    openDesktopPreferences: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.OPEN_DESKTOP_PREFERENCES) as Promise<boolean>,
    startOIDCLogin: (providerSlug: string) => {
      try {
        const cleanSlug = validateNonEmptyString(providerSlug, "providerSlug");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.START_OIDC_LOGIN,
          cleanSlug,
        ) as Promise<OidcLoginResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    redeemManualOidcCode: (code: string) => {
      try {
        const cleanCode = validateNonEmptyString(code, "code");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.REDEEM_OIDC_CODE,
          cleanCode,
        ) as Promise<OidcLoginResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    getComputeNodeStatus: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_COMPUTE_STATUS) as Promise<ComputeNodeSnapshot>,
    setComputeNodeEnabled: (enabled: boolean) =>
      ipcRenderer.invoke(
        REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED,
        Boolean(enabled),
      ) as Promise<ComputeNodeSnapshot>,
    getTaskExecutorStatus: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_TASK_EXECUTOR_STATUS) as Promise<TaskExecutorStatusIPC>,
    listAllowedRoots: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.LIST_ALLOWED_ROOTS) as Promise<AllowedRootsSnapshot>,
    removeAllowedRoot: (dirPath: string) => {
      try {
        const clean = validateAllowedRootArg(dirPath);
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.REMOVE_ALLOWED_ROOT,
          clean,
        ) as Promise<AllowedRootsSnapshot>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    selectAllowedRoot: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.SELECT_ALLOWED_ROOT) as Promise<SelectAllowedRootResult>,
    getLocalCapabilities: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_LOCAL_CAPABILITIES) as Promise<LocalCapabilities>,
    setLocalCapabilities: (patch: LocalCapabilitiesPatch) => {
      try {
        const clean = sanitizeToolGroupsPatch(patch);
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.SET_LOCAL_CAPABILITIES,
          clean,
        ) as Promise<LocalCapabilities>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    discoverLocalIntelligence: () =>
      ipcRenderer.invoke(
        REMOTE_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
      ) as Promise<LocalIntelligenceDiscoveryResult>,
    bindNodeCredentials: (input: BindNodeCredentialsInput) => {
      try {
        if (!input || typeof input !== "object") {
          throw new Error("bindNodeCredentials requires an object");
        }
        const slug = validateNonEmptyString(input.slug, "slug");
        const nodeToken = validateNonEmptyString(input.nodeToken, "nodeToken");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS, {
          slug,
          nodeToken,
        }) as Promise<NodeBindingStatus>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    getNodeBindingStatus: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_NODE_BINDING_STATUS) as Promise<NodeBindingStatus>,
    startLocalRun: (request: StartLocalRunRequest) => {
      try {
        if (!request || typeof request !== "object") {
          throw new Error("startLocalRun requires a request object");
        }
        const runId = validateNonEmptyString(request.runId, "runId");
        const engine = validateNonEmptyString(request.engine, "engine");
        const prompt = validateNonEmptyString(request.prompt, "prompt");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.START_LOCAL_RUN, {
          runId,
          engine,
          prompt,
          ...(typeof request.conversationId === "string" && request.conversationId.trim()
            ? { conversationId: request.conversationId.trim() }
            : {}),
          ...(typeof request.leaseEpoch === "number" ? { leaseEpoch: request.leaseEpoch } : {}),
          ...(typeof request.externalMessageId === "string" && request.externalMessageId.trim()
            ? { externalMessageId: request.externalMessageId.trim() }
            : {}),
          ...(typeof request.cwd === "string" && request.cwd.trim()
            ? { cwd: validateAllowedRootArg(request.cwd) }
            : {}),
          ...(request.billingMode ? { billingMode: request.billingMode } : {}),
          ...(request.allowPersonalCliOptIn !== undefined
            ? { allowPersonalCliOptIn: Boolean(request.allowPersonalCliOptIn) }
            : {}),
          ...(typeof request.timeoutMs === "number" ? { timeoutMs: request.timeoutMs } : {}),
          ...(Array.isArray(request.args)
            ? { args: request.args.filter((a): a is string => typeof a === "string") }
            : {}),
        }) as Promise<StartLocalRunResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    steerLocalRun: (runId: string, prompt: string) => {
      try {
        const cleanRunId = validateNonEmptyString(runId, "runId");
        const cleanPrompt = validateNonEmptyString(prompt, "prompt");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.STEER_LOCAL_RUN,
          cleanRunId,
          cleanPrompt,
        ) as Promise<boolean>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    cancelLocalRun: (runId: string, reason?: string) => {
      try {
        const cleanRunId = validateNonEmptyString(runId, "runId");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.CANCEL_LOCAL_RUN,
          cleanRunId,
          typeof reason === "string" ? reason.trim() : undefined,
        ) as Promise<boolean>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    respondLocalPermission: (input: RespondLocalPermissionInput) => {
      try {
        if (!input || typeof input !== "object") {
          throw new Error("respondLocalPermission requires an object");
        }
        const runId = validateNonEmptyString(input.runId, "runId");
        const requestId = validateNonEmptyString(input.requestId, "requestId");
        const decision = validateNonEmptyString(input.decision, "decision");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.RESPOND_LOCAL_PERMISSION, {
          runId,
          requestId,
          decision,
          ...(typeof input.reason === "string" ? { reason: input.reason.trim() } : {}),
          ...(typeof input.nonce === "string" && input.nonce.trim()
            ? { nonce: input.nonce.trim() }
            : {}),
        }) as Promise<boolean>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    onLocalRunEvent: (listener: (event: LocalRunEventIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "runId" in payload && "kind" in payload) {
          listener(payload as LocalRunEventIPC);
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN, wrapped);
      };
    },
    onLocalRunSyncStatus: (listener: (status: LocalRunSyncStatusIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "runId" in payload && "status" in payload) {
          listener(payload as LocalRunSyncStatusIPC);
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_SYNC_STATUS, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_SYNC_STATUS, wrapped);
      };
    },
    getCompanionStatus: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_COMPANION_STATUS) as Promise<CompanionStatusIPC>,
    syncCompanion: (input?: SyncCompanionInput) =>
      ipcRenderer.invoke(
        REMOTE_IPC_CHANNELS.SYNC_COMPANION,
        input && typeof input === "object" ? input : {},
      ) as Promise<CompanionSyncResultIPC>,
    unsyncCompanion: (targets?: readonly string[]) =>
      ipcRenderer.invoke(
        REMOTE_IPC_CHANNELS.UNSYNC_COMPANION,
        Array.isArray(targets) ? targets.filter((t): t is string => typeof t === "string") : undefined,
      ) as Promise<CompanionSyncResultIPC>,
    openExternal: (url: string) => {
      if (typeof url !== "string" || !url.trim()) {
        return Promise.reject(new Error("url must be a non-empty string"));
      }
      return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.OPEN_EXTERNAL, url.trim()) as Promise<boolean>;
    },
    cacheAndOpenFile: (input: CacheAndOpenFileInput) => {
      if (!input || typeof input !== "object") {
        return Promise.reject(new Error("cacheAndOpenFile requires an input object"));
      }
      try {
        const cleanUrl = validateNonEmptyString(input.url, "url");
        const cleanFilename = validateNonEmptyString(input.filename, "filename");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE, {
          url: cleanUrl,
          filename: cleanFilename,
          ...(typeof input.sha256 === "string" && input.sha256.trim()
            ? { sha256: input.sha256.trim() }
            : {}),
          ...(input.revealOnly ? { revealOnly: true } : {}),
        }) as Promise<CacheAndOpenFileResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    getFileCacheStats: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.GET_FILE_CACHE_STATS) as Promise<FileCacheStatsIPC>,
    clearFileCache: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.CLEAR_FILE_CACHE) as Promise<ClearFileCacheResultIPC>,
    spoolMeetingAudio: (input: SaveSpooledAudioInput) => {
      try {
        if (!input || typeof input !== "object") {
          throw new Error("spoolMeetingAudio requires an input object");
        }
        const title = validateNonEmptyString(input.title, "title");
        const mimeType = validateNonEmptyString(input.mimeType, "mimeType");
        const audioBase64 = validateNonEmptyString(input.audioBase64, "audioBase64");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.SPOOL_MEETING_AUDIO, {
          ...(typeof input.id === "string" && input.id.trim() ? { id: input.id.trim() } : {}),
          title,
          ...(typeof input.spaceSlug === "string" && input.spaceSlug.trim()
            ? { spaceSlug: input.spaceSlug.trim() }
            : {}),
          mimeType,
          audioBase64,
          ...(typeof input.durationMs === "number" && Number.isFinite(input.durationMs)
            ? { durationMs: input.durationMs }
            : {}),
          ...(input.captureMode === "system_and_mic" || input.captureMode === "mic"
            ? { captureMode: input.captureMode }
            : {}),
        }) as Promise<SpooledAudioEntry>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    listSpooledAudio: () =>
      ipcRenderer.invoke(REMOTE_IPC_CHANNELS.LIST_SPOOLED_AUDIO) as Promise<
        readonly SpooledAudioEntry[]
      >,
    retrySpooledAudio: (id: string) => {
      try {
        const cleanId = validateNonEmptyString(id, "id");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
          cleanId,
        ) as Promise<RetrySpooledAudioResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    deleteSpooledAudio: (id: string) => {
      try {
        const cleanId = validateNonEmptyString(id, "id");
        return ipcRenderer.invoke(
          REMOTE_IPC_CHANNELS.DELETE_SPOOLED_AUDIO,
          cleanId,
        ) as Promise<boolean>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    notifyNative: (payload: NotifyNativeInput) => {
      try {
        if (!payload || typeof payload !== "object") {
          throw new Error("notifyNative requires a payload object");
        }
        const title = validateNonEmptyString(payload.title, "title");
        const body = validateNonEmptyString(payload.body, "body");
        return ipcRenderer.invoke(REMOTE_IPC_CHANNELS.NOTIFY_NATIVE, {
          title,
          body,
          ...(typeof payload.routePath === "string" && payload.routePath.trim()
            ? { routePath: payload.routePath.trim() }
            : {}),
          ...(typeof payload.tag === "string" && payload.tag.trim()
            ? { tag: payload.tag.trim() }
            : {}),
          ...(typeof payload.category === "string" && payload.category.trim()
            ? { category: payload.category.trim() }
            : {}),
          ...(payload.force ? { force: true } : {}),
        }) as Promise<boolean>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    onDeepLink: (listener: (link: ParsedFDBDeepLink) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "routePath" in payload) {
          listener(payload as ParsedFDBDeepLink);
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK, wrapped);
      };
    },
    onComputeNodeState: (listener: (snapshot: ComputeNodeSnapshot) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "state" in payload) {
          listener(payload as ComputeNodeSnapshot);
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, wrapped);
      };
    },
    onTaskExecutorState: (listener: (snapshot: TaskExecutorStatusIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "maxSlots" in payload && "activeSlots" in payload) {
          listener(payload as TaskExecutorStatusIPC);
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE, wrapped);
      };
    },
    onTopChromeChange: (
      listener: (state: { readonly hasTopChrome: boolean; readonly isFullScreen: boolean }) => void,
    ) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "hasTopChrome" in payload) {
          const obj = payload as { hasTopChrome?: unknown; isFullScreen?: unknown };
          listener({
            hasTopChrome: Boolean(obj.hasTopChrome),
            isFullScreen: Boolean(obj.isFullScreen),
          });
        }
      };
      ipcRenderer.on(REMOTE_IPC_CHANNELS.EVENT_TOP_CHROME_STATE, wrapped);
      return () => {
        ipcRenderer.removeListener(REMOTE_IPC_CHANNELS.EVENT_TOP_CHROME_STATE, wrapped);
      };
    },
  });
}

export function exposeRemoteBridge(
  contextBridge: ContextBridgeLike,
  ipcRenderer: IpcRendererLike,
): FDBaseRemoteDesktopBridge {
  const bridge = createRemotePreloadBridge(ipcRenderer);
  contextBridge.exposeInMainWorld("fdbaseDesktop", bridge);
  return bridge;
}

function bootstrapRemotePreloadIfInElectron(): void {
  if (
    typeof process !== "undefined" &&
    Boolean(process.versions && "electron" in process.versions) &&
    typeof require === "function"
  ) {
    const electron = require("electron") as {
      contextBridge: ContextBridgeLike;
      ipcRenderer: IpcRendererLike;
    };
    exposeRemoteBridge(electron.contextBridge, electron.ipcRenderer);
  }
}

bootstrapRemotePreloadIfInElectron();
