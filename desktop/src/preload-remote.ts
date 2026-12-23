/**
 * Sandboxed least-privilege preload script for remote FDBase server views (`dist/preload-remote.cjs`).
 * NEVER exposes cross-server CRUD, `addAllowedRoot`, or base64 `spoolMeetingAudio`.
 */
import type {
  AllowedRootsSnapshot, AudioDeviceInfo, BindNodeCredentialsInput, CacheOpenFileInput,
  CacheOpenFileResult, CompanionStatus, CompanionSyncInput, CompanionSyncResult,
  ComputeNodeSnapshot, ContextBridgeLike, DesktopAppInfo, DesktopUpdateState, FileCacheStats, IpcRendererLike,
  LocalCapabilities, LocalCapabilitiesPatch, LocalIntelligenceDiscoveryResult,
  LocalPermissionResponseInput, LocalRunEvent, LocalRunStartInput, LocalRunStartResult,
  LocalRunSyncStatus, NativeRecordingStartInput, NativeRecordingStatus, NativeRecordingStopResult,
  NodeBindingStatus, NotifyNativeInput, OidcLoginResult, RecordingLevelFrame,
  SelectAllowedRootResult, ServerMetaIPC, ServerSummary, SpooledAudioEntry,
  UpdateCheckOptions, UpdateInstallResult,
} from "./ipc-types.js";
import type { ParsedFDBDeepLink } from "./security.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim();
};
function validateRootArg(dirPath: string): string {
  const t = reqStr(dirPath, "dirPath");
  if (CONTROL_CHAR_RE.test(t) || t.split(/[\\/]+/).some((s) => s === "..")) throw new Error("[INVALID_INPUT] dirPath");
  return t;
}
function sanitizeCaps(raw: unknown): LocalCapabilitiesPatch {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("[INVALID_INPUT] patch");
  const o = raw as Record<string, unknown>;
  return {
    ...(typeof o["localFiles"] === "boolean" ? { localFiles: o["localFiles"] } : {}),
    ...(typeof o["browserAutomation"] === "boolean" ? { browserAutomation: o["browserAutomation"] } : {}),
    ...(typeof o["localCliAgents"] === "boolean" ? { localCliAgents: o["localCliAgents"] } : {}),
    ...(typeof o["localModelBridge"] === "boolean" ? { localModelBridge: o["localModelBridge"] } : {}),
  };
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
  LIST_ALLOWED_ROOTS: "fdbase:compute:allowed-roots:list",
  REMOVE_ALLOWED_ROOT: "fdbase:compute:allowed-roots:remove",
  SELECT_ALLOWED_ROOT: "fdbase:compute:allowed-roots:select",
  GET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:get",
  SET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:set",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:discover-local-intelligence",
  BIND_NODE_CREDENTIALS: "fdbase:compute:bind-credentials",
  GET_NODE_BINDING_STATUS: "fdbase:compute:binding-status",
  START_LOCAL_RUN: "fdbase:local-run:start",
  STEER_LOCAL_RUN: "fdbase:local-run:steer",
  CANCEL_LOCAL_RUN: "fdbase:local-run:cancel",
  RESPOND_LOCAL_PERMISSION: "fdbase:local-run:permission",
  GET_COMPANION_STATUS: "fdbase:companion:status",
  SYNC_COMPANION: "fdbase:companion:sync",
  UNSYNC_COMPANION: "fdbase:companion:unsync",
  CACHE_AND_OPEN_FILE: "fdbase:file-cache:open",
  GET_FILE_CACHE_STATS: "fdbase:file-cache:stats",
  CLEAR_FILE_CACHE: "fdbase:file-cache:clear",
  GET_AUDIO_DEVICES: "fdbase:audio:devices",
  START_NATIVE_RECORDING: "fdbase:audio:start",
  STOP_NATIVE_RECORDING: "fdbase:audio:stop",
  LIST_SPOOLED_AUDIO: "fdbase:audio:spool-list",
  RETRY_SPOOLED_AUDIO: "fdbase:audio:spool-retry",
  DELETE_SPOOLED_AUDIO: "fdbase:audio:spool-delete",
  OPEN_EXTERNAL: "fdbase:shell:open-external",
  NOTIFY_NATIVE: "fdbase:notify:native",
  UPDATE_CHECK: "fdbase:update:check",
  UPDATE_DOWNLOAD: "fdbase:update:download",
  UPDATE_INSTALL: "fdbase:update:install",
  GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_DEEP_LINK: "fdbase:event:deep-link",
  EVENT_COMPUTE_STATE: "fdbase:event:compute-state",
  EVENT_LOCAL_RUN_EVENT: "fdbase:event:local-run",
  EVENT_LOCAL_RUN_SYNC_STATUS: "fdbase:event:local-run-sync",
  EVENT_RECORDING_LEVEL: "fdbase:event:recording-level",
  EVENT_TOP_CHROME_STATE: "fdbase:event:top-chrome-state",
  EVENT_UPDATE_STATE: "fdbase:event:update-state",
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
  readonly listAllowedRoots: () => Promise<AllowedRootsSnapshot>;
  readonly removeAllowedRoot: (dirPath: string) => Promise<AllowedRootsSnapshot>;
  readonly selectAllowedRoot: () => Promise<SelectAllowedRootResult>;
  readonly getLocalCapabilities: () => Promise<LocalCapabilities>;
  readonly setLocalCapabilities: (patch: LocalCapabilitiesPatch) => Promise<LocalCapabilities>;
  readonly discoverLocalIntelligence: () => Promise<LocalIntelligenceDiscoveryResult>;
  readonly bindNodeCredentials: (input: BindNodeCredentialsInput) => Promise<NodeBindingStatus>;
  readonly getNodeBindingStatus: () => Promise<NodeBindingStatus>;
  readonly startLocalRun: (input: LocalRunStartInput) => Promise<LocalRunStartResult>;
  readonly steerLocalRun: (runId: string, prompt: string) => Promise<boolean>;
  readonly cancelLocalRun: (runId: string, reason?: string) => Promise<boolean>;
  readonly respondLocalPermission: (input: LocalPermissionResponseInput) => Promise<boolean>;
  readonly onLocalRunEvent: (listener: (ev: LocalRunEvent) => void) => () => void;
  readonly onLocalRunSyncStatus: (listener: (st: LocalRunSyncStatus) => void) => () => void;
  readonly getCompanionStatus: () => Promise<CompanionStatus>;
  readonly syncCompanion: (input?: CompanionSyncInput) => Promise<CompanionSyncResult>;
  readonly unsyncCompanion: (targets?: readonly string[]) => Promise<CompanionSyncResult>;
  readonly cacheAndOpenFile: (input: CacheOpenFileInput) => Promise<CacheOpenFileResult>;
  readonly getFileCacheStats: () => Promise<FileCacheStats>;
  readonly clearFileCache: () => Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>;
  readonly getAudioDevices: () => Promise<readonly AudioDeviceInfo[]>;
  readonly startNativeRecording: (input?: NativeRecordingStartInput) => Promise<NativeRecordingStatus>;
  readonly stopNativeRecording: () => Promise<NativeRecordingStopResult>;
  readonly onRecordingLevel: (listener: (frame: RecordingLevelFrame) => void) => () => void;
  readonly listSpooledAudio: () => Promise<readonly SpooledAudioEntry[]>;
  readonly retrySpooledAudio: (id: string) => Promise<{ readonly ok: boolean; readonly id: string; readonly meeting?: unknown; readonly errorCode?: import("./ipc-types.js").DesktopErrorCode; readonly rawDetail?: string; readonly error?: string }>;
  readonly deleteSpooledAudio: (id: string) => Promise<boolean>;
  readonly openExternal: (url: string) => Promise<boolean>;
  readonly notifyNative: (payload: NotifyNativeInput) => Promise<boolean>;
  readonly onDeepLink: (listener: (link: ParsedFDBDeepLink) => void) => () => void;
  readonly onComputeNodeState: (listener: (snapshot: ComputeNodeSnapshot) => void) => () => void;
  readonly onTopChromeChange: (listener: (state: { readonly hasTopChrome: boolean; readonly isFullScreen: boolean }) => void) => () => void;
  readonly getUpdateState: () => Promise<DesktopUpdateState>;
  readonly checkForUpdates: (opts?: UpdateCheckOptions) => Promise<DesktopUpdateState>;
  readonly downloadUpdate: () => Promise<DesktopUpdateState>;
  readonly installUpdate: () => Promise<UpdateInstallResult>;
  readonly onUpdateState: (listener: (state: DesktopUpdateState) => void) => () => void;
}

export function createRemotePreloadBridge(ipc: IpcRendererLike): FDBaseRemoteDesktopBridge {
  const safe = <T>(fn: () => Promise<T>): Promise<T> => { try { return fn(); } catch (e) { return Promise.reject(e); } };
  const sub = <T>(ch: string, key: string, fn: (p: T) => void) => {
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && key in p) fn(p as T); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w);
  };
  const C = REMOTE_IPC_CHANNELS;
  return Object.freeze<FDBaseRemoteDesktopBridge>({
    getAppInfo: () => ipc.invoke(C.GET_APP_INFO) as Promise<DesktopAppInfo>,
    getActiveServer: () => ipc.invoke(C.GET_ACTIVE_SERVER) as Promise<ServerSummary | null>,
    getServerMeta: () => ipc.invoke(C.GET_SERVER_META) as Promise<ServerMetaIPC | null>,
    openServerLauncher: () => ipc.invoke(C.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    showServerSwitcher: () => ipc.invoke(C.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    openDesktopPreferences: () => ipc.invoke(C.OPEN_DESKTOP_PREFERENCES) as Promise<boolean>,
    startOIDCLogin: (s) => safe(() => ipc.invoke(C.START_OIDC_LOGIN, reqStr(s, "providerSlug")) as Promise<OidcLoginResult>),
    redeemManualOidcCode: (c) => safe(() => ipc.invoke(C.REDEEM_OIDC_CODE, reqStr(c, "code")) as Promise<OidcLoginResult>),
    getComputeNodeStatus: () => ipc.invoke(C.GET_COMPUTE_STATUS) as Promise<ComputeNodeSnapshot>,
    setComputeNodeEnabled: (e) => ipc.invoke(C.SET_COMPUTE_ENABLED, Boolean(e)) as Promise<ComputeNodeSnapshot>,
    listAllowedRoots: () => ipc.invoke(C.LIST_ALLOWED_ROOTS) as Promise<AllowedRootsSnapshot>,
    removeAllowedRoot: (d) => safe(() => ipc.invoke(C.REMOVE_ALLOWED_ROOT, validateRootArg(d)) as Promise<AllowedRootsSnapshot>),
    selectAllowedRoot: () => ipc.invoke(C.SELECT_ALLOWED_ROOT) as Promise<SelectAllowedRootResult>,
    getLocalCapabilities: () => ipc.invoke(C.GET_LOCAL_CAPABILITIES) as Promise<LocalCapabilities>,
    setLocalCapabilities: (p) => safe(() => ipc.invoke(C.SET_LOCAL_CAPABILITIES, sanitizeCaps(p)) as Promise<LocalCapabilities>),
    discoverLocalIntelligence: () => ipc.invoke(C.DISCOVER_LOCAL_INTELLIGENCE) as Promise<LocalIntelligenceDiscoveryResult>,
    bindNodeCredentials: (i) => safe(() => ipc.invoke(C.BIND_NODE_CREDENTIALS, { slug: reqStr(i?.slug, "slug"), nodeToken: reqStr(i?.nodeToken, "nodeToken") }) as Promise<NodeBindingStatus>),
    getNodeBindingStatus: () => ipc.invoke(C.GET_NODE_BINDING_STATUS) as Promise<NodeBindingStatus>,
    startLocalRun: (i) => safe(() => ipc.invoke(C.START_LOCAL_RUN, { ...i, runId: reqStr(i?.runId, "runId"), engine: reqStr(i?.engine, "engine"), prompt: reqStr(i?.prompt, "prompt") }) as Promise<LocalRunStartResult>),
    steerLocalRun: (r, p) => safe(() => ipc.invoke(C.STEER_LOCAL_RUN, reqStr(r, "runId"), reqStr(p, "prompt")) as Promise<boolean>),
    cancelLocalRun: (r, reason) => safe(() => ipc.invoke(C.CANCEL_LOCAL_RUN, reqStr(r, "runId"), reason) as Promise<boolean>),
    respondLocalPermission: (i) => safe(() => ipc.invoke(C.RESPOND_LOCAL_PERMISSION, { ...i, runId: reqStr(i?.runId, "runId"), requestId: reqStr(i?.requestId, "requestId") }) as Promise<boolean>),
    onLocalRunEvent: (fn) => sub(C.EVENT_LOCAL_RUN_EVENT, "runId", fn),
    onLocalRunSyncStatus: (fn) => sub(C.EVENT_LOCAL_RUN_SYNC_STATUS, "runId", fn),
    getCompanionStatus: () => ipc.invoke(C.GET_COMPANION_STATUS) as Promise<CompanionStatus>,
    syncCompanion: (i) => ipc.invoke(C.SYNC_COMPANION, i ?? {}) as Promise<CompanionSyncResult>,
    unsyncCompanion: (t) => ipc.invoke(C.UNSYNC_COMPANION, t) as Promise<CompanionSyncResult>,
    cacheAndOpenFile: (i) => safe(() => { if (i?.sha256 !== undefined && !/^[0-9a-f]{64}$/i.test(String(i.sha256))) throw new Error("[INVALID_INPUT] sha256"); return ipc.invoke(C.CACHE_AND_OPEN_FILE, { url: reqStr(i?.url, "url"), filename: reqStr(i?.filename, "filename"), ...(i?.sha256 ? { sha256: i.sha256 } : {}), ...(i?.revealOnly ? { revealOnly: true } : {}) }) as Promise<CacheOpenFileResult>; }),
    getFileCacheStats: () => ipc.invoke(C.GET_FILE_CACHE_STATS) as Promise<FileCacheStats>,
    clearFileCache: () => ipc.invoke(C.CLEAR_FILE_CACHE) as Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>,
    getAudioDevices: () => ipc.invoke(C.GET_AUDIO_DEVICES) as Promise<readonly AudioDeviceInfo[]>,
    startNativeRecording: (i) => ipc.invoke(C.START_NATIVE_RECORDING, {
      ...(i?.title?.trim() ? { title: i.title.trim() } : {}),
      ...(i?.spaceSlug?.trim() ? { spaceSlug: i.spaceSlug.trim() } : {}),
      ...(i?.deviceName?.trim() ? { deviceName: i.deviceName.trim() } : {}),
      ...(i?.captureMode === "mic" || i?.captureMode === "system_and_mic" ? { captureMode: i.captureMode } : {}),
      ...(i?.encodeFlac !== undefined ? { encodeFlac: Boolean(i.encodeFlac) } : {}),
    }) as Promise<NativeRecordingStatus>,
    stopNativeRecording: () => ipc.invoke(C.STOP_NATIVE_RECORDING) as Promise<NativeRecordingStopResult>,
    onRecordingLevel: (fn) => sub(C.EVENT_RECORDING_LEVEL, "rmsLinear", fn),
    listSpooledAudio: () => ipc.invoke(C.LIST_SPOOLED_AUDIO) as Promise<readonly SpooledAudioEntry[]>,
    retrySpooledAudio: (id) => safe(() => ipc.invoke(C.RETRY_SPOOLED_AUDIO, reqStr(id, "id")) as Promise<{ readonly ok: boolean; readonly id: string; readonly meeting?: unknown; readonly error?: string }>),
    deleteSpooledAudio: (id) => safe(() => ipc.invoke(C.DELETE_SPOOLED_AUDIO, reqStr(id, "id")) as Promise<boolean>),
    openExternal: (u) => safe(() => ipc.invoke(C.OPEN_EXTERNAL, reqStr(u, "url")) as Promise<boolean>),
    notifyNative: (p) => safe(() => ipc.invoke(C.NOTIFY_NATIVE, {
      title: reqStr(p?.title, "title"),
      body: reqStr(p?.body, "body"),
      ...(p?.routePath?.trim() ? { routePath: p.routePath.trim() } : {}),
      ...(p?.tag?.trim() ? { tag: p.tag.trim() } : {}),
      ...(p?.force ? { force: true } : {}),
    }) as Promise<boolean>),
    onDeepLink: (fn) => sub(C.EVENT_DEEP_LINK, "routePath", fn),
    onComputeNodeState: (fn) => sub(C.EVENT_COMPUTE_STATE, "state", fn),
    onTopChromeChange: (fn) => sub(C.EVENT_TOP_CHROME_STATE, "hasTopChrome", fn),
    getUpdateState: () => ipc.invoke(C.GET_UPDATE_STATE) as Promise<DesktopUpdateState>,
    checkForUpdates: (o) => ipc.invoke(C.UPDATE_CHECK, o) as Promise<DesktopUpdateState>,
    downloadUpdate: () => ipc.invoke(C.UPDATE_DOWNLOAD) as Promise<DesktopUpdateState>,
    installUpdate: () => ipc.invoke(C.UPDATE_INSTALL) as Promise<UpdateInstallResult>,
    onUpdateState: (fn) => sub(C.EVENT_UPDATE_STATE, "status", fn),
  });
}

export function exposeRemoteBridge(cb: ContextBridgeLike, ipc: IpcRendererLike): FDBaseRemoteDesktopBridge {
  const b = createRemotePreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseDesktop", b);
  return b;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const e = require("electron") as { contextBridge: ContextBridgeLike; ipcRenderer: IpcRendererLike };
  exposeRemoteBridge(e.contextBridge, e.ipcRenderer);
}
