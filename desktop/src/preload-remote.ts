/**
 * Sandboxed least-privilege preload script for remote FDBase server views (`dist/preload-remote.cjs`).
 * NEVER exposes cross-server CRUD, `addAllowedRoot`, or base64 `spoolMeetingAudio`.
 */
import type * as T from "./ipc-types.js";
import type { ParsedFDBDeepLink } from "./security.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const VALID_DECISIONS = new Set<string>(["allow", "allow_once", "allow_always", "deny"]);
const VALID_AUDIO_CONSENT_MODES = new Set<string>(["explicit_banner", "announced_notice", "local_private"]);
const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$/;
const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim();
};
function validateRootArg(dirPath: string): string {
  const t = reqStr(dirPath, "dirPath");
  if (CONTROL_CHAR_RE.test(t) || t.split(/[\\/]+/).some((s) => s === "..")) throw new Error("[INVALID_INPUT] dirPath");
  return t;
}
function sanitizeCaps(raw: unknown): T.LocalCapabilitiesPatch {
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
  GET_APP_INFO: "fdbase:app:info", GET_ACTIVE_SERVER: "fdbase:servers:active", GET_SERVER_META: "fdbase:server:meta",
  OPEN_SERVER_LAUNCHER: "fdbase:servers:open-launcher", OPEN_DESKTOP_PREFERENCES: "fdbase:shell:open-preferences",
  START_OIDC_LOGIN: "fdbase:auth:oidc-start", REDEEM_OIDC_CODE: "fdbase:auth:oidc-redeem",
  GET_COMPUTE_STATUS: "fdbase:compute:status", SET_COMPUTE_ENABLED: "fdbase:compute:set-enabled",
  LIST_ALLOWED_ROOTS: "fdbase:compute:allowed-roots:list", REMOVE_ALLOWED_ROOT: "fdbase:compute:allowed-roots:remove", SELECT_ALLOWED_ROOT: "fdbase:compute:allowed-roots:select",
  GET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:get", SET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:set",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:discover-local-intelligence", BIND_NODE_CREDENTIALS: "fdbase:compute:bind-credentials", GET_NODE_BINDING_STATUS: "fdbase:compute:binding-status",
  START_LOCAL_RUN: "fdbase:local-run:start", STEER_LOCAL_RUN: "fdbase:local-run:steer", CANCEL_LOCAL_RUN: "fdbase:local-run:cancel", RESPOND_LOCAL_PERMISSION: "fdbase:local-run:permission",
  GET_COMPANION_STATUS: "fdbase:companion:status", SYNC_COMPANION: "fdbase:companion:sync", UNSYNC_COMPANION: "fdbase:companion:unsync",
  CACHE_AND_OPEN_FILE: "fdbase:file-cache:open", GET_FILE_CACHE_STATS: "fdbase:file-cache:stats", CLEAR_FILE_CACHE: "fdbase:file-cache:clear",
  GET_AUDIO_DEVICES: "fdbase:audio:devices", START_NATIVE_RECORDING: "fdbase:audio:start", STOP_NATIVE_RECORDING: "fdbase:audio:stop",
  LIST_SPOOLED_AUDIO: "fdbase:audio:spool-list", RETRY_SPOOLED_AUDIO: "fdbase:audio:spool-retry", DELETE_SPOOLED_AUDIO: "fdbase:audio:spool-delete",
  LIST_MEETING_SESSIONS: "fdbase:audio:meeting-sessions", COPY_COMPLIANCE_NOTICE: "fdbase:audio:copy-compliance-notice",
  OPEN_EXTERNAL: "fdbase:shell:open-external", NOTIFY_NATIVE: "fdbase:notify:native",
  UPDATE_CHECK: "fdbase:update:check", UPDATE_DOWNLOAD: "fdbase:update:download", UPDATE_INSTALL: "fdbase:update:install", GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_DEEP_LINK: "fdbase:event:deep-link", EVENT_COMPUTE_STATE: "fdbase:event:compute-state",
  EVENT_LOCAL_RUN_EVENT: "fdbase:event:local-run", EVENT_LOCAL_RUN_SYNC_STATUS: "fdbase:event:local-run-sync",
  EVENT_RECORDING_LEVEL: "fdbase:event:recording-level", EVENT_AUDIO_SEGMENT_READY: "fdbase:event:audio-segment-ready",
  EVENT_MEETING_DETECTED: "fdbase:event:meeting-detected", EVENT_TOP_CHROME_STATE: "fdbase:event:top-chrome-state", EVENT_UPDATE_STATE: "fdbase:event:update-state",
} as const);

export function createRemotePreloadBridge(ipc: T.IpcRendererLike) {
  const safe = <R>(fn: () => Promise<R>): Promise<R> => { try { return fn(); } catch (e) { return Promise.reject(e); } };
  const sub = <P>(ch: string, key: string, fn: (p: P) => void): (() => void) => {
    if (typeof fn !== "function") return () => {};
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && Object.hasOwn(p, key)) fn(p as P); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w);
  };
  const C = REMOTE_IPC_CHANNELS;
  return Object.freeze({
    getAppInfo: () => ipc.invoke(C.GET_APP_INFO) as Promise<T.DesktopAppInfo>,
    getActiveServer: () => ipc.invoke(C.GET_ACTIVE_SERVER) as Promise<T.ServerSummary | null>,
    getServerMeta: () => ipc.invoke(C.GET_SERVER_META) as Promise<T.ServerMetaIPC | null>,
    openServerLauncher: () => ipc.invoke(C.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    showServerSwitcher: () => ipc.invoke(C.OPEN_SERVER_LAUNCHER) as Promise<boolean>,
    openDesktopPreferences: () => ipc.invoke(C.OPEN_DESKTOP_PREFERENCES) as Promise<boolean>,
    startOIDCLogin: (s: string) => safe(() => ipc.invoke(C.START_OIDC_LOGIN, reqStr(s, "providerSlug")) as Promise<T.OidcLoginResult>),
    redeemManualOidcCode: (c: string) => safe(() => ipc.invoke(C.REDEEM_OIDC_CODE, reqStr(c, "code")) as Promise<T.OidcLoginResult>),
    getComputeNodeStatus: () => ipc.invoke(C.GET_COMPUTE_STATUS) as Promise<T.ComputeNodeSnapshot>,
    setComputeNodeEnabled: (e: boolean) => ipc.invoke(C.SET_COMPUTE_ENABLED, Boolean(e)) as Promise<T.ComputeNodeSnapshot>,
    listAllowedRoots: () => ipc.invoke(C.LIST_ALLOWED_ROOTS) as Promise<T.AllowedRootsSnapshot>,
    removeAllowedRoot: (d: string) => safe(() => ipc.invoke(C.REMOVE_ALLOWED_ROOT, validateRootArg(d)) as Promise<T.AllowedRootsSnapshot>),
    selectAllowedRoot: () => ipc.invoke(C.SELECT_ALLOWED_ROOT) as Promise<T.SelectAllowedRootResult>,
    getLocalCapabilities: () => ipc.invoke(C.GET_LOCAL_CAPABILITIES) as Promise<T.LocalCapabilities>,
    setLocalCapabilities: (p: T.LocalCapabilitiesPatch) => safe(() => ipc.invoke(C.SET_LOCAL_CAPABILITIES, sanitizeCaps(p)) as Promise<T.LocalCapabilities>),
    discoverLocalIntelligence: () => ipc.invoke(C.DISCOVER_LOCAL_INTELLIGENCE) as Promise<T.LocalIntelligenceDiscoveryResult>,
    bindNodeCredentials: (i: T.BindNodeCredentialsInput) => safe(() => ipc.invoke(C.BIND_NODE_CREDENTIALS, { slug: reqStr(i?.slug, "slug"), nodeToken: reqStr(i?.nodeToken, "nodeToken") }) as Promise<T.NodeBindingStatus>),
    getNodeBindingStatus: () => ipc.invoke(C.GET_NODE_BINDING_STATUS) as Promise<T.NodeBindingStatus>,
    startLocalRun: (i: T.LocalRunStartInput) => safe(() => ipc.invoke(C.START_LOCAL_RUN, {
      runId: reqStr(i?.runId, "runId"), engine: reqStr(i?.engine, "engine"), prompt: reqStr(i?.prompt, "prompt"),
      ...(typeof i?.conversationId === "string" ? { conversationId: i.conversationId } : {}),
      ...(typeof i?.cwd === "string" ? { cwd: i.cwd } : {}),
      ...(typeof i?.billingMode === "string" ? { billingMode: i.billingMode } : {}),
      ...(i?.allowPersonalCliOptIn !== undefined ? { allowPersonalCliOptIn: Boolean(i.allowPersonalCliOptIn) } : {}),
      ...(typeof i?.leaseEpoch === "number" && Number.isFinite(i.leaseEpoch) ? { leaseEpoch: i.leaseEpoch } : {}),
      ...(typeof i?.externalMessageId === "string" ? { externalMessageId: i.externalMessageId } : {}),
      ...(typeof i?.timeoutMs === "number" && Number.isFinite(i.timeoutMs) ? { timeoutMs: i.timeoutMs } : {}),
      ...(Array.isArray(i?.args) ? { args: i.args.filter((a): a is string => typeof a === "string") } : {}),
    }) as Promise<T.LocalRunStartResult>),
    steerLocalRun: (r: string, p: string) => safe(() => ipc.invoke(C.STEER_LOCAL_RUN, reqStr(r, "runId"), reqStr(p, "prompt")) as Promise<boolean>),
    cancelLocalRun: (r: string, reason?: string) => safe(() => ipc.invoke(C.CANCEL_LOCAL_RUN, reqStr(r, "runId"), typeof reason === "string" ? reason : undefined) as Promise<boolean>),
    respondLocalPermission: (i: T.LocalPermissionResponseInput) => safe(() => {
      if (!i || typeof i.decision !== "string" || !VALID_DECISIONS.has(i.decision)) throw new Error("[INVALID_INPUT] decision");
      return ipc.invoke(C.RESPOND_LOCAL_PERMISSION, {
        runId: reqStr(i.runId, "runId"), requestId: reqStr(i.requestId, "requestId"), decision: i.decision,
        ...(typeof i.nonce === "string" ? { nonce: i.nonce } : {}),
        ...(typeof i.reason === "string" ? { reason: i.reason } : {}),
      }) as Promise<boolean>;
    }),
    onLocalRunEvent: (fn: (ev: T.LocalRunEvent) => void) => sub<T.LocalRunEvent>(C.EVENT_LOCAL_RUN_EVENT, "runId", fn),
    onLocalRunSyncStatus: (fn: (st: T.LocalRunSyncStatus) => void) => sub<T.LocalRunSyncStatus>(C.EVENT_LOCAL_RUN_SYNC_STATUS, "runId", fn),
    getCompanionStatus: () => ipc.invoke(C.GET_COMPANION_STATUS) as Promise<T.CompanionStatus>,
    syncCompanion: (i?: T.CompanionSyncInput) => ipc.invoke(C.SYNC_COMPANION, {
      ...(Array.isArray(i?.targets) ? { targets: i.targets.filter((x): x is string => typeof x === "string") } : {}),
      ...(typeof i?.patToken === "string" ? { patToken: i.patToken } : {}),
      ...(typeof i?.tokenId === "string" ? { tokenId: i.tokenId } : {}),
    }) as Promise<T.CompanionSyncResult>,
    unsyncCompanion: (t?: readonly string[]) => ipc.invoke(C.UNSYNC_COMPANION, Array.isArray(t) ? t.filter((x): x is string => typeof x === "string") : undefined) as Promise<T.CompanionSyncResult>,
    cacheAndOpenFile: (i: T.CacheOpenFileInput) => safe(() => {
      if (i?.sha256 !== undefined && (typeof i.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(i.sha256))) throw new Error("[INVALID_INPUT] sha256");
      return ipc.invoke(C.CACHE_AND_OPEN_FILE, { url: reqStr(i?.url, "url"), filename: reqStr(i?.filename, "filename"), ...(i?.sha256 ? { sha256: i.sha256 } : {}), ...(i?.revealOnly ? { revealOnly: true } : {}) }) as Promise<T.CacheOpenFileResult>;
    }),
    getFileCacheStats: () => ipc.invoke(C.GET_FILE_CACHE_STATS) as Promise<T.FileCacheStats>,
    clearFileCache: () => ipc.invoke(C.CLEAR_FILE_CACHE) as Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>,
    getAudioDevices: () => ipc.invoke(C.GET_AUDIO_DEVICES) as Promise<readonly T.AudioDeviceInfo[]>,
    startNativeRecording: (i?: T.NativeRecordingStartInput) => safe(() => {
      if (i?.consentMode !== undefined && (typeof i.consentMode !== "string" || !VALID_AUDIO_CONSENT_MODES.has(i.consentMode))) throw new Error("[INVALID_INPUT] consentMode");
      if ((i as Record<string, unknown> | undefined)?.["enableCrossMeetingVoiceprint"] === true) throw new Error("[INVALID_INPUT] enableCrossMeetingVoiceprint");
      const targetBundle = typeof i?.targetProcessBundleId === "string" && i.targetProcessBundleId.trim() ? i.targetProcessBundleId.trim() : undefined;
      if (targetBundle && !BUNDLE_ID_RE.test(targetBundle)) throw new Error("[INVALID_INPUT] targetProcessBundleId");
      return ipc.invoke(C.START_NATIVE_RECORDING, {
        ...(i?.title?.trim() ? { title: i.title.trim() } : {}),
        ...(i?.spaceSlug?.trim() ? { spaceSlug: i.spaceSlug.trim() } : {}),
        ...(i?.deviceName?.trim() ? { deviceName: i.deviceName.trim() } : {}),
        ...(i?.captureMode === "mic" || i?.captureMode === "system_and_mic" ? { captureMode: i.captureMode } : {}),
        ...(i?.encodeFlac !== undefined ? { encodeFlac: Boolean(i.encodeFlac) } : {}),
        ...(i?.consentMode ? { consentMode: i.consentMode } : {}),
        ...(targetBundle ? { targetProcessBundleId: targetBundle } : {}),
      }) as Promise<T.NativeRecordingStatus>;
    }),
    stopNativeRecording: () => ipc.invoke(C.STOP_NATIVE_RECORDING) as Promise<T.NativeRecordingStopResult>,
    listMeetingSessions: () => ipc.invoke(C.LIST_MEETING_SESSIONS) as Promise<{ readonly sessions: readonly T.DetectedMeetingSession[]; readonly autoRecordStarted: false }>,
    copyComplianceNotice: (locale?: string) => ipc.invoke(C.COPY_COMPLIANCE_NOTICE, typeof locale === "string" && locale.trim() ? locale.trim() : undefined) as Promise<T.ComplianceNoticeResult>,
    onRecordingLevel: (fn: (frame: T.RecordingLevelFrame) => void) => sub<T.RecordingLevelFrame>(C.EVENT_RECORDING_LEVEL, "rmsLinear", fn),
    onAudioSegmentReady: (fn: (seg: T.AudioSegmentChunk) => void) => sub<T.AudioSegmentChunk>(C.EVENT_AUDIO_SEGMENT_READY, "segmentSeq", fn),
    onMeetingDetected: (fn: (sess: T.DetectedMeetingSession) => void) => sub<T.DetectedMeetingSession>(C.EVENT_MEETING_DETECTED, "appId", fn),
    listSpooledAudio: () => ipc.invoke(C.LIST_SPOOLED_AUDIO) as Promise<readonly T.SpooledAudioEntry[]>,
    retrySpooledAudio: (id: string) => safe(() => ipc.invoke(C.RETRY_SPOOLED_AUDIO, reqStr(id, "id")) as Promise<{ readonly ok: boolean; readonly id: string; readonly meeting?: unknown; readonly errorCode?: T.DesktopErrorCode; readonly rawDetail?: string; readonly message?: string; readonly error?: string }>),
    deleteSpooledAudio: (id: string) => safe(() => ipc.invoke(C.DELETE_SPOOLED_AUDIO, reqStr(id, "id")) as Promise<boolean>),
    openExternal: (u: string) => safe(() => ipc.invoke(C.OPEN_EXTERNAL, reqStr(u, "url")) as Promise<boolean>),
    notifyNative: (p: T.NotifyNativeInput) => safe(() => ipc.invoke(C.NOTIFY_NATIVE, {
      title: reqStr(p?.title, "title"), body: reqStr(p?.body, "body"),
      ...(p?.routePath?.trim() ? { routePath: p.routePath.trim() } : {}),
      ...(p?.tag?.trim() ? { tag: p.tag.trim() } : {}),
      ...(p?.force ? { force: true } : {}),
    }) as Promise<boolean>),
    onDeepLink: (fn: (link: ParsedFDBDeepLink) => void) => sub<ParsedFDBDeepLink>(C.EVENT_DEEP_LINK, "routePath", fn),
    onComputeNodeState: (fn: (snapshot: T.ComputeNodeSnapshot) => void) => sub<T.ComputeNodeSnapshot>(C.EVENT_COMPUTE_STATE, "state", fn),
    onTopChromeChange: (fn: (state: { readonly hasTopChrome: boolean; readonly isFullScreen: boolean }) => void) => sub<{ readonly hasTopChrome: boolean; readonly isFullScreen: boolean }>(C.EVENT_TOP_CHROME_STATE, "hasTopChrome", fn),
    getUpdateState: () => ipc.invoke(C.GET_UPDATE_STATE) as Promise<T.DesktopUpdateState>,
    checkForUpdates: (o?: T.UpdateCheckOptions) => ipc.invoke(C.UPDATE_CHECK, typeof o?.feedUrl === "string" ? { feedUrl: o.feedUrl } : undefined) as Promise<T.DesktopUpdateState>,
    downloadUpdate: () => ipc.invoke(C.UPDATE_DOWNLOAD) as Promise<T.DesktopUpdateState>,
    installUpdate: () => ipc.invoke(C.UPDATE_INSTALL) as Promise<T.UpdateInstallResult>,
    onUpdateState: (fn: (state: T.DesktopUpdateState) => void) => sub<T.DesktopUpdateState>(C.EVENT_UPDATE_STATE, "status", fn),
  });
}

export type FDBaseRemoteDesktopBridge = ReturnType<typeof createRemotePreloadBridge>;

export function exposeRemoteBridge(cb: T.ContextBridgeLike, ipc: T.IpcRendererLike): FDBaseRemoteDesktopBridge {
  const b = createRemotePreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseDesktop", b);
  return b;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const e = require("electron") as { contextBridge: T.ContextBridgeLike; ipcRenderer: T.IpcRendererLike };
  exposeRemoteBridge(e.contextBridge, e.ipcRenderer);
}
