/** Sandboxed least-privilege preload script for remote FDBase server views (`dist/preload-remote.cjs`). */
import type * as T from "./ipc-types.js";
import type { ParsedFDBDeepLink } from "./security.js";

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const VALID_DECISIONS = new Set<string>(["allow", "allow_once", "allow_always", "deny"]);
const VALID_AUDIO_CONSENT_MODES = new Set<string>(["explicit_banner", "announced_notice", "local_private"]);
const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$/;

const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim(); };
const optStr = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v.trim() : undefined);
const validateRootArg = (dirPath: string): string => { const t = reqStr(dirPath, "dirPath");
  if (CONTROL_CHAR_RE.test(t) || t.split(/[\\/]+/).some((s) => s === "..")) throw new Error("[INVALID_INPUT] dirPath");
  return t; };
function sanitizeCaps(raw: unknown): T.LocalCapabilitiesPatch {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("[INVALID_INPUT] patch");
  const o = raw as Record<string, unknown>;
  const out: Record<string, boolean> = {};
  for (const k of ["localFiles", "browserAutomation", "localCliAgents", "localModelBridge"]) {
    if (typeof o[k] === "boolean") out[k] = o[k] as boolean; }
  return out as T.LocalCapabilitiesPatch; }

export const REMOTE_IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: "fdbase:app:info", GET_ACTIVE_SERVER: "fdbase:servers:active", GET_SERVER_META: "fdbase:server:meta",
  OPEN_SERVER_LAUNCHER: "fdbase:servers:open-launcher", OPEN_DESKTOP_PREFERENCES: "fdbase:shell:open-preferences",
  START_OIDC_LOGIN: "fdbase:auth:oidc-start", REDEEM_OIDC_CODE: "fdbase:auth:oidc-redeem",
  GET_COMPUTE_STATUS: "fdbase:compute:status", SET_COMPUTE_ENABLED: "fdbase:compute:set-enabled",
  LIST_ALLOWED_ROOTS: "fdbase:compute:allowed-roots:list", REMOVE_ALLOWED_ROOT: "fdbase:compute:allowed-roots:remove",
  SELECT_ALLOWED_ROOT: "fdbase:compute:allowed-roots:select",
  GET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:get", SET_LOCAL_CAPABILITIES: "fdbase:compute:tool-groups:set",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:discover-local-intelligence",
  BIND_NODE_CREDENTIALS: "fdbase:compute:bind-credentials", GET_NODE_BINDING_STATUS: "fdbase:compute:binding-status",
  START_LOCAL_RUN: "fdbase:local-run:start", STEER_LOCAL_RUN: "fdbase:local-run:steer",
  CANCEL_LOCAL_RUN: "fdbase:local-run:cancel", RESPOND_LOCAL_PERMISSION: "fdbase:local-run:permission",
  GET_COMPANION_STATUS: "fdbase:companion:status", SYNC_COMPANION: "fdbase:companion:sync",
  UNSYNC_COMPANION: "fdbase:companion:unsync", CACHE_AND_OPEN_FILE: "fdbase:file-cache:open",
  GET_FILE_CACHE_STATS: "fdbase:file-cache:stats", CLEAR_FILE_CACHE: "fdbase:file-cache:clear",
  GET_AUDIO_DEVICES: "fdbase:audio:devices", START_NATIVE_RECORDING: "fdbase:audio:start",
  STOP_NATIVE_RECORDING: "fdbase:audio:stop", LIST_SPOOLED_AUDIO: "fdbase:audio:spool-list",
  RETRY_SPOOLED_AUDIO: "fdbase:audio:spool-retry", DELETE_SPOOLED_AUDIO: "fdbase:audio:spool-delete",
  LIST_MEETING_SESSIONS: "fdbase:audio:meeting-sessions", COPY_COMPLIANCE_NOTICE: "fdbase:audio:copy-compliance-notice",
  OPEN_EXTERNAL: "fdbase:shell:open-external", NOTIFY_NATIVE: "fdbase:notify:native",
  UPDATE_CHECK: "fdbase:update:check", UPDATE_DOWNLOAD: "fdbase:update:download",
  UPDATE_INSTALL: "fdbase:update:install", GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_DEEP_LINK: "fdbase:event:deep-link", EVENT_COMPUTE_STATE: "fdbase:event:compute-state",
  EVENT_LOCAL_RUN_EVENT: "fdbase:event:local-run", EVENT_LOCAL_RUN_SYNC_STATUS: "fdbase:event:local-run-sync",
  EVENT_RECORDING_LEVEL: "fdbase:event:recording-level", EVENT_AUDIO_SEGMENT_READY: "fdbase:event:audio-segment-ready",
  EVENT_MEETING_DETECTED: "fdbase:event:meeting-detected", EVENT_TOP_CHROME_STATE: "fdbase:event:top-chrome-state",
  EVENT_UPDATE_STATE: "fdbase:event:update-state", } as const);
type ClearCacheRes = { readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number };
type TopChromeEvt = { readonly hasTopChrome: boolean; readonly isFullScreen: boolean };
type MeetingSessionsRes = { readonly sessions: readonly T.DetectedMeetingSession[]; readonly autoRecordStarted: false };

export function createRemotePreloadBridge(ipc: T.IpcRendererLike) {
  const safe = <R>(fn: () => Promise<R>): Promise<R> => { try { return fn(); } catch (e) { return Promise.reject(e); }
  };
  const sub = <P>(ch: string, key: string, fn: (p: P) => void): (() => void) => {
    if (typeof fn !== "function") return () => {};
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && Object.hasOwn(p, key)) fn(p as P); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w); };
  const inv = <R>(ch: string, ...a: unknown[]) => ipc.invoke(ch, ...a) as Promise<R>;
  const C = REMOTE_IPC_CHANNELS;
  return Object.freeze({ getAppInfo: () => inv<T.DesktopAppInfo>(C.GET_APP_INFO),
    getActiveServer: () => inv<T.ServerSummary | null>(C.GET_ACTIVE_SERVER),
    getServerMeta: () => inv<T.ServerMetaIPC | null>(C.GET_SERVER_META),
    openServerLauncher: () => inv<boolean>(C.OPEN_SERVER_LAUNCHER),
    showServerSwitcher: () => inv<boolean>(C.OPEN_SERVER_LAUNCHER),
    openDesktopPreferences: () => inv<boolean>(C.OPEN_DESKTOP_PREFERENCES),
    startOIDCLogin: (s: string) => safe(() => inv<T.OidcLoginResult>(C.START_OIDC_LOGIN, reqStr(s, "providerSlug"))),
    redeemManualOidcCode: (c: string) => safe(() => inv<T.OidcLoginResult>(C.REDEEM_OIDC_CODE, reqStr(c, "code"))),
    getComputeNodeStatus: () => inv<T.ComputeNodeSnapshot>(C.GET_COMPUTE_STATUS),
    setComputeNodeEnabled: (e: boolean) => inv<T.ComputeNodeSnapshot>(C.SET_COMPUTE_ENABLED, Boolean(e)),
    listAllowedRoots: () => inv<T.AllowedRootsSnapshot>(C.LIST_ALLOWED_ROOTS), removeAllowedRoot: (d: string) =>
      safe(() => inv<T.AllowedRootsSnapshot>(C.REMOVE_ALLOWED_ROOT, validateRootArg(d))),
    selectAllowedRoot: () => inv<T.SelectAllowedRootResult>(C.SELECT_ALLOWED_ROOT),
    getLocalCapabilities: () => inv<T.LocalCapabilities>(C.GET_LOCAL_CAPABILITIES),
    setLocalCapabilities: (p: T.LocalCapabilitiesPatch) =>
      safe(() => inv<T.LocalCapabilities>(C.SET_LOCAL_CAPABILITIES, sanitizeCaps(p))),
    discoverLocalIntelligence: () => inv<T.LocalIntelligenceDiscoveryResult>(C.DISCOVER_LOCAL_INTELLIGENCE),
    bindNodeCredentials: (i: T.BindNodeCredentialsInput) =>
      safe(() => inv<T.NodeBindingStatus>(C.BIND_NODE_CREDENTIALS, {
      slug: reqStr(i?.slug, "slug"), nodeToken: reqStr(i?.nodeToken, "nodeToken"), })),
    getNodeBindingStatus: () => inv<T.NodeBindingStatus>(C.GET_NODE_BINDING_STATUS),
    startLocalRun: (i: T.LocalRunStartInput) => safe(() => inv<T.LocalRunStartResult>(C.START_LOCAL_RUN, {
      runId: reqStr(i?.runId, "runId"), engine: reqStr(i?.engine, "engine"), prompt: reqStr(i?.prompt, "prompt"),
      ...(typeof i?.conversationId === "string" ? { conversationId: i.conversationId } : {}),
      ...(typeof i?.cwd === "string" ? { cwd: i.cwd } : {}),
      ...(typeof i?.billingMode === "string" ? { billingMode: i.billingMode } : {}),
      ...(i?.allowPersonalCliOptIn !== undefined ? { allowPersonalCliOptIn: Boolean(i.allowPersonalCliOptIn) } : {}),
      ...(typeof i?.leaseEpoch === "number" && Number.isFinite(i.leaseEpoch) ? { leaseEpoch: i.leaseEpoch } : {}),
      ...(typeof i?.externalMessageId === "string" ? { externalMessageId: i.externalMessageId } : {}),
      ...(typeof i?.timeoutMs === "number" && Number.isFinite(i.timeoutMs) ? { timeoutMs: i.timeoutMs } : {}),
      ...(Array.isArray(i?.args) ? { args: i.args.filter((a): a is string => typeof a === "string") } : {}), })),
    steerLocalRun: (r: string, p: string) =>
      safe(() => inv<boolean>(C.STEER_LOCAL_RUN, reqStr(r, "runId"), reqStr(p, "prompt"))),
    cancelLocalRun: (r: string, reason?: string) =>
      safe(() => inv<boolean>(C.CANCEL_LOCAL_RUN, reqStr(r, "runId"), typeof reason === "string" ? reason : undefined)),
    respondLocalPermission: (i: T.LocalPermissionResponseInput) => safe(() => {
      if (!i || typeof i.decision !== "string" || !VALID_DECISIONS.has(i.decision)) {
        throw new Error("[INVALID_INPUT] decision"); }
      return inv<boolean>(C.RESPOND_LOCAL_PERMISSION, {
        runId: reqStr(i.runId, "runId"), requestId: reqStr(i.requestId, "requestId"), decision: i.decision,
        ...(typeof i.nonce === "string" ? { nonce: i.nonce } : {}),
        ...(typeof i.reason === "string" ? { reason: i.reason } : {}), }); }),
    onLocalRunEvent: (fn: (ev: T.LocalRunEvent) => void) => sub<T.LocalRunEvent>(C.EVENT_LOCAL_RUN_EVENT, "runId", fn),
    onLocalRunSyncStatus: (fn: (st: T.LocalRunSyncStatus) => void) =>
      sub<T.LocalRunSyncStatus>(C.EVENT_LOCAL_RUN_SYNC_STATUS, "runId", fn),
    getCompanionStatus: () => inv<T.CompanionStatus>(C.GET_COMPANION_STATUS),
    syncCompanion: (i?: T.CompanionSyncInput) => inv<T.CompanionSyncResult>(C.SYNC_COMPANION, {
      ...(Array.isArray(i?.targets) ? { targets: i.targets.filter((x): x is string => typeof x === "string") } : {}),
      ...(typeof i?.patToken === "string" ? { patToken: i.patToken } : {}),
      ...(typeof i?.tokenId === "string" ? { tokenId: i.tokenId } : {}), }), unsyncCompanion: (t?: readonly string[]) =>
      inv<T.CompanionSyncResult>(
        C.UNSYNC_COMPANION, Array.isArray(t) ? t.filter((x): x is string => typeof x === "string") : undefined,),
    cacheAndOpenFile: (i: T.CacheOpenFileInput) => safe(() => {
      if (i?.sha256 !== undefined && (typeof i.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(i.sha256))) {
        throw new Error("[INVALID_INPUT] sha256"); }
      return inv<T.CacheOpenFileResult>(C.CACHE_AND_OPEN_FILE, {
        url: reqStr(i?.url, "url"), filename: reqStr(i?.filename, "filename"),
        ...(i?.sha256 ? { sha256: i.sha256 } : {}), ...(i?.revealOnly ? { revealOnly: true } : {}), }); }),
    getFileCacheStats: () => inv<T.FileCacheStats>(C.GET_FILE_CACHE_STATS),
    clearFileCache: () => inv<ClearCacheRes>(C.CLEAR_FILE_CACHE),
    getAudioDevices: () => inv<readonly T.AudioDeviceInfo[]>(C.GET_AUDIO_DEVICES),
    startNativeRecording: (i?: T.NativeRecordingStartInput) => safe(() => { const cm = i?.consentMode;
      if (cm !== undefined && (typeof cm !== "string" || !VALID_AUDIO_CONSENT_MODES.has(cm))) {
        throw new Error("[INVALID_INPUT] consentMode"); }
      if ((i as Record<string, unknown> | undefined)?.["enableCrossMeetingVoiceprint"] === true) {
        throw new Error("[INVALID_INPUT] enableCrossMeetingVoiceprint"); }
      const [targetBundle, title, spaceSlug, deviceName] = [
        optStr(i?.targetProcessBundleId), optStr(i?.title), optStr(i?.spaceSlug), optStr(i?.deviceName),];
      if (targetBundle && !BUNDLE_ID_RE.test(targetBundle)) throw new Error("[INVALID_INPUT] targetProcessBundleId");
      return inv<T.NativeRecordingStatus>(C.START_NATIVE_RECORDING, {
        ...(title ? { title } : {}), ...(spaceSlug ? { spaceSlug } : {}), ...(deviceName ? { deviceName } : {}),
        ...(i?.captureMode === "mic" || i?.captureMode === "system_and_mic" ? { captureMode: i.captureMode } : {}),
        ...(i?.encodeFlac !== undefined ? { encodeFlac: Boolean(i.encodeFlac) } : {}),
        ...(i?.consentMode ? { consentMode: i.consentMode } : {}),
        ...(targetBundle ? { targetProcessBundleId: targetBundle } : {}), }); }),
    stopNativeRecording: () => inv<T.NativeRecordingStopResult>(C.STOP_NATIVE_RECORDING),
    listMeetingSessions: () => inv<MeetingSessionsRes>(C.LIST_MEETING_SESSIONS),
    copyComplianceNotice: (locale?: string) => inv<T.ComplianceNoticeResult>(C.COPY_COMPLIANCE_NOTICE, optStr(locale)),
    onRecordingLevel: (fn: (f: T.RecordingLevelFrame) => void) =>
      sub<T.RecordingLevelFrame>(C.EVENT_RECORDING_LEVEL, "rmsLinear", fn),
    onAudioSegmentReady: (fn: (s: T.AudioSegmentChunk) => void) =>
      sub<T.AudioSegmentChunk>(C.EVENT_AUDIO_SEGMENT_READY, "segmentSeq", fn),
    onMeetingDetected: (fn: (s: T.DetectedMeetingSession) => void) =>
      sub<T.DetectedMeetingSession>(C.EVENT_MEETING_DETECTED, "appId", fn),
    listSpooledAudio: () => inv<readonly T.SpooledAudioEntry[]>(C.LIST_SPOOLED_AUDIO),
    retrySpooledAudio: (id: string) =>
      safe(() => inv<T.EdgeRetrySpooledAudioResult>(C.RETRY_SPOOLED_AUDIO, reqStr(id, "id"))),
    deleteSpooledAudio: (id: string) => safe(() => inv<boolean>(C.DELETE_SPOOLED_AUDIO, reqStr(id, "id"))),
    openExternal: (u: string) => safe(() => inv<boolean>(C.OPEN_EXTERNAL, reqStr(u, "url"))),
    notifyNative: (p: T.NotifyNativeInput) => safe(() => {
      const [routePath, tag] = [optStr(p?.routePath), optStr(p?.tag)]; return inv<boolean>(C.NOTIFY_NATIVE, {
        title: reqStr(p?.title, "title"), body: reqStr(p?.body, "body"),
        ...(routePath ? { routePath } : {}), ...(tag ? { tag } : {}), ...(p?.force ? { force: true } : {}), }); }),
    onDeepLink: (fn: (l: ParsedFDBDeepLink) => void) => sub<ParsedFDBDeepLink>(C.EVENT_DEEP_LINK, "routePath", fn),
    onComputeNodeState: (fn: (s: T.ComputeNodeSnapshot) => void) =>
      sub<T.ComputeNodeSnapshot>(C.EVENT_COMPUTE_STATE, "state", fn),
    onTopChromeChange: (fn: (s: TopChromeEvt) => void) =>
      sub<TopChromeEvt>(C.EVENT_TOP_CHROME_STATE, "hasTopChrome", fn),
    getUpdateState: () => inv<T.DesktopUpdateState>(C.GET_UPDATE_STATE), checkForUpdates: (o?: T.UpdateCheckOptions) =>
      inv<T.DesktopUpdateState>(C.UPDATE_CHECK, typeof o?.feedUrl === "string" ? { feedUrl: o.feedUrl } : undefined),
    downloadUpdate: () => inv<T.DesktopUpdateState>(C.UPDATE_DOWNLOAD),
    installUpdate: () => inv<T.UpdateInstallResult>(C.UPDATE_INSTALL),
    onUpdateState: (fn: (s: T.DesktopUpdateState) => void) =>
      sub<T.DesktopUpdateState>(C.EVENT_UPDATE_STATE, "status", fn), }); }

export type FDBaseRemoteDesktopBridge = ReturnType<typeof createRemotePreloadBridge>;
export function exposeRemoteBridge(cb: T.ContextBridgeLike, ipc: T.IpcRendererLike): FDBaseRemoteDesktopBridge {
  const b = createRemotePreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseDesktop", b);
  return b; }
if (typeof process !== "undefined" && Boolean(process.versions?.["electron"]) && typeof require === "function") {
  const e = require("electron") as { contextBridge: T.ContextBridgeLike; ipcRenderer: T.IpcRendererLike };
  exposeRemoteBridge(e.contextBridge, e.ipcRenderer); }
