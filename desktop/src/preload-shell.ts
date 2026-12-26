/** Sandboxed preload script exclusively for `fdb-app://shell` (`dist/preload-shell.cjs`). */
import type * as T from "./ipc-types.js";

export const SHELL_IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: "fdbase:app:info", LIST_SERVERS: "fdbase:servers:list", GET_ACTIVE_SERVER: "fdbase:servers:active",
  ADD_SERVER: "fdbase:shell:servers:add", UPDATE_SERVER: "fdbase:shell:servers:update",
  REMOVE_SERVER: "fdbase:shell:servers:remove", SWITCH_SERVER: "fdbase:servers:switch",
  PROBE_SERVER: "fdbase:servers:probe", INSPECT_SERVER_CERT: "fdbase:shell:server:inspect-cert",
  GET_PENDING_PAIR: "fdbase:shell:pair:get", OPEN_PAIR_LINK: "fdbase:shell:pair:open-link",
  CONFIRM_PAIR: "fdbase:shell:pair:confirm", CANCEL_PAIR: "fdbase:shell:pair:cancel",
  GET_OFFLINE_STATE: "fdbase:shell:offline:get", RETRY_ACTIVE_SERVER: "fdbase:shell:offline:retry",
  RETURN_TO_SERVER: "fdbase:shell:return-to-server",
  SET_SERVER_LOCAL_CAPABILITIES: "fdbase:shell:server:tool-groups:set",
  SELECT_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:select",
  REMOVE_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:remove",
  GET_SERVER_CAPABILITIES: "fdbase:shell:server:capabilities:get",
  SET_SERVER_COMPUTE_ENABLED: "fdbase:shell:server:compute:set-enabled",
  GET_SERVERS_COMPUTE_SUMMARY: "fdbase:shell:servers:compute-summary",
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:servers:detect-local",
  DETECT_LOCAL_RUNTIME: "fdbase:shell:local-runtime:detect",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:shell:discover-local-intelligence",
  GET_APP_PREFERENCES: "fdbase:shell:preferences:get", SET_APP_PREFERENCES: "fdbase:shell:preferences:set",
  OPEN_DATA_DIR: "fdbase:shell:open-data-dir", REVEAL_PATH: "fdbase:shell:reveal-path",
  LIST_WATCH_FOLDERS: "fdbase:shell:watch-folders:list", ADD_WATCH_FOLDER: "fdbase:shell:watch-folders:add",
  REMOVE_WATCH_FOLDER: "fdbase:shell:watch-folders:remove",
  SYNC_WATCH_FOLDER_NOW: "fdbase:shell:watch-folders:sync-now",
  TOGGLE_WATCH_FOLDER: "fdbase:shell:watch-folders:toggle",
  GET_TENCENT_MEETING_WATCH_PRESET: "fdbase:shell:watch-folders:preset-tencent",
  COPY_COMPLIANCE_NOTICE: "fdbase:shell:audio:copy-compliance-notice",
  GET_COMPANION_CONFIG: "fdbase:shell:companion:config", SET_COMPANION_POLICY: "fdbase:shell:companion:policy:set",
  SYNC_COMPANION: "fdbase:shell:companion:sync", UNSYNC_COMPANION: "fdbase:shell:companion:unsync",
  GET_FILE_CACHE_STATS: "fdbase:shell:file-cache:stats", CLEAR_FILE_CACHE: "fdbase:shell:file-cache:clear",
  SEND_TEST_NOTIFICATION: "fdbase:shell:notify:test",
  GET_DIAGNOSTICS: "fdbase:shell:diagnostics:get", EXPORT_DIAGNOSTICS: "fdbase:shell:diagnostics:export",
  GET_DIAGNOSTICS_PREFERENCES: "fdbase:shell:diagnostics:prefs:get",
  UPDATE_DIAGNOSTICS_PREFERENCES: "fdbase:shell:diagnostics:prefs:set",
  RESET_DIAGNOSTICS_ID: "fdbase:shell:diagnostics:reset-id",
  LIST_PENDING_CRASHES: "fdbase:shell:crashes:list", SUBMIT_PENDING_CRASH: "fdbase:shell:crashes:submit",
  DISMISS_PENDING_CRASH: "fdbase:shell:crashes:dismiss", SUBMIT_FEEDBACK: "fdbase:shell:feedback:submit",
  CHROME_ACTION: "fdbase:shell:chrome:action", GET_CHROME_STATE: "fdbase:shell:chrome:state",
  OPEN_EXTERNAL: "fdbase:shell:open-external", UPDATE_CHECK: "fdbase:update:check",
  UPDATE_DOWNLOAD: "fdbase:update:download", UPDATE_INSTALL: "fdbase:update:install",
  GET_UPDATE_STATE: "fdbase:update:state", EVENT_CHROME_STATE: "fdbase:event:chrome-state",
  EVENT_SHELL_ROUTE: "fdbase:event:shell-route", EVENT_UPDATE_STATE: "fdbase:event:update-state", } as const);

const PREF_BOOL_KEYS = ["launchAtLogin", "minimizeToTray", "crashReportingEnabled", "telemetryEnabled",
  "showTopChrome", "quickCaptureEnabled", "notificationsEnabled", "notifyOnlyWhenUnfocused",
  "notifyApprovals", "notifyAgentEvents", "notifyMeetings", "notifyWatchFolder", "autoUpdateEnabled", "offlineMode",
] as const;
const CAP_KEYS = ["localFiles", "browserAutomation", "localCliAgents", "localModelBridge"] as const;
const CHROME_ACTIONS = new Set<string>(["back", "forward", "reload", "force-reload", "open-launcher",
  "open-prefs", "open-quick-capture", "open-feedback", "switch-server",]);

const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim(); };
const optStr = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v.trim() : undefined);
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
const pickBools = (raw: unknown, keys: readonly string[]): Record<string, boolean> => { if (!isObj(raw)) return {};
  const out: Record<string, boolean> = {};
  for (const k of keys) if (typeof raw[k] === "boolean") out[k] = raw[k] as boolean;
  return out; };
const pickExtraPins = (raw: unknown): T.PinnedOriginEntry[] | null | undefined =>
  raw === null ? null : !Array.isArray(raw) ? undefined : raw.filter(isObj).map((p) => ({
    origin: typeof p["origin"] === "string" ? p["origin"].trim() : "",
    spkiSha256: typeof p["spkiSha256"] === "string" ? p["spkiSha256"].trim() : "", }));

function pickUpdateServer(raw: unknown): T.UpdateServerInput { if (!isObj(raw)) return {};
  return {...(typeof raw["name"] === "string" ? { name: raw["name"] } : {}),
    ...(typeof raw["alias"] === "string" ? { alias: raw["alias"] } : {}),
    ...(typeof raw["url"] === "string" ? { url: raw["url"] } : {}),
    ...(raw["envColor"] === null || typeof raw["envColor"] === "string"
      ? { envColor: raw["envColor"] as T.ServerEnvColor | null } : {}),
    ...(typeof raw["trustLevel"] === "string" ? { trustLevel: raw["trustLevel"] as T.ServerTrustLevel } : {}),
    ...(raw["pinnedCertSpkiSha256"] === null || typeof raw["pinnedCertSpkiSha256"] === "string"
      ? { pinnedCertSpkiSha256: raw["pinnedCertSpkiSha256"] as string | null } : {}),
    ...(raw["extraPinnedOrigins"] === null || Array.isArray(raw["extraPinnedOrigins"])
      ? { extraPinnedOrigins: pickExtraPins(raw["extraPinnedOrigins"]) } : {}), }; }
function pickProbeOpts(raw: unknown): T.ProbeServerOptions | undefined { if (!isObj(raw)) return undefined;
  const pin = optStr(raw["pinnedCertSpkiSha256"]);
  const tm = raw["timeoutMs"];
  return {...(pin ? { pinnedCertSpkiSha256: pin } : {}),
    ...(raw["force"] !== undefined ? { force: Boolean(raw["force"]) } : {}),
    ...(typeof tm === "number" && Number.isFinite(tm) ? { timeoutMs: tm } : {}), }; }
function pickPrefs(raw: unknown): T.DesktopAppPreferencesPatch { if (!isObj(raw)) return {};
  const out: Record<string, unknown> = pickBools(raw, PREF_BOOL_KEYS);
  if (typeof raw["themeSource"] === "string") out["themeSource"] = raw["themeSource"];
  if (raw["customUpdateFeedUrl"] === null || typeof raw["customUpdateFeedUrl"] === "string") {
    out["customUpdateFeedUrl"] = raw["customUpdateFeedUrl"]; }
  return out as T.DesktopAppPreferencesPatch; }
function pickDiagPrefs(raw: unknown): T.DiagnosticsPreferencesPatchIPC { if (!isObj(raw)) return {};
  const ingestUrl = optStr(raw["ingestUrl"]);
  return {...pickBools(raw, ["crashReportingEnabled", "telemetryEnabled", "offlineMode"]),
    ...(ingestUrl ? { ingestUrl } : {}), }; }
type ClearCacheRes = { readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number };

export function createShellPreloadBridge(ipc: T.IpcRendererLike) {
  const safe = <R>(fn: () => Promise<R>): Promise<R> => { try { return fn(); } catch (e) { return Promise.reject(e); }
  };
  const sub = <P>(ch: string, key: string, fn: (p: P) => void): (() => void) => {
    if (typeof fn !== "function") return () => {};
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && Object.hasOwn(p, key)) fn(p as P); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w); };
  const inv = <R>(ch: string, ...a: unknown[]) => ipc.invoke(ch, ...a) as Promise<R>;
  const C = SHELL_IPC_CHANNELS;
  return Object.freeze({ getAppInfo: () => inv<T.DesktopAppInfo>(C.GET_APP_INFO),
    listServers: () => inv<T.ServerSummary[]>(C.LIST_SERVERS),
    getActiveServer: () => inv<T.ServerSummary | null>(C.GET_ACTIVE_SERVER),
    addServer: (i: T.AddServerInput) => safe(() => { const url = reqStr(i?.url, "url");
      const [id, alias, pin, brandName, serverVersion] = [
        optStr(i?.id), optStr(i?.alias), optStr(i?.pinnedCertSpkiSha256),
        optStr(i?.brandName), optStr(i?.serverVersion),];
      return inv<T.ServerSummary>(C.ADD_SERVER, {
        ...(id ? { id } : {}), url, name: optStr(i?.name) ?? url, ...(alias ? { alias } : {}),
        ...(typeof i?.apiToken === "string" && i.apiToken ? { apiToken: i.apiToken } : {}),
        ...(typeof i?.envColor === "string" ? { envColor: i.envColor } : {}),
        ...(typeof i?.trustLevel === "string" ? { trustLevel: i.trustLevel } : {}),
        ...(pin ? { pinnedCertSpkiSha256: pin } : {}),...(Array.isArray(i?.extraPinnedOrigins)
          ? { extraPinnedOrigins: pickExtraPins(i.extraPinnedOrigins) ?? [] } : {}),
        ...(brandName ? { brandName } : {}), ...(serverVersion ? { serverVersion } : {}),
        ...(i?.setActive !== undefined ? { setActive: Boolean(i.setActive) } : {}), }); }),
    updateServer: (id: string, p: T.UpdateServerInput) =>
      safe(() => inv<T.ServerSummary>(C.UPDATE_SERVER, reqStr(id, "serverId"), pickUpdateServer(p))),
    removeServer: (id: string) => safe(() => inv<boolean>(C.REMOVE_SERVER, reqStr(id, "serverId"))),
    switchServer: (id: string) => safe(() => inv<T.ServerSummary>(C.SWITCH_SERVER, reqStr(id, "serverId"))),
    probeServer: (t: string, o?: T.ProbeServerOptions) =>
      safe(() => inv<T.ServerProbeResult>(C.PROBE_SERVER, reqStr(t, "serverIdOrUrl"), pickProbeOpts(o))),
    inspectServerCert: (o: string) =>
      safe(() => inv<T.ServerCertInspectionResult>(C.INSPECT_SERVER_CERT, reqStr(o, "origin"))),
    getPendingPair: () => inv<T.PendingPairState | null>(C.GET_PENDING_PAIR),
    openPairLink: (u: string) => safe(() => inv<boolean>(C.OPEN_PAIR_LINK, reqStr(u, "rawFdbUrl"))),
    confirmPair: () => inv<T.ServerSummary | null>(C.CONFIRM_PAIR), cancelPair: () => inv<boolean>(C.CANCEL_PAIR),
    getOfflineState: () => inv<T.OfflineShellState | null>(C.GET_OFFLINE_STATE),
    retryActiveServer: () => inv<boolean>(C.RETRY_ACTIVE_SERVER),
    returnToServer: () => inv<boolean>(C.RETURN_TO_SERVER),
    setServerLocalCapabilities: (id: string, p: T.LocalCapabilitiesPatch) => safe(() =>
        inv<T.LocalCapabilities>(C.SET_SERVER_LOCAL_CAPABILITIES, reqStr(id, "serverId"), pickBools(p, CAP_KEYS)),),
    selectServerAllowedRoot: (id: string) =>
      safe(() => inv<T.SelectAllowedRootResult>(C.SELECT_SERVER_ALLOWED_ROOT, reqStr(id, "serverId"))),
    removeServerAllowedRoot: (id: string, d: string) => safe(() =>
        inv<T.AllowedRootsSnapshot>(C.REMOVE_SERVER_ALLOWED_ROOT, reqStr(id, "serverId"), reqStr(d, "dirPath")),),
    getServerCapabilities: (id: string) =>
      safe(() => inv<T.ServerCapabilitiesIPC>(C.GET_SERVER_CAPABILITIES, reqStr(id, "serverId"))),
    setServerComputeEnabled: (id: string, e: boolean) =>
      safe(() => inv<T.ServerCapabilitiesIPC>(C.SET_SERVER_COMPUTE_ENABLED, reqStr(id, "serverId"), Boolean(e))),
    getServersComputeSummary: () => inv<T.ServerComputeSummaryIPC[]>(C.GET_SERVERS_COMPUTE_SUMMARY),
    detectLocalDevServers: () => inv<T.ServerProbeResult[]>(C.DETECT_LOCAL_DEV_SERVERS),
    detectLocalRuntime: () => inv<T.LocalRuntimeProbeResult>(C.DETECT_LOCAL_RUNTIME),
    discoverLocalIntelligence: (o?: { readonly force?: boolean }) => inv<T.LocalIntelligenceDiscoveryResult>(
        C.DISCOVER_LOCAL_INTELLIGENCE, o ? { force: Boolean(o.force) } : undefined,),
    getAppPreferences: () => inv<T.DesktopAppPreferences>(C.GET_APP_PREFERENCES),
    setAppPreferences: (p: T.DesktopAppPreferencesPatch) =>
      inv<T.DesktopAppPreferences>(C.SET_APP_PREFERENCES, pickPrefs(p)),
    openDataDir: () => inv<boolean>(C.OPEN_DATA_DIR),
    revealPath: (p: string) => safe(() => inv<boolean>(C.REVEAL_PATH, reqStr(p, "targetPath"))),
    listWatchFolders: (id?: string) => inv<T.WatchFolderConfig[]>(C.LIST_WATCH_FOLDERS, optStr(id)),
    addWatchFolder: (i: T.AddWatchFolderShellInput) => safe(() => {
      const [remotePrefix, localDir, stab] = [optStr(i?.remotePrefix), optStr(i?.localDir), i?.stabilityWindowMs];
      return inv<T.AddWatchFolderShellResult>(C.ADD_WATCH_FOLDER, {
        serverId: reqStr(i?.serverId, "serverId"), spaceSlug: reqStr(i?.spaceSlug, "spaceSlug"),
        ...(remotePrefix ? { remotePrefix } : {}), ...(localDir ? { localDir } : {}),
        ...(i?.syncMode === "all_files" || i?.syncMode === "audio_import" ? { syncMode: i.syncMode } : {}),
        ...(typeof stab === "number" && Number.isFinite(stab) && stab >= 0
          ? { stabilityWindowMs: Math.floor(stab) } : {}),
        ...(i?.enabled !== undefined ? { enabled: Boolean(i.enabled) } : {}), }); }),
    removeWatchFolder: (id: string) => safe(() => inv<boolean>(C.REMOVE_WATCH_FOLDER, reqStr(id, "id"))),
    syncWatchFolderNow: (id: string) =>
      safe(() => inv<T.WatchFolderSyncResult>(C.SYNC_WATCH_FOLDER_NOW, reqStr(id, "id"))),
    toggleWatchFolder: (id: string, e: boolean) =>
      safe(() => inv<T.WatchFolderConfig>(C.TOGGLE_WATCH_FOLDER, reqStr(id, "id"), Boolean(e))),
    getTencentMeetingWatchPreset: () => inv<T.WatchFolderPreset | null>(C.GET_TENCENT_MEETING_WATCH_PRESET),
    copyComplianceNotice: (locale?: string) => inv<T.ComplianceNoticeResult>(C.COPY_COMPLIANCE_NOTICE, optStr(locale)),
    getCompanionConfig: () => inv<T.CompanionConfigIPC>(C.GET_COMPANION_CONFIG),
    setCompanionPolicy: (m: T.CompanionPolicyMode, l?: string | null) =>
      inv<T.CompanionConfigIPC>(C.SET_COMPANION_POLICY, m === "locked" ? "locked" : "follow_active", optStr(l) ?? null),
    syncCompanion: (id?: string) => inv<T.CompanionSyncResult>(C.SYNC_COMPANION, optStr(id)),
    unsyncCompanion: () => inv<T.CompanionSyncResult>(C.UNSYNC_COMPANION),
    getFileCacheStats: () => inv<T.FileCacheStats>(C.GET_FILE_CACHE_STATS),
    clearFileCache: () => inv<ClearCacheRes>(C.CLEAR_FILE_CACHE),
    sendTestNotification: () => inv<boolean>(C.SEND_TEST_NOTIFICATION),
    getDiagnostics: () => inv<T.DiagnosticsSnapshotIPC>(C.GET_DIAGNOSTICS),
    exportDiagnostics: () => inv<{ readonly canceled: boolean; readonly path?: string }>(C.EXPORT_DIAGNOSTICS),
    getDiagnosticsPreferences: () => inv<T.DiagnosticsPreferencesIPC>(C.GET_DIAGNOSTICS_PREFERENCES),
    updateDiagnosticsPreferences: (p: T.DiagnosticsPreferencesPatchIPC) =>
      inv<T.DiagnosticsPreferencesIPC>(C.UPDATE_DIAGNOSTICS_PREFERENCES, pickDiagPrefs(p)),
    resetDiagnosticsId: () => inv<T.DiagnosticsPreferencesIPC>(C.RESET_DIAGNOSTICS_ID),
    listPendingCrashes: () => inv<T.PendingCrashReportIPC[]>(C.LIST_PENDING_CRASHES),
    submitPendingCrash: (id: string, i?: T.SubmitCrashInputIPC) => safe(() => {
      const userNote = isObj(i) ? optStr(i["userNote"]) : undefined;
      const contact = isObj(i) ? optStr(i["contact"]) : undefined;
      const payload = isObj(i) ? { ...(userNote ? { userNote } : {}), ...(contact ? { contact } : {}) } : undefined;
      return inv<T.SubmitCrashResultIPC>(C.SUBMIT_PENDING_CRASH, reqStr(id, "crashId"), payload); }),
    dismissPendingCrash: (id: string) => safe(() => inv<boolean>(C.DISMISS_PENDING_CRASH, reqStr(id, "crashId"))),
    submitFeedback: (i: T.FeedbackSubmitInputIPC) => safe(() => {
      const [contact, exportPath] = [optStr(i?.contact), optStr(i?.exportPath)];
      const screenshots = Array.isArray(i?.screenshots) ? i.screenshots.slice(0, 3).filter(isObj).map((s) => {
            const [filename, mimeType] = [optStr(s["filename"]), optStr(s["mimeType"])]; return {
              ...(filename ? { filename } : {}), ...(mimeType ? { mimeType } : {}),
              dataBase64: reqStr(s["dataBase64"], "dataBase64"), }; }) : undefined;
      return inv<T.FeedbackSubmitResultIPC>(C.SUBMIT_FEEDBACK, {
        category: optStr(i?.category) ?? "bug", message: reqStr(i?.message, "message"),
        ...(contact ? { contact } : {}), includeDiagnostics: i?.includeDiagnostics !== false,
        ...(screenshots ? { screenshots } : {}), ...(exportPath ? { exportPath } : {}), }); }),
    getChromeState: () => inv<T.ChromeStateIPC>(C.GET_CHROME_STATE),
    sendChromeAction: (i: T.ChromeActionInput) => safe(() => {
      if (!i || typeof i.action !== "string" || !CHROME_ACTIONS.has(i.action)) {
        throw new Error("[INVALID_INPUT] action"); }
      const serverId = optStr(i.serverId);
      return inv<boolean>(C.CHROME_ACTION, { action: i.action, ...(serverId ? { serverId } : {}) }); }),
    onChromeState: (fn: (s: T.ChromeStateIPC) => void) =>
      sub<T.ChromeStateIPC>(C.EVENT_CHROME_STATE, "serverTitle", fn),
    onShellRoute: (fn: (r: T.ShellRouteEventIPC) => void) => sub<T.ShellRouteEventIPC>(C.EVENT_SHELL_ROUTE, "path", fn),
    openExternal: (u: string) => safe(() => inv<boolean>(C.OPEN_EXTERNAL, reqStr(u, "url"))),
    getUpdateState: () => inv<T.DesktopUpdateState>(C.GET_UPDATE_STATE), checkForUpdates: (o?: T.UpdateCheckOptions) =>
      inv<T.DesktopUpdateState>(C.UPDATE_CHECK, typeof o?.feedUrl === "string" ? { feedUrl: o.feedUrl } : undefined),
    downloadUpdate: () => inv<T.DesktopUpdateState>(C.UPDATE_DOWNLOAD),
    installUpdate: () => inv<T.UpdateInstallResult>(C.UPDATE_INSTALL),
    onUpdateState: (fn: (s: T.DesktopUpdateState) => void) =>
      sub<T.DesktopUpdateState>(C.EVENT_UPDATE_STATE, "status", fn), }); }

export type FDBaseShellBridge = ReturnType<typeof createShellPreloadBridge>;
export function exposeShellBridge(cb: T.ContextBridgeLike, ipc: T.IpcRendererLike): FDBaseShellBridge {
  const b = createShellPreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseShell", b);
  return b; }
if (typeof process !== "undefined" && Boolean(process.versions?.["electron"]) && typeof require === "function") {
  const e = require("electron") as { contextBridge: T.ContextBridgeLike; ipcRenderer: T.IpcRendererLike };
  exposeShellBridge(e.contextBridge, e.ipcRenderer); }
