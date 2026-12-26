/**
 * Sandboxed preload script exclusively for `fdb-app://shell` (`dist/preload-shell.cjs`).
 */
import type * as T from "./ipc-types.js";

export const SHELL_IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: "fdbase:app:info", LIST_SERVERS: "fdbase:servers:list", GET_ACTIVE_SERVER: "fdbase:servers:active",
  ADD_SERVER: "fdbase:shell:servers:add", UPDATE_SERVER: "fdbase:shell:servers:update", REMOVE_SERVER: "fdbase:shell:servers:remove",
  SWITCH_SERVER: "fdbase:servers:switch", PROBE_SERVER: "fdbase:servers:probe", INSPECT_SERVER_CERT: "fdbase:shell:server:inspect-cert",
  GET_PENDING_PAIR: "fdbase:shell:pair:get", OPEN_PAIR_LINK: "fdbase:shell:pair:open-link", CONFIRM_PAIR: "fdbase:shell:pair:confirm", CANCEL_PAIR: "fdbase:shell:pair:cancel",
  GET_OFFLINE_STATE: "fdbase:shell:offline:get", RETRY_ACTIVE_SERVER: "fdbase:shell:offline:retry", RETURN_TO_SERVER: "fdbase:shell:return-to-server",
  SET_SERVER_LOCAL_CAPABILITIES: "fdbase:shell:server:tool-groups:set", SELECT_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:select", REMOVE_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:remove",
  GET_SERVER_CAPABILITIES: "fdbase:shell:server:capabilities:get", SET_SERVER_COMPUTE_ENABLED: "fdbase:shell:server:compute:set-enabled", GET_SERVERS_COMPUTE_SUMMARY: "fdbase:shell:servers:compute-summary",
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:servers:detect-local", DETECT_LOCAL_RUNTIME: "fdbase:shell:local-runtime:detect", DISCOVER_LOCAL_INTELLIGENCE: "fdbase:shell:discover-local-intelligence",
  GET_APP_PREFERENCES: "fdbase:shell:preferences:get", SET_APP_PREFERENCES: "fdbase:shell:preferences:set", OPEN_DATA_DIR: "fdbase:shell:open-data-dir", REVEAL_PATH: "fdbase:shell:reveal-path",
  LIST_WATCH_FOLDERS: "fdbase:shell:watch-folders:list", ADD_WATCH_FOLDER: "fdbase:shell:watch-folders:add", REMOVE_WATCH_FOLDER: "fdbase:shell:watch-folders:remove",
  SYNC_WATCH_FOLDER_NOW: "fdbase:shell:watch-folders:sync-now", TOGGLE_WATCH_FOLDER: "fdbase:shell:watch-folders:toggle",
  GET_TENCENT_MEETING_WATCH_PRESET: "fdbase:shell:watch-folders:preset-tencent", COPY_COMPLIANCE_NOTICE: "fdbase:shell:audio:copy-compliance-notice",
  GET_COMPANION_CONFIG: "fdbase:shell:companion:config", SET_COMPANION_POLICY: "fdbase:shell:companion:policy:set", SYNC_COMPANION: "fdbase:shell:companion:sync", UNSYNC_COMPANION: "fdbase:shell:companion:unsync",
  GET_FILE_CACHE_STATS: "fdbase:shell:file-cache:stats", CLEAR_FILE_CACHE: "fdbase:shell:file-cache:clear", SEND_TEST_NOTIFICATION: "fdbase:shell:notify:test",
  GET_DIAGNOSTICS: "fdbase:shell:diagnostics:get", EXPORT_DIAGNOSTICS: "fdbase:shell:diagnostics:export",
  GET_DIAGNOSTICS_PREFERENCES: "fdbase:shell:diagnostics:prefs:get", UPDATE_DIAGNOSTICS_PREFERENCES: "fdbase:shell:diagnostics:prefs:set", RESET_DIAGNOSTICS_ID: "fdbase:shell:diagnostics:reset-id",
  LIST_PENDING_CRASHES: "fdbase:shell:crashes:list", SUBMIT_PENDING_CRASH: "fdbase:shell:crashes:submit", DISMISS_PENDING_CRASH: "fdbase:shell:crashes:dismiss",
  SUBMIT_FEEDBACK: "fdbase:shell:feedback:submit",
  CHROME_ACTION: "fdbase:shell:chrome:action", GET_CHROME_STATE: "fdbase:shell:chrome:state", OPEN_EXTERNAL: "fdbase:shell:open-external",
  UPDATE_CHECK: "fdbase:update:check", UPDATE_DOWNLOAD: "fdbase:update:download", UPDATE_INSTALL: "fdbase:update:install", GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_CHROME_STATE: "fdbase:event:chrome-state", EVENT_SHELL_ROUTE: "fdbase:event:shell-route", EVENT_UPDATE_STATE: "fdbase:event:update-state",
} as const);

const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim();
};
const optStr = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v.trim() : undefined);
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
const CHROME_ACTIONS = new Set<string>(["back", "forward", "reload", "force-reload", "open-launcher", "open-prefs", "open-quick-capture", "open-feedback", "switch-server"]);
const pickExtraPins = (raw: unknown): T.PinnedOriginEntry[] | null | undefined =>
  raw === null ? null : Array.isArray(raw) ? raw.filter(isObj).map((p) => ({ origin: typeof p["origin"] === "string" ? p["origin"].trim() : "", spkiSha256: typeof p["spkiSha256"] === "string" ? p["spkiSha256"].trim() : "" })) : undefined;
const pickUpdateServer = (raw: unknown): T.UpdateServerInput => {
  if (!isObj(raw)) return {};
  return {
    ...(typeof raw["name"] === "string" ? { name: raw["name"] } : {}),
    ...(typeof raw["alias"] === "string" ? { alias: raw["alias"] } : {}),
    ...(typeof raw["url"] === "string" ? { url: raw["url"] } : {}),
    ...(raw["envColor"] === null || typeof raw["envColor"] === "string" ? { envColor: raw["envColor"] as T.ServerEnvColor | null } : {}),
    ...(typeof raw["trustLevel"] === "string" ? { trustLevel: raw["trustLevel"] as T.ServerTrustLevel } : {}),
    ...(raw["pinnedCertSpkiSha256"] === null || typeof raw["pinnedCertSpkiSha256"] === "string" ? { pinnedCertSpkiSha256: raw["pinnedCertSpkiSha256"] as string | null } : {}),
    ...(raw["extraPinnedOrigins"] === null || Array.isArray(raw["extraPinnedOrigins"]) ? { extraPinnedOrigins: pickExtraPins(raw["extraPinnedOrigins"]) } : {}),
  };
};
const pickProbeOpts = (raw: unknown): T.ProbeServerOptions | undefined => !isObj(raw) ? undefined : {
  ...(typeof raw["pinnedCertSpkiSha256"] === "string" && raw["pinnedCertSpkiSha256"].trim() ? { pinnedCertSpkiSha256: raw["pinnedCertSpkiSha256"].trim() } : {}),
  ...(raw["force"] !== undefined ? { force: Boolean(raw["force"]) } : {}),
  ...(typeof raw["timeoutMs"] === "number" && Number.isFinite(raw["timeoutMs"]) ? { timeoutMs: raw["timeoutMs"] } : {}),
};
const pickCaps = (raw: unknown): T.LocalCapabilitiesPatch => !isObj(raw) ? {} : {
  ...(typeof raw["localFiles"] === "boolean" ? { localFiles: raw["localFiles"] } : {}),
  ...(typeof raw["browserAutomation"] === "boolean" ? { browserAutomation: raw["browserAutomation"] } : {}),
  ...(typeof raw["localCliAgents"] === "boolean" ? { localCliAgents: raw["localCliAgents"] } : {}),
  ...(typeof raw["localModelBridge"] === "boolean" ? { localModelBridge: raw["localModelBridge"] } : {}),
};
const pickPrefs = (raw: unknown): T.DesktopAppPreferencesPatch => {
  if (!isObj(raw)) return {};
  const out: Record<string, unknown> = {};
  for (const k of ["launchAtLogin", "minimizeToTray", "crashReportingEnabled", "telemetryEnabled", "showTopChrome", "quickCaptureEnabled", "notificationsEnabled", "notifyOnlyWhenUnfocused", "notifyApprovals", "notifyAgentEvents", "notifyMeetings", "notifyWatchFolder", "autoUpdateEnabled", "offlineMode"] as const) if (typeof raw[k] === "boolean") out[k] = raw[k];
  if (typeof raw["themeSource"] === "string") out["themeSource"] = raw["themeSource"];
  if (raw["customUpdateFeedUrl"] === null || typeof raw["customUpdateFeedUrl"] === "string") out["customUpdateFeedUrl"] = raw["customUpdateFeedUrl"];
  return out as T.DesktopAppPreferencesPatch;
};
const pickDiagPrefs = (raw: unknown): T.DiagnosticsPreferencesPatchIPC => !isObj(raw) ? {} : {
  ...(typeof raw["crashReportingEnabled"] === "boolean" ? { crashReportingEnabled: raw["crashReportingEnabled"] } : {}),
  ...(typeof raw["telemetryEnabled"] === "boolean" ? { telemetryEnabled: raw["telemetryEnabled"] } : {}),
  ...(typeof raw["offlineMode"] === "boolean" ? { offlineMode: raw["offlineMode"] } : {}),
  ...(optStr(raw["ingestUrl"]) ? { ingestUrl: optStr(raw["ingestUrl"]) } : {}),
};

export function createShellPreloadBridge(ipc: T.IpcRendererLike) {
  const safe = <R>(fn: () => Promise<R>): Promise<R> => { try { return fn(); } catch (e) { return Promise.reject(e); } };
  const sub = <P>(ch: string, key: string, fn: (p: P) => void): (() => void) => {
    if (typeof fn !== "function") return () => {};
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && Object.hasOwn(p, key)) fn(p as P); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w);
  };
  const C = SHELL_IPC_CHANNELS;
  return Object.freeze({
    getAppInfo: () => ipc.invoke(C.GET_APP_INFO) as Promise<T.DesktopAppInfo>,
    listServers: () => ipc.invoke(C.LIST_SERVERS) as Promise<T.ServerSummary[]>,
    getActiveServer: () => ipc.invoke(C.GET_ACTIVE_SERVER) as Promise<T.ServerSummary | null>,
    addServer: (i: T.AddServerInput) => safe(() => {
      const url = reqStr(i?.url, "url");
      return ipc.invoke(C.ADD_SERVER, {
        ...(optStr(i?.id) ? { id: optStr(i?.id) } : {}),
        url, name: optStr(i?.name) ?? url,
        ...(optStr(i?.alias) ? { alias: optStr(i?.alias) } : {}),
        ...(typeof i?.apiToken === "string" && i.apiToken ? { apiToken: i.apiToken } : {}),
        ...(typeof i?.envColor === "string" ? { envColor: i.envColor } : {}),
        ...(typeof i?.trustLevel === "string" ? { trustLevel: i.trustLevel } : {}),
        ...(optStr(i?.pinnedCertSpkiSha256) ? { pinnedCertSpkiSha256: optStr(i?.pinnedCertSpkiSha256) } : {}),
        ...(Array.isArray(i?.extraPinnedOrigins) ? { extraPinnedOrigins: pickExtraPins(i.extraPinnedOrigins) ?? [] } : {}),
        ...(optStr(i?.brandName) ? { brandName: optStr(i?.brandName) } : {}),
        ...(optStr(i?.serverVersion) ? { serverVersion: optStr(i?.serverVersion) } : {}),
        ...(i?.setActive !== undefined ? { setActive: Boolean(i.setActive) } : {}),
      }) as Promise<T.ServerSummary>;
    }),
    updateServer: (id: string, p: T.UpdateServerInput) => safe(() => ipc.invoke(C.UPDATE_SERVER, reqStr(id, "serverId"), pickUpdateServer(p)) as Promise<T.ServerSummary>),
    removeServer: (id: string) => safe(() => ipc.invoke(C.REMOVE_SERVER, reqStr(id, "serverId")) as Promise<boolean>),
    switchServer: (id: string) => safe(() => ipc.invoke(C.SWITCH_SERVER, reqStr(id, "serverId")) as Promise<T.ServerSummary>),
    probeServer: (t: string, o?: T.ProbeServerOptions) => safe(() => ipc.invoke(C.PROBE_SERVER, reqStr(t, "serverIdOrUrl"), pickProbeOpts(o)) as Promise<T.ServerProbeResult>),
    inspectServerCert: (o: string) => safe(() => ipc.invoke(C.INSPECT_SERVER_CERT, reqStr(o, "origin")) as Promise<T.ServerCertInspectionResult>),
    getPendingPair: () => ipc.invoke(C.GET_PENDING_PAIR) as Promise<T.PendingPairState | null>,
    openPairLink: (u: string) => safe(() => ipc.invoke(C.OPEN_PAIR_LINK, reqStr(u, "rawFdbUrl")) as Promise<boolean>),
    confirmPair: () => ipc.invoke(C.CONFIRM_PAIR) as Promise<T.ServerSummary | null>,
    cancelPair: () => ipc.invoke(C.CANCEL_PAIR) as Promise<boolean>,
    getOfflineState: () => ipc.invoke(C.GET_OFFLINE_STATE) as Promise<T.OfflineShellState | null>,
    retryActiveServer: () => ipc.invoke(C.RETRY_ACTIVE_SERVER) as Promise<boolean>,
    returnToServer: () => ipc.invoke(C.RETURN_TO_SERVER) as Promise<boolean>,
    setServerLocalCapabilities: (id: string, p: T.LocalCapabilitiesPatch) => safe(() => ipc.invoke(C.SET_SERVER_LOCAL_CAPABILITIES, reqStr(id, "serverId"), pickCaps(p)) as Promise<T.LocalCapabilities>),
    selectServerAllowedRoot: (id: string) => safe(() => ipc.invoke(C.SELECT_SERVER_ALLOWED_ROOT, reqStr(id, "serverId")) as Promise<T.SelectAllowedRootResult>),
    removeServerAllowedRoot: (id: string, d: string) => safe(() => ipc.invoke(C.REMOVE_SERVER_ALLOWED_ROOT, reqStr(id, "serverId"), reqStr(d, "dirPath")) as Promise<T.AllowedRootsSnapshot>),
    getServerCapabilities: (id: string) => safe(() => ipc.invoke(C.GET_SERVER_CAPABILITIES, reqStr(id, "serverId")) as Promise<T.ServerCapabilitiesIPC>),
    setServerComputeEnabled: (id: string, e: boolean) => safe(() => ipc.invoke(C.SET_SERVER_COMPUTE_ENABLED, reqStr(id, "serverId"), Boolean(e)) as Promise<T.ServerCapabilitiesIPC>),
    getServersComputeSummary: () => ipc.invoke(C.GET_SERVERS_COMPUTE_SUMMARY) as Promise<T.ServerComputeSummaryIPC[]>,
    detectLocalDevServers: () => ipc.invoke(C.DETECT_LOCAL_DEV_SERVERS) as Promise<T.ServerProbeResult[]>,
    detectLocalRuntime: () => ipc.invoke(C.DETECT_LOCAL_RUNTIME) as Promise<T.LocalRuntimeProbeResult>,
    discoverLocalIntelligence: (o?: { readonly force?: boolean }) => ipc.invoke(C.DISCOVER_LOCAL_INTELLIGENCE, o ? { force: Boolean(o.force) } : undefined) as Promise<T.LocalIntelligenceDiscoveryResult>,
    getAppPreferences: () => ipc.invoke(C.GET_APP_PREFERENCES) as Promise<T.DesktopAppPreferences>,
    setAppPreferences: (p: T.DesktopAppPreferencesPatch) => ipc.invoke(C.SET_APP_PREFERENCES, pickPrefs(p)) as Promise<T.DesktopAppPreferences>,
    openDataDir: () => ipc.invoke(C.OPEN_DATA_DIR) as Promise<boolean>,
    revealPath: (p: string) => safe(() => ipc.invoke(C.REVEAL_PATH, reqStr(p, "targetPath")) as Promise<boolean>),
    listWatchFolders: (id?: string) => ipc.invoke(C.LIST_WATCH_FOLDERS, optStr(id)) as Promise<T.WatchFolderConfig[]>,
    addWatchFolder: (i: T.AddWatchFolderShellInput) => safe(() => ipc.invoke(C.ADD_WATCH_FOLDER, {
      serverId: reqStr(i?.serverId, "serverId"), spaceSlug: reqStr(i?.spaceSlug, "spaceSlug"),
      ...(optStr(i?.remotePrefix) ? { remotePrefix: optStr(i?.remotePrefix) } : {}),
      ...(optStr(i?.localDir) ? { localDir: optStr(i?.localDir) } : {}),
      ...(i?.syncMode === "all_files" || i?.syncMode === "audio_import" ? { syncMode: i.syncMode } : {}),
      ...(typeof i?.stabilityWindowMs === "number" && Number.isFinite(i.stabilityWindowMs) && i.stabilityWindowMs >= 0 ? { stabilityWindowMs: Math.floor(i.stabilityWindowMs) } : {}),
      ...(i?.enabled !== undefined ? { enabled: Boolean(i.enabled) } : {}),
    }) as Promise<T.AddWatchFolderShellResult>),
    removeWatchFolder: (id: string) => safe(() => ipc.invoke(C.REMOVE_WATCH_FOLDER, reqStr(id, "id")) as Promise<boolean>),
    syncWatchFolderNow: (id: string) => safe(() => ipc.invoke(C.SYNC_WATCH_FOLDER_NOW, reqStr(id, "id")) as Promise<T.WatchFolderSyncResult>),
    toggleWatchFolder: (id: string, e: boolean) => safe(() => ipc.invoke(C.TOGGLE_WATCH_FOLDER, reqStr(id, "id"), Boolean(e)) as Promise<T.WatchFolderConfig>),
    getTencentMeetingWatchPreset: () => ipc.invoke(C.GET_TENCENT_MEETING_WATCH_PRESET) as Promise<T.WatchFolderPreset | null>,
    copyComplianceNotice: (locale?: string) => ipc.invoke(C.COPY_COMPLIANCE_NOTICE, optStr(locale)) as Promise<T.ComplianceNoticeResult>,
    getCompanionConfig: () => ipc.invoke(C.GET_COMPANION_CONFIG) as Promise<T.CompanionConfigIPC>,
    setCompanionPolicy: (m: T.CompanionPolicyMode, l?: string | null) => ipc.invoke(C.SET_COMPANION_POLICY, m === "locked" ? "locked" : "follow_active", optStr(l) ?? null) as Promise<T.CompanionConfigIPC>,
    syncCompanion: (id?: string) => ipc.invoke(C.SYNC_COMPANION, optStr(id)) as Promise<T.CompanionSyncResult>,
    unsyncCompanion: () => ipc.invoke(C.UNSYNC_COMPANION) as Promise<T.CompanionSyncResult>,
    getFileCacheStats: () => ipc.invoke(C.GET_FILE_CACHE_STATS) as Promise<T.FileCacheStats>,
    clearFileCache: () => ipc.invoke(C.CLEAR_FILE_CACHE) as Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>,
    sendTestNotification: () => ipc.invoke(C.SEND_TEST_NOTIFICATION) as Promise<boolean>,
    getDiagnostics: () => ipc.invoke(C.GET_DIAGNOSTICS) as Promise<T.DiagnosticsSnapshotIPC>,
    exportDiagnostics: () => ipc.invoke(C.EXPORT_DIAGNOSTICS) as Promise<{ readonly canceled: boolean; readonly path?: string }>,
    getDiagnosticsPreferences: () => ipc.invoke(C.GET_DIAGNOSTICS_PREFERENCES) as Promise<T.DiagnosticsPreferencesIPC>,
    updateDiagnosticsPreferences: (p: T.DiagnosticsPreferencesPatchIPC) => ipc.invoke(C.UPDATE_DIAGNOSTICS_PREFERENCES, pickDiagPrefs(p)) as Promise<T.DiagnosticsPreferencesIPC>,
    resetDiagnosticsId: () => ipc.invoke(C.RESET_DIAGNOSTICS_ID) as Promise<T.DiagnosticsPreferencesIPC>,
    listPendingCrashes: () => ipc.invoke(C.LIST_PENDING_CRASHES) as Promise<T.PendingCrashReportIPC[]>,
    submitPendingCrash: (id: string, i?: T.SubmitCrashInputIPC) => safe(() => ipc.invoke(C.SUBMIT_PENDING_CRASH, reqStr(id, "crashId"), isObj(i) ? { ...(optStr(i["userNote"]) ? { userNote: optStr(i["userNote"]) } : {}), ...(optStr(i["contact"]) ? { contact: optStr(i["contact"]) } : {}) } : undefined) as Promise<T.SubmitCrashResultIPC>),
    dismissPendingCrash: (id: string) => safe(() => ipc.invoke(C.DISMISS_PENDING_CRASH, reqStr(id, "crashId")) as Promise<boolean>),
    submitFeedback: (i: T.FeedbackSubmitInputIPC) => safe(() => ipc.invoke(C.SUBMIT_FEEDBACK, {
      category: optStr(i?.category) ?? "bug", message: reqStr(i?.message, "message"),
      ...(optStr(i?.contact) ? { contact: optStr(i?.contact) } : {}),
      includeDiagnostics: i?.includeDiagnostics !== false,
      ...(Array.isArray(i?.screenshots) ? { screenshots: i.screenshots.slice(0, 3).filter(isObj).map((s) => ({ ...(optStr(s["filename"]) ? { filename: optStr(s["filename"]) } : {}), ...(optStr(s["mimeType"]) ? { mimeType: optStr(s["mimeType"]) } : {}), dataBase64: reqStr(s["dataBase64"], "dataBase64") })) } : {}),
      ...(optStr(i?.exportPath) ? { exportPath: optStr(i?.exportPath) } : {}),
    }) as Promise<T.FeedbackSubmitResultIPC>),
    getChromeState: () => ipc.invoke(C.GET_CHROME_STATE) as Promise<T.ChromeStateIPC>,
    sendChromeAction: (i: T.ChromeActionInput) => safe(() => { if (!i || typeof i.action !== "string" || !CHROME_ACTIONS.has(i.action)) throw new Error("[INVALID_INPUT] action"); return ipc.invoke(C.CHROME_ACTION, { action: i.action, ...(optStr(i.serverId) ? { serverId: optStr(i.serverId) } : {}) }) as Promise<boolean>; }),
    onChromeState: (fn: (state: T.ChromeStateIPC) => void) => sub<T.ChromeStateIPC>(C.EVENT_CHROME_STATE, "serverTitle", fn),
    onShellRoute: (fn: (route: T.ShellRouteEventIPC) => void) => sub<T.ShellRouteEventIPC>(C.EVENT_SHELL_ROUTE, "path", fn),
    openExternal: (u: string) => safe(() => ipc.invoke(C.OPEN_EXTERNAL, reqStr(u, "url")) as Promise<boolean>),
    getUpdateState: () => ipc.invoke(C.GET_UPDATE_STATE) as Promise<T.DesktopUpdateState>,
    checkForUpdates: (o?: T.UpdateCheckOptions) => ipc.invoke(C.UPDATE_CHECK, typeof o?.feedUrl === "string" ? { feedUrl: o.feedUrl } : undefined) as Promise<T.DesktopUpdateState>,
    downloadUpdate: () => ipc.invoke(C.UPDATE_DOWNLOAD) as Promise<T.DesktopUpdateState>,
    installUpdate: () => ipc.invoke(C.UPDATE_INSTALL) as Promise<T.UpdateInstallResult>,
    onUpdateState: (fn: (state: T.DesktopUpdateState) => void) => sub<T.DesktopUpdateState>(C.EVENT_UPDATE_STATE, "status", fn),
  });
}

export type FDBaseShellBridge = ReturnType<typeof createShellPreloadBridge>;

export function exposeShellBridge(cb: T.ContextBridgeLike, ipc: T.IpcRendererLike): FDBaseShellBridge {
  const b = createShellPreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseShell", b);
  return b;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const e = require("electron") as { contextBridge: T.ContextBridgeLike; ipcRenderer: T.IpcRendererLike };
  exposeShellBridge(e.contextBridge, e.ipcRenderer);
}
