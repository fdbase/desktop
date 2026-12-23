/**
 * Sandboxed preload script exclusively for `fdb-app://shell` (`dist/preload-shell.cjs`).
 */
import type {
  AddServerInput, AddWatchFolderShellInput, AddWatchFolderShellResult, AllowedRootsSnapshot,
  ChromeActionInput, ChromeStateIPC, CompanionConfigIPC, CompanionPolicyMode, CompanionSyncResult,
  ContextBridgeLike, DesktopAppInfo, DesktopAppPreferences, DesktopAppPreferencesPatch, DesktopUpdateState,
  DiagnosticsSnapshotIPC, FileCacheStats, IpcRendererLike, LocalCapabilities, LocalCapabilitiesPatch,
  LocalIntelligenceDiscoveryResult, OfflineShellState, PendingPairState, ProbeServerOptions,
  SelectAllowedRootResult, ServerCapabilitiesIPC, ServerCertInspectionResult, ServerComputeSummaryIPC,
  ServerProbeResult, ServerSummary, ShellRouteEventIPC, UpdateCheckOptions, UpdateInstallResult,
  UpdateServerInput, WatchFolderConfig, WatchFolderSyncResult,
} from "./ipc-types.js";

export const SHELL_IPC_CHANNELS = Object.freeze({
  GET_APP_INFO: "fdbase:app:info",
  LIST_SERVERS: "fdbase:servers:list",
  GET_ACTIVE_SERVER: "fdbase:servers:active",
  ADD_SERVER: "fdbase:shell:servers:add",
  UPDATE_SERVER: "fdbase:shell:servers:update",
  REMOVE_SERVER: "fdbase:shell:servers:remove",
  SWITCH_SERVER: "fdbase:servers:switch",
  PROBE_SERVER: "fdbase:servers:probe",
  INSPECT_SERVER_CERT: "fdbase:shell:server:inspect-cert",
  GET_PENDING_PAIR: "fdbase:shell:pair:get",
  OPEN_PAIR_LINK: "fdbase:shell:pair:open-link",
  CONFIRM_PAIR: "fdbase:shell:pair:confirm",
  CANCEL_PAIR: "fdbase:shell:pair:cancel",
  GET_OFFLINE_STATE: "fdbase:shell:offline:get",
  RETRY_ACTIVE_SERVER: "fdbase:shell:offline:retry",
  RETURN_TO_SERVER: "fdbase:shell:return-to-server",
  SET_SERVER_LOCAL_CAPABILITIES: "fdbase:shell:server:tool-groups:set",
  SELECT_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:select",
  REMOVE_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:remove",
  GET_SERVER_CAPABILITIES: "fdbase:shell:server:capabilities:get",
  SET_SERVER_COMPUTE_ENABLED: "fdbase:shell:server:compute:set-enabled",
  GET_SERVERS_COMPUTE_SUMMARY: "fdbase:shell:servers:compute-summary",
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:servers:detect-local",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:shell:discover-local-intelligence",
  GET_APP_PREFERENCES: "fdbase:shell:preferences:get",
  SET_APP_PREFERENCES: "fdbase:shell:preferences:set",
  OPEN_DATA_DIR: "fdbase:shell:open-data-dir",
  REVEAL_PATH: "fdbase:shell:reveal-path",
  LIST_WATCH_FOLDERS: "fdbase:shell:watch-folders:list",
  ADD_WATCH_FOLDER: "fdbase:shell:watch-folders:add",
  REMOVE_WATCH_FOLDER: "fdbase:shell:watch-folders:remove",
  SYNC_WATCH_FOLDER_NOW: "fdbase:shell:watch-folders:sync-now",
  TOGGLE_WATCH_FOLDER: "fdbase:shell:watch-folders:toggle",
  GET_COMPANION_CONFIG: "fdbase:shell:companion:config",
  SET_COMPANION_POLICY: "fdbase:shell:companion:policy:set",
  SYNC_COMPANION: "fdbase:shell:companion:sync",
  UNSYNC_COMPANION: "fdbase:shell:companion:unsync",
  GET_FILE_CACHE_STATS: "fdbase:shell:file-cache:stats",
  CLEAR_FILE_CACHE: "fdbase:shell:file-cache:clear",
  SEND_TEST_NOTIFICATION: "fdbase:shell:notify:test",
  GET_DIAGNOSTICS: "fdbase:shell:diagnostics:get",
  EXPORT_DIAGNOSTICS: "fdbase:shell:diagnostics:export",
  CHROME_ACTION: "fdbase:shell:chrome:action",
  GET_CHROME_STATE: "fdbase:shell:chrome:state",
  OPEN_EXTERNAL: "fdbase:shell:open-external",
  UPDATE_CHECK: "fdbase:update:check",
  UPDATE_DOWNLOAD: "fdbase:update:download",
  UPDATE_INSTALL: "fdbase:update:install",
  GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_CHROME_STATE: "fdbase:event:chrome-state",
  EVENT_SHELL_ROUTE: "fdbase:event:shell-route",
  EVENT_UPDATE_STATE: "fdbase:event:update-state",
} as const);

export interface FDBaseShellBridge {
  readonly getAppInfo: () => Promise<DesktopAppInfo>;
  readonly listServers: () => Promise<ServerSummary[]>;
  readonly getActiveServer: () => Promise<ServerSummary | null>;
  readonly addServer: (input: AddServerInput) => Promise<ServerSummary>;
  readonly updateServer: (serverId: string, patch: UpdateServerInput) => Promise<ServerSummary>;
  readonly removeServer: (serverId: string) => Promise<boolean>;
  readonly switchServer: (serverId: string) => Promise<ServerSummary>;
  readonly probeServer: (serverIdOrUrl: string, options?: ProbeServerOptions) => Promise<ServerProbeResult>;
  readonly inspectServerCert: (origin: string) => Promise<ServerCertInspectionResult>;
  readonly getPendingPair: () => Promise<PendingPairState | null>;
  readonly openPairLink: (rawFdbUrl: string) => Promise<boolean>;
  readonly confirmPair: () => Promise<ServerSummary | null>;
  readonly cancelPair: () => Promise<boolean>;
  readonly getOfflineState: () => Promise<OfflineShellState | null>;
  readonly retryActiveServer: () => Promise<boolean>;
  readonly returnToServer: () => Promise<boolean>;
  readonly setServerLocalCapabilities: (serverId: string, patch: LocalCapabilitiesPatch) => Promise<LocalCapabilities>;
  readonly selectServerAllowedRoot: (serverId: string) => Promise<SelectAllowedRootResult>;
  readonly removeServerAllowedRoot: (serverId: string, dirPath: string) => Promise<AllowedRootsSnapshot>;
  readonly getServerCapabilities: (serverId: string) => Promise<ServerCapabilitiesIPC>;
  readonly setServerComputeEnabled: (serverId: string, enabled: boolean) => Promise<ServerCapabilitiesIPC>;
  readonly getServersComputeSummary: () => Promise<ServerComputeSummaryIPC[]>;
  readonly detectLocalDevServers: () => Promise<ServerProbeResult[]>;
  readonly discoverLocalIntelligence: (opts?: { readonly force?: boolean }) => Promise<LocalIntelligenceDiscoveryResult>;
  readonly getAppPreferences: () => Promise<DesktopAppPreferences>;
  readonly setAppPreferences: (patch: DesktopAppPreferencesPatch) => Promise<DesktopAppPreferences>;
  readonly openDataDir: () => Promise<boolean>;
  readonly revealPath: (targetPath: string) => Promise<boolean>;
  readonly listWatchFolders: (serverId?: string) => Promise<WatchFolderConfig[]>;
  readonly addWatchFolder: (input: AddWatchFolderShellInput) => Promise<AddWatchFolderShellResult>;
  readonly removeWatchFolder: (id: string) => Promise<boolean>;
  readonly syncWatchFolderNow: (id: string) => Promise<WatchFolderSyncResult>;
  readonly toggleWatchFolder: (id: string, enabled: boolean) => Promise<WatchFolderConfig>;
  readonly getCompanionConfig: () => Promise<CompanionConfigIPC>;
  readonly setCompanionPolicy: (mode: CompanionPolicyMode, lockedServerId?: string | null) => Promise<CompanionConfigIPC>;
  readonly syncCompanion: (serverId?: string) => Promise<CompanionSyncResult>;
  readonly unsyncCompanion: () => Promise<CompanionSyncResult>;
  readonly getFileCacheStats: () => Promise<FileCacheStats>;
  readonly clearFileCache: () => Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>;
  readonly sendTestNotification: () => Promise<boolean>;
  readonly getDiagnostics: () => Promise<DiagnosticsSnapshotIPC>;
  readonly exportDiagnostics: () => Promise<{ readonly canceled: boolean; readonly path?: string }>;
  readonly getChromeState: () => Promise<ChromeStateIPC>;
  readonly sendChromeAction: (input: ChromeActionInput) => Promise<boolean>;
  readonly onChromeState: (listener: (state: ChromeStateIPC) => void) => () => void;
  readonly onShellRoute: (listener: (route: ShellRouteEventIPC) => void) => () => void;
  readonly openExternal: (url: string) => Promise<boolean>;
  readonly getUpdateState: () => Promise<DesktopUpdateState>;
  readonly checkForUpdates: (opts?: UpdateCheckOptions) => Promise<DesktopUpdateState>;
  readonly downloadUpdate: () => Promise<DesktopUpdateState>;
  readonly installUpdate: () => Promise<UpdateInstallResult>;
  readonly onUpdateState: (listener: (state: DesktopUpdateState) => void) => () => void;
}

const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`${n} must be a non-empty string`);
  return v.trim();
};

export function createShellPreloadBridge(ipc: IpcRendererLike): FDBaseShellBridge {
  const safe = <T>(fn: () => Promise<T>): Promise<T> => { try { return fn(); } catch (e) { return Promise.reject(e); } };
  const sub = <T>(ch: string, key: string, fn: (p: T) => void) => {
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && key in p) fn(p as T); };
    ipc.on(ch, w);
    return () => ipc.removeListener(ch, w);
  };
  const C = SHELL_IPC_CHANNELS;
  return Object.freeze<FDBaseShellBridge>({
    getAppInfo: () => ipc.invoke(C.GET_APP_INFO) as Promise<DesktopAppInfo>,
    listServers: () => ipc.invoke(C.LIST_SERVERS) as Promise<ServerSummary[]>,
    getActiveServer: () => ipc.invoke(C.GET_ACTIVE_SERVER) as Promise<ServerSummary | null>,
    addServer: (i) => safe(() => ipc.invoke(C.ADD_SERVER, { ...i, url: reqStr(i?.url, "url"), name: i?.name?.trim() || i.url.trim() }) as Promise<ServerSummary>),
    updateServer: (id, p) => safe(() => ipc.invoke(C.UPDATE_SERVER, reqStr(id, "serverId"), p ?? {}) as Promise<ServerSummary>),
    removeServer: (id) => safe(() => ipc.invoke(C.REMOVE_SERVER, reqStr(id, "serverId")) as Promise<boolean>),
    switchServer: (id) => safe(() => ipc.invoke(C.SWITCH_SERVER, reqStr(id, "serverId")) as Promise<ServerSummary>),
    probeServer: (t, o) => safe(() => ipc.invoke(C.PROBE_SERVER, reqStr(t, "serverIdOrUrl"), o) as Promise<ServerProbeResult>),
    inspectServerCert: (o) => safe(() => ipc.invoke(C.INSPECT_SERVER_CERT, reqStr(o, "origin")) as Promise<ServerCertInspectionResult>),
    getPendingPair: () => ipc.invoke(C.GET_PENDING_PAIR) as Promise<PendingPairState | null>,
    openPairLink: (u) => safe(() => ipc.invoke(C.OPEN_PAIR_LINK, reqStr(u, "rawFdbUrl")) as Promise<boolean>),
    confirmPair: () => ipc.invoke(C.CONFIRM_PAIR) as Promise<ServerSummary | null>,
    cancelPair: () => ipc.invoke(C.CANCEL_PAIR) as Promise<boolean>,
    getOfflineState: () => ipc.invoke(C.GET_OFFLINE_STATE) as Promise<OfflineShellState | null>,
    retryActiveServer: () => ipc.invoke(C.RETRY_ACTIVE_SERVER) as Promise<boolean>,
    returnToServer: () => ipc.invoke(C.RETURN_TO_SERVER) as Promise<boolean>,
    setServerLocalCapabilities: (id, p) => safe(() => ipc.invoke(C.SET_SERVER_LOCAL_CAPABILITIES, reqStr(id, "serverId"), p ?? {}) as Promise<LocalCapabilities>),
    selectServerAllowedRoot: (id) => safe(() => ipc.invoke(C.SELECT_SERVER_ALLOWED_ROOT, reqStr(id, "serverId")) as Promise<SelectAllowedRootResult>),
    removeServerAllowedRoot: (id, d) => safe(() => ipc.invoke(C.REMOVE_SERVER_ALLOWED_ROOT, reqStr(id, "serverId"), reqStr(d, "dirPath")) as Promise<AllowedRootsSnapshot>),
    getServerCapabilities: (id) => safe(() => ipc.invoke(C.GET_SERVER_CAPABILITIES, reqStr(id, "serverId")) as Promise<ServerCapabilitiesIPC>),
    setServerComputeEnabled: (id, e) => safe(() => ipc.invoke(C.SET_SERVER_COMPUTE_ENABLED, reqStr(id, "serverId"), Boolean(e)) as Promise<ServerCapabilitiesIPC>),
    getServersComputeSummary: () => ipc.invoke(C.GET_SERVERS_COMPUTE_SUMMARY) as Promise<ServerComputeSummaryIPC[]>,
    detectLocalDevServers: () => ipc.invoke(C.DETECT_LOCAL_DEV_SERVERS) as Promise<ServerProbeResult[]>,
    discoverLocalIntelligence: (o) => ipc.invoke(C.DISCOVER_LOCAL_INTELLIGENCE, o) as Promise<LocalIntelligenceDiscoveryResult>,
    getAppPreferences: () => ipc.invoke(C.GET_APP_PREFERENCES) as Promise<DesktopAppPreferences>,
    setAppPreferences: (p) => ipc.invoke(C.SET_APP_PREFERENCES, p ?? {}) as Promise<DesktopAppPreferences>,
    openDataDir: () => ipc.invoke(C.OPEN_DATA_DIR) as Promise<boolean>,
    revealPath: (p) => safe(() => ipc.invoke(C.REVEAL_PATH, reqStr(p, "targetPath")) as Promise<boolean>),
    listWatchFolders: (id) => ipc.invoke(C.LIST_WATCH_FOLDERS, id) as Promise<WatchFolderConfig[]>,
    addWatchFolder: (i) => safe(() => ipc.invoke(C.ADD_WATCH_FOLDER, { ...i, serverId: reqStr(i?.serverId, "serverId"), spaceSlug: reqStr(i?.spaceSlug, "spaceSlug") }) as Promise<AddWatchFolderShellResult>),
    removeWatchFolder: (id) => safe(() => ipc.invoke(C.REMOVE_WATCH_FOLDER, reqStr(id, "id")) as Promise<boolean>),
    syncWatchFolderNow: (id) => safe(() => ipc.invoke(C.SYNC_WATCH_FOLDER_NOW, reqStr(id, "id")) as Promise<WatchFolderSyncResult>),
    toggleWatchFolder: (id, e) => safe(() => ipc.invoke(C.TOGGLE_WATCH_FOLDER, reqStr(id, "id"), Boolean(e)) as Promise<WatchFolderConfig>),
    getCompanionConfig: () => ipc.invoke(C.GET_COMPANION_CONFIG) as Promise<CompanionConfigIPC>,
    setCompanionPolicy: (m, l) => ipc.invoke(C.SET_COMPANION_POLICY, m, l ?? null) as Promise<CompanionConfigIPC>,
    syncCompanion: (id) => ipc.invoke(C.SYNC_COMPANION, id) as Promise<CompanionSyncResult>,
    unsyncCompanion: () => ipc.invoke(C.UNSYNC_COMPANION) as Promise<CompanionSyncResult>,
    getFileCacheStats: () => ipc.invoke(C.GET_FILE_CACHE_STATS) as Promise<FileCacheStats>,
    clearFileCache: () => ipc.invoke(C.CLEAR_FILE_CACHE) as Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>,
    sendTestNotification: () => ipc.invoke(C.SEND_TEST_NOTIFICATION) as Promise<boolean>,
    getDiagnostics: () => ipc.invoke(C.GET_DIAGNOSTICS) as Promise<DiagnosticsSnapshotIPC>,
    exportDiagnostics: () => ipc.invoke(C.EXPORT_DIAGNOSTICS) as Promise<{ readonly canceled: boolean; readonly path?: string }>,
    getChromeState: () => ipc.invoke(C.GET_CHROME_STATE) as Promise<ChromeStateIPC>,
    sendChromeAction: (i) => safe(() => { if (!i?.action) throw new Error("action required"); return ipc.invoke(C.CHROME_ACTION, i) as Promise<boolean>; }),
    onChromeState: (fn) => sub(C.EVENT_CHROME_STATE, "serverTitle", fn),
    onShellRoute: (fn) => sub(C.EVENT_SHELL_ROUTE, "path", fn),
    openExternal: (u) => safe(() => ipc.invoke(C.OPEN_EXTERNAL, reqStr(u, "url")) as Promise<boolean>),
    getUpdateState: () => ipc.invoke(C.GET_UPDATE_STATE) as Promise<DesktopUpdateState>,
    checkForUpdates: (o) => ipc.invoke(C.UPDATE_CHECK, o) as Promise<DesktopUpdateState>,
    downloadUpdate: () => ipc.invoke(C.UPDATE_DOWNLOAD) as Promise<DesktopUpdateState>,
    installUpdate: () => ipc.invoke(C.UPDATE_INSTALL) as Promise<UpdateInstallResult>,
    onUpdateState: (fn) => sub(C.EVENT_UPDATE_STATE, "status", fn),
  });
}

export function exposeShellBridge(cb: ContextBridgeLike, ipc: IpcRendererLike): FDBaseShellBridge {
  const b = createShellPreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseShell", b);
  return b;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const e = require("electron") as { contextBridge: ContextBridgeLike; ipcRenderer: IpcRendererLike };
  exposeShellBridge(e.contextBridge, e.ipcRenderer);
}
