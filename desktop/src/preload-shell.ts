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
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:servers:detect-local", DISCOVER_LOCAL_INTELLIGENCE: "fdbase:shell:discover-local-intelligence",
  GET_APP_PREFERENCES: "fdbase:shell:preferences:get", SET_APP_PREFERENCES: "fdbase:shell:preferences:set", OPEN_DATA_DIR: "fdbase:shell:open-data-dir", REVEAL_PATH: "fdbase:shell:reveal-path",
  LIST_WATCH_FOLDERS: "fdbase:shell:watch-folders:list", ADD_WATCH_FOLDER: "fdbase:shell:watch-folders:add", REMOVE_WATCH_FOLDER: "fdbase:shell:watch-folders:remove",
  SYNC_WATCH_FOLDER_NOW: "fdbase:shell:watch-folders:sync-now", TOGGLE_WATCH_FOLDER: "fdbase:shell:watch-folders:toggle",
  GET_COMPANION_CONFIG: "fdbase:shell:companion:config", SET_COMPANION_POLICY: "fdbase:shell:companion:policy:set", SYNC_COMPANION: "fdbase:shell:companion:sync", UNSYNC_COMPANION: "fdbase:shell:companion:unsync",
  GET_FILE_CACHE_STATS: "fdbase:shell:file-cache:stats", CLEAR_FILE_CACHE: "fdbase:shell:file-cache:clear", SEND_TEST_NOTIFICATION: "fdbase:shell:notify:test",
  GET_DIAGNOSTICS: "fdbase:shell:diagnostics:get", EXPORT_DIAGNOSTICS: "fdbase:shell:diagnostics:export",
  CHROME_ACTION: "fdbase:shell:chrome:action", GET_CHROME_STATE: "fdbase:shell:chrome:state", OPEN_EXTERNAL: "fdbase:shell:open-external",
  UPDATE_CHECK: "fdbase:update:check", UPDATE_DOWNLOAD: "fdbase:update:download", UPDATE_INSTALL: "fdbase:update:install", GET_UPDATE_STATE: "fdbase:update:state",
  EVENT_CHROME_STATE: "fdbase:event:chrome-state", EVENT_SHELL_ROUTE: "fdbase:event:shell-route", EVENT_UPDATE_STATE: "fdbase:event:update-state",
} as const);

const reqStr = (v: unknown, n: string): string => {
  if (typeof v !== "string" || !v.trim()) throw new Error(`[INVALID_INPUT] ${n}`);
  return v.trim();
};

export function createShellPreloadBridge(ipc: T.IpcRendererLike) {
  const safe = <R>(fn: () => Promise<R>): Promise<R> => { try { return fn(); } catch (e) { return Promise.reject(e); } };
  const sub = <P>(ch: string, key: string, fn: (p: P) => void): (() => void) => {
    if (typeof fn !== "function") return () => {};
    const w = (_e: unknown, p: unknown) => { if (p && typeof p === "object" && key in p) fn(p as P); };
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
        ...(typeof i?.id === "string" && i.id.trim() ? { id: i.id.trim() } : {}),
        url, name: typeof i?.name === "string" && i.name.trim() ? i.name.trim() : url,
        ...(typeof i?.alias === "string" && i.alias.trim() ? { alias: i.alias.trim() } : {}),
        ...(typeof i?.apiToken === "string" && i.apiToken ? { apiToken: i.apiToken } : {}),
        ...(i?.envColor ? { envColor: i.envColor } : {}),
        ...(i?.trustLevel ? { trustLevel: i.trustLevel } : {}),
        ...(typeof i?.pinnedCertSpkiSha256 === "string" && i.pinnedCertSpkiSha256.trim() ? { pinnedCertSpkiSha256: i.pinnedCertSpkiSha256.trim() } : {}),
        ...(typeof i?.brandName === "string" && i.brandName.trim() ? { brandName: i.brandName.trim() } : {}),
        ...(typeof i?.serverVersion === "string" && i.serverVersion.trim() ? { serverVersion: i.serverVersion.trim() } : {}),
        ...(i?.setActive !== undefined ? { setActive: Boolean(i.setActive) } : {}),
      }) as Promise<T.ServerSummary>;
    }),
    updateServer: (id: string, p: T.UpdateServerInput) => safe(() => ipc.invoke(C.UPDATE_SERVER, reqStr(id, "serverId"), p ?? {}) as Promise<T.ServerSummary>),
    removeServer: (id: string) => safe(() => ipc.invoke(C.REMOVE_SERVER, reqStr(id, "serverId")) as Promise<boolean>),
    switchServer: (id: string) => safe(() => ipc.invoke(C.SWITCH_SERVER, reqStr(id, "serverId")) as Promise<T.ServerSummary>),
    probeServer: (t: string, o?: T.ProbeServerOptions) => safe(() => ipc.invoke(C.PROBE_SERVER, reqStr(t, "serverIdOrUrl"), o) as Promise<T.ServerProbeResult>),
    inspectServerCert: (o: string) => safe(() => ipc.invoke(C.INSPECT_SERVER_CERT, reqStr(o, "origin")) as Promise<T.ServerCertInspectionResult>),
    getPendingPair: () => ipc.invoke(C.GET_PENDING_PAIR) as Promise<T.PendingPairState | null>,
    openPairLink: (u: string) => safe(() => ipc.invoke(C.OPEN_PAIR_LINK, reqStr(u, "rawFdbUrl")) as Promise<boolean>),
    confirmPair: () => ipc.invoke(C.CONFIRM_PAIR) as Promise<T.ServerSummary | null>,
    cancelPair: () => ipc.invoke(C.CANCEL_PAIR) as Promise<boolean>,
    getOfflineState: () => ipc.invoke(C.GET_OFFLINE_STATE) as Promise<T.OfflineShellState | null>,
    retryActiveServer: () => ipc.invoke(C.RETRY_ACTIVE_SERVER) as Promise<boolean>,
    returnToServer: () => ipc.invoke(C.RETURN_TO_SERVER) as Promise<boolean>,
    setServerLocalCapabilities: (id: string, p: T.LocalCapabilitiesPatch) => safe(() => ipc.invoke(C.SET_SERVER_LOCAL_CAPABILITIES, reqStr(id, "serverId"), p ?? {}) as Promise<T.LocalCapabilities>),
    selectServerAllowedRoot: (id: string) => safe(() => ipc.invoke(C.SELECT_SERVER_ALLOWED_ROOT, reqStr(id, "serverId")) as Promise<T.SelectAllowedRootResult>),
    removeServerAllowedRoot: (id: string, d: string) => safe(() => ipc.invoke(C.REMOVE_SERVER_ALLOWED_ROOT, reqStr(id, "serverId"), reqStr(d, "dirPath")) as Promise<T.AllowedRootsSnapshot>),
    getServerCapabilities: (id: string) => safe(() => ipc.invoke(C.GET_SERVER_CAPABILITIES, reqStr(id, "serverId")) as Promise<T.ServerCapabilitiesIPC>),
    setServerComputeEnabled: (id: string, e: boolean) => safe(() => ipc.invoke(C.SET_SERVER_COMPUTE_ENABLED, reqStr(id, "serverId"), Boolean(e)) as Promise<T.ServerCapabilitiesIPC>),
    getServersComputeSummary: () => ipc.invoke(C.GET_SERVERS_COMPUTE_SUMMARY) as Promise<T.ServerComputeSummaryIPC[]>,
    detectLocalDevServers: () => ipc.invoke(C.DETECT_LOCAL_DEV_SERVERS) as Promise<T.ServerProbeResult[]>,
    discoverLocalIntelligence: (o?: { readonly force?: boolean }) => ipc.invoke(C.DISCOVER_LOCAL_INTELLIGENCE, o ? { force: Boolean(o.force) } : undefined) as Promise<T.LocalIntelligenceDiscoveryResult>,
    getAppPreferences: () => ipc.invoke(C.GET_APP_PREFERENCES) as Promise<T.DesktopAppPreferences>,
    setAppPreferences: (p: T.DesktopAppPreferencesPatch) => ipc.invoke(C.SET_APP_PREFERENCES, p ?? {}) as Promise<T.DesktopAppPreferences>,
    openDataDir: () => ipc.invoke(C.OPEN_DATA_DIR) as Promise<boolean>,
    revealPath: (p: string) => safe(() => ipc.invoke(C.REVEAL_PATH, reqStr(p, "targetPath")) as Promise<boolean>),
    listWatchFolders: (id?: string) => ipc.invoke(C.LIST_WATCH_FOLDERS, id) as Promise<T.WatchFolderConfig[]>,
    addWatchFolder: (i: T.AddWatchFolderShellInput) => safe(() => ipc.invoke(C.ADD_WATCH_FOLDER, {
      serverId: reqStr(i?.serverId, "serverId"), spaceSlug: reqStr(i?.spaceSlug, "spaceSlug"),
      ...(typeof i?.remotePrefix === "string" && i.remotePrefix.trim() ? { remotePrefix: i.remotePrefix.trim() } : {}),
      ...(typeof i?.localDir === "string" && i.localDir.trim() ? { localDir: i.localDir.trim() } : {}),
      ...(i?.enabled !== undefined ? { enabled: Boolean(i.enabled) } : {}),
    }) as Promise<T.AddWatchFolderShellResult>),
    removeWatchFolder: (id: string) => safe(() => ipc.invoke(C.REMOVE_WATCH_FOLDER, reqStr(id, "id")) as Promise<boolean>),
    syncWatchFolderNow: (id: string) => safe(() => ipc.invoke(C.SYNC_WATCH_FOLDER_NOW, reqStr(id, "id")) as Promise<T.WatchFolderSyncResult>),
    toggleWatchFolder: (id: string, e: boolean) => safe(() => ipc.invoke(C.TOGGLE_WATCH_FOLDER, reqStr(id, "id"), Boolean(e)) as Promise<T.WatchFolderConfig>),
    getCompanionConfig: () => ipc.invoke(C.GET_COMPANION_CONFIG) as Promise<T.CompanionConfigIPC>,
    setCompanionPolicy: (m: T.CompanionPolicyMode, l?: string | null) => ipc.invoke(C.SET_COMPANION_POLICY, m, l ?? null) as Promise<T.CompanionConfigIPC>,
    syncCompanion: (id?: string) => ipc.invoke(C.SYNC_COMPANION, id) as Promise<T.CompanionSyncResult>,
    unsyncCompanion: () => ipc.invoke(C.UNSYNC_COMPANION) as Promise<T.CompanionSyncResult>,
    getFileCacheStats: () => ipc.invoke(C.GET_FILE_CACHE_STATS) as Promise<T.FileCacheStats>,
    clearFileCache: () => ipc.invoke(C.CLEAR_FILE_CACHE) as Promise<{ readonly ok: boolean; readonly clearedFiles: number; readonly freedBytes: number }>,
    sendTestNotification: () => ipc.invoke(C.SEND_TEST_NOTIFICATION) as Promise<boolean>,
    getDiagnostics: () => ipc.invoke(C.GET_DIAGNOSTICS) as Promise<T.DiagnosticsSnapshotIPC>,
    exportDiagnostics: () => ipc.invoke(C.EXPORT_DIAGNOSTICS) as Promise<{ readonly canceled: boolean; readonly path?: string }>,
    getChromeState: () => ipc.invoke(C.GET_CHROME_STATE) as Promise<T.ChromeStateIPC>,
    sendChromeAction: (i: T.ChromeActionInput) => safe(() => { if (!i?.action) throw new Error("[INVALID_INPUT] action"); return ipc.invoke(C.CHROME_ACTION, { action: i.action, ...(typeof i.serverId === "string" ? { serverId: i.serverId } : {}) }) as Promise<boolean>; }),
    onChromeState: (fn: (state: T.ChromeStateIPC) => void) => sub<T.ChromeStateIPC>(C.EVENT_CHROME_STATE, "serverTitle", fn),
    onShellRoute: (fn: (route: T.ShellRouteEventIPC) => void) => sub<T.ShellRouteEventIPC>(C.EVENT_SHELL_ROUTE, "path", fn),
    openExternal: (u: string) => safe(() => ipc.invoke(C.OPEN_EXTERNAL, reqStr(u, "url")) as Promise<boolean>),
    getUpdateState: () => ipc.invoke(C.GET_UPDATE_STATE) as Promise<T.DesktopUpdateState>,
    checkForUpdates: (o?: T.UpdateCheckOptions) => ipc.invoke(C.UPDATE_CHECK, o?.feedUrl !== undefined ? { feedUrl: o.feedUrl } : undefined) as Promise<T.DesktopUpdateState>,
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
