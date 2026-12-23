/**
 * Sandboxed preload script exclusively attached to the privileged built-in shell
 * (`fdb-app://shell`). Compiled as standalone CommonJS (`dist/preload-shell.cjs`)
 * with ZERO local runtime `require()` calls so Electron `sandbox: true` loads it
 * synchronously without ESM failures (ADR-03).
 */
import type {
  AddWatchFolderShellInput,
  AddWatchFolderShellResult,
  AllowedRootsSnapshot,
  ChromeActionInput,
  ChromeStateIPC,
  ClearFileCacheResultIPC,
  CompanionStatusIPC,
  CompanionSyncMode,
  CompanionSyncResultIPC,
  ContextBridgeLike,
  DesktopAppPreferences,
  DesktopAppPreferencesPatch,
  DesktopDiagnosticsSnapshot,
  ExportDiagnosticsResult,
  FileCacheStatsIPC,
  FindFocusEventIPC,
  FindInPageOptions,
  FindInPageResultIPC,
  IpcRendererLike,
  LocalDevServerCandidate,
  LocalIntelligenceDiscoveryResult,
  LocalCapabilities,
  LocalCapabilitiesPatch,
  OfflineShellState,
  PendingPairState,
  ProbeServerOptions,
  SelectAllowedRootResult,
  ServerCapabilitiesConfigIPC,
  ServerCertInspectionResult,
  ServerComputeSummaryIPC,
  ShellRouteEventIPC,
  WatchFolderConfig,
  WatchFolderSyncResult,
} from "./ipc-types.js";
import type { DesktopAppInfo } from "./preload.js";
import type {
  AddServerInput,
  ServerProbeResult,
  ServerSummary,
  UpdateServerInput,
} from "./servers.js";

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
  GET_SERVERS_COMPUTE_SUMMARY: "fdbase:shell:servers:compute-summary",
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:detect-local-dev",
  GET_PENDING_PAIR: "fdbase:shell:pair:get",
  OPEN_PAIR_LINK: "fdbase:shell:pair:open-link",
  CONFIRM_PAIR: "fdbase:shell:pair:confirm",
  CANCEL_PAIR: "fdbase:shell:pair:cancel",
  GET_OFFLINE_STATE: "fdbase:shell:offline:get",
  RETRY_ACTIVE_SERVER: "fdbase:shell:offline:retry",
  RETURN_TO_SERVER: "fdbase:shell:return-to-server",
  GET_SERVER_CAPABILITIES: "fdbase:shell:server:capabilities:get",
  SET_SERVER_COMPUTE_ENABLED: "fdbase:shell:server:compute:set-enabled",
  SET_SERVER_LOCAL_CAPABILITIES: "fdbase:shell:server:tool-groups:set",
  SELECT_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:select",
  REMOVE_SERVER_ALLOWED_ROOT: "fdbase:shell:server:allowed-roots:remove",
  DISCOVER_LOCAL_INTELLIGENCE: "fdbase:shell:discover-local-intelligence",
  GET_COMPANION_CONFIG: "fdbase:shell:companion:config:get",
  SET_COMPANION_POLICY: "fdbase:shell:companion:policy:set",
  SYNC_COMPANION: "fdbase:shell:companion:sync",
  UNSYNC_COMPANION: "fdbase:shell:companion:unsync",
  GET_APP_PREFERENCES: "fdbase:shell:preferences:get",
  SET_APP_PREFERENCES: "fdbase:shell:preferences:set",
  GET_DIAGNOSTICS: "fdbase:shell:diagnostics:get",
  EXPORT_DIAGNOSTICS: "fdbase:shell:diagnostics:export",
  OPEN_DATA_DIR: "fdbase:shell:open-data-dir",
  REVEAL_PATH: "fdbase:shell:reveal-path",
  GET_FILE_CACHE_STATS: "fdbase:files:cache-stats",
  CLEAR_FILE_CACHE: "fdbase:files:cache-clear",
  LIST_WATCH_FOLDERS: "fdbase:shell:watch-folders:list",
  ADD_WATCH_FOLDER: "fdbase:shell:watch-folders:add",
  REMOVE_WATCH_FOLDER: "fdbase:shell:watch-folders:remove",
  TOGGLE_WATCH_FOLDER: "fdbase:shell:watch-folders:toggle",
  SYNC_WATCH_FOLDER_NOW: "fdbase:shell:watch-folders:sync-now",
  SEND_TEST_NOTIFICATION: "fdbase:shell:notify-test",
  FIND_IN_PAGE: "fdbase:shell:find:query",
  STOP_FIND_IN_PAGE: "fdbase:shell:find:stop",
  CHROME_ACTION: "fdbase:shell:chrome:action",
  GET_CHROME_STATE: "fdbase:shell:chrome:state",
  OPEN_EXTERNAL: "fdbase:shell:open-external",
  EVENT_FIND_RESULT: "fdbase:event:find-result",
  EVENT_FIND_FOCUS: "fdbase:event:find-focus",
  EVENT_CHROME_STATE: "fdbase:event:chrome-state",
  EVENT_SHELL_ROUTE: "fdbase:event:shell-route",
} as const);

export interface ShellCompanionConfigIPC {
  readonly mode: CompanionSyncMode;
  readonly lockedServerId: string | null;
  readonly status: CompanionStatusIPC;
}

export interface FDBaseShellBridge {
  readonly getAppInfo: () => Promise<DesktopAppInfo>;
  readonly listServers: () => Promise<ServerSummary[]>;
  readonly getActiveServer: () => Promise<ServerSummary | null>;
  readonly addServer: (input: AddServerInput) => Promise<ServerSummary>;
  readonly updateServer: (serverId: string, patch: UpdateServerInput) => Promise<ServerSummary>;
  readonly removeServer: (serverId: string) => Promise<boolean>;
  readonly switchServer: (serverId: string) => Promise<ServerSummary>;
  readonly probeServer: (
    serverIdOrUrl: string,
    options?: ProbeServerOptions,
  ) => Promise<ServerProbeResult>;
  readonly inspectServerCert: (origin: string) => Promise<ServerCertInspectionResult>;
  readonly getServersComputeSummary: () => Promise<ServerComputeSummaryIPC[]>;
  readonly detectLocalDevServers: () => Promise<LocalDevServerCandidate[]>;
  readonly getPendingPair: () => Promise<PendingPairState | null>;
  readonly openPairLink: (rawFdbUrl: string) => Promise<boolean>;
  readonly confirmPair: () => Promise<ServerSummary | null>;
  readonly cancelPair: () => Promise<boolean>;
  readonly getOfflineState: () => Promise<OfflineShellState | null>;
  readonly retryActiveServer: () => Promise<boolean>;
  readonly returnToServer: () => Promise<boolean>;
  readonly getServerCapabilities: (serverId: string) => Promise<ServerCapabilitiesConfigIPC>;
  readonly setServerComputeEnabled: (
    serverId: string,
    enabled: boolean,
  ) => Promise<ServerCapabilitiesConfigIPC>;
  readonly setServerLocalCapabilities: (
    serverId: string,
    patch: LocalCapabilitiesPatch,
  ) => Promise<LocalCapabilities>;
  readonly selectServerAllowedRoot: (serverId: string) => Promise<SelectAllowedRootResult>;
  readonly removeServerAllowedRoot: (
    serverId: string,
    dirPath: string,
  ) => Promise<AllowedRootsSnapshot>;
  readonly discoverLocalIntelligence: (options?: {
    readonly force?: boolean;
  }) => Promise<LocalIntelligenceDiscoveryResult>;
  readonly getCompanionConfig: () => Promise<ShellCompanionConfigIPC>;
  readonly setCompanionPolicy: (
    mode: CompanionSyncMode,
    lockedServerId?: string | null,
  ) => Promise<ShellCompanionConfigIPC>;
  readonly syncCompanion: (serverId?: string) => Promise<CompanionSyncResultIPC>;
  readonly unsyncCompanion: () => Promise<CompanionSyncResultIPC>;
  readonly getAppPreferences: () => Promise<DesktopAppPreferences>;
  readonly setAppPreferences: (
    patch: DesktopAppPreferencesPatch,
  ) => Promise<DesktopAppPreferences>;
  readonly getDiagnostics: () => Promise<DesktopDiagnosticsSnapshot>;
  readonly exportDiagnostics: () => Promise<ExportDiagnosticsResult>;
  readonly openDataDir: () => Promise<boolean>;
  readonly revealPath: (targetPath: string) => Promise<boolean>;
  readonly getFileCacheStats: () => Promise<FileCacheStatsIPC>;
  readonly clearFileCache: () => Promise<ClearFileCacheResultIPC>;
  readonly listWatchFolders: (serverId?: string) => Promise<WatchFolderConfig[]>;
  readonly addWatchFolder: (input: AddWatchFolderShellInput) => Promise<AddWatchFolderShellResult>;
  readonly removeWatchFolder: (id: string) => Promise<boolean>;
  readonly toggleWatchFolder: (id: string, enabled: boolean) => Promise<WatchFolderConfig>;
  readonly syncWatchFolderNow: (id: string) => Promise<WatchFolderSyncResult>;
  readonly sendTestNotification: () => Promise<boolean>;
  readonly findInPage: (text: string, options?: FindInPageOptions) => Promise<boolean>;
  readonly stopFindInPage: () => Promise<boolean>;
  readonly onFindResult: (listener: (result: FindInPageResultIPC) => void) => () => void;
  readonly onFindFocus: (listener: (payload: FindFocusEventIPC) => void) => () => void;
  readonly getChromeState: () => Promise<ChromeStateIPC>;
  readonly sendChromeAction: (input: ChromeActionInput) => Promise<boolean>;
  readonly onChromeState: (listener: (state: ChromeStateIPC) => void) => () => void;
  readonly onShellRoute: (listener: (route: ShellRouteEventIPC) => void) => () => void;
  readonly openExternal: (url: string) => Promise<boolean>;
}

export function createShellPreloadBridge(ipcRenderer: IpcRendererLike): FDBaseShellBridge {
  return Object.freeze({
    getAppInfo: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_APP_INFO) as Promise<DesktopAppInfo>,
    listServers: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.LIST_SERVERS) as Promise<ServerSummary[]>,
    getActiveServer: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_ACTIVE_SERVER) as Promise<ServerSummary | null>,
    addServer: (input: AddServerInput) => {
      if (!input || typeof input !== "object" || typeof input.url !== "string" || !input.url.trim()) {
        return Promise.reject(new Error("addServer requires a valid url"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.ADD_SERVER, {
        ...(typeof input.id === "string" && input.id.trim() ? { id: input.id.trim() } : {}),
        name: typeof input.name === "string" && input.name.trim() ? input.name.trim() : input.url.trim(),
        ...(typeof input.alias === "string" && input.alias.trim() ? { alias: input.alias.trim() } : {}),
        ...(input.envColor ? { envColor: input.envColor } : {}),
        ...(input.trustLevel ? { trustLevel: input.trustLevel } : {}),
        ...(typeof input.pinnedCertSpkiSha256 === "string" && input.pinnedCertSpkiSha256.trim()
          ? { pinnedCertSpkiSha256: input.pinnedCertSpkiSha256.trim() }
          : {}),
        url: input.url.trim(),
        ...(typeof input.brandName === "string" && input.brandName.trim()
          ? { brandName: input.brandName.trim() }
          : {}),
        ...(typeof input.serverVersion === "string" && input.serverVersion.trim()
          ? { serverVersion: input.serverVersion.trim() }
          : {}),
        ...(input.setActive !== undefined ? { setActive: Boolean(input.setActive) } : {}),
      }) as Promise<ServerSummary>;
    },
    updateServer: (serverId: string, patch: UpdateServerInput) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.UPDATE_SERVER,
        serverId.trim(),
        patch && typeof patch === "object" ? patch : {},
      ) as Promise<ServerSummary>;
    },
    removeServer: (serverId: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.REMOVE_SERVER, serverId.trim()) as Promise<boolean>;
    },
    switchServer: (serverId: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.SWITCH_SERVER, serverId.trim()) as Promise<ServerSummary>;
    },
    probeServer: (serverIdOrUrl: string, options?: ProbeServerOptions) => {
      if (typeof serverIdOrUrl !== "string" || !serverIdOrUrl.trim()) {
        return Promise.reject(new Error("serverIdOrUrl must be a non-empty string"));
      }
      const cleanOpts: Record<string, unknown> = {};
      if (options && typeof options === "object") {
        if (typeof options.pinnedCertSpkiSha256 === "string" && options.pinnedCertSpkiSha256.trim()) {
          cleanOpts["pinnedCertSpkiSha256"] = options.pinnedCertSpkiSha256.trim();
        }
        if (options.force !== undefined) {
          cleanOpts["force"] = Boolean(options.force);
        }
        if (typeof options.timeoutMs === "number" && Number.isFinite(options.timeoutMs)) {
          cleanOpts["timeoutMs"] = options.timeoutMs;
        }
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.PROBE_SERVER,
        serverIdOrUrl.trim(),
        Object.keys(cleanOpts).length > 0 ? cleanOpts : undefined,
      ) as Promise<ServerProbeResult>;
    },
    inspectServerCert: (origin: string) => {
      if (typeof origin !== "string" || !origin.trim()) {
        return Promise.reject(new Error("origin must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.INSPECT_SERVER_CERT,
        origin.trim(),
      ) as Promise<ServerCertInspectionResult>;
    },
    getServersComputeSummary: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.GET_SERVERS_COMPUTE_SUMMARY,
      ) as Promise<ServerComputeSummaryIPC[]>,
    detectLocalDevServers: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.DETECT_LOCAL_DEV_SERVERS,
      ) as Promise<LocalDevServerCandidate[]>,
    getPendingPair: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_PENDING_PAIR) as Promise<PendingPairState | null>,
    openPairLink: (rawFdbUrl: string) => {
      if (typeof rawFdbUrl !== "string" || !rawFdbUrl.trim()) {
        return Promise.reject(new Error("rawFdbUrl must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.OPEN_PAIR_LINK,
        rawFdbUrl.trim(),
      ) as Promise<boolean>;
    },
    confirmPair: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.CONFIRM_PAIR) as Promise<ServerSummary | null>,
    cancelPair: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.CANCEL_PAIR) as Promise<boolean>,
    getOfflineState: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_OFFLINE_STATE) as Promise<OfflineShellState | null>,
    retryActiveServer: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.RETRY_ACTIVE_SERVER) as Promise<boolean>,
    returnToServer: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.RETURN_TO_SERVER) as Promise<boolean>,
    getServerCapabilities: (serverId: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.GET_SERVER_CAPABILITIES,
        serverId.trim(),
      ) as Promise<ServerCapabilitiesConfigIPC>;
    },
    setServerComputeEnabled: (serverId: string, enabled: boolean) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SET_SERVER_COMPUTE_ENABLED,
        serverId.trim(),
        Boolean(enabled),
      ) as Promise<ServerCapabilitiesConfigIPC>;
    },
    setServerLocalCapabilities: (serverId: string, patch: LocalCapabilitiesPatch) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SET_SERVER_LOCAL_CAPABILITIES,
        serverId.trim(),
        patch && typeof patch === "object" ? patch : {},
      ) as Promise<LocalCapabilities>;
    },
    selectServerAllowedRoot: (serverId: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT,
        serverId.trim(),
      ) as Promise<SelectAllowedRootResult>;
    },
    removeServerAllowedRoot: (serverId: string, dirPath: string) => {
      if (typeof serverId !== "string" || !serverId.trim()) {
        return Promise.reject(new Error("serverId must be a non-empty string"));
      }
      if (typeof dirPath !== "string" || !dirPath.trim()) {
        return Promise.reject(new Error("dirPath must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.REMOVE_SERVER_ALLOWED_ROOT,
        serverId.trim(),
        dirPath.trim(),
      ) as Promise<AllowedRootsSnapshot>;
    },
    discoverLocalIntelligence: (options?: { readonly force?: boolean }) =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
        options && typeof options === "object" && options.force ? { force: true } : undefined,
      ) as Promise<LocalIntelligenceDiscoveryResult>,
    getCompanionConfig: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.GET_COMPANION_CONFIG,
      ) as Promise<ShellCompanionConfigIPC>,
    setCompanionPolicy: (mode: CompanionSyncMode, lockedServerId?: string | null) =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SET_COMPANION_POLICY,
        mode,
        lockedServerId ?? null,
      ) as Promise<ShellCompanionConfigIPC>,
    syncCompanion: (serverId?: string) =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SYNC_COMPANION,
        typeof serverId === "string" && serverId.trim() ? serverId.trim() : undefined,
      ) as Promise<CompanionSyncResultIPC>,
    unsyncCompanion: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.UNSYNC_COMPANION) as Promise<CompanionSyncResultIPC>,
    getAppPreferences: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_APP_PREFERENCES) as Promise<DesktopAppPreferences>,
    setAppPreferences: (patch: DesktopAppPreferencesPatch) =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SET_APP_PREFERENCES,
        patch && typeof patch === "object" ? patch : {},
      ) as Promise<DesktopAppPreferences>,
    getDiagnostics: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.GET_DIAGNOSTICS,
      ) as Promise<DesktopDiagnosticsSnapshot>,
    exportDiagnostics: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.EXPORT_DIAGNOSTICS,
      ) as Promise<ExportDiagnosticsResult>,
    openDataDir: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.OPEN_DATA_DIR) as Promise<boolean>,
    revealPath: (targetPath: string) => {
      if (typeof targetPath !== "string" || !targetPath.trim()) {
        return Promise.reject(new Error("targetPath must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.REVEAL_PATH,
        targetPath.trim(),
      ) as Promise<boolean>;
    },
    findInPage: (text: string, options?: FindInPageOptions) => {
      if (typeof text !== "string") {
        return Promise.reject(new Error("text must be a string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.FIND_IN_PAGE,
        text,
        options && typeof options === "object"
          ? {
              ...(options.forward !== undefined ? { forward: Boolean(options.forward) } : {}),
              ...(options.findNext !== undefined ? { findNext: Boolean(options.findNext) } : {}),
              ...(options.matchCase !== undefined ? { matchCase: Boolean(options.matchCase) } : {}),
            }
          : undefined,
      ) as Promise<boolean>;
    },
    stopFindInPage: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.STOP_FIND_IN_PAGE) as Promise<boolean>,
    onFindResult: (listener: (result: FindInPageResultIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "matches" in payload) {
          listener(payload as FindInPageResultIPC);
        }
      };
      ipcRenderer.on(SHELL_IPC_CHANNELS.EVENT_FIND_RESULT, wrapped);
      return () => {
        ipcRenderer.removeListener(SHELL_IPC_CHANNELS.EVENT_FIND_RESULT, wrapped);
      };
    },
    onFindFocus: (listener: (payload: FindFocusEventIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "themeSource" in payload) {
          listener(payload as FindFocusEventIPC);
        }
      };
      ipcRenderer.on(SHELL_IPC_CHANNELS.EVENT_FIND_FOCUS, wrapped);
      return () => {
        ipcRenderer.removeListener(SHELL_IPC_CHANNELS.EVENT_FIND_FOCUS, wrapped);
      };
    },
    getChromeState: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_CHROME_STATE) as Promise<ChromeStateIPC>,
    sendChromeAction: (input: ChromeActionInput) => {
      if (!input || typeof input !== "object" || typeof input.action !== "string") {
        return Promise.reject(new Error("sendChromeAction requires an action object"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.CHROME_ACTION, {
        action: input.action,
        ...(typeof input.serverId === "string" && input.serverId.trim()
          ? { serverId: input.serverId.trim() }
          : {}),
      }) as Promise<boolean>;
    },
    onChromeState: (listener: (state: ChromeStateIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "serverTitle" in payload) {
          listener(payload as ChromeStateIPC);
        }
      };
      ipcRenderer.on(SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, wrapped);
      return () => {
        ipcRenderer.removeListener(SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, wrapped);
      };
    },
    onShellRoute: (listener: (route: ShellRouteEventIPC) => void) => {
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "path" in payload) {
          listener(payload as ShellRouteEventIPC);
        }
      };
      ipcRenderer.on(SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, wrapped);
      return () => {
        ipcRenderer.removeListener(SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, wrapped);
      };
    },
    openExternal: (url: string) => {
      if (typeof url !== "string" || !url.trim()) {
        return Promise.reject(new Error("url must be a non-empty string"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.OPEN_EXTERNAL, url.trim()) as Promise<boolean>;
    },
    getFileCacheStats: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_FILE_CACHE_STATS) as Promise<FileCacheStatsIPC>,
    clearFileCache: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.CLEAR_FILE_CACHE) as Promise<ClearFileCacheResultIPC>,
    listWatchFolders: (serverId?: string) =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.LIST_WATCH_FOLDERS,
        typeof serverId === "string" && serverId.trim() ? serverId.trim() : undefined,
      ) as Promise<WatchFolderConfig[]>,
    addWatchFolder: (input: AddWatchFolderShellInput) => {
      if (!input || typeof input !== "object" || typeof input.serverId !== "string" || !input.serverId.trim()) {
        return Promise.reject(new Error("addWatchFolder requires a valid serverId"));
      }
      const spaceSlug = typeof input.spaceSlug === "string" ? input.spaceSlug.trim() : "";
      if (!spaceSlug) {
        return Promise.reject(new Error("addWatchFolder requires a valid spaceSlug"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.ADD_WATCH_FOLDER, {
        serverId: input.serverId.trim(),
        spaceSlug,
        ...(typeof input.remotePrefix === "string" && input.remotePrefix.trim()
          ? { remotePrefix: input.remotePrefix.trim() }
          : {}),
        ...(typeof input.localDir === "string" && input.localDir.trim()
          ? { localDir: input.localDir.trim() }
          : {}),
        ...(input.enabled !== undefined ? { enabled: Boolean(input.enabled) } : {}),
      }) as Promise<AddWatchFolderShellResult>;
    },
    removeWatchFolder: (id: string) => {
      if (typeof id !== "string" || !id.trim()) {
        return Promise.reject(new Error("watch folder id must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.REMOVE_WATCH_FOLDER,
        id.trim(),
      ) as Promise<boolean>;
    },
    toggleWatchFolder: (id: string, enabled: boolean) => {
      if (typeof id !== "string" || !id.trim()) {
        return Promise.reject(new Error("watch folder id must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER,
        id.trim(),
        Boolean(enabled),
      ) as Promise<WatchFolderConfig>;
    },
    syncWatchFolderNow: (id: string) => {
      if (typeof id !== "string" || !id.trim()) {
        return Promise.reject(new Error("watch folder id must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.SYNC_WATCH_FOLDER_NOW,
        id.trim(),
      ) as Promise<WatchFolderSyncResult>;
    },
    sendTestNotification: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.SEND_TEST_NOTIFICATION) as Promise<boolean>,
  });
}

export function exposeShellBridge(
  contextBridge: ContextBridgeLike,
  ipcRenderer: IpcRendererLike,
): FDBaseShellBridge {
  const bridge = createShellPreloadBridge(ipcRenderer);
  contextBridge.exposeInMainWorld("fdbaseShell", bridge);
  return bridge;
}

function bootstrapShellPreloadIfInElectron(): void {
  if (
    typeof process !== "undefined" &&
    Boolean(process.versions && "electron" in process.versions) &&
    typeof require === "function"
  ) {
    const electron = require("electron") as {
      contextBridge: ContextBridgeLike;
      ipcRenderer: IpcRendererLike;
    };
    exposeShellBridge(electron.contextBridge, electron.ipcRenderer);
  }
}

bootstrapShellPreloadIfInElectron();
