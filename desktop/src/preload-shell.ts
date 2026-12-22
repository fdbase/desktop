/**
 * Sandboxed preload script exclusively attached to the privileged built-in shell
 * (`fdb-app://shell`). Compiled as standalone CommonJS (`dist/preload-shell.cjs`)
 * with ZERO local runtime `require()` calls so Electron `sandbox: true` loads it
 * synchronously without ESM failures (ADR-03).
 */
import type {
  AllowedRootsSnapshot,
  CompanionStatusIPC,
  CompanionSyncMode,
  CompanionSyncResultIPC,
  ContextBridgeLike,
  DesktopAppPreferences,
  DesktopAppPreferencesPatch,
  IpcRendererLike,
  LocalDevServerCandidate,
  LocalIntelligenceDiscoveryResult,
  LocalCapabilities,
  LocalCapabilitiesPatch,
  OfflineShellState,
  PendingPairState,
  SelectAllowedRootResult,
  ServerCapabilitiesConfigIPC,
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
  DETECT_LOCAL_DEV_SERVERS: "fdbase:shell:detect-local-dev",
  GET_PENDING_PAIR: "fdbase:shell:pair:get",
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
  OPEN_EXTERNAL: "fdbase:shell:open-external",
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
  readonly probeServer: (serverIdOrUrl: string) => Promise<ServerProbeResult>;
  readonly detectLocalDevServers: () => Promise<LocalDevServerCandidate[]>;
  readonly getPendingPair: () => Promise<PendingPairState | null>;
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
  readonly discoverLocalIntelligence: () => Promise<LocalIntelligenceDiscoveryResult>;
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
    probeServer: (serverIdOrUrl: string) => {
      if (typeof serverIdOrUrl !== "string" || !serverIdOrUrl.trim()) {
        return Promise.reject(new Error("serverIdOrUrl must be a non-empty string"));
      }
      return ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.PROBE_SERVER,
        serverIdOrUrl.trim(),
      ) as Promise<ServerProbeResult>;
    },
    detectLocalDevServers: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.DETECT_LOCAL_DEV_SERVERS,
      ) as Promise<LocalDevServerCandidate[]>,
    getPendingPair: () =>
      ipcRenderer.invoke(SHELL_IPC_CHANNELS.GET_PENDING_PAIR) as Promise<PendingPairState | null>,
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
    discoverLocalIntelligence: () =>
      ipcRenderer.invoke(
        SHELL_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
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
    openExternal: (url: string) => {
      if (typeof url !== "string" || !url.trim()) {
        return Promise.reject(new Error("url must be a non-empty string"));
      }
      return ipcRenderer.invoke(SHELL_IPC_CHANNELS.OPEN_EXTERNAL, url.trim()) as Promise<boolean>;
    },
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
