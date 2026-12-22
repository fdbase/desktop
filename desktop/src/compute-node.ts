import { spawn as nodeSpawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import WsWebSocket from "ws";
import {
  DEFAULT_LOCAL_CAPABILITY_FLAGS,
  type AllowedRootsSnapshot,
  type LocalCapabilities,
  type LocalCapabilitiesPatch,
} from "./ipc-types.js";
import {
  ALLOWED_LOCAL_CLI_AGENT_IDS,
  ALLOWED_LOCAL_MODEL_ENGINES,
  assertLoopbackProbeUrl,
  discoverLocalIntelligence,
  getLocalCliAgentSpec,
  getLocalModelServerSpec,
  readResponseTextCapped,
  resolveBinaryInPath,
  type DiscoveredCliAgent,
  type DiscoveredLocalModelServer,
  type LocalCliAgentId,
  type LocalIntelligenceDiscoveryResult,
  type LocalModelEngineId,
} from "./local-discovery.js";
import { normalizeServerOrigin } from "./security.js";
import { computeCertSpkiSha256, normalizeSpkiFingerprint, type FetchLike } from "./servers.js";
import {
  assertNoTraversalOrControlChars,
  assertNotSensitivePath,
  isPathWithinRoot,
  LocalTaskExecutor,
  type LocalTaskRequest,
  type LocalTaskResult,
  type TaskExecutorSnapshot,
} from "./task-executor.js";

export const COMPUTE_HEARTBEAT_PATH = "/api/v1/compute-nodes/heartbeat";
export const COMPUTE_NODE_WS_PATH_PREFIX = "/api/v1/compute-nodes";
export const DEFAULT_DISCOVERY_INTERVAL_MS = 60_000;
export const DEFAULT_WS_PING_INTERVAL_MS = 25_000;
export const DEFAULT_WS_PONG_TIMEOUT_MS = 10_000;
export const WS_CLOSE_CODE_TLS_PIN_MISMATCH = 4495;
export const MAX_WS_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB

const WS_CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const WS_RUN_ID_RE = /^[a-zA-Z0-9._:-]{1,128}$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

const FORBIDDEN_DISPATCH_OVERRIDE_KEYS = new Set([
  "shell",
  "command",
  "cmd",
  "binary",
  "executable",
  "bin",
  "execPath",
]);

const FORBIDDEN_DISPATCH_ENV_KEYS = new Set([
  "PATH",
  "PATHEXT",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "NODE_OPTIONS",
  "ELECTRON_RUN_AS_NODE",
  "BASH_ENV",
  "ENV",
  "IFS",
  "CLAUDE_CODE_OAUTH_TOKEN",
  "DATABASE_URL",
  "FDBASE_DATABASE_URL",
  "FDBASE_DATABASE_DIRECT_URL",
  "FDBASE_MASTER_KEY",
]);

export const ALLOWED_LOCAL_LLM_PROXY_PATHS: ReadonlySet<string> = new Set([
  "/api/tags",
  "/api/chat",
  "/api/generate",
  "/api/embeddings",
  "/api/embed",
  "/v1/models",
  "/v1/chat/completions",
  "/v1/completions",
  "/v1/responses",
  "/v1/embeddings",
]);

export const ALLOWED_INBOUND_WS_METHODS: ReadonlySet<string> = new Set([
  "run.dispatch",
  "run.cancel",
  "local_llm.proxy",
]);

export type ComputeNodeKind = "embedded" | "server" | "electron_local" | "remote_gpu" | "k8s";
export type RuntimeDriver = "process" | "docker" | "podman" | "runsc" | "k8s";
export type ComputeNodeStatus = "online" | "draining" | "offline";
export type DaemonLifecycleState = "stopped" | "starting" | "running" | "backoff" | "stopping";

export const DEFAULT_LOCAL_CAPABILITIES: readonly string[] = Object.freeze([
  "local_files",
  "local_llm",
  "browser_automation",
]);

export function isLoopbackServerOrigin(serverUrl: string): boolean {
  try {
    const parsed = new URL(normalizeServerOrigin(serverUrl));
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function isSecureOriginForLocalTools(serverUrl: string): boolean {
  try {
    const parsed = new URL(normalizeServerOrigin(serverUrl));
    return parsed.protocol === "https:" || LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function normalizeLocalCapabilities(
  patch?: LocalCapabilitiesPatch,
  base: LocalCapabilities = DEFAULT_LOCAL_CAPABILITY_FLAGS,
): LocalCapabilities {
  return Object.freeze({
    localFiles: patch?.localFiles !== undefined ? Boolean(patch.localFiles) : base.localFiles,
    browserAutomation:
      patch?.browserAutomation !== undefined ? Boolean(patch.browserAutomation) : base.browserAutomation,
    localCliAgents:
      patch?.localCliAgents !== undefined ? Boolean(patch.localCliAgents) : base.localCliAgents,
    localModelBridge:
      patch?.localModelBridge !== undefined ? Boolean(patch.localModelBridge) : base.localModelBridge,
  });
}

export interface HostHardwareInfo {
  readonly hostname: string;
  readonly platform: string;
  readonly arch: string;
  readonly cpuCount: number;
  readonly totalMemBytes: number;
  readonly totalMemMB: number;
  readonly nodeVersion: string;
}

/**
 * Reads genuine host hardware metadata using Node's `os` module.
 */
export function collectHostHardwareInfo(): HostHardwareInfo {
  const cpus = os.cpus();
  const totalMemBytes = os.totalmem();
  return {
    hostname: os.hostname(),
    platform: os.platform(),
    arch: os.arch(),
    cpuCount: Math.max(1, cpus.length),
    totalMemBytes,
    totalMemMB: Math.round(totalMemBytes / (1024 * 1024)),
    nodeVersion: process.version,
  };
}

const RE_VALID_RESOURCE_SLUG = /^[a-z][a-z0-9_-]{0,62}[a-z0-9]$|^[a-z]$/;

/**
 * Normalizes any hostname or custom string into a slug accepted by
 * `devstudio.validateResourceSlug` (`^[a-z][a-z0-9_-]{0,62}[a-z0-9]$|^[a-z]$`,
 * with no consecutive `--` or `__`).
 */
export function normalizeNodeSlug(raw: string, fallbackPrefix = "electron"): string {
  let slug = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/_{2,}/g, "_")
    .replace(/^[^a-z]+/, "")
    .replace(/[-_]+$/, "");

  if (!slug) {
    slug = `${fallbackPrefix}-local`;
  }
  if (slug.length > 64) {
    slug = slug.slice(0, 64).replace(/[-_]+$/, "");
  }
  if (!RE_VALID_RESOURCE_SLUG.test(slug) || slug.includes("--") || slug.includes("__")) {
    return `${fallbackPrefix}-local`;
  }
  return slug;
}

/**
 * Exact JSON payload contract for `POST /api/v1/compute-nodes/heartbeat`
 * (`HeartbeatComputeNodeBodyInput` in `server/internal/server/router.go`).
 */
export interface ComputeNodeHeartbeatPayload {
  slug: string;
  name: string;
  kind: ComputeNodeKind;
  runtime_driver: RuntimeDriver;
  labels: Record<string, unknown>;
  capabilities: Record<string, unknown>;
  max_slots: number;
  active_slots: number;
  endpoint_url?: string;
  status: ComputeNodeStatus;
  lease_ttl_sec: number;
  installed_agents?: DiscoveredCliAgent[];
  local_models?: DiscoveredLocalModelServer[];
}

/**
 * Exact JSON response contract returned by `POST /api/v1/compute-nodes/heartbeat`
 * (`devstudio.ComputeNode` in `server/internal/modules/devstudio/types.go`).
 */
export interface ComputeNodeRecord {
  id: string;
  org_id: string;
  slug: string;
  name: string;
  kind: ComputeNodeKind;
  runtime_driver: RuntimeDriver;
  labels: Record<string, unknown>;
  capabilities: Record<string, unknown>;
  max_slots: number;
  active_slots: number;
  endpoint_url?: string;
  status: ComputeNodeStatus;
  lease_expires_at: string;
  last_heartbeat_at: string;
  created_at: string;
  updated_at: string;
}

/**
 * Converts capability tags (e.g. `["local_files", "local_llm", "browser_automation"]`)
 * or a capability map into the `map[string]any` JSON object required by `mod-dev-studio`.
 */
export function buildCapabilitiesMap(
  input: readonly string[] | Record<string, unknown> = DEFAULT_LOCAL_CAPABILITIES,
): Record<string, unknown> {
  if (Array.isArray(input)) {
    const tags: string[] = [];
    const map: Record<string, unknown> = {};
    for (const rawTag of input) {
      const tag = String(rawTag).trim();
      if (!tag || tags.includes(tag)) {
        continue;
      }
      tags.push(tag);
      map[tag] = true;
    }
    map["tags"] = tags;
    return map;
  }

  const copy: Record<string, unknown> = { ...input };
  if (!Array.isArray(copy["tags"])) {
    copy["tags"] = Object.entries(copy)
      .filter(([k, v]) => k !== "tags" && v === true)
      .map(([k]) => k);
  }
  return copy;
}

export interface ComputeNodeDaemonOptions {
  serverUrl: string;
  apiToken?: string | null;
  slug?: string;
  name?: string;
  kind?: ComputeNodeKind;
  runtimeDriver?: RuntimeDriver;
  endpointUrl?: string;
  maxSlots?: number;
  capabilities?: readonly string[] | Record<string, unknown>;
  extraLabels?: Record<string, unknown>;
  /** Lease TTL in seconds sent to `lease_ttl_sec` (default 30s). */
  leaseTtlSec?: number;
  /** Interval between normal online heartbeats in ms (default 10000ms). */
  heartbeatIntervalMs?: number;
  /** Initial failure backoff delay in ms (default 1000ms). */
  initialBackoffMs?: number;
  /** Maximum failure backoff delay in ms (default 30000ms). */
  maxBackoffMs?: number;
  /** HTTP request timeout in ms (default 5000ms). */
  requestTimeoutMs?: number;
  /** Timeout for graceful offline heartbeat during stop() in ms (default 3000ms). */
  shutdownTimeoutMs?: number;
  fetchImpl?: FetchLike;
  hardwareProvider?: () => HostHardwareInfo;
  /** Optional sandboxed local task executor bound to this compute node. */
  taskExecutor?: LocalTaskExecutor;
  /** Optional initial read-only whitelist directories (auto-creates a bound LocalTaskExecutor). */
  allowedRoots?: readonly string[];
  /** Optional loopback Ollama base URL for the auto-created LocalTaskExecutor. */
  ollamaBaseUrl?: string;
  /** Fine-grained local permission switches (all default to `false`, fail-closed). */
  localCapabilities?: LocalCapabilitiesPatch;
  /** Optional custom discovery provider (defaults to read-only `discoverLocalIntelligence`). */
  discoveryProvider?: (options?: { readonly force?: boolean }) => Promise<LocalIntelligenceDiscoveryResult>;
  /** Minimum interval between automatic local intelligence refreshes during heartbeats (default 60s). */
  discoveryIntervalMs?: number;
  onStateChange?: (snapshot: ComputeNodeSnapshot) => void;
}

export interface ComputeNodeSnapshot {
  readonly state: DaemonLifecycleState;
  readonly enabled: boolean;
  readonly slug: string;
  readonly name: string;
  readonly kind: ComputeNodeKind;
  readonly runtimeDriver: RuntimeDriver;
  readonly serverUrl: string;
  readonly status: ComputeNodeStatus;
  readonly maxSlots: number;
  readonly activeSlots: number;
  readonly capabilities: Record<string, unknown>;
  readonly localCapabilities?: LocalCapabilities;
  readonly consecutiveFailures: number;
  readonly heartbeatCount: number;
  readonly lastHeartbeatAt?: string;
  readonly lastLeaseExpiresAt?: string;
  readonly lastError?: string;
  readonly hardware: HostHardwareInfo;
  readonly taskExecutor?: TaskExecutorSnapshot;
}

/**
 * Optional local compute node daemon embedded in FDBase Desktop.
 * Periodically heartbeats host hardware, slot capacity, and local capability tags
 * to `POST <serverUrl>/api/v1/compute-nodes/heartbeat`, backs off on transient
 * failures, and sends a graceful `status: "offline"` lease release before exiting.
 */
export class ComputeNodeDaemon {
  private serverUrl: string;
  private apiToken: string | null;
  private readonly slug: string;
  private readonly name: string;
  private readonly kind: ComputeNodeKind;
  private readonly runtimeDriver: RuntimeDriver;
  private readonly endpointUrl?: string;
  private maxSlots: number;
  private activeSlots = 0;
  private capabilities: Record<string, unknown>;
  private readonly extraLabels: Record<string, unknown>;
  private readonly leaseTtlSec: number;
  private readonly heartbeatIntervalMs: number;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly requestTimeoutMs: number;
  private readonly shutdownTimeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private readonly hardwareProvider: () => HostHardwareInfo;
  private readonly discoveryProvider: (options?: {
    readonly force?: boolean;
  }) => Promise<LocalIntelligenceDiscoveryResult>;
  private readonly discoveryIntervalMs: number;
  private readonly onStateChange?: (snapshot: ComputeNodeSnapshot) => void;

  private localCapabilities: LocalCapabilities;
  private lastDiscovery: LocalIntelligenceDiscoveryResult | null = null;
  private lastDiscoveryAtMs = 0;
  private inflightDiscovery: Promise<LocalIntelligenceDiscoveryResult> | null = null;

  private state: DaemonLifecycleState = "stopped";
  private status: ComputeNodeStatus = "offline";
  private timer: ReturnType<typeof setTimeout> | null = null;
  private consecutiveFailures = 0;
  private heartbeatCount = 0;
  private lastHeartbeatAt?: string;
  private lastLeaseExpiresAt?: string;
  private lastError?: string;
  private lastHardware: HostHardwareInfo;
  private inFlightPromise: Promise<void> | null = null;
  private taskExecutor: LocalTaskExecutor | null = null;

  constructor(options: ComputeNodeDaemonOptions) {
    this.hardwareProvider = options.hardwareProvider ?? collectHostHardwareInfo;
    this.lastHardware = this.hardwareProvider();
    this.serverUrl = normalizeServerOrigin(options.serverUrl);
    this.apiToken = options.apiToken?.trim() || null;
    this.slug = normalizeNodeSlug(options.slug ?? `electron-${this.lastHardware.hostname}`);
    this.name = options.name?.trim() || `Desktop (${this.lastHardware.hostname})`;
    this.kind = options.kind ?? "electron_local";
    this.runtimeDriver = options.runtimeDriver ?? "process";
    this.endpointUrl = options.endpointUrl?.trim() || undefined;
    this.maxSlots = Math.max(1, Math.floor(options.maxSlots ?? Math.min(8, Math.max(2, this.lastHardware.cpuCount))));
    this.capabilities = buildCapabilitiesMap(options.capabilities ?? DEFAULT_LOCAL_CAPABILITIES);
    this.extraLabels = { ...(options.extraLabels ?? {}) };
    this.leaseTtlSec = Math.max(5, Math.floor(options.leaseTtlSec ?? 30));
    this.heartbeatIntervalMs = Math.max(50, Math.floor(options.heartbeatIntervalMs ?? 10_000));
    this.initialBackoffMs = Math.max(20, Math.floor(options.initialBackoffMs ?? 1_000));
    this.maxBackoffMs = Math.max(this.initialBackoffMs, Math.floor(options.maxBackoffMs ?? 30_000));
    this.requestTimeoutMs = Math.max(100, Math.floor(options.requestTimeoutMs ?? 5_000));
    this.shutdownTimeoutMs = Math.max(100, Math.floor(options.shutdownTimeoutMs ?? 3_000));
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.discoveryProvider =
      options.discoveryProvider ??
      ((discoverOpts) =>
        discoverLocalIntelligence({
          fetchImpl: this.fetchImpl,
          ...(discoverOpts?.force ? { force: true } : {}),
        }));
    this.discoveryIntervalMs = Math.max(
      1_000,
      Math.floor(options.discoveryIntervalMs ?? DEFAULT_DISCOVERY_INTERVAL_MS),
    );
    this.localCapabilities = normalizeLocalCapabilities(options.localCapabilities, DEFAULT_LOCAL_CAPABILITY_FLAGS);
    this.onStateChange = options.onStateChange;

    if (options.taskExecutor) {
      this.attachTaskExecutor(options.taskExecutor);
    } else if (options.allowedRoots !== undefined || options.ollamaBaseUrl !== undefined) {
      const executor = new LocalTaskExecutor({
        ...(options.allowedRoots ? { allowedRoots: options.allowedRoots } : {}),
        ...(options.ollamaBaseUrl ? { ollamaBaseUrl: options.ollamaBaseUrl } : {}),
        maxSlots: this.maxSlots,
        fetchImpl: this.fetchImpl,
        hardwareProvider: this.hardwareProvider,
      });
      this.attachTaskExecutor(executor);
    }
  }

  get isRunning(): boolean {
    return this.state === "running" || this.state === "starting" || this.state === "backoff";
  }

  /**
   * Attaches or detaches a `LocalTaskExecutor`, synchronizing `maxSlots` and
   * real-time `active_slots` updates.
   */
  attachTaskExecutor(executor: LocalTaskExecutor | null): void {
    if (this.taskExecutor && this.taskExecutor !== executor) {
      this.taskExecutor.bindSlotSink(null);
    }
    this.taskExecutor = executor;
    if (this.taskExecutor) {
      this.taskExecutor.setMaxSlots(this.maxSlots);
      this.taskExecutor.bindSlotSink(this);
      this.activeSlots = Math.min(this.maxSlots, this.taskExecutor.currentActiveSlots);
    }
    this.emitState();
  }

  getTaskExecutor(): LocalTaskExecutor | null {
    return this.taskExecutor;
  }

  getTaskExecutorSnapshot(): TaskExecutorSnapshot | null {
    return this.taskExecutor ? this.taskExecutor.getSnapshot() : null;
  }

  /**
   * Always returns a concrete `TaskExecutorSnapshot`, lazily initializing the
   * fail-closed `LocalTaskExecutor` if one has not been attached yet.
   */
  getTaskExecutorStatus(): TaskExecutorSnapshot {
    return this.ensureTaskExecutor().getSnapshot();
  }

  getLocalCapabilities(): LocalCapabilities {
    return { ...this.localCapabilities };
  }

  /**
   * Updates `localCapabilities` permission switches. Enabling `localCliAgents` or
   * `localModelBridge` requires an explicit caller opt-in; both default to `false`.
   */
  setLocalCapabilities(patch: LocalCapabilitiesPatch): LocalCapabilities {
    this.localCapabilities = normalizeLocalCapabilities(patch, this.localCapabilities);
    this.emitState();
    return this.getLocalCapabilities();
  }

  getLastDiscovery(): LocalIntelligenceDiscoveryResult | null {
    return this.lastDiscovery;
  }

  /**
   * Performs read-only local CLI agent & loopback inference discovery and caches the result.
   * Deduplicates concurrent calls; pass `{ force: true }` to bypass short-TTL cache.
   */
  async refreshLocalIntelligence(options?: {
    readonly force?: boolean;
  }): Promise<LocalIntelligenceDiscoveryResult> {
    if (!options?.force && this.inflightDiscovery) {
      return this.inflightDiscovery;
    }
    const pending = this.discoveryProvider(options);
    this.inflightDiscovery = pending;
    try {
      const result = await pending;
      this.lastDiscovery = result;
      this.lastDiscoveryAtMs = Date.now();
      return result;
    } finally {
      if (this.inflightDiscovery === pending) {
        this.inflightDiscovery = null;
      }
    }
  }

  getAllowedRootsSnapshot(): AllowedRootsSnapshot {
    if (!this.taskExecutor) {
      return { allowedRoots: [], count: 0, failClosed: true };
    }
    return this.taskExecutor.getAllowedRootsSnapshot();
  }

  addAllowedRoot(dirPath: string): AllowedRootsSnapshot {
    const snapshot = this.ensureTaskExecutor().addAllowedRoot(dirPath);
    this.emitState();
    return snapshot;
  }

  removeAllowedRoot(dirPath: string): AllowedRootsSnapshot {
    if (!this.taskExecutor) {
      return { allowedRoots: [], count: 0, failClosed: true };
    }
    const snapshot = this.taskExecutor.removeAllowedRoot(dirPath);
    this.emitState();
    return snapshot;
  }

  setAllowedRoots(roots: readonly string[]): AllowedRootsSnapshot {
    const snapshot = this.ensureTaskExecutor().setAllowedRoots(roots);
    this.emitState();
    return snapshot;
  }

  executeTask(request: LocalTaskRequest): Promise<LocalTaskResult> {
    return this.ensureTaskExecutor().execute(request);
  }

  setMaxSlots(slots: number): void {
    this.maxSlots = Math.max(1, Math.floor(slots));
    if (this.activeSlots > this.maxSlots) {
      this.activeSlots = this.maxSlots;
    }
    if (this.taskExecutor && this.taskExecutor.currentMaxSlots !== this.maxSlots) {
      this.taskExecutor.setMaxSlots(this.maxSlots);
    }
    this.emitState();
  }

  setActiveSlots(slots: number): void {
    this.activeSlots = Math.min(this.maxSlots, Math.max(0, Math.floor(slots)));
    this.emitState();
  }

  setCapabilities(capabilities: readonly string[] | Record<string, unknown>): void {
    this.capabilities = buildCapabilitiesMap(capabilities);
    this.emitState();
  }

  /**
   * Switches target FDBase server and API token at runtime (e.g. when the user
   * changes the active server from the tray menu).
   */
  async updateTarget(target: { serverUrl: string; apiToken?: string | null }): Promise<void> {
    const nextUrl = normalizeServerOrigin(target.serverUrl);
    const nextToken = target.apiToken?.trim() || null;
    const wasRunning = this.isRunning;

    if (wasRunning && nextUrl !== this.serverUrl) {
      // Gracefully release lease on the previous server before pointing to the new one.
      await this.stop();
      this.serverUrl = nextUrl;
      this.apiToken = nextToken;
      await this.start();
      return;
    }

    this.serverUrl = nextUrl;
    this.apiToken = nextToken;
    this.emitState();
  }

  /**
   * Builds a fresh heartbeat payload aligned 1:1 with `HeartbeatComputeNodeBodyInput`.
   * Only attaches `installed_agents` / `local_models` when the corresponding
   * `localCapabilities` switch is explicitly enabled (`true`).
   */
  buildPayload(overrideStatus?: ComputeNodeStatus): ComputeNodeHeartbeatPayload {
    this.lastHardware = this.hardwareProvider();
    const status = overrideStatus ?? this.status;
    const activeSlots = status === "offline" ? 0 : Math.min(this.activeSlots, this.maxSlots);
    const reportAgents =
      this.localCapabilities.localCliAgents && this.lastDiscovery
        ? this.lastDiscovery.installed_agents.filter((agent) => agent.available)
        : undefined;
    const reportModels =
      this.localCapabilities.localModelBridge && this.lastDiscovery
        ? this.lastDiscovery.local_models.filter((srv) => srv.status === "online")
        : undefined;

    return {
      slug: this.slug,
      name: this.name,
      kind: this.kind,
      runtime_driver: this.runtimeDriver,
      labels: {
        ...this.extraLabels,
        hostname: this.lastHardware.hostname,
        platform: this.lastHardware.platform,
        arch: this.lastHardware.arch,
        cpus: this.lastHardware.cpuCount,
        total_mem_bytes: this.lastHardware.totalMemBytes,
        total_mem_mb: this.lastHardware.totalMemMB,
        node_version: this.lastHardware.nodeVersion,
        client: "fdbase-desktop",
        ...(this.taskExecutor
          ? { allowed_roots_count: this.taskExecutor.getAllowedRoots().length }
          : {}),
      },
      capabilities: { ...this.capabilities },
      max_slots: this.maxSlots,
      active_slots: activeSlots,
      ...(this.endpointUrl ? { endpoint_url: this.endpointUrl } : {}),
      status,
      lease_ttl_sec: this.leaseTtlSec,
      ...(reportAgents !== undefined ? { installed_agents: reportAgents } : {}),
      ...(reportModels !== undefined ? { local_models: reportModels } : {}),
    };
  }

  /**
   * Starts the compute node daemon, sending an immediate `"online"` heartbeat
   * and scheduling periodic lease renewals with exponential backoff on failure.
   */
  async start(): Promise<void> {
    if (this.isRunning) {
      return;
    }
    this.state = "starting";
    this.status = "online";
    this.consecutiveFailures = 0;
    this.lastError = undefined;
    this.emitState();

    await this.runHeartbeatCycle();
  }

  /**
   * Gracefully stops the compute node daemon, canceling timers and dispatching a
   * final `status: "offline"` heartbeat to release the server-side compute lease.
   */
  async stop(): Promise<void> {
    if (this.state === "stopped" || this.state === "stopping") {
      return;
    }
    this.clearTimer();
    this.state = "stopping";
    this.status = "offline";
    this.taskExecutor?.abortAll("Compute node daemon stopping");
    this.activeSlots = 0;
    this.emitState();

    if (this.inFlightPromise) {
      try {
        await this.inFlightPromise;
      } catch {
        // Ignore in-flight online heartbeat error during shutdown.
      }
    }

    try {
      await this.sendHeartbeat("offline", this.shutdownTimeoutMs);
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    } finally {
      this.clearTimer();
      this.state = "stopped";
      this.status = "offline";
      this.emitState();
    }
  }

  /**
   * Executes a single heartbeat POST against `<serverUrl>/api/v1/compute-nodes/heartbeat`.
   */
  async sendHeartbeat(
    overrideStatus?: ComputeNodeStatus,
    timeoutMs: number = this.requestTimeoutMs,
  ): Promise<ComputeNodeRecord> {
    const payload = this.buildPayload(overrideStatus);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "User-Agent": "FDBase-Desktop-ComputeNode/0.2.0",
    };
    if (this.apiToken) {
      headers["Authorization"] = `Bearer ${this.apiToken}`;
    }

    const controller = new AbortController();
    const abortTimer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await this.fetchImpl(`${this.serverUrl}${COMPUTE_HEARTBEAT_PATH}`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const bodyText = await resp.text();
      if (!resp.ok) {
        throw new Error(`Heartbeat HTTP ${resp.status}: ${bodyText.slice(0, 200) || resp.statusText}`);
      }

      const parsed = (bodyText ? JSON.parse(bodyText) : {}) as ComputeNodeRecord;
      this.heartbeatCount += 1;
      this.lastHeartbeatAt = parsed.last_heartbeat_at || new Date().toISOString();
      if (parsed.lease_expires_at) {
        this.lastLeaseExpiresAt = parsed.lease_expires_at;
      }
      return parsed;
    } finally {
      clearTimeout(abortTimer);
    }
  }

  getSnapshot(): ComputeNodeSnapshot {
    return {
      state: this.state,
      enabled: this.isRunning,
      slug: this.slug,
      name: this.name,
      kind: this.kind,
      runtimeDriver: this.runtimeDriver,
      serverUrl: this.serverUrl,
      status: this.status,
      maxSlots: this.maxSlots,
      activeSlots: this.activeSlots,
      capabilities: { ...this.capabilities },
      localCapabilities: { ...this.localCapabilities },
      consecutiveFailures: this.consecutiveFailures,
      heartbeatCount: this.heartbeatCount,
      ...(this.lastHeartbeatAt ? { lastHeartbeatAt: this.lastHeartbeatAt } : {}),
      ...(this.lastLeaseExpiresAt ? { lastLeaseExpiresAt: this.lastLeaseExpiresAt } : {}),
      ...(this.lastError ? { lastError: this.lastError } : {}),
      hardware: this.lastHardware,
      ...(this.taskExecutor ? { taskExecutor: this.taskExecutor.getSnapshot() } : {}),
    };
  }

  private ensureTaskExecutor(): LocalTaskExecutor {
    if (!this.taskExecutor) {
      const executor = new LocalTaskExecutor({
        maxSlots: this.maxSlots,
        fetchImpl: this.fetchImpl,
        hardwareProvider: this.hardwareProvider,
      });
      this.attachTaskExecutor(executor);
    }
    return this.taskExecutor!;
  }

  private async runHeartbeatCycle(): Promise<void> {
    if (!this.isRunning) {
      return;
    }

    const cycle = (async () => {
      try {
        const needsDiscovery =
          this.localCapabilities.localCliAgents || this.localCapabilities.localModelBridge;
        if (
          needsDiscovery &&
          (this.lastDiscovery === null || Date.now() - this.lastDiscoveryAtMs >= this.discoveryIntervalMs)
        ) {
          await this.refreshLocalIntelligence().catch(() => {
            // Non-fatal: continue heartbeating even if local probe fails.
          });
        }
        await this.sendHeartbeat("online", this.requestTimeoutMs);
        if (!this.isRunning) {
          return;
        }
        this.consecutiveFailures = 0;
        this.lastError = undefined;
        this.state = "running";
        this.status = "online";
        this.emitState();
        this.scheduleNext(this.heartbeatIntervalMs);
      } catch (err) {
        if (!this.isRunning) {
          return;
        }
        this.consecutiveFailures += 1;
        this.lastError = err instanceof Error ? err.message : String(err);
        this.state = "backoff";
        this.emitState();
        const delayMs = this.computeBackoffMs(this.consecutiveFailures);
        this.scheduleNext(delayMs);
      }
    })();

    this.inFlightPromise = cycle;
    try {
      await cycle;
    } finally {
      if (this.inFlightPromise === cycle) {
        this.inFlightPromise = null;
      }
    }
  }

  private computeBackoffMs(failures: number): number {
    const exponent = Math.max(0, failures - 1);
    const delay = this.initialBackoffMs * Math.pow(2, Math.min(exponent, 10));
    return Math.min(this.maxBackoffMs, delay);
  }

  private scheduleNext(delayMs: number): void {
    this.clearTimer();
    if (!this.isRunning) {
      return;
    }
    this.timer = setTimeout(() => {
      void this.runHeartbeatCycle();
    }, delayMs);
    // Avoid blocking Node process exit if stop() isn't awaited in unexpected crashes.
    if (typeof this.timer === "object" && "unref" in this.timer && typeof this.timer.unref === "function") {
      this.timer.unref();
    }
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private emitState(): void {
    if (this.onStateChange) {
      this.onStateChange(this.getSnapshot());
    }
  }
}


// ============================================================================
// Reverse WebSocket Tunnel Client (`ComputeNodeWSClient`)
// Outbound-only JSON-RPC 2.0 connection to `/api/v1/compute-nodes/{slug}/ws`
// ============================================================================

export type WSClientLifecycleState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "backoff"
  | "closing";

export type WSInboundMethod = "run.dispatch" | "run.cancel" | "local_llm.proxy";
export type WSOutboundMethod =
  | "node.register_capabilities"
  | "run.event"
  | "run.permission_request";

export interface WSJsonRpcError {
  readonly code: number;
  readonly message: string;
  readonly data?: Record<string, unknown>;
}

export interface WSJsonRpcRequest<M extends string = string, P = unknown> {
  readonly jsonrpc: "2.0";
  readonly id: string | number;
  readonly method: M;
  readonly params?: P;
}

export interface WSJsonRpcNotification<M extends string = string, P = unknown> {
  readonly jsonrpc: "2.0";
  readonly method: M;
  readonly params?: P;
}

export interface WSJsonRpcResponse<R = unknown> {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: R;
  readonly error?: WSJsonRpcError;
}

export type ComputeNodeWSFrame =
  | WSJsonRpcRequest
  | WSJsonRpcNotification
  | WSJsonRpcResponse;

export interface NodeRegisterCapabilitiesParams {
  readonly slug: string;
  readonly name: string;
  readonly kind: ComputeNodeKind;
  readonly protocol_version: "1.0";
  readonly max_slots: number;
  readonly active_slots: number;
  readonly local_capabilities: LocalCapabilities;
  readonly capabilities: Record<string, unknown>;
  readonly installed_agents: readonly DiscoveredCliAgent[];
  readonly local_models: readonly DiscoveredLocalModelServer[];
  readonly allowed_roots_count: number;
}

export interface WSRunDispatchParams {
  readonly run_id: string;
  readonly engine: LocalCliAgentId;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly prompt?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly timeout_ms?: number;
}

export interface WSRunCancelParams {
  readonly run_id: string;
  readonly reason?: string;
}

export interface WSLocalLlmProxyParams {
  readonly request_id?: string;
  readonly engine: LocalModelEngineId;
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly target_url: string;
  readonly body?: unknown;
  readonly timeout_ms?: number;
}

export interface WSLocalLlmProxyResult {
  readonly status: number;
  readonly content_type: string;
  readonly body: unknown;
}

export interface WSRunEventParams {
  readonly run_id: string;
  readonly conversation_id?: string;
  readonly seq: number;
  readonly kind: string;
  readonly payload: unknown;
  readonly timestamp: string;
}

export interface WSPermissionRequestParams {
  readonly run_id: string;
  readonly request_id: string;
  readonly summary?: string;
  readonly title?: string;
  readonly detail?: string;
  readonly tool_name?: string;
  readonly payload?: unknown;
  readonly options?: readonly string[];
}

export interface WSPermissionResponse {
  readonly approval_id?: string;
  readonly approved?: boolean;
  readonly note?: string;
  readonly decision?: "allow" | "allow_once" | "allow_always" | "deny";
  readonly reason?: string;
}

export class WSFrameError extends Error {
  readonly rpcCode: number;
  readonly errorCode: string;

  constructor(rpcCode: number, errorCode: string, message: string) {
    super(message);
    this.name = "WSFrameError";
    this.rpcCode = rpcCode;
    this.errorCode = errorCode;
  }
}

export interface WebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  ping?(): void;
  terminate?(): void;
  onPong?(listener: () => void): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(
    type: "close",
    listener: (event: { code?: number; reason?: string }) => void,
  ): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
}

export interface ComputeNodeWSDiagnostics {
  readonly slug: string;
  readonly wsUrl: string;
  readonly state: WSClientLifecycleState;
  readonly reconnectAttempts: number;
  readonly activeRunIds: readonly string[];
  readonly pendingRequestCount: number;
  readonly lastConnectedAt?: string;
  readonly lastPongAt?: string;
  readonly lastCloseCode?: number;
  readonly lastError?: string;
  readonly nextRetryAt?: string;
}

export type WebSocketFactory = (
  url: string,
  options: {
    readonly headers: Readonly<Record<string, string>>;
    readonly pinnedCertSpkiSha256?: string;
  },
) => WebSocketLike;

/**
 * Builds the canonical Reverse WebSocket URL `/api/v1/compute-nodes/{slug}/ws`.
 * Enforces `wss:` for non-loopback servers (blocks plaintext remote `ws:`).
 */
export function buildComputeNodeWsUrl(
  serverUrl: string,
  slug: string,
  options: { allowInsecureRemoteWs?: boolean } = {},
): string {
  const origin = normalizeServerOrigin(serverUrl);
  const parsed = new URL(origin);
  const cleanSlug = slug.trim();
  if (
    !RE_VALID_RESOURCE_SLUG.test(cleanSlug) ||
    cleanSlug.includes("--") ||
    cleanSlug.includes("__")
  ) {
    throw new WSFrameError(-32602, "INVALID_SLUG", `Invalid compute node slug "${slug}"`);
  }

  const isLoopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol === "http:" && !isLoopback && !options.allowInsecureRemoteWs) {
    throw new WSFrameError(
      -32001,
      "INSECURE_TRANSPORT",
      "Refusing plaintext ws:// connection to non-loopback server; HTTPS/WSS or tsnet is required",
    );
  }

  const wsProtocol = parsed.protocol === "https:" ? "wss:" : "ws:";
  return `${wsProtocol}//${parsed.host}${COMPUTE_NODE_WS_PATH_PREFIX}/${encodeURIComponent(cleanSlug)}/ws`;
}

/**
 * Strictly parses and validates a JSON-RPC 2.0 WebSocket frame with size limits.
 */
export function parseComputeNodeWSFrame(raw: string | Buffer): ComputeNodeWSFrame {
  const text = typeof raw === "string" ? raw : raw.toString("utf8");
  if (Buffer.byteLength(text, "utf8") > MAX_WS_FRAME_BYTES) {
    throw new WSFrameError(-32600, "FRAME_TOO_LARGE", `WS frame exceeds ${MAX_WS_FRAME_BYTES} byte limit`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new WSFrameError(-32700, "PARSE_ERROR", "Malformed JSON in WS frame");
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WSFrameError(-32600, "INVALID_REQUEST", "WS frame must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj["jsonrpc"] !== "2.0") {
    throw new WSFrameError(-32600, "INVALID_REQUEST", 'WS frame must declare jsonrpc: "2.0"');
  }

  const hasId = obj["id"] !== undefined && obj["id"] !== null;
  if (hasId && typeof obj["id"] !== "string" && typeof obj["id"] !== "number") {
    throw new WSFrameError(-32600, "INVALID_REQUEST", "WS frame id must be string or number");
  }

  if (typeof obj["method"] === "string") {
    const method = obj["method"].trim();
    if (!method || WS_CONTROL_CHAR_RE.test(method)) {
      throw new WSFrameError(-32600, "INVALID_REQUEST", "WS frame method is invalid");
    }
    if (hasId) {
      return {
        jsonrpc: "2.0",
        id: obj["id"] as string | number,
        method,
        ...(obj["params"] !== undefined ? { params: obj["params"] } : {}),
      };
    }
    return {
      jsonrpc: "2.0",
      method,
      ...(obj["params"] !== undefined ? { params: obj["params"] } : {}),
    };
  }

  if ("result" in obj || "error" in obj) {
    return {
      jsonrpc: "2.0",
      id: (obj["id"] as string | number | null | undefined) ?? null,
      ...("result" in obj ? { result: obj["result"] } : {}),
      ...("error" in obj ? { error: obj["error"] as WSJsonRpcError } : {}),
    };
  }

  throw new WSFrameError(-32600, "INVALID_REQUEST", "WS frame must contain method or result/error");
}

/**
 * Validates `run.dispatch` params with strict allowlist, injection guards,
 * `localCapabilities.localCliAgents` gating, and `allowedRoots` `realpath` confinement.
 */
export function validateRunDispatchParams(
  rawParams: unknown,
  context: {
    readonly localCapabilities: LocalCapabilities;
    readonly allowedRoots: readonly string[];
  },
): WSRunDispatchParams {
  if (!context.localCapabilities.localCliAgents) {
    throw new WSFrameError(
      -32010,
      "TOOL_GROUP_DISABLED",
      "run.dispatch rejected: localCapabilities.localCliAgents is disabled",
    );
  }
  if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
    throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch params must be an object");
  }
  const obj = rawParams as Record<string, unknown>;

  for (const forbiddenKey of FORBIDDEN_DISPATCH_OVERRIDE_KEYS) {
    if (forbiddenKey in obj && obj[forbiddenKey] !== undefined) {
      throw new WSFrameError(
        -32012,
        "INJECTION_BLOCKED",
        `run.dispatch parameter "${forbiddenKey}" is forbidden; only allowlisted engine IDs may execute`,
      );
    }
  }

  const runId = typeof obj["run_id"] === "string" ? obj["run_id"].trim() : "";
  if (!runId || !WS_RUN_ID_RE.test(runId)) {
    throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch requires a valid run_id");
  }

  const rawEngine = typeof obj["engine"] === "string" ? obj["engine"].trim() : "";
  if (!ALLOWED_LOCAL_CLI_AGENT_IDS.has(rawEngine as LocalCliAgentId)) {
    throw new WSFrameError(
      -32011,
      "INVALID_ENGINE",
      `run.dispatch engine "${rawEngine}" is not in the allowlisted local CLI agents`,
    );
  }
  const engine = rawEngine as LocalCliAgentId;

  const validatedArgs: string[] = [];
  if (obj["args"] !== undefined) {
    if (!Array.isArray(obj["args"]) || obj["args"].length > 64) {
      throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch args must be an array of at most 64 strings");
    }
    for (const arg of obj["args"]) {
      if (typeof arg !== "string" || arg.length > 4096 || WS_CONTROL_CHAR_RE.test(arg)) {
        throw new WSFrameError(
          -32012,
          "INJECTION_BLOCKED",
          "run.dispatch args must be clean strings without control/NUL characters",
        );
      }
      validatedArgs.push(arg);
    }
  }

  // Enforce fail-closed allowedRoots jail + realpath symlink defense for cwd.
  // Allow empty/omitted cwd to safely fall back to the first verified allowedRoot (ADR-06 / P0 #9).
  if (context.allowedRoots.length === 0) {
    throw new WSFrameError(
      -32013,
      "ALLOWED_ROOTS_EMPTY",
      "run.dispatch blocked (fail-closed): no allowedRoots directories configured",
    );
  }

  const realRoots: string[] = [];
  for (const root of context.allowedRoots) {
    try {
      const real = fs.realpathSync(root);
      if (!realRoots.includes(real)) {
        realRoots.push(real);
      }
    } catch {
      // Skip non-existent roots.
    }
  }
  if (realRoots.length === 0) {
    throw new WSFrameError(
      -32013,
      "ALLOWED_ROOTS_EMPTY",
      "run.dispatch blocked (fail-closed): no accessible allowedRoots exist on disk",
    );
  }

  const rawCwd = typeof obj["cwd"] === "string" ? obj["cwd"].trim() : "";
  const effectiveRawCwd = rawCwd || realRoots[0]!;
  if (rawCwd) {
    try {
      assertNoTraversalOrControlChars(rawCwd);
      assertNotSensitivePath(rawCwd);
    } catch (err) {
      throw new WSFrameError(
        -32012,
        "INJECTION_BLOCKED",
        err instanceof Error ? err.message : "Invalid cwd path",
      );
    }
  }

  const resolvedCwd = path.resolve(effectiveRawCwd);
  let realCwd: string;
  try {
    const stat = fs.statSync(resolvedCwd);
    if (!stat.isDirectory()) {
      throw new WSFrameError(-32602, "INVALID_CWD", "run.dispatch cwd must be an existing directory");
    }
    realCwd = fs.realpathSync(resolvedCwd);
  } catch (err) {
    if (err instanceof WSFrameError) {
      throw err;
    }
    throw new WSFrameError(-32602, "INVALID_CWD", `run.dispatch cwd is inaccessible: ${effectiveRawCwd}`);
  }

  try {
    assertNotSensitivePath(realCwd);
  } catch (err) {
    throw new WSFrameError(
      -32012,
      "SENSITIVE_PATH",
      err instanceof Error ? err.message : "Sensitive cwd blocked",
    );
  }

  const insideRoot = realRoots.some((root) => realCwd === root || isPathWithinRoot(realCwd, root));
  if (!insideRoot) {
    let originatedInside = false;
    let cursor = path.dirname(resolvedCwd);
    while (true) {
      try {
        const realCursor = fs.realpathSync(cursor);
        if (realRoots.some((root) => realCursor === root || isPathWithinRoot(realCursor, root))) {
          originatedInside = true;
          break;
        }
      } catch {
        // Ignore missing ancestor.
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        break;
      }
      cursor = parent;
    }
    throw new WSFrameError(
      -32014,
      originatedInside ? "SYMLINK_ESCAPE" : "OUTSIDE_ALLOWED_ROOTS",
      originatedInside
        ? "run.dispatch cwd symlink escapes allowedRoots jail"
        : "run.dispatch cwd is outside all allowedRoots directories",
    );
  }

  let validatedEnv: Record<string, string> | undefined;
  if (obj["env"] !== undefined) {
    if (!obj["env"] || typeof obj["env"] !== "object" || Array.isArray(obj["env"])) {
      throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch env must be a string map");
    }
    validatedEnv = {};
    for (const [k, v] of Object.entries(obj["env"] as Record<string, unknown>)) {
      const upper = k.toUpperCase();
      if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k) || FORBIDDEN_DISPATCH_ENV_KEYS.has(upper)) {
        throw new WSFrameError(
          -32012,
          "INJECTION_BLOCKED",
          `run.dispatch env key "${k}" is strictly forbidden`,
        );
      }
      if (typeof v !== "string" || v.length > 4096 || WS_CONTROL_CHAR_RE.test(v)) {
        throw new WSFrameError(-32602, "INVALID_PARAMS", `run.dispatch env value for "${k}" is invalid`);
      }
      validatedEnv[k] = v;
    }
  }

  let prompt: string | undefined;
  if (obj["prompt"] !== undefined) {
    if (typeof obj["prompt"] !== "string" || obj["prompt"].length > 256 * 1024) {
      throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch prompt must be a bounded string");
    }
    prompt = obj["prompt"];
  }

  let timeoutMs: number | undefined;
  if (obj["timeout_ms"] !== undefined) {
    if (typeof obj["timeout_ms"] !== "number" || !Number.isFinite(obj["timeout_ms"])) {
      throw new WSFrameError(-32602, "INVALID_PARAMS", "run.dispatch timeout_ms must be a finite number");
    }
    timeoutMs = Math.max(1_000, Math.min(30 * 60 * 1_000, Math.floor(obj["timeout_ms"])));
  }

  return {
    run_id: runId,
    engine,
    args: validatedArgs,
    cwd: realCwd,
    ...(prompt !== undefined ? { prompt } : {}),
    ...(validatedEnv ? { env: validatedEnv } : {}),
    ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
  };
}

/**
 * Validates `run.cancel` params.
 */
export function validateRunCancelParams(rawParams: unknown): WSRunCancelParams {
  if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
    throw new WSFrameError(-32602, "INVALID_PARAMS", "run.cancel params must be an object");
  }
  const obj = rawParams as Record<string, unknown>;
  const runId = typeof obj["run_id"] === "string" ? obj["run_id"].trim() : "";
  if (!runId || !WS_RUN_ID_RE.test(runId)) {
    throw new WSFrameError(-32602, "INVALID_PARAMS", "run.cancel requires a valid run_id");
  }
  const reason = typeof obj["reason"] === "string" ? obj["reason"].trim().slice(0, 256) : undefined;
  return {
    run_id: runId,
    ...(reason ? { reason } : {}),
  };
}

/**
 * Validates `local_llm.proxy` params, gating on `localCapabilities.localModelBridge`
 * and strictly confining targets to allowlisted loopback engine ports and paths.
 */
export function validateLocalLlmProxyParams(
  rawParams: unknown,
  context: { readonly localCapabilities: LocalCapabilities },
): WSLocalLlmProxyParams {
  if (!context.localCapabilities.localModelBridge) {
    throw new WSFrameError(
      -32010,
      "TOOL_GROUP_DISABLED",
      "local_llm.proxy rejected: localCapabilities.localModelBridge is disabled",
    );
  }
  if (!rawParams || typeof rawParams !== "object" || Array.isArray(rawParams)) {
    throw new WSFrameError(-32602, "INVALID_PARAMS", "local_llm.proxy params must be an object");
  }
  const obj = rawParams as Record<string, unknown>;

  if ("url" in obj || "base_url" in obj || "endpoint_url" in obj) {
    throw new WSFrameError(
      -32012,
      "SSRF_BLOCKED",
      "local_llm.proxy does not accept arbitrary URLs; specify allowlisted engine + path only",
    );
  }

  const rawEngine = typeof obj["engine"] === "string" ? obj["engine"].trim() : "";
  if (!ALLOWED_LOCAL_MODEL_ENGINES.has(rawEngine as LocalModelEngineId)) {
    throw new WSFrameError(
      -32011,
      "INVALID_ENGINE",
      `local_llm.proxy engine "${rawEngine}" is not in the allowlisted local model engines`,
    );
  }
  const engine = rawEngine as LocalModelEngineId;
  const spec = getLocalModelServerSpec(engine);
  if (!spec) {
    throw new WSFrameError(-32011, "INVALID_ENGINE", `Unknown local model engine "${engine}"`);
  }

  const rawMethod =
    obj["method"] === undefined ? "POST" : typeof obj["method"] === "string" ? obj["method"].toUpperCase() : "";
  if (rawMethod !== "GET" && rawMethod !== "POST") {
    throw new WSFrameError(-32602, "INVALID_PARAMS", 'local_llm.proxy method must be "GET" or "POST"');
  }

  const rawPath = typeof obj["path"] === "string" ? obj["path"].trim() : "";
  if (!ALLOWED_LOCAL_LLM_PROXY_PATHS.has(rawPath)) {
    throw new WSFrameError(
      -32012,
      "SSRF_BLOCKED",
      `local_llm.proxy path "${rawPath}" is not in the allowlisted inference paths`,
    );
  }

  const targetUrl = assertLoopbackProbeUrl(`${spec.baseUrl}${rawPath}`);
  const requestId =
    typeof obj["request_id"] === "string" && obj["request_id"].trim()
      ? obj["request_id"].trim().slice(0, 128)
      : undefined;

  let timeoutMs: number | undefined;
  if (obj["timeout_ms"] !== undefined) {
    if (typeof obj["timeout_ms"] !== "number" || !Number.isFinite(obj["timeout_ms"])) {
      throw new WSFrameError(-32602, "INVALID_PARAMS", "local_llm.proxy timeout_ms must be a finite number");
    }
    timeoutMs = Math.max(200, Math.min(120_000, Math.floor(obj["timeout_ms"])));
  }

  return {
    ...(requestId ? { request_id: requestId } : {}),
    engine,
    method: rawMethod,
    path: rawPath,
    target_url: targetUrl,
    ...(obj["body"] !== undefined ? { body: obj["body"] } : {}),
    ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
  };
}

export interface SpawnedCliAgentHandle {
  readonly runId: string;
  readonly pid?: number;
  readonly child: ChildProcess;
  kill(): void;
}

/**
 * Spawns an allowlisted local CLI agent strictly with `shell: false`, stripped sensitive env,
 * verified local PATH binary resolution, and isolated process group for <= 1s Kill Switch.
 */
export async function spawnAllowedCliAgent(
  params: WSRunDispatchParams,
  options: {
    readonly baseEnv?: NodeJS.ProcessEnv;
    readonly resolveBinaryImpl?: (binary: string) => Promise<string | null>;
  } = {},
): Promise<SpawnedCliAgentHandle> {
  const spec = getLocalCliAgentSpec(params.engine);
  if (!spec) {
    throw new WSFrameError(-32011, "INVALID_ENGINE", `Engine "${params.engine}" is not allowlisted`);
  }

  const baseEnv = options.baseEnv ?? process.env;
  const resolvedBinary = options.resolveBinaryImpl
    ? await options.resolveBinaryImpl(spec.binary)
    : await resolveBinaryInPath(spec.binary, baseEnv, process.platform);

  if (!resolvedBinary) {
    throw new WSFrameError(
      -32015,
      "BINARY_NOT_FOUND",
      `Allowlisted binary "${spec.binary}" is not installed on host PATH`,
    );
  }

  const sanitizedEnv: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) {
      continue;
    }
    const upper = k.toUpperCase();
    if (
      upper === "CLAUDE_CODE_OAUTH_TOKEN" ||
      upper === "DATABASE_URL" ||
      upper === "FDBASE_DATABASE_URL" ||
      upper === "FDBASE_DATABASE_DIRECT_URL" ||
      upper === "FDBASE_MASTER_KEY"
    ) {
      continue;
    }
    sanitizedEnv[k] = v;
  }
  if (params.env) {
    for (const [k, v] of Object.entries(params.env)) {
      if (!FORBIDDEN_DISPATCH_ENV_KEYS.has(k.toUpperCase())) {
        sanitizedEnv[k] = v;
      }
    }
  }

  const detached = process.platform !== "win32";
  const child = nodeSpawn(resolvedBinary, [...params.args], {
    cwd: params.cwd,
    env: sanitizedEnv,
    shell: false,
    detached,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
  });

  const kill = (): void => {
    const pid = child.pid;
    if (!pid) {
      return;
    }
    if (detached) {
      try {
        process.kill(-pid, "SIGTERM");
      } catch {
        try {
          child.kill("SIGTERM");
        } catch {
          // Process already exited.
        }
      }
      const forceTimer = setTimeout(() => {
        try {
          process.kill(-pid, "SIGKILL");
        } catch {
          // Already exited.
        }
      }, 800);
      if (typeof forceTimer === "object" && "unref" in forceTimer && typeof forceTimer.unref === "function") {
        forceTimer.unref();
      }
      return;
    }
    try {
      child.kill("SIGTERM");
    } catch {
      // Already exited.
    }
  };

  return {
    runId: params.run_id,
    ...(child.pid !== undefined ? { pid: child.pid } : {}),
    child,
    kill,
  };
}

export interface ComputeNodeWSClientOptions {
  readonly serverUrl: string;
  readonly slug: string;
  readonly nodeToken: string;
  readonly name?: string;
  readonly kind?: ComputeNodeKind;
  readonly maxSlots?: number;
  readonly capabilities?: Record<string, unknown>;
  readonly getLocalCapabilities: () => LocalCapabilities;
  readonly getAllowedRoots: () => readonly string[];
  readonly getDiscoverySnapshot?: () => LocalIntelligenceDiscoveryResult | null;
  readonly getActiveSlots?: () => number;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
  /** WebSocket application keepalive ping interval in ms (default 25000ms; 0 disables). */
  readonly pingIntervalMs?: number;
  /** Max time to wait for a pong before terminating a half-open socket (default 10000ms). */
  readonly pongTimeoutMs?: number;
  /** Optional jitter ratio for exponential reconnect backoff (default 0.2 = +-20%). */
  readonly backoffJitterRatio?: number;
  readonly allowInsecureRemoteWs?: boolean;
  readonly pinnedCertSpkiSha256?: string;
  readonly fetchImpl?: FetchLike;
  readonly webSocketFactory?: WebSocketFactory;
  readonly onRunDispatch?: (
    params: WSRunDispatchParams,
    signal: AbortSignal,
    emitEvent: (kind: string, payload: unknown) => void,
  ) => Promise<unknown>;
  readonly onRunCancel?: (params: WSRunCancelParams) => Promise<boolean> | boolean;
  readonly onLocalLlmProxy?: (
    params: WSLocalLlmProxyParams,
    signal: AbortSignal,
  ) => Promise<WSLocalLlmProxyResult>;
  readonly onStateChange?: (state: WSClientLifecycleState) => void;
  readonly onError?: (info: { readonly code: string; readonly message: string }) => void;
  readonly onAuthRevoked?: (info: { readonly code: number; readonly reason: string }) => void;
}

/**
 * Default WebSocket factory backed by pure-JS `ws` so `Authorization: Bearer <node_token>`
 * headers are genuinely sent on the HTTP Upgrade handshake (Node's global WHATWG WebSocket
 * ignores non-standard `{ headers }` options, causing 401 failures; ADR-03).
 *
 * Security hardening:
 * - Self-signed SPKI SHA-256 pinning is verified inside TLS `checkServerIdentity` BEFORE any
 *   HTTP Upgrade request or `Authorization: Bearer <node_token>` header is transmitted.
 * - HTTP 401/403 upgrade rejections map to terminal close codes 4401/4403.
 * - SPKI pin mismatch maps to terminal close code 4495 (`tls_pin_mismatch`).
 */
export const defaultWebSocketFactory: WebSocketFactory = (url, options) => {
  const pinnedFp = options.pinnedCertSpkiSha256?.trim()
    ? normalizeSpkiFingerprint(options.pinnedCertSpkiSha256)
    : undefined;
  const isWss = url.startsWith("wss://");
  let pinFailed = false;
  let terminalCloseEmitted = false;
  const closeListeners = new Set<(event: { code?: number; reason?: string }) => void>();
  const openListeners = new Set<() => void>();
  const pongListeners = new Set<() => void>();

  const wsOpts: Record<string, unknown> = {
    headers: { ...options.headers },
  };
  if (isWss && pinnedFp) {
    // Cork the TLS socket so ZERO HTTP Upgrade bytes (including Authorization: Bearer <node_token>)
    // are ever written until leaf SPKI SHA-256 is verified synchronously on `secureConnect`.
    const parsedWsUrl = new URL(url);
    const targetHost = parsedWsUrl.hostname;
    const targetPort = parsedWsUrl.port ? Number.parseInt(parsedWsUrl.port, 10) : 443;
    const isIpLiteral = /^[\d.]+$/.test(targetHost) || targetHost.includes(":");

    wsOpts["createConnection"] = () => {
      const tlsSocket = tls.connect({
        host: targetHost,
        port: targetPort,
        ...(isIpLiteral ? {} : { servername: targetHost }),
        rejectUnauthorized: false,
      });
      tlsSocket.cork();
      tlsSocket.once("secureConnect", () => {
        try {
          const peerCert = tlsSocket.getPeerCertificate(true);
          if (!peerCert?.raw || peerCert.raw.length === 0) {
            pinFailed = true;
            const err = new Error("TLS SPKI fingerprint mismatch: missing peer certificate") as Error & {
              code?: string;
            };
            err.code = "TLS_PIN_MISMATCH";
            tlsSocket.destroy(err);
            return;
          }
          const actualFp = computeCertSpkiSha256(peerCert.raw);
          if (actualFp !== pinnedFp) {
            pinFailed = true;
            const err = new Error("TLS SPKI fingerprint mismatch") as Error & { code?: string };
            err.code = "TLS_PIN_MISMATCH";
            tlsSocket.destroy(err);
            return;
          }
          tlsSocket.uncork();
        } catch {
          pinFailed = true;
          const err = new Error("TLS SPKI verification failed") as Error & { code?: string };
          err.code = "TLS_PIN_MISMATCH";
          tlsSocket.destroy(err);
        }
      });
      return tlsSocket;
    };
  }
  const socket = new WsWebSocket(url, wsOpts as unknown as Record<string, unknown>);

  socket.on("unexpected-response", (_req, res) => {
    const status = res.statusCode ?? 0;
    if (status === 401 || status === 403) {
      terminalCloseEmitted = true;
      const terminalCode = status === 401 ? 4401 : 4403;
      const reason = `http_${status}`;
      try {
        socket.terminate();
      } catch {
        // Ignore.
      }
      for (const fn of closeListeners) {
        fn({ code: terminalCode, reason });
      }
      return;
    }
    try {
      socket.terminate();
    } catch {
      // Ignore.
    }
  });

  socket.on("open", () => {
    if (pinFailed) {
      try {
        socket.terminate();
      } catch {
        // Ignore.
      }
      return;
    }
    for (const fn of openListeners) {
      fn();
    }
  });

  socket.on("pong", () => {
    for (const fn of pongListeners) {
      fn();
    }
  });

  socket.on("close", (code, reasonBuf) => {
    if (terminalCloseEmitted) {
      return;
    }
    if (pinFailed) {
      terminalCloseEmitted = true;
      for (const fn of closeListeners) {
        fn({ code: WS_CLOSE_CODE_TLS_PIN_MISMATCH, reason: "tls_pin_mismatch" });
      }
      return;
    }
    const reason = Buffer.isBuffer(reasonBuf) ? reasonBuf.toString("utf8") : String(reasonBuf ?? "");
    for (const fn of closeListeners) {
      fn({ code, reason });
    }
  });

  return {
    get readyState() {
      return socket.readyState;
    },
    send(data: string) {
      socket.send(data);
    },
    close(code?: number, reason?: string) {
      socket.close(code, reason);
    },
    ping() {
      socket.ping();
    },
    terminate() {
      socket.terminate();
    },
    onPong(listener: () => void) {
      pongListeners.add(listener);
    },
    addEventListener(type: string, listener: (...args: never[]) => void) {
      if (type === "open") {
        openListeners.add(listener as () => void);
      } else if (type === "message") {
        socket.on("message", (data) =>
          (listener as (event: { data: unknown }) => void)({ data }),
        );
      } else if (type === "close") {
        closeListeners.add(listener as (event: { code?: number; reason?: string }) => void);
      } else if (type === "error") {
        socket.on("error", (err) => (listener as (event: unknown) => void)(err));
      }
    },
  } as WebSocketLike;
};

/**
 * Outbound Reverse WebSocket client connecting FDBase Desktop / `fdbase-node` to
 * `GET /api/v1/compute-nodes/{slug}/ws` using `Authorization: Bearer <node_token>`.
 *
 * Features:
 * - Zero inbound ports; automatic `node.register_capabilities` on connect
 * - Exponential backoff reconnect on unexpected disconnect
 * - Strict JSON-RPC 2.0 frame parsing with allowlisted methods (`run.dispatch`,
 *   `run.cancel`, `local_llm.proxy`)
 * - Fail-closed `localCapabilities` enforcement + `allowedRoots` `realpath` jail + `shell: false`
 */
export class ComputeNodeWSClient {
  private readonly wsUrl: string;
  private readonly slug: string;
  private readonly name: string;
  private readonly kind: ComputeNodeKind;
  private readonly nodeToken: string;
  private readonly maxSlots: number;
  private readonly capabilities: Record<string, unknown>;
  private readonly getLocalCapabilities: () => LocalCapabilities;
  private readonly getAllowedRoots: () => readonly string[];
  private readonly getDiscoverySnapshot: () => LocalIntelligenceDiscoveryResult | null;
  private readonly getActiveSlots: () => number;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly pingIntervalMs: number;
  private readonly pongTimeoutMs: number;
  private readonly backoffJitterRatio: number;
  private readonly fetchImpl: FetchLike;
  private readonly webSocketFactory: WebSocketFactory;
  private readonly pinnedCertSpkiSha256?: string;
  private readonly onRunDispatch?: ComputeNodeWSClientOptions["onRunDispatch"];
  private readonly onRunCancel?: ComputeNodeWSClientOptions["onRunCancel"];
  private readonly onLocalLlmProxy?: ComputeNodeWSClientOptions["onLocalLlmProxy"];
  private readonly onStateChange?: (state: WSClientLifecycleState) => void;
  private readonly onError?: (info: { readonly code: string; readonly message: string }) => void;
  private readonly onAuthRevoked?: (info: { readonly code: number; readonly reason: string }) => void;

  private ws: WebSocketLike | null = null;
  private state: WSClientLifecycleState = "disconnected";
  private shouldReconnect = false;
  private authRevokedEmitted = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimer: ReturnType<typeof setTimeout> | null = null;
  private lastConnectedAt?: string;
  private lastPongAt?: string;
  private lastCloseCode?: number;
  private lastError?: string;
  private nextRetryAt?: string;
  private reqSeq = 0;
  private readonly activeRuns = new Map<string, AbortController>();
  private readonly spawnedHandles = new Map<string, SpawnedCliAgentHandle>();
  private readonly pendingRequests = new Map<
    string | number,
    {
      resolve: (value: unknown) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();

  constructor(options: ComputeNodeWSClientOptions) {
    const cleanToken = options.nodeToken.trim();
    if (!cleanToken || WS_CONTROL_CHAR_RE.test(cleanToken)) {
      throw new WSFrameError(-32001, "AUTH_INVALID", "ComputeNodeWSClient requires a valid nodeToken");
    }
    this.slug = normalizeNodeSlug(options.slug);
    this.wsUrl = buildComputeNodeWsUrl(options.serverUrl, this.slug, {
      allowInsecureRemoteWs: options.allowInsecureRemoteWs,
    });
    this.nodeToken = cleanToken;
    this.name = options.name?.trim() || `Desktop (${this.slug})`;
    this.kind = options.kind ?? "electron_local";
    this.maxSlots = Math.max(1, Math.floor(options.maxSlots ?? 4));
    this.capabilities = { ...(options.capabilities ?? {}) };
    this.getLocalCapabilities = options.getLocalCapabilities;
    this.getAllowedRoots = options.getAllowedRoots;
    this.getDiscoverySnapshot = options.getDiscoverySnapshot ?? (() => null);
    this.getActiveSlots = options.getActiveSlots ?? (() => this.activeRuns.size);
    this.initialBackoffMs = Math.max(20, Math.floor(options.initialBackoffMs ?? 1_000));
    this.maxBackoffMs = Math.max(this.initialBackoffMs, Math.floor(options.maxBackoffMs ?? 30_000));
    this.pingIntervalMs =
      options.pingIntervalMs === 0
        ? 0
        : Math.max(100, Math.floor(options.pingIntervalMs ?? DEFAULT_WS_PING_INTERVAL_MS));
    this.pongTimeoutMs = Math.max(50, Math.floor(options.pongTimeoutMs ?? DEFAULT_WS_PONG_TIMEOUT_MS));
    this.backoffJitterRatio = Math.max(0, Math.min(0.5, options.backoffJitterRatio ?? 0.2));
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.webSocketFactory = options.webSocketFactory ?? defaultWebSocketFactory;
    this.pinnedCertSpkiSha256 = options.pinnedCertSpkiSha256;
    this.onRunDispatch = options.onRunDispatch;
    this.onRunCancel = options.onRunCancel;
    this.onLocalLlmProxy = options.onLocalLlmProxy;
    this.onStateChange = options.onStateChange;
    this.onError = options.onError;
    this.onAuthRevoked = options.onAuthRevoked;
  }

  getDiagnostics(): ComputeNodeWSDiagnostics {
    return {
      slug: this.slug,
      wsUrl: this.wsUrl,
      state: this.state,
      reconnectAttempts: this.reconnectAttempts,
      activeRunIds: this.activeRunIds,
      pendingRequestCount: this.pendingRequests.size,
      ...(this.lastConnectedAt ? { lastConnectedAt: this.lastConnectedAt } : {}),
      ...(this.lastPongAt ? { lastPongAt: this.lastPongAt } : {}),
      ...(this.lastCloseCode !== undefined ? { lastCloseCode: this.lastCloseCode } : {}),
      ...(this.lastError ? { lastError: this.lastError } : {}),
      ...(this.nextRetryAt ? { nextRetryAt: this.nextRetryAt } : {}),
    };
  }

  get url(): string {
    return this.wsUrl;
  }

  get lifecycleState(): WSClientLifecycleState {
    return this.state;
  }

  get activeRunIds(): string[] {
    return Array.from(this.activeRuns.keys());
  }

  get reconnectAttemptCount(): number {
    return this.reconnectAttempts;
  }

  connect(): void {
    if (this.state === "connecting" || this.state === "connected") {
      return;
    }
    this.authRevokedEmitted = false;
    this.shouldReconnect = true;
    this.nextRetryAt = undefined;
    this.clearReconnectTimer();
    this.clearKeepaliveTimers();
    this.openSocket();
  }

  disconnect(): void {
    this.shouldReconnect = false;
    this.nextRetryAt = undefined;
    this.clearReconnectTimer();
    this.clearKeepaliveTimers();
    this.setState("closing");
    this.cancelAllRuns("ComputeNodeWSClient disconnected");
    this.rejectAllPendingRequests("ComputeNodeWSClient disconnected");
    const socket = this.ws;
    this.ws = null;
    if (socket) {
      try {
        socket.close(1000, "client_disconnect");
      } catch {
        // Ignore close error on already-closed socket.
      }
    }
    this.reconnectAttempts = 0;
    this.setState("disconnected");
  }

  /**
   * Immediately terminates all active dispatched runs (Kill Switch).
   */
  cancelAllRuns(reason = "Kill switch triggered"): number {
    let count = 0;
    for (const [runId, controller] of this.activeRuns.entries()) {
      controller.abort(new Error(reason));
      const handle = this.spawnedHandles.get(runId);
      if (handle) {
        handle.kill();
        this.spawnedHandles.delete(runId);
      }
      this.activeRuns.delete(runId);
      count += 1;
    }
    return count;
  }

  buildRegisterCapabilitiesParams(): NodeRegisterCapabilitiesParams {
    const groups = this.getLocalCapabilities();
    const discovery = this.getDiscoverySnapshot();
    return {
      slug: this.slug,
      name: this.name,
      kind: this.kind,
      protocol_version: "1.0",
      max_slots: this.maxSlots,
      active_slots: this.getActiveSlots(),
      local_capabilities: { ...groups },
      capabilities: { ...this.capabilities },
      installed_agents:
        groups.localCliAgents && discovery
          ? discovery.installed_agents.filter((a) => a.available)
          : [],
      local_models:
        groups.localModelBridge && discovery
          ? discovery.local_models.filter((m) => m.status === "online")
          : [],
      allowed_roots_count: this.getAllowedRoots().length,
    };
  }

  /**
   * Sends a `node.register_capabilities` JSON-RPC request frame over the active tunnel.
   */
  registerCapabilities(): string | null {
    const id = `cap-${++this.reqSeq}`;
    const frame: WSJsonRpcRequest<"node.register_capabilities", NodeRegisterCapabilitiesParams> = {
      jsonrpc: "2.0",
      id,
      method: "node.register_capabilities",
      params: this.buildRegisterCapabilitiesParams(),
    };
    return this.sendFrame(frame) ? id : null;
  }

  /**
   * Sends a `run.event` notification frame over the active tunnel.
   */
  sendRunEvent(event: WSRunEventParams): boolean {
    const frame: WSJsonRpcNotification<"run.event", WSRunEventParams> = {
      jsonrpc: "2.0",
      method: "run.event",
      params: event,
    };
    return this.sendFrame(frame);
  }

  /**
   * Sends an outbound JSON-RPC 2.0 request and awaits the correlated response frame
   * (e.g. `run.permission_request` HITL approval from the remote control plane / mobile PWA).
   */
  sendRequest<T = unknown>(
    method: WSOutboundMethod,
    params: unknown,
    timeoutMs = 120_000,
  ): Promise<T> {
    const id = `req-${++this.reqSeq}`;
    const frame: WSJsonRpcRequest = {
      jsonrpc: "2.0",
      id,
      method,
      params,
    };
    return new Promise<T>((resolve, reject) => {
      if (!this.sendFrame(frame)) {
        reject(new WSFrameError(-32002, "WS_NOT_CONNECTED", "Reverse WebSocket is not connected"));
        return;
      }
      const timer = setTimeout(() => {
        this.pendingRequests.delete(id);
        reject(new WSFrameError(-32003, "REQUEST_TIMEOUT", `WS request "${method}" timed out`));
      }, Math.max(50, timeoutMs));
      if (typeof timer === "object" && "unref" in timer && typeof timer.unref === "function") {
        timer.unref();
      }
      this.pendingRequests.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
        timer,
      });
    });
  }

  /**
   * Sends a `run.permission_request` over the Reverse WS tunnel and correlates the
   * remote control plane's approval/denial response via `pendingRequests`.
   */
  sendPermissionRequest(
    params: WSPermissionRequestParams,
    timeoutMs = 120_000,
  ): Promise<WSPermissionResponse> {
    const normalizedParams: WSPermissionRequestParams = {
      ...params,
      summary: params.summary ?? params.title ?? params.detail ?? params.tool_name ?? "Permission required",
    };
    return this.sendRequest<WSPermissionResponse>(
      "run.permission_request",
      normalizedParams,
      timeoutMs,
    );
  }

  get pendingRequestCount(): number {
    return this.pendingRequests.size;
  }

  /**
   * Handles a single raw inbound WS frame and returns the optional JSON-RPC response frame.
   * Exposed as public so callers/tests can also verify frame dispatch deterministically.
   */
  async handleRawMessage(raw: string | Buffer): Promise<WSJsonRpcResponse | null> {
    let frame: ComputeNodeWSFrame;
    try {
      frame = parseComputeNodeWSFrame(raw);
    } catch (err) {
      const wsErr =
        err instanceof WSFrameError
          ? err
          : new WSFrameError(-32700, "PARSE_ERROR", "Failed to parse WS frame");
      const errResp = buildJsonRpcErrorResponse(null, wsErr);
      this.sendFrame(errResp);
      return errResp;
    }

    // Inbound response to one of our own requests (e.g. run.permission_request or node.register_capabilities ack).
    if (!("method" in frame)) {
      if (frame.id !== null && frame.id !== undefined) {
        const pending = this.pendingRequests.get(frame.id);
        if (pending) {
          this.pendingRequests.delete(frame.id);
          clearTimeout(pending.timer);
          if (frame.error) {
            const errorCode =
              typeof frame.error.data?.["error_code"] === "string"
                ? frame.error.data["error_code"]
                : "REMOTE_ERROR";
            pending.reject(new WSFrameError(frame.error.code, errorCode, frame.error.message));
          } else {
            pending.resolve(frame.result);
          }
        }
      }
      return null;
    }

    const requestId = "id" in frame ? frame.id : null;
    try {
      let result: unknown;
      switch (frame.method) {
        case "run.dispatch":
          result = await this.handleRunDispatch(frame.params);
          break;
        case "run.cancel":
          result = await this.handleRunCancel(frame.params);
          break;
        case "local_llm.proxy":
          result = await this.handleLocalLlmProxy(frame.params);
          break;
        default:
          throw new WSFrameError(
            -32601,
            "METHOD_NOT_FOUND",
            `Inbound WS method "${frame.method}" is not allowlisted`,
          );
      }

      if (requestId === null) {
        return null;
      }
      const okResp: WSJsonRpcResponse = {
        jsonrpc: "2.0",
        id: requestId,
        result,
      };
      this.sendFrame(okResp);
      return okResp;
    } catch (err) {
      const wsErr =
        err instanceof WSFrameError
          ? err
          : new WSFrameError(
              -32000,
              "INTERNAL_ERROR",
              err instanceof Error ? err.message : String(err),
            );
      if (requestId === null) {
        return null;
      }
      const errResp = buildJsonRpcErrorResponse(requestId, wsErr);
      this.sendFrame(errResp);
      return errResp;
    }
  }

  private async handleRunDispatch(rawParams: unknown): Promise<unknown> {
    const params = validateRunDispatchParams(rawParams, {
      localCapabilities: this.getLocalCapabilities(),
      allowedRoots: this.getAllowedRoots(),
    });

    if (this.activeRuns.has(params.run_id)) {
      throw new WSFrameError(-32016, "DUPLICATE_RUN_ID", `Run "${params.run_id}" is already active`);
    }
    if (this.activeRuns.size >= this.maxSlots) {
      throw new WSFrameError(
        -32017,
        "SLOTS_EXHAUSTED",
        `Compute node maxSlots (${this.maxSlots}) exhausted`,
      );
    }

    const controller = new AbortController();
    this.activeRuns.set(params.run_id, controller);

    let eventSeq = 0;
    const emitEvent = (kind: string, payload: unknown): void => {
      this.sendRunEvent({
        run_id: params.run_id,
        seq: ++eventSeq,
        kind,
        payload,
        timestamp: new Date().toISOString(),
      });
    };

    try {
      if (this.onRunDispatch) {
        return await this.onRunDispatch(params, controller.signal, emitEvent);
      }
      const handle = await spawnAllowedCliAgent(params);
      this.spawnedHandles.set(params.run_id, handle);
      handle.child.once("exit", () => {
        this.spawnedHandles.delete(params.run_id);
        this.activeRuns.delete(params.run_id);
      });
      return {
        run_id: params.run_id,
        engine: params.engine,
        status: "dispatched",
        ...(handle.pid !== undefined ? { pid: handle.pid } : {}),
      };
    } catch (err) {
      this.spawnedHandles.delete(params.run_id);
      this.activeRuns.delete(params.run_id);
      throw err;
    } finally {
      if (this.onRunDispatch) {
        this.activeRuns.delete(params.run_id);
      }
    }
  }

  private async handleRunCancel(rawParams: unknown): Promise<{ run_id: string; cancelled: boolean }> {
    const params = validateRunCancelParams(rawParams);
    let cancelled = false;

    const controller = this.activeRuns.get(params.run_id);
    if (controller) {
      controller.abort(new Error(params.reason ?? "Cancelled by control plane"));
      this.activeRuns.delete(params.run_id);
      cancelled = true;
    }

    const handle = this.spawnedHandles.get(params.run_id);
    if (handle) {
      handle.kill();
      this.spawnedHandles.delete(params.run_id);
      cancelled = true;
    }

    if (this.onRunCancel) {
      const externalCancelled = await this.onRunCancel(params);
      cancelled = cancelled || Boolean(externalCancelled);
    }

    return { run_id: params.run_id, cancelled };
  }

  private async handleLocalLlmProxy(rawParams: unknown): Promise<WSLocalLlmProxyResult> {
    const params = validateLocalLlmProxyParams(rawParams, {
      localCapabilities: this.getLocalCapabilities(),
    });

    const timeoutMs = params.timeout_ms ?? 30_000;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      if (this.onLocalLlmProxy) {
        return await this.onLocalLlmProxy(params, controller.signal);
      }

      const resp = await this.fetchImpl(params.target_url, {
        method: params.method,
        headers: {
          Accept: "application/json",
          ...(params.method === "POST" ? { "Content-Type": "application/json" } : {}),
          "User-Agent": "FDBase-Desktop-LocalModelBridge/0.2.0",
        },
        ...(params.method === "POST" && params.body !== undefined
          ? { body: JSON.stringify(params.body) }
          : {}),
        redirect: "error",
        signal: controller.signal,
      });

      if (resp.redirected || (resp.status >= 300 && resp.status < 400)) {
        throw new WSFrameError(-32012, "SSRF_BLOCKED", "HTTP redirect blocked on local model bridge");
      }

      const text = await readResponseTextCapped(resp, MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES);
      if (text === null) {
        throw new WSFrameError(
          -32018,
          "RESPONSE_TOO_LARGE",
          `Local model response exceeded ${MAX_LOCAL_LLM_PROXY_RESPONSE_BYTES} byte limit`,
        );
      }

      const contentType = resp.headers.get("content-type") ?? "application/json";
      let body: unknown = text;
      if (text) {
        try {
          body = JSON.parse(text);
        } catch {
          body = text;
        }
      }
      return {
        status: resp.status,
        content_type: contentType,
        body,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  private openSocket(): void {
    this.setState("connecting");
    let socket: WebSocketLike;
    try {
      socket = this.webSocketFactory(this.wsUrl, {
        headers: {
          Authorization: `Bearer ${this.nodeToken}`,
          "User-Agent": "FDBase-Desktop-ComputeNode/0.2.0",
        },
        ...(this.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: this.pinnedCertSpkiSha256 } : {}),
      });
    } catch {
      this.scheduleReconnect();
      return;
    }

    this.ws = socket;

    socket.addEventListener("open", () => {
      if (this.ws !== socket) {
        return;
      }
      this.reconnectAttempts = 0;
      this.lastError = undefined;
      this.nextRetryAt = undefined;
      this.lastConnectedAt = new Date().toISOString();
      this.setState("connected");
      this.startKeepalive(socket);
      this.registerCapabilities();
    });

    if (typeof socket.onPong === "function") {
      socket.onPong(() => {
        if (this.ws !== socket) {
          return;
        }
        this.lastPongAt = new Date().toISOString();
        if (this.pongTimer !== null) {
          clearTimeout(this.pongTimer);
          this.pongTimer = null;
        }
      });
    }

    socket.addEventListener("message", (event) => {
      if (this.ws !== socket) {
        return;
      }
      const data = event.data;
      if (typeof data === "string" || Buffer.isBuffer(data)) {
        void this.handleRawMessage(data);
      } else if (data instanceof ArrayBuffer) {
        void this.handleRawMessage(Buffer.from(data));
      } else if (ArrayBuffer.isView(data)) {
        void this.handleRawMessage(Buffer.from(data.buffer, data.byteOffset, data.byteLength));
      }
    });

    socket.addEventListener("close", (event) => {
      if (this.ws === socket) {
        this.ws = null;
        this.clearKeepaliveTimers();
      }
      this.rejectAllPendingRequests("Reverse WebSocket closed");

      const code = event?.code;
      const reason = typeof event?.reason === "string" ? event.reason : "";
      if (code !== undefined) {
        this.lastCloseCode = code;
      }
      if (isTerminalAuthCloseCode(code)) {
        this.lastError = reason || `auth_revoked_${code}`;
        this.handleTerminalAuthRevocation(code, reason || "auth_revoked");
        return;
      }
      if (code === WS_CLOSE_CODE_TLS_PIN_MISMATCH || reason === "tls_pin_mismatch") {
        this.handleTerminalPinMismatch("TLS certificate SPKI fingerprint mismatch");
        return;
      }
      if (reason && code !== 1000) {
        this.lastError = reason;
      }

      if (this.shouldReconnect) {
        this.scheduleReconnect();
      } else if (this.state !== "disconnected") {
        this.setState("disconnected");
      }
    });

    socket.addEventListener("error", (err) => {
      const errMsg = err instanceof Error ? err.message : typeof err === "string" ? err : "";
      const errCode =
        err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string"
          ? (err as { code: string }).code
          : "";
      if (errCode === "TLS_PIN_MISMATCH" || /TLS SPKI fingerprint mismatch/i.test(errMsg)) {
        if (this.ws === socket) {
          this.ws = null;
          this.clearKeepaliveTimers();
        }
        this.handleTerminalPinMismatch(errMsg || "TLS certificate SPKI fingerprint mismatch");
        return;
      }
      if (errMsg) {
        this.lastError = errMsg;
      }
      const httpAuthCode = extractHttpAuthStatusFromWsError(err);
      if (httpAuthCode !== null) {
        if (this.ws === socket) {
          this.ws = null;
          this.clearKeepaliveTimers();
        }
        this.lastError = `http_${httpAuthCode}`;
        this.handleTerminalAuthRevocation(
          httpAuthCode === 401 ? 4401 : 4403,
          `http_${httpAuthCode}`,
        );
      }
    });
  }

  private handleTerminalPinMismatch(message: string): void {
    this.shouldReconnect = false;
    this.nextRetryAt = undefined;
    this.lastError = "TLS_PIN_MISMATCH";
    this.clearReconnectTimer();
    this.clearKeepaliveTimers();
    this.rejectAllPendingRequests(message);
    this.setState("disconnected");
    this.onError?.({ code: "TLS_PIN_MISMATCH", message });
  }

  private handleTerminalAuthRevocation(code: number, reason: string): void {
    this.shouldReconnect = false;
    this.nextRetryAt = undefined;
    this.clearReconnectTimer();
    this.clearKeepaliveTimers();
    this.cancelAllRuns(`Authentication revoked (${code}: ${reason})`);
    this.rejectAllPendingRequests(`Authentication revoked (${code})`);
    this.setState("disconnected");
    if (!this.authRevokedEmitted) {
      this.authRevokedEmitted = true;
      this.onAuthRevoked?.({ code, reason });
    }
  }

  private startKeepalive(socket: WebSocketLike): void {
    this.clearKeepaliveTimers();
    if (this.pingIntervalMs <= 0 || typeof socket.ping !== "function") {
      return;
    }
    this.pingTimer = setInterval(() => {
      if (this.ws !== socket || socket.readyState !== 1) {
        this.clearKeepaliveTimers();
        return;
      }
      if (this.pongTimer !== null) {
        return;
      }
      try {
        socket.ping?.();
      } catch {
        this.terminateStaleSocket(socket, "ping_send_failed");
        return;
      }
      this.pongTimer = setTimeout(() => {
        this.pongTimer = null;
        if (this.ws === socket) {
          this.terminateStaleSocket(socket, "pong_timeout");
        }
      }, this.pongTimeoutMs);
      if (typeof this.pongTimer === "object" && "unref" in this.pongTimer && typeof this.pongTimer.unref === "function") {
        this.pongTimer.unref();
      }
    }, this.pingIntervalMs);
    if (typeof this.pingTimer === "object" && "unref" in this.pingTimer && typeof this.pingTimer.unref === "function") {
      this.pingTimer.unref();
    }
  }

  private terminateStaleSocket(socket: WebSocketLike, reason: string): void {
    this.lastError = reason;
    this.clearKeepaliveTimers();
    try {
      if (typeof socket.terminate === "function") {
        socket.terminate();
      } else {
        socket.close(4008, reason);
      }
    } catch {
      // Ignore termination errors.
    }
  }

  private clearKeepaliveTimers(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    if (this.pongTimer !== null) {
      clearTimeout(this.pongTimer);
      this.pongTimer = null;
    }
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    if (!this.shouldReconnect) {
      return;
    }
    this.reconnectAttempts += 1;
    this.setState("backoff");
    const exponent = Math.max(0, this.reconnectAttempts - 1);
    const baseDelayMs = Math.min(
      this.maxBackoffMs,
      this.initialBackoffMs * Math.pow(2, Math.min(exponent, 10)),
    );
    const jitterFactor =
      this.backoffJitterRatio > 0
        ? 1 + (Math.random() * 2 - 1) * this.backoffJitterRatio
        : 1;
    const delayMs = Math.max(20, Math.round(baseDelayMs * jitterFactor));
    this.nextRetryAt = new Date(Date.now() + delayMs).toISOString();
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.nextRetryAt = undefined;
      if (this.shouldReconnect) {
        this.openSocket();
      }
    }, delayMs);
    if (
      typeof this.reconnectTimer === "object" &&
      "unref" in this.reconnectTimer &&
      typeof this.reconnectTimer.unref === "function"
    ) {
      this.reconnectTimer.unref();
    }
  }

  private rejectAllPendingRequests(reason: string): void {
    for (const [id, pending] of this.pendingRequests.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new WSFrameError(-32002, "WS_CLOSED", reason));
      this.pendingRequests.delete(id);
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private sendFrame(frame: ComputeNodeWSFrame): boolean {
    if (!this.ws || this.ws.readyState !== 1) {
      return false;
    }
    try {
      this.ws.send(JSON.stringify(frame));
      return true;
    } catch {
      return false;
    }
  }

  private setState(next: WSClientLifecycleState): void {
    if (this.state === next) {
      return;
    }
    this.state = next;
    this.onStateChange?.(next);
  }
}

function isTerminalAuthCloseCode(code: number | undefined): code is number {
  return code === 4401 || code === 4403 || code === 4001 || code === 4003;
}

function extractHttpAuthStatusFromWsError(err: unknown): 401 | 403 | null {
  if (!err) {
    return null;
  }
  const msg = err instanceof Error ? err.message : typeof err === "string" ? err : "";
  const match = /Unexpected server response:\s*(401|403)\b/i.exec(msg);
  if (match) {
    return match[1] === "401" ? 401 : 403;
  }
  if (typeof err === "object" && err !== null && "statusCode" in err) {
    const code = (err as { statusCode?: unknown }).statusCode;
    if (code === 401 || code === 403) {
      return code;
    }
  }
  return null;
}

function buildJsonRpcErrorResponse(
  id: string | number | null,
  err: WSFrameError,
): WSJsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: err.rpcCode,
      message: err.message,
      data: { error_code: err.errorCode },
    },
  };
}
