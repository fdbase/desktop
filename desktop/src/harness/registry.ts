import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveLoginShellEnv, sanitizeProcessEnv } from "../env-path.js";
import { resolveBinaryInPath } from "../local-discovery.js";
import {
  assertNoTraversalOrControlChars,
  assertNotSensitivePath,
  isPathWithinRoot,
} from "../task-executor.js";
import { ACP_ENGINE_SPECS, AcpStdioAdapter } from "./acp-stdio.js";
import { ClaudeByokAdapter } from "./claude-byok.js";
import { CodexAppServerAdapter } from "./codex-app-server.js";
import { PiRpcAdapter } from "./pi-rpc.js";
import {
  DeltaCoalescer,
  TransientRunSpool,
  DEFAULT_COALESCE_INTERVAL_MS,
  DEFAULT_COALESCE_MAX_BYTES,
} from "./spool.js";
import {
  LocalHarnessError,
  SUPPORTED_HARNESS_ENGINE_IDS,
  type LocalHarnessAdapter,
  type LocalHarnessEngineId,
  type LocalHarnessEvent,
  type LocalHarnessEventPayload,
  type LocalHarnessProtocol,
  type LocalHarnessRunRequest,
  type LocalHarnessSession,
  type PermissionDecision,
  type RunLifecycleState,
} from "./types.js";

const RUN_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

export interface LocalHarnessManagerOptions {
  /** Authorized root directories (or dynamic provider, optionally scoped by `serverId`). Empty = fail-closed! */
  readonly allowedRoots?: readonly string[] | ((serverId?: string) => readonly string[]);
  /** Max concurrent active harness runs (default 4). */
  readonly maxConcurrentRuns?: number;
  /** Optional transient NDJSON spool directory (zero DB; files unlinked on ACK). */
  readonly spoolDir?: string;
  /** Optional custom spool size limit per run (default 32 MiB). */
  readonly spoolMaxBytes?: number;
  /** Optional custom login shell env resolver (defaults to `resolveLoginShellEnv`). */
  readonly envProvider?: () => Promise<NodeJS.ProcessEnv>;
  /** Optional home directory override (for `~/.codex/auth.json` stat check in tests). */
  readonly homeDir?: string;
  /** Optional per-engine binary overrides (for deterministic fake-CLI tests or pre-resolved paths). */
  readonly binaryOverrides?: Partial<Record<LocalHarnessEngineId, string>>;
  /** SIGTERM -> SIGKILL grace period in ms (default 300ms; hard cap <= 1s). */
  readonly killGraceMs?: number;
  /** Delta coalescing interval in ms (default 300ms). */
  readonly coalesceIntervalMs?: number;
  /** Delta coalescing max buffer size in bytes (default 8 KiB). */
  readonly coalesceMaxBytes?: number;
  /** Optional global listener for raw 0ms events across all runs. */
  readonly onEvent?: (event: LocalHarnessEvent) => void;
  /** Optional global listener for coalesced event batches (for remote sync / WS mirror). */
  readonly onCoalescedEvents?: (events: readonly LocalHarnessEvent[]) => void | Promise<void>;
}

export interface StartRunCallbacks {
  /** 0ms local immediate event listener (e.g. MessagePortMain to WebContentsView). */
  readonly onEvent?: (event: LocalHarnessEvent) => void;
  /** Coalesced batch listener (300ms/8KiB text/thinking merge, 0ms tools/permissions/done). */
  readonly onCoalescedEvents?: (events: readonly LocalHarnessEvent[]) => void | Promise<void>;
}

export interface ManagedLocalHarnessRun {
  readonly runId: string;
  readonly engine: LocalHarnessEngineId;
  readonly protocol: LocalHarnessProtocol;
  readonly pid?: number;
  readonly resolvedCwd: string;
  waitForExit(): Promise<void>;
}

export interface ActiveRunStatus {
  readonly runId: string;
  readonly engine: LocalHarnessEngineId;
  readonly protocol: LocalHarnessProtocol;
  readonly pid?: number;
  readonly state: RunLifecycleState;
  readonly pendingPermissionIds: readonly string[];
}

function getDefaultBinaryForEngine(engine: LocalHarnessEngineId): string {
  if (engine === "pi") return "pi";
  if (engine === "codex") return "codex";
  if (engine === "claude") return "claude";
  return ACP_ENGINE_SPECS[engine]?.binary ?? engine;
}

/**
 * Validates `rawCwd` against `allowedRoots` using strict fail-closed canonical `realpath` checks,
 * blocking path traversal, sensitive directories (`.ssh`, `.aws`, etc.), and symlink escapes.
 */
export function validateHarnessWorkDir(
  rawCwd: string,
  allowedRoots: readonly string[],
): string {
  const trimmed = typeof rawCwd === "string" ? rawCwd.trim() : "";
  if (!trimmed) {
    throw new LocalHarnessError("INVALID_CWD", "Harness run requires a non-empty cwd");
  }

  try {
    assertNoTraversalOrControlChars(trimmed);
    assertNotSensitivePath(trimmed);
  } catch (err) {
    throw new LocalHarnessError(
      "SENSITIVE_PATH",
      err instanceof Error ? err.message : String(err),
    );
  }

  if (allowedRoots.length === 0) {
    throw new LocalHarnessError(
      "ALLOWED_ROOTS_EMPTY",
      "Harness execution blocked (fail-closed): no allowedRoots directories configured",
    );
  }

  const realRoots: string[] = [];
  for (const root of allowedRoots) {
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
    throw new LocalHarnessError(
      "ALLOWED_ROOTS_EMPTY",
      "Harness execution blocked (fail-closed): no accessible allowedRoots exist on disk",
    );
  }

  const resolvedCwd = path.resolve(trimmed);
  let realCwd: string;
  try {
    const stat = fs.statSync(resolvedCwd);
    if (!stat.isDirectory()) {
      throw new LocalHarnessError("INVALID_CWD", `Harness cwd must be a directory: ${rawCwd}`);
    }
    realCwd = fs.realpathSync(resolvedCwd);
  } catch (err) {
    if (err instanceof LocalHarnessError) {
      throw err;
    }
    throw new LocalHarnessError("INVALID_CWD", `Harness cwd is inaccessible: ${rawCwd}`);
  }

  try {
    assertNotSensitivePath(realCwd);
  } catch (err) {
    throw new LocalHarnessError(
      "SENSITIVE_PATH",
      err instanceof Error ? err.message : String(err),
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
    throw new LocalHarnessError(
      originatedInside ? "SYMLINK_ESCAPE" : "OUTSIDE_ALLOWED_ROOTS",
      originatedInside
        ? `Harness cwd "${rawCwd}" escapes allowedRoots via symlink to "${realCwd}"`
        : `Harness cwd "${rawCwd}" is outside configured allowedRoots`,
    );
  }

  return realCwd;
}

interface ActiveRunEntry {
  readonly session: LocalHarnessSession;
  readonly coalescer: DeltaCoalescer;
  readonly serverId?: string;
  readonly conversationId?: string;
  readonly engine: LocalHarnessEngineId;
}

export interface ActiveRunMeta {
  readonly runId: string;
  readonly serverId?: string;
  readonly conversationId?: string;
  readonly engine: LocalHarnessEngineId;
}

/**
 * Central orchestrator for local AI Harness execution:
 * - Enforces `allowedRoots` canonical `realpath` sandboxing (fail-closed)
 * - Routes engines to native (`pi-rpc`, `codex-app-server`, `claude-byok`) or `acp-stdio` adapters
 * - Always spawns with `shell: false`, `detached: true`, and <= 1s process-group Kill Switch
 * - Provides 0ms raw streaming + 300ms/8KiB delta coalescing + transient NDJSON spooling
 */
export class LocalHarnessManager {
  private readonly adaptersByEngine = new Map<LocalHarnessEngineId, LocalHarnessAdapter>();
  private readonly activeRuns = new Map<string, ActiveRunEntry>();
  private readonly maxConcurrentRuns: number;
  private readonly envProvider: () => Promise<NodeJS.ProcessEnv>;
  private readonly homeDir: string;
  private readonly binaryOverrides: Partial<Record<LocalHarnessEngineId, string>>;
  private readonly killGraceMs: number;
  private readonly coalesceIntervalMs: number;
  private readonly coalesceMaxBytes: number;
  private readonly globalOnEvent?: (event: LocalHarnessEvent) => void;
  private readonly globalOnCoalescedEvents?: (
    events: readonly LocalHarnessEvent[],
  ) => void | Promise<void>;
  private readonly spool: TransientRunSpool | null;

  private allowedRootsSource: readonly string[] | ((serverId?: string) => readonly string[]);

  constructor(options: LocalHarnessManagerOptions = {}) {
    this.allowedRootsSource = options.allowedRoots ?? [];
    this.maxConcurrentRuns = Math.max(1, Math.floor(options.maxConcurrentRuns ?? 4));
    this.envProvider = options.envProvider ?? (() => resolveLoginShellEnv());
    this.homeDir = options.homeDir ?? os.homedir();
    this.binaryOverrides = { ...(options.binaryOverrides ?? {}) };
    this.killGraceMs = Math.max(50, Math.min(500, Math.floor(options.killGraceMs ?? 300)));
    this.coalesceIntervalMs = Math.max(
      10,
      Math.floor(options.coalesceIntervalMs ?? DEFAULT_COALESCE_INTERVAL_MS),
    );
    this.coalesceMaxBytes = Math.max(
      64,
      Math.floor(options.coalesceMaxBytes ?? DEFAULT_COALESCE_MAX_BYTES),
    );
    if (options.onEvent) {
      this.globalOnEvent = options.onEvent;
    }
    if (options.onCoalescedEvents) {
      this.globalOnCoalescedEvents = options.onCoalescedEvents;
    }
    this.spool = options.spoolDir
      ? new TransientRunSpool({
          spoolDir: options.spoolDir,
          ...(options.spoolMaxBytes !== undefined ? { maxBytes: options.spoolMaxBytes } : {}),
        })
      : null;

    this.registerAdapter(new PiRpcAdapter());
    this.registerAdapter(new CodexAppServerAdapter());
    this.registerAdapter(new ClaudeByokAdapter());
    this.registerAdapter(new AcpStdioAdapter());
  }

  registerAdapter(adapter: LocalHarnessAdapter): void {
    for (const engine of adapter.supportedEngines) {
      this.adaptersByEngine.set(engine, adapter);
    }
  }

  getAdapterForEngine(engine: LocalHarnessEngineId): LocalHarnessAdapter | undefined {
    return this.adaptersByEngine.get(engine);
  }

  setAllowedRoots(roots: readonly string[]): void {
    this.allowedRootsSource = [...roots];
  }

  getAllowedRoots(serverId?: string): readonly string[] {
    return typeof this.allowedRootsSource === "function"
      ? this.allowedRootsSource(serverId)
      : this.allowedRootsSource;
  }

  getSpool(): TransientRunSpool | null {
    return this.spool;
  }

  async acknowledgeSpool(serverId: string, runId: string): Promise<boolean> {
    if (!this.spool) {
      return false;
    }
    return this.spool.acknowledge(serverId, runId);
  }

  getActiveRunIds(): string[] {
    return [...this.activeRuns.keys()];
  }

  getActiveRunIdsForServer(serverId: string): string[] {
    const ids: string[] = [];
    for (const [runId, entry] of this.activeRuns.entries()) {
      if (entry.serverId === serverId) {
        ids.push(runId);
      }
    }
    return ids;
  }

  getRunMeta(runId: string): ActiveRunMeta | null {
    const entry = this.activeRuns.get(runId);
    if (!entry) {
      return null;
    }
    return {
      runId,
      engine: entry.engine,
      ...(entry.serverId ? { serverId: entry.serverId } : {}),
      ...(entry.conversationId ? { conversationId: entry.conversationId } : {}),
    };
  }

  async cancelRunsByServer(serverId: string, reason = "Server disconnected"): Promise<number> {
    const ids = this.getActiveRunIdsForServer(serverId);
    if (ids.length === 0) {
      return 0;
    }
    const results = await Promise.all(ids.map((id) => this.cancelRun(id, reason)));
    return results.filter(Boolean).length;
  }

  getRunStatus(runId: string): ActiveRunStatus | null {
    const entry = this.activeRuns.get(runId);
    if (!entry) {
      return null;
    }
    return {
      runId: entry.session.runId,
      engine: entry.session.engine,
      protocol: entry.session.protocol,
      ...(entry.session.pid !== undefined ? { pid: entry.session.pid } : {}),
      state: entry.session.stateMachine.getState(),
      pendingPermissionIds: entry.session.stateMachine.getPendingPermissionIds(),
    };
  }

  async startRun(
    request: LocalHarnessRunRequest,
    callbacks: StartRunCallbacks = {},
  ): Promise<ManagedLocalHarnessRun> {
    const runId = typeof request.runId === "string" ? request.runId.trim() : "";
    if (!runId || !RUN_ID_RE.test(runId)) {
      throw new LocalHarnessError("INVALID_REQUEST", `Invalid runId "${request.runId}"`);
    }
    if (!SUPPORTED_HARNESS_ENGINE_IDS.has(request.engine)) {
      throw new LocalHarnessError(
        "UNSUPPORTED_ENGINE",
        `Harness engine "${String(request.engine)}" is not supported`,
      );
    }
    const adapter = this.adaptersByEngine.get(request.engine);
    if (!adapter) {
      throw new LocalHarnessError(
        "UNSUPPORTED_ENGINE",
        `No adapter registered for engine "${request.engine}"`,
      );
    }
    if (this.activeRuns.has(runId)) {
      throw new LocalHarnessError("DUPLICATE_RUN_ID", `Run "${runId}" is already active`);
    }
    if (this.activeRuns.size >= this.maxConcurrentRuns) {
      throw new LocalHarnessError(
        "SLOTS_EXHAUSTED",
        `Maximum concurrent harness runs (${this.maxConcurrentRuns}) reached`,
      );
    }

    // Fail-closed canonical cwd validation against per-server allowedRoots.
    const resolvedCwd = validateHarnessWorkDir(request.cwd, this.getAllowedRoots(request.serverId));

    // Build sanitized environment (login shell PATH + optional request overrides, scrubbed).
    const baseEnv = await this.envProvider();
    const mergedEnv = sanitizeProcessEnv({
      ...baseEnv,
      ...(request.env ?? {}),
    });

    // Resolve binary path strictly via override or PATH lookup (no shell execution).
    let binaryPath = this.binaryOverrides[request.engine];
    if (!binaryPath) {
      const defaultBin = getDefaultBinaryForEngine(request.engine);
      const found = await resolveBinaryInPath(defaultBin, mergedEnv);
      if (!found) {
        throw new LocalHarnessError(
          "BINARY_NOT_FOUND",
          `Could not locate executable "${defaultBin}" on PATH for engine "${request.engine}"`,
        );
      }
      binaryPath = found;
    }

    const serverId = request.serverId;
    const conversationId = request.conversationId;
    let spoolWriteChain = Promise.resolve();
    if (this.spool && serverId) {
      const spoolRef = this.spool;
      spoolWriteChain = spoolRef
        .writeHeader(serverId, runId, {
          ...(conversationId ? { conversationId } : {}),
          ...(request.leaseEpoch !== undefined ? { leaseEpoch: request.leaseEpoch } : {}),
          ...(request.externalMessageId ? { externalMessageId: request.externalMessageId } : {}),
          ...(request.billingMode ? { billingMode: request.billingMode } : {}),
        })
        .catch(() => {});
    }
    const coalescer = new DeltaCoalescer({
      flushIntervalMs: this.coalesceIntervalMs,
      maxBufferBytes: this.coalesceMaxBytes,
      onFlush: (batch) => {
        if (this.spool && serverId) {
          const spoolRef = this.spool;
          spoolWriteChain = spoolWriteChain
            .then(() => spoolRef.appendBatch(serverId, runId, batch))
            .then(() => undefined)
            .catch(() => {
              // Avoid unhandled rejections if spool cap is exceeded.
            });
        }
        if (callbacks.onCoalescedEvents) {
          void Promise.resolve(callbacks.onCoalescedEvents(batch)).catch(() => {});
        }
        if (this.globalOnCoalescedEvents) {
          void Promise.resolve(this.globalOnCoalescedEvents(batch)).catch(() => {});
        }
      },
    });

    let eventSeq = 0;
    const emit = (payload: LocalHarnessEventPayload): void => {
      const event: LocalHarnessEvent = {
        runId,
        ...(serverId ? { serverId } : {}),
        ...(conversationId ? { conversationId } : {}),
        seq: ++eventSeq,
        timestamp: new Date().toISOString(),
        ...payload,
      };
      // 1. 0ms immediate delivery to local UI listener.
      if (callbacks.onEvent) {
        callbacks.onEvent(event);
      }
      if (this.globalOnEvent) {
        this.globalOnEvent(event);
      }
      // 2. Coalesced delivery for remote sync / transient spool.
      coalescer.push(event);
    };

    const session = await adapter.start({
      request: { ...request, runId },
      resolvedCwd,
      binaryPath,
      env: mergedEnv,
      homeDir: this.homeDir,
      killGraceMs: this.killGraceMs,
      emit,
    });

    this.activeRuns.set(runId, {
      session,
      coalescer,
      engine: request.engine,
      ...(serverId ? { serverId } : {}),
      ...(conversationId ? { conversationId } : {}),
    });

    const cleanupPromise = session.waitForExit().finally(async () => {
      coalescer.close();
      await spoolWriteChain;
      this.activeRuns.delete(runId);
    });

    return {
      runId,
      engine: request.engine,
      protocol: adapter.protocol,
      ...(session.pid !== undefined ? { pid: session.pid } : {}),
      resolvedCwd,
      waitForExit: () => cleanupPromise,
    };
  }

  async steerRun(
    runId: string,
    prompt: string,
    mode: "steer" | "follow_up" = "steer",
  ): Promise<void> {
    const entry = this.activeRuns.get(runId);
    if (!entry) {
      throw new LocalHarnessError("RUN_NOT_FOUND", `No active harness run "${runId}"`);
    }
    await entry.session.steer(prompt, mode);
  }

  async respondPermission(runId: string, decision: PermissionDecision): Promise<boolean> {
    const entry = this.activeRuns.get(runId);
    if (!entry) {
      throw new LocalHarnessError("RUN_NOT_FOUND", `No active harness run "${runId}"`);
    }
    return entry.session.respondPermission(decision);
  }

  async cancelRun(runId: string, reason?: string): Promise<boolean> {
    const entry = this.activeRuns.get(runId);
    if (!entry) {
      return false;
    }
    await entry.session.cancel(reason);
    entry.coalescer.close();
    this.activeRuns.delete(runId);
    return true;
  }

  async cancelAll(reason = "Manager shutdown"): Promise<void> {
    const ids = [...this.activeRuns.keys()];
    await Promise.all(ids.map((id) => this.cancelRun(id, reason)));
  }
}
