import type { LocalRunSyncStatusIPC, LocalRunSyncStatusKind } from "../ipc-types.js";
import type { SpoolRunMetadata, TransientRunSpool } from "./spool.js";
import type { LocalHarnessEvent, LocalHarnessUsage } from "./types.js";

export interface SyncReplayerDiagnostics {
  readonly pendingSpools: number;
  readonly totalPendingBytes: number;
  readonly trackedRuns: number;
  readonly retryingRuns: number;
  readonly authPausedRuns: number;
}

export interface SyncRunRegistration {
  readonly runId: string;
  readonly serverId: string;
  readonly conversationId?: string;
  readonly engine?: string;
  readonly leaseEpoch?: number;
  readonly externalMessageId?: string;
  readonly billingMode?: "byos_subscription" | "byok_api" | "local_free";
}

export interface SyncToolCallRecord {
  readonly id: string;
  readonly name: string;
  input?: unknown;
  output?: unknown;
  isError?: boolean;
}

export interface ExternalRunSyncPayload {
  readonly lease_epoch: number;
  readonly phase: "checkpoint" | "final";
  readonly status: "running" | "completed" | "failed" | "aborted";
  readonly content_md?: string;
  readonly tool_meta?: readonly SyncToolCallRecord[];
  readonly token_usage?: LocalHarnessUsage;
  readonly external_message_id?: string;
  readonly external_session_id?: string;
  readonly error?: string;
  readonly billing_mode?: "byos_subscription" | "byok_api" | "local_free";
}

export type ServerPartitionFetch = (
  serverId: string,
  url: string,
  init: {
    readonly method: string;
    readonly credentials: "include";
    readonly headers: Record<string, string>;
    readonly body: string;
  },
) => Promise<{ readonly ok: boolean; readonly status: number; text?(): Promise<string> }>;

export interface LocalRunSyncReplayerOptions {
  readonly spool: TransientRunSpool;
  readonly getServerOrigin: (serverId: string) => string | null;
  readonly fetchForServer: ServerPartitionFetch;
  readonly isRunActive?: (runId: string) => boolean;
  readonly onSyncStatus?: (status: LocalRunSyncStatusIPC) => void;
  readonly onLeaseStale?: (serverId: string, runId: string) => void;
  readonly checkpointIntervalMs?: number;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
}

interface RunSyncAccumulator {
  readonly runId: string;
  readonly serverId: string;
  conversationId?: string;
  readonly leaseEpoch: number;
  readonly externalMessageId: string;
  billingMode?: "byos_subscription" | "byok_api" | "local_free";
  externalSessionId?: string;
  readonly textChunks: string[];
  finalContentOverride?: string;
  readonly toolCalls: SyncToolCallRecord[];
  readonly toolCallById: Map<string, SyncToolCallRecord>;
  usage?: LocalHarnessUsage;
  error?: string;
  status: "running" | "completed" | "failed" | "aborted";
  finalized: boolean;
  dirtySinceCheckpoint: boolean;
  inFlight: boolean;
  authPaused: boolean;
  retryAttempts: number;
  retryTimer: ReturnType<typeof setTimeout> | null;
  checkpointTimer: ReturnType<typeof setInterval> | null;
}

function mapBillingModeForServer(
  mode?: string,
): "byos_subscription" | "byok_api" | "local_free" | undefined {
  if (!mode) return undefined;
  if (mode === "byos_local" || mode === "byos_subscription") return "byos_subscription";
  if (mode === "byok" || mode === "api" || mode === "byok_api") return "byok_api";
  if (mode === "local_free") return "local_free";
  return undefined;
}

/**
 * Main-process durable run synchronizer & transient NDJSON spool replayer (ADR-06 /裁决 D):
 * - Accumulates local harness output per `{ serverId, runId }` inside the persistent main process
 * - Sends periodic checkpoints for long runs and idempotent `phase: "final"` syncs via the
 *   owning server's isolated `session.fromPartition(partition).fetch(...)`
 * - Retries transient network/5xx failures with exponential backoff while preserving the spool
 * - Physically deletes `<userData>/spool/<serverId>/<runId>.ndjson` ONLY upon `200 OK` server ACK
 *   (or terminal `409 ERR_LEASE_STALE` / `404` cleanup)
 * - Replays unsynced pending spools on app startup and server reconnect
 */
export class LocalRunSyncReplayer {
  private readonly spool: TransientRunSpool;
  private readonly getServerOrigin: (serverId: string) => string | null;
  private readonly fetchForServer: ServerPartitionFetch;
  private readonly isRunActive: (runId: string) => boolean;
  private readonly onSyncStatus?: (status: LocalRunSyncStatusIPC) => void;
  private readonly onLeaseStale?: (serverId: string, runId: string) => void;
  private readonly checkpointIntervalMs: number;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;

  private readonly runs = new Map<string, RunSyncAccumulator>();
  private disposed = false;

  constructor(options: LocalRunSyncReplayerOptions) {
    this.spool = options.spool;
    this.getServerOrigin = options.getServerOrigin;
    this.fetchForServer = options.fetchForServer;
    this.isRunActive = options.isRunActive ?? (() => false);
    this.onSyncStatus = options.onSyncStatus;
    this.onLeaseStale = options.onLeaseStale;
    this.checkpointIntervalMs = Math.max(500, Math.floor(options.checkpointIntervalMs ?? 10_000));
    this.initialBackoffMs = Math.max(20, Math.floor(options.initialBackoffMs ?? 1_000));
    this.maxBackoffMs = Math.max(
      this.initialBackoffMs,
      Math.floor(options.maxBackoffMs ?? 30_000),
    );
  }

  registerRun(reg: SyncRunRegistration): void {
    const key = this.runKey(reg.serverId, reg.runId);
    const existing = this.runs.get(key);
    if (existing) {
      if (reg.conversationId && !existing.conversationId) {
        existing.conversationId = reg.conversationId;
      }
      return;
    }

    const acc: RunSyncAccumulator = {
      runId: reg.runId,
      serverId: reg.serverId,
      ...(reg.conversationId ? { conversationId: reg.conversationId } : {}),
      leaseEpoch: Math.max(1, Math.floor(reg.leaseEpoch ?? 1)),
      externalMessageId: reg.externalMessageId?.trim() || `local-run-${reg.runId}`,
      ...(reg.billingMode ? { billingMode: reg.billingMode } : {}),
      textChunks: [],
      toolCalls: [],
      toolCallById: new Map(),
      status: "running",
      finalized: false,
      dirtySinceCheckpoint: false,
      inFlight: false,
      authPaused: false,
      retryAttempts: 0,
      retryTimer: null,
      checkpointTimer: null,
    };

    this.ensureCheckpointTimer(acc);
    this.runs.set(key, acc);
  }

  onEvent(event: LocalHarnessEvent): void {
    if (this.disposed || !event.serverId) {
      return;
    }
    const key = this.runKey(event.serverId, event.runId);
    let acc = this.runs.get(key);
    if (!acc) {
      this.registerRun({
        runId: event.runId,
        serverId: event.serverId,
        ...(event.conversationId ? { conversationId: event.conversationId } : {}),
      });
      acc = this.runs.get(key)!;
    } else if (event.conversationId && !acc.conversationId) {
      acc.conversationId = event.conversationId;
      this.ensureCheckpointTimer(acc);
    }

    this.applyEventToAccumulator(acc, event);

    if (event.type === "done" || event.type === "error") {
      this.finalizeAccumulator(acc);
    }
  }

  /**
   * Explicitly finalizes an aborted/cancelled run (e.g., user clicked Stop) so
   * partial output + `aborted` status are durably synced to the server.
   */
  async finalizeAbortedRun(serverId: string, runId: string, reason?: string): Promise<void> {
    const key = this.runKey(serverId, runId);
    const acc = this.runs.get(key);
    if (!acc || acc.finalized) {
      return;
    }
    acc.status = "aborted";
    if (reason) {
      acc.error = reason;
    }
    await this.finalizeAccumulator(acc);
  }

  /**
   * Scans `<spoolDir>` (all servers or a specific `serverId`) for unsynced NDJSON spool
   * files not currently active, reconstructs their final payload, and replays them idempotently.
   * Returns the number of spools successfully synced and acknowledged (deleted).
   */
  async replayPending(serverId?: string): Promise<number> {
    if (this.disposed) {
      return 0;
    }
    const pendingEntries = await this.spool.listPending(serverId);
    let acknowledgedCount = 0;

    for (const entry of pendingEntries) {
      if (this.disposed) {
        break;
      }
      if (this.isRunActive(entry.runId)) {
        continue;
      }
      const key = this.runKey(entry.serverId, entry.runId);
      let acc = this.runs.get(key);
      if (acc?.inFlight) {
        continue;
      }

      if (!acc) {
        const { events, meta } = await this.spool.readAllWithMeta(entry.serverId, entry.runId);
        if (events.length === 0) {
          await this.spool.acknowledge(entry.serverId, entry.runId);
          continue;
        }
        acc = this.reconstructFromSpoolEvents(entry.serverId, entry.runId, events, meta);
        this.runs.set(key, acc);
      } else {
        // Reconnect / manual replay clears authPaused so sync can resume after re-login.
        acc.authPaused = false;
      }

      if (!acc.conversationId) {
        // Run had no conversationId (cannot sync to a conversation); delete orphan spool.
        await this.spool.acknowledge(entry.serverId, entry.runId);
        this.cleanupAccumulator(acc);
        continue;
      }

      const synced = await this.flushFinal(acc);
      if (synced) {
        acknowledgedCount += 1;
      }
    }

    return acknowledgedCount;
  }

  async getDiagnostics(): Promise<SyncReplayerDiagnostics> {
    const pending = await this.spool.listPending().catch(() => []);
    let totalPendingBytes = 0;
    for (const p of pending) {
      totalPendingBytes += p.sizeBytes;
    }
    let retryingRuns = 0;
    let authPausedRuns = 0;
    for (const acc of this.runs.values()) {
      if (acc.authPaused) {
        authPausedRuns += 1;
      } else if (acc.retryAttempts > 0 || acc.retryTimer !== null) {
        retryingRuns += 1;
      }
    }
    return {
      pendingSpools: pending.length,
      totalPendingBytes,
      trackedRuns: this.runs.size,
      retryingRuns,
      authPausedRuns,
    };
  }

  clearServer(serverId: string): void {
    for (const acc of this.runs.values()) {
      if (acc.serverId === serverId) {
        this.cleanupAccumulator(acc);
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    for (const acc of [...this.runs.values()]) {
      this.cleanupAccumulator(acc);
    }
  }

  private runKey(serverId: string, runId: string): string {
    return `${serverId}::${runId}`;
  }

  private applyEventToAccumulator(acc: RunSyncAccumulator, event: LocalHarnessEvent): void {
    switch (event.type) {
      case "text_delta":
        acc.textChunks.push(event.text);
        acc.dirtySinceCheckpoint = true;
        break;
      case "tool_call": {
        const existing = acc.toolCallById.get(event.toolCallId);
        if (existing) {
          if (event.input !== undefined) {
            existing.input = event.input;
          }
        } else {
          const rec: SyncToolCallRecord = {
            id: event.toolCallId,
            name: event.toolName,
            ...(event.input !== undefined ? { input: event.input } : {}),
          };
          acc.toolCalls.push(rec);
          acc.toolCallById.set(event.toolCallId, rec);
        }
        acc.dirtySinceCheckpoint = true;
        break;
      }
      case "tool_result": {
        let rec = acc.toolCallById.get(event.toolCallId);
        if (!rec) {
          rec = {
            id: event.toolCallId,
            name: event.toolName ?? "tool",
          };
          acc.toolCalls.push(rec);
          acc.toolCallById.set(event.toolCallId, rec);
        }
        if (event.output !== undefined) {
          rec.output = event.output;
        }
        if (event.isError !== undefined) {
          rec.isError = event.isError;
        }
        acc.dirtySinceCheckpoint = true;
        break;
      }
      case "done": {
        if (event.content) {
          acc.finalContentOverride = event.content;
        }
        if (event.usage) {
          acc.usage = event.usage;
        }
        if (event.externalSessionId) {
          acc.externalSessionId = event.externalSessionId;
        }
        const mappedBilling = mapBillingModeForServer(event.billingMode);
        if (mappedBilling) {
          acc.billingMode = mappedBilling;
        }
        if (acc.status === "running") {
          acc.status = "completed";
        }
        break;
      }
      case "error": {
        acc.error = event.message;
        acc.status = "failed";
        break;
      }
      default:
        break;
    }
  }

  private ensureCheckpointTimer(acc: RunSyncAccumulator): void {
    if (acc.checkpointTimer || acc.finalized || !acc.conversationId) {
      return;
    }
    acc.checkpointTimer = setInterval(() => {
      if (!this.disposed && !acc.finalized && acc.dirtySinceCheckpoint && !acc.inFlight) {
        acc.dirtySinceCheckpoint = false;
        void this.sendCheckpoint(acc);
      }
    }, this.checkpointIntervalMs);
    acc.checkpointTimer.unref();
  }

  private reconstructFromSpoolEvents(
    serverId: string,
    runId: string,
    events: readonly LocalHarnessEvent[],
    meta: SpoolRunMetadata = {},
  ): RunSyncAccumulator {
    const conversationId =
      meta.conversationId ||
      events.find((e) => typeof e.conversationId === "string" && e.conversationId)?.conversationId;
    const mappedBilling = mapBillingModeForServer(meta.billingMode);
    const acc: RunSyncAccumulator = {
      runId,
      serverId,
      ...(conversationId ? { conversationId } : {}),
      leaseEpoch:
        typeof meta.leaseEpoch === "number" && Number.isFinite(meta.leaseEpoch)
          ? Math.max(1, Math.floor(meta.leaseEpoch))
          : 1,
      externalMessageId: meta.externalMessageId?.trim() || `local-run-${runId}`,
      ...(mappedBilling ? { billingMode: mappedBilling } : {}),
      textChunks: [],
      toolCalls: [],
      toolCallById: new Map(),
      status: "running",
      finalized: true,
      dirtySinceCheckpoint: false,
      inFlight: false,
      authPaused: false,
      retryAttempts: 0,
      retryTimer: null,
      checkpointTimer: null,
    };

    let sawTerminal = false;
    for (const ev of events) {
      this.applyEventToAccumulator(acc, ev);
      if (ev.type === "done" || ev.type === "error") {
        sawTerminal = true;
      }
    }
    if (!sawTerminal) {
      acc.status = "aborted";
      acc.error = "Desktop restarted unexpectedly";
    }
    return acc;
  }

  private buildPayload(acc: RunSyncAccumulator, phase: "checkpoint" | "final"): ExternalRunSyncPayload {
    const contentMd = acc.finalContentOverride ?? acc.textChunks.join("");
    return {
      lease_epoch: acc.leaseEpoch,
      phase,
      status: phase === "checkpoint" ? "running" : acc.status,
      ...(contentMd ? { content_md: contentMd } : {}),
      ...(acc.toolCalls.length > 0 ? { tool_meta: acc.toolCalls } : {}),
      ...(acc.usage ? { token_usage: acc.usage } : {}),
      external_message_id: acc.externalMessageId,
      ...(acc.externalSessionId ? { external_session_id: acc.externalSessionId } : {}),
      ...(acc.error ? { error: acc.error } : {}),
      ...(acc.billingMode ? { billing_mode: acc.billingMode } : {}),
    };
  }

  private async sendCheckpoint(acc: RunSyncAccumulator): Promise<void> {
    if (!acc.conversationId) return;
    const origin = this.getServerOrigin(acc.serverId);
    if (!origin) return;

    acc.inFlight = true;
    try {
      const url = `${origin}/api/v1/conversations/${encodeURIComponent(acc.conversationId)}/runs/${encodeURIComponent(acc.runId)}/sync`;
      const resp = await this.fetchForServer(acc.serverId, url, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          Origin: origin,
        },
        body: JSON.stringify(this.buildPayload(acc, "checkpoint")),
      });
      if (resp.status === 409) {
        this.onLeaseStale?.(acc.serverId, acc.runId);
      }
    } catch {
      // Checkpoint failure is non-fatal; final sync + spool durability protects output.
    } finally {
      acc.inFlight = false;
    }
  }

  private async finalizeAccumulator(acc: RunSyncAccumulator): Promise<void> {
    if (acc.checkpointTimer) {
      clearInterval(acc.checkpointTimer);
      acc.checkpointTimer = null;
    }
    acc.finalized = true;
    if (!acc.conversationId) {
      await this.spool.acknowledge(acc.serverId, acc.runId).catch(() => {});
      this.cleanupAccumulator(acc);
      return;
    }
    await this.flushFinal(acc);
  }

  private async flushFinal(acc: RunSyncAccumulator): Promise<boolean> {
    if (this.disposed || acc.inFlight || !acc.conversationId) {
      return false;
    }
    const origin = this.getServerOrigin(acc.serverId);
    if (!origin) {
      return false;
    }

    if (acc.retryTimer) {
      clearTimeout(acc.retryTimer);
      acc.retryTimer = null;
    }

    acc.inFlight = true;
    this.emitStatus(acc, "syncing");

    try {
      const url = `${origin}/api/v1/conversations/${encodeURIComponent(acc.conversationId)}/runs/${encodeURIComponent(acc.runId)}/sync`;
      const resp = await this.fetchForServer(acc.serverId, url, {
        method: "POST",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          Origin: origin,
        },
        body: JSON.stringify(this.buildPayload(acc, "final")),
      });

      if (resp.ok || resp.status === 200) {
        // ONLY physically delete transient spool after confirmed server 200 OK ACK!
        await this.spool.acknowledge(acc.serverId, acc.runId);
        this.emitStatus(acc, "synced");
        this.cleanupAccumulator(acc);
        return true;
      }

      if (resp.status === 409) {
        // Stale lease (cancelled or superseded on another device) -> clean up spool & notify.
        this.onLeaseStale?.(acc.serverId, acc.runId);
        await this.spool.acknowledge(acc.serverId, acc.runId);
        this.emitStatus(acc, "synced");
        this.cleanupAccumulator(acc);
        return true;
      }

      if (resp.status === 404 || resp.status === 400 || resp.status === 422) {
        // Terminal client/missing-resource error -> stop retrying and clean spool.
        await this.spool.acknowledge(acc.serverId, acc.runId);
        this.emitStatus(acc, "synced");
        this.cleanupAccumulator(acc);
        return true;
      }

      if (resp.status === 401 || resp.status === 403) {
        // Session expired -> preserve spool & pause timer loop until user re-authenticates / reconnects.
        acc.authPaused = true;
        this.emitStatus(acc, "pending_retry", `Authentication required (HTTP ${resp.status})`);
        return false;
      }

      const errText = (await resp.text?.().catch(() => "")) || `HTTP ${resp.status}`;
      this.scheduleRetry(acc, `Sync failed (${resp.status}): ${errText.slice(0, 160)}`);
      return false;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.scheduleRetry(acc, msg);
      return false;
    } finally {
      acc.inFlight = false;
    }
  }

  private scheduleRetry(acc: RunSyncAccumulator, errorMsg: string): void {
    if (this.disposed) {
      return;
    }
    acc.retryAttempts += 1;
    this.emitStatus(acc, "pending_retry", errorMsg);

    const delayMs = Math.min(
      this.maxBackoffMs,
      this.initialBackoffMs * Math.pow(2, Math.min(acc.retryAttempts - 1, 10)),
    );
    acc.retryTimer = setTimeout(() => {
      acc.retryTimer = null;
      if (!this.disposed) {
        void this.flushFinal(acc);
      }
    }, delayMs);
    acc.retryTimer.unref();
  }

  private emitStatus(
    acc: RunSyncAccumulator,
    status: LocalRunSyncStatusKind,
    error?: string,
  ): void {
    this.onSyncStatus?.({
      runId: acc.runId,
      ...(acc.conversationId ? { conversationId: acc.conversationId } : {}),
      serverId: acc.serverId,
      status,
      ...(error ? { error } : {}),
      updatedAt: new Date().toISOString(),
    });
  }

  private cleanupAccumulator(acc: RunSyncAccumulator): void {
    if (acc.checkpointTimer) {
      clearInterval(acc.checkpointTimer);
      acc.checkpointTimer = null;
    }
    if (acc.retryTimer) {
      clearTimeout(acc.retryTimer);
      acc.retryTimer = null;
    }
    this.runs.delete(this.runKey(acc.serverId, acc.runId));
  }
}
