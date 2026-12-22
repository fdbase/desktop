import fs from "node:fs";
import path from "node:path";
import { LocalHarnessError, type LocalHarnessEvent } from "./types.js";

export const DEFAULT_COALESCE_INTERVAL_MS = 300;
export const DEFAULT_COALESCE_MAX_BYTES = 8 * 1024; // 8 KiB
export const DEFAULT_SPOOL_MAX_BYTES = 32 * 1024 * 1024; // 32 MiB

const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]{1,128}$/;

export interface DeltaCoalescerOptions {
  readonly flushIntervalMs?: number;
  readonly maxBufferBytes?: number;
  readonly onFlush: (events: readonly LocalHarnessEvent[]) => void | Promise<void>;
}

type PendingDeltaBuffer = {
  readonly type: "text_delta" | "thinking_delta";
  readonly runId: string;
  readonly serverId?: string;
  readonly conversationId?: string;
  readonly messageId?: string;
  seq: number;
  timestamp: string;
  chunks: string[];
  bytes: number;
};

/**
 * Batches high-frequency `text_delta` and `thinking_delta` chunks by 300ms or 8KiB
 * while immediately (0ms) flushing structural events (`tool_call`, `tool_result`,
 * `permission_request`, `artifact`, `done`, `error`) in strict causal order.
 */
export class DeltaCoalescer {
  private readonly flushIntervalMs: number;
  private readonly maxBufferBytes: number;
  private readonly onFlush: (events: readonly LocalHarnessEvent[]) => void | Promise<void>;

  private pending: PendingDeltaBuffer | null = null;
  private timer: NodeJS.Timeout | null = null;
  private closed = false;

  constructor(options: DeltaCoalescerOptions) {
    this.flushIntervalMs = Math.max(10, Math.floor(options.flushIntervalMs ?? DEFAULT_COALESCE_INTERVAL_MS));
    this.maxBufferBytes = Math.max(64, Math.floor(options.maxBufferBytes ?? DEFAULT_COALESCE_MAX_BYTES));
    this.onFlush = options.onFlush;
  }

  push(event: LocalHarnessEvent): void {
    if (this.closed) {
      return;
    }

    if (event.type === "text_delta" || event.type === "thinking_delta") {
      const chunkBytes = Buffer.byteLength(event.text, "utf8");
      const canMerge =
        this.pending !== null &&
        this.pending.type === event.type &&
        this.pending.runId === event.runId &&
        this.pending.messageId === event.messageId;

      if (!canMerge && this.pending !== null) {
        this.flushPendingOnly();
      }

      if (this.pending === null) {
        this.pending = {
          type: event.type,
          runId: event.runId,
          ...(event.serverId !== undefined ? { serverId: event.serverId } : {}),
          ...(event.conversationId !== undefined ? { conversationId: event.conversationId } : {}),
          ...(event.messageId !== undefined ? { messageId: event.messageId } : {}),
          seq: event.seq,
          timestamp: event.timestamp,
          chunks: [event.text],
          bytes: chunkBytes,
        };
      } else {
        this.pending.chunks.push(event.text);
        this.pending.bytes += chunkBytes;
        this.pending.seq = event.seq;
        this.pending.timestamp = event.timestamp;
      }

      if (this.pending.bytes >= this.maxBufferBytes) {
        this.flushPendingOnly();
      } else if (!this.timer) {
        this.timer = setTimeout(() => {
          this.timer = null;
          this.flushPendingOnly();
        }, this.flushIntervalMs);
        this.timer.unref();
      }
      return;
    }

    // Immediate 0ms flush for structural / terminal events, preserving exact ordering.
    const batch: LocalHarnessEvent[] = [];
    const merged = this.takePending();
    if (merged) {
      batch.push(merged);
    }
    batch.push(event);
    void Promise.resolve(this.onFlush(batch)).catch(() => {
      // Sink errors are handled by caller; never crash coalescer timer loop.
    });
  }

  flush(): void {
    this.flushPendingOnly();
  }

  close(): void {
    if (this.closed) {
      return;
    }
    this.flushPendingOnly();
    this.closed = true;
    this.clearTimer();
  }

  private clearTimer(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private takePending(): LocalHarnessEvent | null {
    this.clearTimer();
    if (!this.pending) {
      return null;
    }
    const buf = this.pending;
    this.pending = null;
    const text = buf.chunks.join("");
    if (buf.type === "text_delta") {
      return {
        runId: buf.runId,
        ...(buf.serverId !== undefined ? { serverId: buf.serverId } : {}),
        ...(buf.conversationId !== undefined ? { conversationId: buf.conversationId } : {}),
        seq: buf.seq,
        timestamp: buf.timestamp,
        type: "text_delta",
        text,
        ...(buf.messageId !== undefined ? { messageId: buf.messageId } : {}),
      };
    }
    return {
      runId: buf.runId,
      ...(buf.serverId !== undefined ? { serverId: buf.serverId } : {}),
      ...(buf.conversationId !== undefined ? { conversationId: buf.conversationId } : {}),
      seq: buf.seq,
      timestamp: buf.timestamp,
      type: "thinking_delta",
      text,
      ...(buf.messageId !== undefined ? { messageId: buf.messageId } : {}),
    };
  }

  private flushPendingOnly(): void {
    const merged = this.takePending();
    if (!merged) {
      return;
    }
    void Promise.resolve(this.onFlush([merged])).catch(() => {
      // Handled by caller.
    });
  }
}

export interface TransientRunSpoolOptions {
  readonly spoolDir: string;
  /** Maximum per-run append-only NDJSON file size in bytes (default 32 MiB). */
  readonly maxBytes?: number;
}

export interface PendingSpoolEntry {
  readonly serverId: string;
  readonly runId: string;
  readonly filePath: string;
  readonly sizeBytes: number;
}

function assertSafeSpoolSegment(label: string, value: string): string {
  const trimmed = value.trim();
  if (!trimmed || trimmed === "." || trimmed === ".." || !SAFE_SEGMENT_RE.test(trimmed)) {
    throw new LocalHarnessError(
      "INVALID_REQUEST",
      `Spool ${label} must match ${SAFE_SEGMENT_RE.source}, got "${value}"`,
    );
  }
  return trimmed;
}

/**
 * Append-only transient NDJSON run spool (`<spoolDir>/<serverId>/<runId>.ndjson`).
 * Zero embedded database (no SQLite/PG); capped at 32 MiB per run and immediately
 * unlinked as soon as the remote FDBase control plane acknowledges persistence.
 */
export class TransientRunSpool {
  readonly spoolDir: string;
  readonly maxBytes: number;

  constructor(options: TransientRunSpoolOptions) {
    if (!options.spoolDir || !options.spoolDir.trim()) {
      throw new LocalHarnessError("INVALID_REQUEST", "spoolDir must be a non-empty path");
    }
    this.spoolDir = path.resolve(options.spoolDir);
    this.maxBytes = Math.max(1024, Math.floor(options.maxBytes ?? DEFAULT_SPOOL_MAX_BYTES));
  }

  getSpoolPath(serverId: string, runId: string): string {
    const safeServer = assertSafeSpoolSegment("serverId", serverId);
    const safeRun = assertSafeSpoolSegment("runId", runId);
    return path.join(this.spoolDir, safeServer, `${safeRun}.ndjson`);
  }

  async append(serverId: string, runId: string, event: LocalHarnessEvent): Promise<number> {
    const filePath = this.getSpoolPath(serverId, runId);
    const dirPath = path.dirname(filePath);
    const line = `${JSON.stringify(event)}\n`;
    const lineBytes = Buffer.byteLength(line, "utf8");

    await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });

    let currentSize = 0;
    try {
      const stat = await fs.promises.stat(filePath);
      currentSize = stat.size;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    if (currentSize + lineBytes > this.maxBytes) {
      throw new LocalHarnessError(
        "SPOOL_LIMIT_EXCEEDED",
        `Transient spool for run "${runId}" exceeded ${this.maxBytes} byte limit`,
      );
    }

    await fs.promises.appendFile(filePath, line, { encoding: "utf8", mode: 0o600 });
    return currentSize + lineBytes;
  }

  async appendBatch(
    serverId: string,
    runId: string,
    events: readonly LocalHarnessEvent[],
  ): Promise<number> {
    if (events.length === 0) {
      return 0;
    }
    const filePath = this.getSpoolPath(serverId, runId);
    const dirPath = path.dirname(filePath);
    const payload = events.map((ev) => JSON.stringify(ev)).join("\n") + "\n";
    const payloadBytes = Buffer.byteLength(payload, "utf8");

    await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });

    let currentSize = 0;
    try {
      const stat = await fs.promises.stat(filePath);
      currentSize = stat.size;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    if (currentSize + payloadBytes > this.maxBytes) {
      throw new LocalHarnessError(
        "SPOOL_LIMIT_EXCEEDED",
        `Transient spool for run "${runId}" exceeded ${this.maxBytes} byte limit`,
      );
    }

    await fs.promises.appendFile(filePath, payload, { encoding: "utf8", mode: 0o600 });
    return currentSize + payloadBytes;
  }

  async readAll(serverId: string, runId: string): Promise<LocalHarnessEvent[]> {
    const filePath = this.getSpoolPath(serverId, runId);
    let raw: string;
    try {
      raw = await fs.promises.readFile(filePath, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return [];
      }
      throw err;
    }

    const events: LocalHarnessEvent[] = [];
    for (const line of raw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) {
        continue;
      }
      try {
        events.push(JSON.parse(trimmed) as LocalHarnessEvent);
      } catch {
        // Ignore truncated trailing line on crash recovery.
      }
    }
    return events;
  }

  /**
   * Immediately unlinks the transient spool file once remote persistence ACK arrives.
   */
  async acknowledge(serverId: string, runId: string): Promise<boolean> {
    const filePath = this.getSpoolPath(serverId, runId);
    let removed = false;
    try {
      await fs.promises.unlink(filePath);
      removed = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    // Best-effort cleanup of empty server directory.
    try {
      const serverDir = path.dirname(filePath);
      const remaining = await fs.promises.readdir(serverDir);
      if (remaining.length === 0) {
        await fs.promises.rmdir(serverDir);
      }
    } catch {
      // Ignore cleanup race.
    }

    return removed;
  }

  async listPending(serverId?: string): Promise<PendingSpoolEntry[]> {
    const entries: PendingSpoolEntry[] = [];
    const serverDirs: string[] = [];

    if (serverId !== undefined) {
      serverDirs.push(assertSafeSpoolSegment("serverId", serverId));
    } else {
      try {
        const dirents = await fs.promises.readdir(this.spoolDir, { withFileTypes: true });
        for (const d of dirents) {
          if (d.isDirectory() && SAFE_SEGMENT_RE.test(d.name)) {
            serverDirs.push(d.name);
          }
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          return [];
        }
        throw err;
      }
    }

    for (const srv of serverDirs) {
      const srvPath = path.join(this.spoolDir, srv);
      let files: fs.Dirent[];
      try {
        files = await fs.promises.readdir(srvPath, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const f of files) {
        if (!f.isFile() || !f.name.endsWith(".ndjson")) {
          continue;
        }
        const runId = f.name.slice(0, -".ndjson".length);
        const fullPath = path.join(srvPath, f.name);
        try {
          const stat = await fs.promises.stat(fullPath);
          entries.push({
            serverId: srv,
            runId,
            filePath: fullPath,
            sizeBytes: stat.size,
          });
        } catch {
          // Skip raced unlinked file.
        }
      }
    }

    return entries;
  }
}
