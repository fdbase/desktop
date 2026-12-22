import type { ChildProcess } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import type { LocalCliAgentId } from "../local-discovery.js";

/**
 * Supported local harness engine IDs across native protocol adapters and ACP bus.
 */
export type LocalHarnessEngineId =
  | LocalCliAgentId
  | "omp"
  | "cline"
  | "codex-acp"
  | "claude-agent-acp";

export const SUPPORTED_HARNESS_ENGINE_IDS: ReadonlySet<LocalHarnessEngineId> = new Set<LocalHarnessEngineId>([
  "pi",
  "codex",
  "claude",
  "agy",
  "omp",
  "opencode",
  "goose",
  "dsh",
  "cline",
  "gemini",
  "qwen",
  "codex-acp",
  "claude-agent-acp",
]);

export type LocalHarnessProtocol =
  | "pi-rpc"
  | "codex-app-server"
  | "acp-stdio"
  | "claude-byok";

export type LocalHarnessBillingMode = "byos_local" | "byok_api" | "auto";

export interface LocalHarnessMcpServerConfig {
  readonly name: string;
  readonly type?: "stdio" | "http" | "sse";
  readonly command?: string;
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly url?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface LocalHarnessRunRequest {
  readonly runId: string;
  readonly serverId?: string;
  readonly conversationId?: string;
  readonly leaseEpoch?: number;
  readonly externalMessageId?: string;
  readonly engine: LocalHarnessEngineId;
  readonly prompt: string;
  readonly cwd: string;
  readonly model?: string;
  readonly externalSessionId?: string;
  readonly args?: readonly string[];
  readonly env?: NodeJS.ProcessEnv;
  readonly mcpServers?: readonly LocalHarnessMcpServerConfig[];
  readonly billingMode?: LocalHarnessBillingMode;
  /**
   * Claude Code compliance gate: defaults to false (BYOK API key required).
   * Only when explicitly opted-in by a personal desktop user may the unmodified
   * local official CLI run without `ANTHROPIC_API_KEY`.
   */
  readonly allowPersonalCliOptIn?: boolean;
  readonly timeoutMs?: number;
}

export interface PermissionOption {
  readonly optionId: string;
  readonly label: string;
  readonly kind?: "allow_once" | "allow_always" | "reject_once" | "reject_always";
}

export interface PermissionDecision {
  readonly requestId: string;
  readonly behavior: "allow" | "deny";
  readonly optionId?: string;
  readonly scope?: "once" | "session";
  readonly reason?: string;
  readonly updatedInput?: Record<string, unknown>;
}

export interface LocalHarnessUsage {
  readonly inputTokens?: number;
  readonly outputTokens?: number;
  readonly cacheReadTokens?: number;
  readonly cacheWriteTokens?: number;
}

export interface LocalHarnessEventBase {
  readonly runId: string;
  readonly serverId?: string;
  readonly conversationId?: string;
  readonly seq: number;
  readonly timestamp: string;
}

export type LocalHarnessEventPayload =
  | {
      readonly type: "text_delta";
      readonly text: string;
      readonly messageId?: string;
    }
  | {
      readonly type: "thinking_delta";
      readonly text: string;
      readonly messageId?: string;
    }
  | {
      readonly type: "tool_call";
      readonly toolCallId: string;
      readonly toolName: string;
      readonly input?: unknown;
      readonly status?: "pending" | "running";
    }
  | {
      readonly type: "tool_result";
      readonly toolCallId: string;
      readonly toolName?: string;
      readonly output?: unknown;
      readonly isError?: boolean;
    }
  | {
      readonly type: "permission_request";
      readonly requestId: string;
      readonly toolName: string;
      readonly title?: string;
      readonly description?: string;
      readonly input?: unknown;
      readonly options?: readonly PermissionOption[];
      readonly rawKind?: string;
    }
  | {
      readonly type: "artifact";
      readonly artifactId?: string;
      readonly name: string;
      readonly mimeType?: string;
      readonly path?: string;
      readonly content?: string;
      readonly metadata?: Readonly<Record<string, unknown>>;
    }
  | {
      readonly type: "done";
      readonly stopReason?: string;
      readonly externalSessionId?: string;
      readonly content?: string;
      readonly usage?: LocalHarnessUsage;
      readonly billingMode?: "byos_local" | "byok_api";
    }
  | {
      readonly type: "error";
      readonly code: string;
      readonly message: string;
      readonly recoverable?: boolean;
    };

export type LocalHarnessEvent = LocalHarnessEventBase & LocalHarnessEventPayload;

export type LocalHarnessErrorCode =
  | "INVALID_REQUEST"
  | "UNSUPPORTED_ENGINE"
  | "ALLOWED_ROOTS_EMPTY"
  | "INVALID_CWD"
  | "SYMLINK_ESCAPE"
  | "OUTSIDE_ALLOWED_ROOTS"
  | "SENSITIVE_PATH"
  | "DUPLICATE_RUN_ID"
  | "SLOTS_EXHAUSTED"
  | "CLAUDE_BYOK_REQUIRED"
  | "BINARY_NOT_FOUND"
  | "PROTOCOL_ERROR"
  | "INVALID_STATE"
  | "RUN_NOT_FOUND"
  | "SPOOL_LIMIT_EXCEEDED";

export class LocalHarnessError extends Error {
  readonly code: LocalHarnessErrorCode;

  constructor(code: LocalHarnessErrorCode, message: string) {
    super(message);
    this.name = "LocalHarnessError";
    this.code = code;
  }
}

export type RunLifecycleState =
  | "idle"
  | "starting"
  | "running"
  | "awaiting_permission"
  | "cancelling"
  | "completed"
  | "cancelled"
  | "failed";

export interface PendingPermissionRecord {
  readonly requestId: string;
  readonly toolName: string;
  readonly createdAt: number;
  readonly respond: (decision: PermissionDecision) => Promise<void> | void;
}

export interface QueuedSteerEntry {
  readonly prompt: string;
  readonly mode: "steer" | "follow_up";
}

export interface PermissionResolveResult {
  readonly accepted: boolean;
  readonly reason?: "resolved" | "not_found" | "already_resolved" | "run_terminated";
}

/**
 * Deterministic race-condition guard for concurrent approval (desktop + mobile PWA CAS),
 * in-flight steer queueing, and idempotent abort/cancel transitions.
 */
export class RunRaceStateMachine {
  private state: RunLifecycleState = "idle";
  private readonly pendingPermissions = new Map<string, PendingPermissionRecord>();
  private readonly resolvedPermissionIds = new Set<string>();
  private readonly queuedSteers: QueuedSteerEntry[] = [];
  private seq = 0;

  getState(): RunLifecycleState {
    return this.state;
  }

  isTerminal(): boolean {
    return this.state === "completed" || this.state === "cancelled" || this.state === "failed";
  }

  isCancellingOrTerminal(): boolean {
    return this.state === "cancelling" || this.isTerminal();
  }

  nextSeq(): number {
    this.seq += 1;
    return this.seq;
  }

  markStarting(): void {
    if (this.state !== "idle") {
      throw new LocalHarnessError("INVALID_STATE", `Cannot transition to starting from ${this.state}`);
    }
    this.state = "starting";
  }

  markRunning(): void {
    if (this.isCancellingOrTerminal()) {
      return;
    }
    this.state = this.pendingPermissions.size > 0 ? "awaiting_permission" : "running";
  }

  /**
   * Registers an inbound permission request. If the run is already cancelling/terminal,
   * immediately denies the request without exposing it to UI.
   */
  registerPermission(record: Omit<PendingPermissionRecord, "createdAt">): boolean {
    if (this.isCancellingOrTerminal()) {
      void Promise.resolve(
        record.respond({
          requestId: record.requestId,
          behavior: "deny",
          reason: "Run is cancelling or already terminated",
        }),
      ).catch(() => {
        // Ignore write failures during shutdown.
      });
      return false;
    }

    if (this.pendingPermissions.has(record.requestId) || this.resolvedPermissionIds.has(record.requestId)) {
      return false;
    }

    this.pendingPermissions.set(record.requestId, {
      ...record,
      createdAt: Date.now(),
    });
    this.state = "awaiting_permission";
    return true;
  }

  /**
   * Atomically resolves a pending permission request (CAS: first decision wins).
   */
  async resolvePermission(decision: PermissionDecision): Promise<PermissionResolveResult> {
    if (this.isCancellingOrTerminal()) {
      return { accepted: false, reason: "run_terminated" };
    }
    if (this.resolvedPermissionIds.has(decision.requestId)) {
      return { accepted: false, reason: "already_resolved" };
    }
    const pending = this.pendingPermissions.get(decision.requestId);
    if (!pending) {
      return { accepted: false, reason: "not_found" };
    }

    // Consume atomically BEFORE awaiting async I/O to eliminate double-approval races.
    this.pendingPermissions.delete(decision.requestId);
    this.resolvedPermissionIds.add(decision.requestId);
    if (this.pendingPermissions.size === 0 && !this.isCancellingOrTerminal()) {
      this.state = "running";
    }

    await pending.respond(decision);
    return { accepted: true, reason: "resolved" };
  }

  getPendingPermissionIds(): string[] {
    return [...this.pendingPermissions.keys()];
  }

  /**
   * Decides whether a steer can dispatch immediately or must be queued while
   * waiting on a permission response (prevents interleaving steer & approval frames).
   */
  prepareSteer(prompt: string, mode: "steer" | "follow_up" = "steer"): "dispatch_now" | "queued" {
    if (this.isCancellingOrTerminal()) {
      throw new LocalHarnessError(
        "INVALID_STATE",
        `Cannot steer run in state "${this.state}"`,
      );
    }
    if (this.state === "awaiting_permission" || this.state === "starting") {
      this.queuedSteers.push({ prompt, mode });
      return "queued";
    }
    return "dispatch_now";
  }

  drainQueuedSteers(): QueuedSteerEntry[] {
    if (this.pendingPermissions.size > 0 || this.isCancellingOrTerminal()) {
      return [];
    }
    return this.queuedSteers.splice(0, this.queuedSteers.length);
  }

  /**
   * Transitions to `cancelling` idempotently and releases all pending permission
   * prompts with `deny` so no adapter coroutine hangs on abort.
   */
  beginCancel(reason = "Run cancelled"): boolean {
    if (this.isTerminal()) {
      return false;
    }
    const alreadyCancelling = this.state === "cancelling";
    this.state = "cancelling";
    this.queuedSteers.length = 0;

    const pendingList = [...this.pendingPermissions.values()];
    this.pendingPermissions.clear();
    for (const entry of pendingList) {
      this.resolvedPermissionIds.add(entry.requestId);
      void Promise.resolve(
        entry.respond({
          requestId: entry.requestId,
          behavior: "deny",
          reason,
        }),
      ).catch(() => {
        // Ignore broken pipes during abort.
      });
    }
    return !alreadyCancelling;
  }

  markCompleted(): boolean {
    if (this.isTerminal()) {
      return false;
    }
    this.pendingPermissions.clear();
    this.queuedSteers.length = 0;
    this.state = "completed";
    return true;
  }

  markCancelled(): boolean {
    if (this.isTerminal()) {
      return false;
    }
    this.pendingPermissions.clear();
    this.queuedSteers.length = 0;
    this.state = "cancelled";
    return true;
  }

  markFailed(): boolean {
    if (this.isTerminal()) {
      return false;
    }
    this.pendingPermissions.clear();
    this.queuedSteers.length = 0;
    this.state = "failed";
    return true;
  }
}

export interface AdapterStartContext {
  readonly request: LocalHarnessRunRequest;
  /** Validated canonical realpath working directory inside allowedRoots. */
  readonly resolvedCwd: string;
  /** Resolved executable binary path or allowlisted binary name. */
  readonly binaryPath: string;
  /** Sanitized environment variables (sensitive FDBase/OAuth vars stripped). */
  readonly env: NodeJS.ProcessEnv;
  /** User home directory (for non-secret auth marker stat checks like `~/.codex/auth.json`). */
  readonly homeDir: string;
  /** Kill switch SIGTERM -> SIGKILL grace period in ms (default 300ms; total <= 1000ms). */
  readonly killGraceMs: number;
  /** Callback invoked for every normalized event. */
  readonly emit: (payload: LocalHarnessEventPayload) => void;
}

export interface LocalHarnessSession {
  readonly runId: string;
  readonly engine: LocalHarnessEngineId;
  readonly protocol: LocalHarnessProtocol;
  readonly pid?: number;
  readonly stateMachine: RunRaceStateMachine;
  steer(prompt: string, mode?: "steer" | "follow_up"): Promise<void>;
  respondPermission(decision: PermissionDecision): Promise<boolean>;
  cancel(reason?: string): Promise<void>;
  waitForExit(): Promise<void>;
}

export interface LocalHarnessAdapter {
  readonly protocol: LocalHarnessProtocol;
  readonly supportedEngines: readonly LocalHarnessEngineId[];
  start(context: AdapterStartContext): Promise<LocalHarnessSession>;
}

/**
 * Safely writes a single NDJSON line to a child stdin stream.
 */
export function writeJsonLine(stream: Writable | null | undefined, payload: unknown): boolean {
  if (!stream || stream.destroyed || !stream.writable) {
    return false;
  }
  try {
    stream.write(`${JSON.stringify(payload)}\n`);
    return true;
  } catch {
    return false;
  }
}

export const MAX_NDJSON_LINE_BYTES = 8 * 1024 * 1024; // 8 MiB single-line OOM guard

/**
 * Incrementally decodes UTF-8 NDJSON lines from a Readable stream, handling
 * split chunks and CRLF endings without corrupting multi-byte characters, and
 * enforcing an 8 MiB single-line ceiling to prevent main-process OOM.
 */
export function attachLineReader(
  stream: Readable | null | undefined,
  onLine: (line: string) => void,
  options: { readonly maxLineBytes?: number } = {},
): void {
  if (!stream) {
    return;
  }
  const maxLineBytes = Math.max(1024, Math.floor(options.maxLineBytes ?? MAX_NDJSON_LINE_BYTES));
  stream.setEncoding("utf8");
  let buffer = "";
  let droppingOversizedLine = false;

  stream.on("data", (chunk: string | Buffer) => {
    const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
    if (droppingOversizedLine) {
      const nl = text.indexOf("\n");
      if (nl === -1) {
        return;
      }
      droppingOversizedLine = false;
      buffer = text.slice(nl + 1);
    } else {
      buffer += text;
    }

    let newlineIdx = buffer.indexOf("\n");
    while (newlineIdx !== -1) {
      const line = buffer.slice(0, newlineIdx).replace(/\r$/, "");
      buffer = buffer.slice(newlineIdx + 1);
      if (line.length > 0 && Buffer.byteLength(line, "utf8") <= maxLineBytes) {
        onLine(line);
      }
      newlineIdx = buffer.indexOf("\n");
    }

    if (Buffer.byteLength(buffer, "utf8") > maxLineBytes) {
      buffer = "";
      droppingOversizedLine = true;
    }
  });

  stream.on("end", () => {
    if (droppingOversizedLine) {
      droppingOversizedLine = false;
      buffer = "";
      return;
    }
    const trailing = buffer.replace(/\r$/, "").trim();
    buffer = "";
    if (trailing.length > 0 && Buffer.byteLength(trailing, "utf8") <= maxLineBytes) {
      onLine(trailing);
    }
  });
}

function sendSignalToProcessGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  const pid = child.pid;
  if (typeof pid !== "number" || pid <= 0) {
    try {
      child.kill(signal);
    } catch {
      // Already exited.
    }
    return;
  }

  if (process.platform !== "win32") {
    try {
      // Negative PID targets the entire process group created via `detached: true`.
      process.kill(-pid, signal);
      return;
    } catch {
      // Fall back to direct child signal if group already ended.
    }
  }

  try {
    child.kill(signal);
  } catch {
    // Already exited.
  }
}

/**
 * Enforces the <= 1s Kill Switch on a child process spawned with `detached: true`:
 * sends SIGTERM to `-pid` (entire process group), then escalates to SIGKILL
 * after `graceMs` (capped so total wait never exceeds 900ms).
 */
export async function killProcessTree(
  child: ChildProcess,
  graceMs = 300,
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return;
  }

  const boundedGrace = Math.max(50, Math.min(500, Math.floor(graceMs)));
  const hardTimeoutMs = Math.min(900, boundedGrace + 350);

  await new Promise<void>((resolve) => {
    let settled = false;
    let graceTimer: NodeJS.Timeout | undefined;
    let hardTimer: NodeJS.Timeout | undefined;

    const finish = (): void => {
      if (settled) {
        return;
      }
      settled = true;
      if (graceTimer) clearTimeout(graceTimer);
      if (hardTimer) clearTimeout(hardTimer);
      child.removeListener("exit", finish);
      child.removeListener("close", finish);
      resolve();
    };

    child.once("exit", finish);
    child.once("close", finish);

    sendSignalToProcessGroup(child, "SIGTERM");

    graceTimer = setTimeout(() => {
      if (!settled && child.exitCode === null && child.signalCode === null) {
        sendSignalToProcessGroup(child, "SIGKILL");
      }
    }, boundedGrace);
    graceTimer.unref();

    hardTimer = setTimeout(() => {
      if (!settled) {
        sendSignalToProcessGroup(child, "SIGKILL");
        finish();
      }
    }, hardTimeoutMs);
    hardTimer.unref();
  });
}

/**
 * Validates that extra CLI arguments do not contain NUL or control characters.
 */
export function sanitizeExtraArgs(args?: readonly string[]): string[] {
  if (!args || args.length === 0) {
    return [];
  }
  const controlRe = /[\u0000-\u001f\u007f]/;
  const clean: string[] = [];
  for (const arg of args) {
    if (typeof arg !== "string" || arg.length > 4096 || controlRe.test(arg)) {
      throw new LocalHarnessError(
        "INVALID_REQUEST",
        "Harness CLI arguments must be clean strings without control characters",
      );
    }
    clean.push(arg);
  }
  return clean;
}
