import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { AllowedRootsSnapshot, TaskExecutorStatusIPC } from "./ipc-types.js";
import { readResponseTextCapped } from "./local-discovery.js";
import type { FetchLike } from "./servers.js";

export const DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434";
export const DEFAULT_OLLAMA_CHAT_PATH = "/api/chat";
export const DEFAULT_OLLAMA_TAGS_PATH = "/api/tags";
export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const MAX_OLLAMA_CHAT_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_TASK_TIMEOUT_MS = 30_000;
export const DEFAULT_OLLAMA_PROBE_TIMEOUT_MS = 2_000;
export const DEFAULT_MAX_SLOTS = 4;

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
const ALLOWED_OLLAMA_PROTOCOLS = new Set(["http:", "https:"]);
const READ_CHUNK_BYTES = 64 * 1024;

const SENSITIVE_DIR_SEGMENTS = new Set([
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".azure",
  ".gcloud",
  ".git-credentials",
  ".fdbase",
]);

const SENSITIVE_FILE_NAMES = new Set([
  ".env",
  ".master.key",
  "master.key",
  "secret.key",
  "auth.json",
  "tokens.json",
  "oauth_creds.json",
  "id_rsa",
  "id_rsa.pub",
  "id_ed25519",
  "id_ed25519.pub",
  "id_ecdsa",
  "id_ecdsa.pub",
  "id_dsa",
  "id_dsa.pub",
  "authorized_keys",
  "known_hosts",
  "credentials.json",
  "application_default_credentials.json",
  ".netrc",
  ".npmrc",
  ".pypirc",
  ".git-credentials",
  "kubeconfig",
  "shadow",
  "passwd",
  "htpasswd",
  ".htpasswd",
]);

const SENSITIVE_FILE_PREFIXES = [".env."];
const SENSITIVE_FILE_SUFFIXES = [".pem", ".p12", ".pfx", ".kdbx", ".keystore", ".jks"];

export type TaskExecutorErrorCode =
  | "ALLOWED_ROOTS_EMPTY"
  | "INVALID_PATH"
  | "PATH_TRAVERSAL"
  | "SYMLINK_ESCAPE"
  | "SENSITIVE_PATH"
  | "OUTSIDE_ALLOWED_ROOTS"
  | "NOT_A_REGULAR_FILE"
  | "FILE_TOO_LARGE"
  | "FILE_NOT_FOUND"
  | "SSRF_BLOCKED"
  | "INVALID_TASK_INPUT"
  | "OLLAMA_ERROR"
  | "SLOTS_EXHAUSTED"
  | "TASK_TIMEOUT"
  | "TASK_ABORTED"
  | "UNSUPPORTED_TASK_KIND";

export class TaskExecutorError extends Error {
  readonly code: TaskExecutorErrorCode;

  constructor(code: TaskExecutorErrorCode, message: string) {
    super(message);
    this.name = "TaskExecutorError";
    this.code = code;
  }
}

export type LocalTaskKind = "local_file_read" | "local_ollama_chat" | "system_probe";

export interface HardwareProbeInfo {
  readonly hostname: string;
  readonly platform: string;
  readonly arch: string;
  readonly cpuCount: number;
  readonly totalMemBytes: number;
  readonly totalMemMB: number;
  readonly nodeVersion: string;
}

export interface LocalFileReadInput {
  readonly path: string;
  readonly encoding?: "utf8" | "base64";
  readonly maxBytes?: number;
}

export interface LocalFileReadOutput {
  readonly path: string;
  readonly sizeBytes: number;
  readonly encoding: "utf8" | "base64";
  readonly content: string;
  readonly sha256: string;
}

export interface OllamaChatMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
}

export interface LocalOllamaChatInput {
  readonly model: string;
  readonly messages: readonly OllamaChatMessage[];
  readonly endpointUrl?: string;
  readonly options?: Record<string, unknown>;
  readonly keepAlive?: string | number;
}

export interface LocalOllamaChatOutput {
  readonly model: string;
  readonly endpointUrl: string;
  readonly message: {
    readonly role: string;
    readonly content: string;
  };
  readonly done: boolean;
  readonly doneReason?: string;
  readonly totalDurationNs?: number;
  readonly promptEvalCount?: number;
  readonly evalCount?: number;
}

export interface SystemProbeInput {
  readonly ollamaBaseUrl?: string;
  readonly ollamaTimeoutMs?: number;
}

export interface OllamaModelSummary {
  readonly name: string;
  readonly model?: string;
  readonly size?: number;
  readonly digest?: string;
  readonly modifiedAt?: string;
}

export interface SystemProbeOutput {
  readonly hardware: HardwareProbeInfo;
  readonly freeMemBytes: number;
  readonly freeMemMB: number;
  readonly uptimeSec: number;
  readonly allowedRootCount: number;
  readonly maxSlots: number;
  readonly activeSlots: number;
  readonly ollamaBaseUrl: string;
  readonly ollamaReachable: boolean;
  readonly ollamaModels: readonly OllamaModelSummary[];
}

export type LocalTaskRequest =
  | {
      readonly taskId?: string;
      readonly kind: "local_file_read";
      readonly payload: LocalFileReadInput;
      readonly timeoutMs?: number;
      readonly signal?: AbortSignal;
    }
  | {
      readonly taskId?: string;
      readonly kind: "local_ollama_chat";
      readonly payload: LocalOllamaChatInput;
      readonly timeoutMs?: number;
      readonly signal?: AbortSignal;
    }
  | {
      readonly taskId?: string;
      readonly kind: "system_probe";
      readonly payload?: SystemProbeInput;
      readonly timeoutMs?: number;
      readonly signal?: AbortSignal;
    };

export interface LocalTaskResult<T = unknown> {
  readonly taskId: string;
  readonly kind: LocalTaskKind;
  readonly ok: true;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly durationMs: number;
  readonly output: T;
}

export type TaskExecutorSnapshot = TaskExecutorStatusIPC;

export interface ComputeNodeSlotSink {
  setActiveSlots(slots: number): void;
}

export interface LocalTaskExecutorOptions {
  /** Read-only whitelist directories for `local_file_read`. Empty = fail-closed! */
  allowedRoots?: readonly string[];
  /** Maximum concurrent local tasks (default 4). */
  maxSlots?: number;
  /** Maximum readable file size in bytes (default 2 MiB). */
  maxFileBytes?: number;
  /** Default per-task execution timeout in ms (default 30000ms). */
  defaultTimeoutMs?: number;
  /** Loopback Ollama base URL (default `http://127.0.0.1:11434`). */
  ollamaBaseUrl?: string;
  /** Timeout for `system_probe` Ollama `/api/tags` check in ms (default 2000ms). */
  ollamaProbeTimeoutMs?: number;
  fetchImpl?: FetchLike;
  hardwareProvider?: () => HardwareProbeInfo;
  slotSink?: ComputeNodeSlotSink;
  onActiveSlotsChange?: (activeSlots: number, maxSlots: number) => void;
  onSnapshotChange?: (snapshot: TaskExecutorSnapshot) => void;
}

function collectDefaultHardwareInfo(): HardwareProbeInfo {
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

/**
 * Splits a POSIX or Windows path into non-empty path segments.
 */
function splitPathSegments(rawPath: string): string[] {
  return rawPath.split(/[\\/]+/).filter((seg) => seg.length > 0);
}

/**
 * Rejects empty paths, NUL/control characters, and any `..` traversal segment
 * before touching the filesystem.
 */
export function assertNoTraversalOrControlChars(rawPath: string): void {
  if (typeof rawPath !== "string" || !rawPath.trim()) {
    throw new TaskExecutorError("INVALID_PATH", "File path must be a non-empty string");
  }
  if (CONTROL_CHAR_RE.test(rawPath)) {
    throw new TaskExecutorError("INVALID_PATH", "File path contains disallowed control or NUL characters");
  }
  const segments = splitPathSegments(rawPath);
  for (const seg of segments) {
    if (seg === "..") {
      throw new TaskExecutorError(
        "PATH_TRAVERSAL",
        `Path traversal segment ".." is strictly forbidden: ${rawPath}`,
      );
    }
  }
}

/**
 * Returns true if a single path segment matches sensitive credential, key, or secret patterns.
 */
export function isSensitivePathSegment(segment: string): boolean {
  const lower = segment.toLowerCase();
  if (SENSITIVE_DIR_SEGMENTS.has(lower) || SENSITIVE_FILE_NAMES.has(lower)) {
    return true;
  }
  for (const prefix of SENSITIVE_FILE_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return true;
    }
  }
  for (const suffix of SENSITIVE_FILE_SUFFIXES) {
    if (lower.endsWith(suffix)) {
      return true;
    }
  }
  return false;
}

/**
 * Hard-blocks reading or whitelisting paths containing sensitive directories or filenames
 * such as `.ssh`, `.aws`, `.gnupg`, `.env`, `.master.key`, `id_rsa`, or `credentials.json`.
 */
export function assertNotSensitivePath(targetPath: string): void {
  const segments = splitPathSegments(targetPath);
  for (const seg of segments) {
    if (isSensitivePathSegment(seg)) {
      throw new TaskExecutorError(
        "SENSITIVE_PATH",
        `Access to sensitive path segment "${seg}" is strictly forbidden`,
      );
    }
  }
}

/**
 * Checks whether `candidatePath` resides strictly inside `rootPath` (never escaping via `..`).
 */
export function isPathWithinRoot(candidatePath: string, rootPath: string): boolean {
  const rel = path.relative(rootPath, candidatePath);
  if (!rel) {
    return false;
  }
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Checks whether any ancestor directory of `resolvedPath` resolves (via `fs.realpath`)
 * to an allowed root or a subdirectory inside an allowed root. Used to handle OS-level
 * parent symlinks (such as macOS `/var` -> `/private/var`) and distinguish symlink
 * jailbreaks (`SYMLINK_ESCAPE`) from direct out-of-root paths (`OUTSIDE_ALLOWED_ROOTS`).
 */
async function isPathOriginatingInRoots(
  resolvedPath: string,
  realRoots: readonly string[],
): Promise<boolean> {
  let current = path.dirname(resolvedPath);
  while (true) {
    try {
      const realCurrent = await fs.promises.realpath(current);
      if (realRoots.some((root) => realCurrent === root || isPathWithinRoot(realCurrent, root))) {
        return true;
      }
    } catch {
      // Ancestor doesn't exist yet; continue walking upward.
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return false;
    }
    current = parent;
  }
}

/**
 * Validates and normalizes an Ollama base URL to a strict loopback origin.
 * Rejects any non-loopback host, embedded credentials, non-HTTP(S) schemes,
 * query/fragment injection, or unexpected paths to prevent SSRF.
 */
export function assertLoopbackOllamaBaseUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || !rawUrl || rawUrl !== rawUrl.trim() || CONTROL_CHAR_RE.test(rawUrl)) {
    throw new TaskExecutorError("SSRF_BLOCKED", "Ollama URL must be a clean non-empty loopback URL");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new TaskExecutorError("SSRF_BLOCKED", `Invalid Ollama URL: ${rawUrl}`);
  }

  if (!ALLOWED_OLLAMA_PROTOCOLS.has(parsed.protocol)) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Disallowed Ollama protocol "${parsed.protocol}"; only http: and https: on loopback are permitted`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new TaskExecutorError("SSRF_BLOCKED", "Ollama URL must not contain embedded credentials");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTNAMES.has(hostname)) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Non-loopback Ollama host "${parsed.hostname}" is blocked (SSRF protection)`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new TaskExecutorError("SSRF_BLOCKED", "Ollama URL must not contain query parameters or fragments");
  }
  if (parsed.pathname !== "" && parsed.pathname !== "/") {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Unexpected Ollama base URL path "${parsed.pathname}"; provide origin only`,
    );
  }

  return parsed.origin;
}

/**
 * Validates an Ollama chat endpoint URL, enforcing loopback origin AND strictly
 * permitting only `/api/chat` (or bare loopback origin, normalized to `/api/chat`).
 */
export function assertLoopbackOllamaChatUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || !rawUrl || rawUrl !== rawUrl.trim() || CONTROL_CHAR_RE.test(rawUrl)) {
    throw new TaskExecutorError("SSRF_BLOCKED", "Ollama endpoint URL must be a clean loopback URL");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new TaskExecutorError("SSRF_BLOCKED", `Invalid Ollama endpoint URL: ${rawUrl}`);
  }

  if (!ALLOWED_OLLAMA_PROTOCOLS.has(parsed.protocol)) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Disallowed Ollama protocol "${parsed.protocol}"; only http: and https: on loopback are permitted`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new TaskExecutorError("SSRF_BLOCKED", "Ollama endpoint URL must not contain embedded credentials");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTNAMES.has(hostname)) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Non-loopback Ollama host "${parsed.hostname}" is blocked (SSRF protection)`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      "Ollama endpoint URL must not contain query parameters or fragments",
    );
  }
  if (parsed.pathname !== "" && parsed.pathname !== "/" && parsed.pathname !== DEFAULT_OLLAMA_CHAT_PATH) {
    throw new TaskExecutorError(
      "SSRF_BLOCKED",
      `Disallowed Ollama endpoint path "${parsed.pathname}"; only ${DEFAULT_OLLAMA_CHAT_PATH} is allowed`,
    );
  }

  return `${parsed.origin}${DEFAULT_OLLAMA_CHAT_PATH}`;
}

function normalizeAndValidateAllowedRoot(rawDir: string): string {
  assertNoTraversalOrControlChars(rawDir);
  const resolved = path.resolve(rawDir.trim());
  const parsedRoot = path.parse(resolved).root;
  if (resolved === parsedRoot) {
    throw new TaskExecutorError(
      "INVALID_PATH",
      `Refusing to whitelist filesystem root directory "${resolved}"`,
    );
  }
  assertNotSensitivePath(resolved);

  let canonical = resolved;
  try {
    const stat = fs.statSync(resolved);
    if (!stat.isDirectory()) {
      throw new TaskExecutorError("INVALID_PATH", `Allowed root must be a directory: ${rawDir}`);
    }
    canonical = fs.realpathSync(resolved);
  } catch (err) {
    if (err instanceof TaskExecutorError) {
      throw err;
    }
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") {
      throw new TaskExecutorError("INVALID_PATH", `Cannot access allowed root "${rawDir}": ${String(err)}`);
    }
  }

  if (canonical === path.parse(canonical).root) {
    throw new TaskExecutorError(
      "INVALID_PATH",
      `Refusing to whitelist filesystem root directory "${canonical}"`,
    );
  }
  assertNotSensitivePath(canonical);
  return canonical;
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const e = err as { name?: unknown; code?: unknown };
  return e.name === "AbortError" || e.code === "ABORT_ERR";
}

function isRedirectFetchError(err: unknown): boolean {
  const parts: string[] = [];
  if (err instanceof Error) {
    parts.push(err.message);
    const cause = (err as Error & { cause?: unknown }).cause;
    if (cause instanceof Error) {
      parts.push(cause.message);
    } else if (typeof cause === "string") {
      parts.push(cause);
    }
  }
  const combined = parts.join(" ").toLowerCase();
  return combined.includes("redirect");
}

/**
 * Reads up to `maxBytes` from an already-validated real file path while honoring
 * `AbortSignal` and guarding against TOCTOU file growth beyond `maxBytes`.
 */
async function readBoundedFile(
  realFilePath: string,
  maxBytes: number,
  signal: AbortSignal,
): Promise<Buffer> {
  if (signal.aborted) {
    throw signal.reason instanceof TaskExecutorError
      ? signal.reason
      : new TaskExecutorError("TASK_ABORTED", "Task was aborted before file read");
  }

  const handle = await fs.promises.open(realFilePath, "r");
  try {
    const chunks: Buffer[] = [];
    let totalRead = 0;

    while (true) {
      if (signal.aborted) {
        throw signal.reason instanceof TaskExecutorError
          ? signal.reason
          : new TaskExecutorError("TASK_ABORTED", "Task aborted while reading file");
      }

      const remaining = maxBytes - totalRead;
      // Read 1 extra byte past maxBytes to detect TOCTOU growth without buffering unbounded data.
      const toRead = Math.min(READ_CHUNK_BYTES, remaining + 1);
      const buf = Buffer.allocUnsafe(toRead);
      const { bytesRead } = await handle.read(buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalRead += bytesRead;
      if (totalRead > maxBytes) {
        throw new TaskExecutorError(
          "FILE_TOO_LARGE",
          `File exceeds maximum allowed size of ${maxBytes} bytes`,
        );
      }
      chunks.push(bytesRead === toRead ? buf : buf.subarray(0, bytesRead));
    }

    return Buffer.concat(chunks, totalRead);
  } finally {
    await handle.close();
  }
}

/**
 * Sandboxed local compute task executor embedded inside FDBase Desktop.
 *
 * Enforces strict defense-in-depth across three controlled local capabilities:
 * 1. `local_file_read`: fail-closed directory jail (`allowedRoots`), `fs.realpath`
 *    symlink escape defense, `..` traversal block, sensitive path blocklist, and
 *    hard per-file byte limit (default 2 MiB).
 * 2. `local_ollama_chat`: strict loopback-only Ollama endpoint guard (blocks SSRF
 *    and HTTP redirects) returning structured inference output for `fdbased`.
 * 3. `system_probe`: host OS/Arch/CPU/memory/whitelist summary plus graceful-degrade
 *    local Ollama `/api/tags` discovery (2s default timeout).
 *
 * Also enforces concurrency slot throttling (`maxSlots`), synchronizes `active_slots`
 * with `ComputeNodeDaemon`, and supports `AbortController`-backed task timeouts.
 */
export class LocalTaskExecutor {
  private allowedRoots: string[] = [];
  private maxSlots: number;
  private activeSlots = 0;
  private readonly maxFileBytes: number;
  private readonly defaultTimeoutMs: number;
  private readonly ollamaBaseUrl: string;
  private readonly ollamaProbeTimeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private readonly hardwareProvider: () => HardwareProbeInfo;
  private slotSink: ComputeNodeSlotSink | null;
  private readonly onActiveSlotsChange?: (activeSlots: number, maxSlots: number) => void;
  private readonly onSnapshotChange?: (snapshot: TaskExecutorSnapshot) => void;

  private readonly runningTasks = new Map<string, AbortController>();
  private completedCount = 0;
  private failedCount = 0;
  private rejectedCount = 0;
  private taskSeq = 0;

  constructor(options: LocalTaskExecutorOptions = {}) {
    this.maxSlots = Math.max(1, Math.floor(options.maxSlots ?? DEFAULT_MAX_SLOTS));
    this.maxFileBytes = Math.max(1, Math.floor(options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES));
    this.defaultTimeoutMs = Math.max(20, Math.floor(options.defaultTimeoutMs ?? DEFAULT_TASK_TIMEOUT_MS));
    this.ollamaBaseUrl = assertLoopbackOllamaBaseUrl(options.ollamaBaseUrl ?? DEFAULT_OLLAMA_BASE_URL);
    this.ollamaProbeTimeoutMs = Math.max(
      50,
      Math.floor(options.ollamaProbeTimeoutMs ?? DEFAULT_OLLAMA_PROBE_TIMEOUT_MS),
    );
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.hardwareProvider = options.hardwareProvider ?? collectDefaultHardwareInfo;
    this.slotSink = options.slotSink ?? null;
    this.onActiveSlotsChange = options.onActiveSlotsChange;
    this.onSnapshotChange = options.onSnapshotChange;

    if (options.allowedRoots && options.allowedRoots.length > 0) {
      this.setAllowedRoots(options.allowedRoots);
    }
  }

  get currentActiveSlots(): number {
    return this.activeSlots;
  }

  get currentMaxSlots(): number {
    return this.maxSlots;
  }

  /**
   * Binds a `ComputeNodeDaemon` (or any `ComputeNodeSlotSink`) so `active_slots`
   * updates stay synchronized in real time as tasks start and finish.
   */
  bindSlotSink(sink: ComputeNodeSlotSink | null): void {
    this.slotSink = sink;
    if (this.slotSink) {
      this.slotSink.setActiveSlots(this.activeSlots);
    }
  }

  setMaxSlots(slots: number): void {
    this.maxSlots = Math.max(1, Math.floor(slots));
    this.notifySlotAndSnapshot();
  }

  getAllowedRoots(): readonly string[] {
    return [...this.allowedRoots];
  }

  getAllowedRootsSnapshot(): AllowedRootsSnapshot {
    const roots = [...this.allowedRoots];
    return {
      allowedRoots: roots,
      count: roots.length,
      failClosed: roots.length === 0,
    };
  }

  setAllowedRoots(roots: readonly string[]): AllowedRootsSnapshot {
    const normalized: string[] = [];
    for (const raw of roots) {
      const clean = normalizeAndValidateAllowedRoot(raw);
      if (!normalized.includes(clean)) {
        normalized.push(clean);
      }
    }
    this.allowedRoots = normalized;
    this.emitSnapshot();
    return this.getAllowedRootsSnapshot();
  }

  addAllowedRoot(dirPath: string): AllowedRootsSnapshot {
    const clean = normalizeAndValidateAllowedRoot(dirPath);
    if (!this.allowedRoots.includes(clean)) {
      this.allowedRoots.push(clean);
      this.emitSnapshot();
    }
    return this.getAllowedRootsSnapshot();
  }

  removeAllowedRoot(dirPath: string): AllowedRootsSnapshot {
    if (typeof dirPath !== "string" || !dirPath.trim()) {
      throw new TaskExecutorError("INVALID_PATH", "Directory path must be a non-empty string");
    }
    const rawResolved = path.resolve(dirPath.trim());
    let canonical = rawResolved;
    try {
      canonical = fs.realpathSync(rawResolved);
    } catch {
      // Directory may have been deleted; fall back to lexical resolved path.
    }
    const before = this.allowedRoots.length;
    this.allowedRoots = this.allowedRoots.filter((r) => r !== rawResolved && r !== canonical);
    if (this.allowedRoots.length !== before) {
      this.emitSnapshot();
    }
    return this.getAllowedRootsSnapshot();
  }

  getSnapshot(): TaskExecutorSnapshot {
    const roots = [...this.allowedRoots];
    return {
      maxSlots: this.maxSlots,
      activeSlots: this.activeSlots,
      runningTaskIds: Array.from(this.runningTasks.keys()),
      allowedRoots: roots,
      allowedRootCount: roots.length,
      failClosed: roots.length === 0,
      ollamaBaseUrl: this.ollamaBaseUrl,
      maxFileBytes: this.maxFileBytes,
      defaultTimeoutMs: this.defaultTimeoutMs,
      completedCount: this.completedCount,
      failedCount: this.failedCount,
      rejectedCount: this.rejectedCount,
    };
  }

  /**
   * Aborts a specific in-flight task by `taskId`.
   */
  abortTask(taskId: string, reason = "Task cancelled by caller"): boolean {
    const controller = this.runningTasks.get(taskId);
    if (!controller) {
      return false;
    }
    controller.abort(new TaskExecutorError("TASK_ABORTED", reason));
    return true;
  }

  /**
   * Aborts all currently running tasks (e.g. during graceful compute-node shutdown).
   */
  abortAll(reason = "Task executor shutting down"): number {
    let count = 0;
    for (const controller of this.runningTasks.values()) {
      controller.abort(new TaskExecutorError("TASK_ABORTED", reason));
      count += 1;
    }
    return count;
  }

  execute(
    request: Extract<LocalTaskRequest, { kind: "local_file_read" }>,
  ): Promise<LocalTaskResult<LocalFileReadOutput>>;
  execute(
    request: Extract<LocalTaskRequest, { kind: "local_ollama_chat" }>,
  ): Promise<LocalTaskResult<LocalOllamaChatOutput>>;
  execute(
    request: Extract<LocalTaskRequest, { kind: "system_probe" }>,
  ): Promise<LocalTaskResult<SystemProbeOutput>>;
  execute(request: LocalTaskRequest): Promise<LocalTaskResult>;
  async execute(request: LocalTaskRequest): Promise<LocalTaskResult> {
    if (this.activeSlots >= this.maxSlots) {
      this.rejectedCount += 1;
      this.emitSnapshot();
      throw new TaskExecutorError(
        "SLOTS_EXHAUSTED",
        `Local task concurrency limit reached (${this.activeSlots}/${this.maxSlots} active slots)`,
      );
    }

    const taskId = request.taskId?.trim() || `local-task-${++this.taskSeq}`;
    const timeoutMs = Math.max(20, Math.floor(request.timeoutMs ?? this.defaultTimeoutMs));
    const startedAtMs = Date.now();
    const startedAt = new Date(startedAtMs).toISOString();

    const controller = new AbortController();
    let timedOut = false;

    const timeoutHandle = setTimeout(() => {
      timedOut = true;
      controller.abort(
        new TaskExecutorError("TASK_TIMEOUT", `Task "${taskId}" timed out after ${timeoutMs}ms`),
      );
    }, timeoutMs);
    if (
      typeof timeoutHandle === "object" &&
      "unref" in timeoutHandle &&
      typeof timeoutHandle.unref === "function"
    ) {
      timeoutHandle.unref();
    }

    const externalSignal = request.signal;
    const onExternalAbort = () => {
      controller.abort(new TaskExecutorError("TASK_ABORTED", `Task "${taskId}" aborted by caller signal`));
    };
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timeoutHandle);
        this.rejectedCount += 1;
        this.emitSnapshot();
        throw new TaskExecutorError("TASK_ABORTED", `Task "${taskId}" signal was already aborted`);
      }
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }

    this.activeSlots += 1;
    this.runningTasks.set(taskId, controller);
    this.notifySlotAndSnapshot();

    try {
      let output: unknown;
      switch (request.kind) {
        case "local_file_read":
          output = await this.runLocalFileRead(request.payload, controller.signal);
          break;
        case "local_ollama_chat":
          output = await this.runLocalOllamaChat(request.payload, controller.signal);
          break;
        case "system_probe":
          output = await this.runSystemProbe(request.payload ?? {}, controller.signal);
          break;
        default: {
          const unknownKind = String((request as { kind?: unknown }).kind);
          throw new TaskExecutorError("UNSUPPORTED_TASK_KIND", `Unsupported local task kind: ${unknownKind}`);
        }
      }

      this.completedCount += 1;
      const finishedAtMs = Date.now();
      return {
        taskId,
        kind: request.kind,
        ok: true,
        startedAt,
        finishedAt: new Date(finishedAtMs).toISOString(),
        durationMs: Math.max(0, finishedAtMs - startedAtMs),
        output,
      };
    } catch (err) {
      this.failedCount += 1;
      if (err instanceof TaskExecutorError) {
        throw err;
      }
      if (timedOut || controller.signal.reason instanceof TaskExecutorError) {
        if (controller.signal.reason instanceof TaskExecutorError) {
          throw controller.signal.reason;
        }
        throw new TaskExecutorError("TASK_TIMEOUT", `Task "${taskId}" timed out after ${timeoutMs}ms`);
      }
      if (isAbortError(err) || controller.signal.aborted) {
        throw new TaskExecutorError("TASK_ABORTED", `Task "${taskId}" was aborted`);
      }
      throw err;
    } finally {
      clearTimeout(timeoutHandle);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
      this.runningTasks.delete(taskId);
      this.activeSlots = Math.max(0, this.activeSlots - 1);
      this.notifySlotAndSnapshot();
    }
  }

  readLocalFile(
    payload: LocalFileReadInput,
    opts?: { taskId?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<LocalTaskResult<LocalFileReadOutput>> {
    return this.execute({
      kind: "local_file_read",
      payload,
      ...(opts?.taskId ? { taskId: opts.taskId } : {}),
      ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts?.signal ? { signal: opts.signal } : {}),
    });
  }

  chatLocalOllama(
    payload: LocalOllamaChatInput,
    opts?: { taskId?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<LocalTaskResult<LocalOllamaChatOutput>> {
    return this.execute({
      kind: "local_ollama_chat",
      payload,
      ...(opts?.taskId ? { taskId: opts.taskId } : {}),
      ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts?.signal ? { signal: opts.signal } : {}),
    });
  }

  probeSystem(
    payload?: SystemProbeInput,
    opts?: { taskId?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<LocalTaskResult<SystemProbeOutput>> {
    return this.execute({
      kind: "system_probe",
      ...(payload ? { payload } : {}),
      ...(opts?.taskId ? { taskId: opts.taskId } : {}),
      ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts?.signal ? { signal: opts.signal } : {}),
    });
  }

  private async runLocalFileRead(
    input: LocalFileReadInput,
    signal: AbortSignal,
  ): Promise<LocalFileReadOutput> {
    // 1. Fail-closed directory jail: empty allowedRoots denies ALL reads.
    if (this.allowedRoots.length === 0) {
      throw new TaskExecutorError(
        "ALLOWED_ROOTS_EMPTY",
        "Local file reads are disabled (fail-closed): no allowedRoots directories configured",
      );
    }

    if (!input || typeof input.path !== "string") {
      throw new TaskExecutorError("INVALID_PATH", "local_file_read requires a string path");
    }

    const encoding = input.encoding ?? "utf8";
    if (encoding !== "utf8" && encoding !== "base64") {
      throw new TaskExecutorError(
        "INVALID_TASK_INPUT",
        `Unsupported encoding "${String(encoding)}"; expected "utf8" or "base64"`,
      );
    }

    const effectiveMaxBytes =
      input.maxBytes !== undefined
        ? Math.min(this.maxFileBytes, Math.max(1, Math.floor(input.maxBytes)))
        : this.maxFileBytes;

    // 2. Hard-block traversal (`..`) and control/NUL characters before any fs call.
    assertNoTraversalOrControlChars(input.path);

    // 3. Hard-block sensitive directories/files on the raw requested path.
    assertNotSensitivePath(input.path);

    // 4. Canonicalize all currently existing allowedRoots with fs.realpath.
    const realRoots: string[] = [];
    for (const root of this.allowedRoots) {
      try {
        const real = await fs.promises.realpath(root);
        if (!realRoots.includes(real)) {
          realRoots.push(real);
        }
      } catch {
        // Skip roots that no longer exist on disk.
      }
    }
    if (realRoots.length === 0) {
      throw new TaskExecutorError(
        "ALLOWED_ROOTS_EMPTY",
        "No accessible allowedRoots directories exist on disk (fail-closed)",
      );
    }

    // 5. Resolve candidate path and check whether it originates inside allowedRoots.
    const rawTrimmed = input.path.trim();
    let candidatePath: string | null = null;
    let startedInsideAllowedRoot = false;

    if (path.isAbsolute(rawTrimmed)) {
      const resolved = path.resolve(rawTrimmed);
      startedInsideAllowedRoot = await isPathOriginatingInRoots(resolved, realRoots);
      candidatePath = resolved;
    } else {
      startedInsideAllowedRoot = true;
      for (const realRoot of realRoots) {
        const probe = path.join(realRoot, rawTrimmed);
        if (!isPathWithinRoot(probe, realRoot)) {
          throw new TaskExecutorError(
            "PATH_TRAVERSAL",
            `Relative path escapes allowed root directory: ${input.path}`,
          );
        }
        try {
          await fs.promises.lstat(probe);
          candidatePath = probe;
          break;
        } catch {
          // Try next allowed root.
        }
      }
      if (!candidatePath) {
        throw new TaskExecutorError("FILE_NOT_FOUND", `File not found within allowedRoots: ${input.path}`);
      }
    }

    // 6. Verify candidate exists (lstat does not follow final symlink) and resolve realpath.
    let lstatInfo: fs.Stats;
    try {
      lstatInfo = await fs.promises.lstat(candidatePath);
    } catch (err) {
      if (!startedInsideAllowedRoot) {
        throw new TaskExecutorError(
          "OUTSIDE_ALLOWED_ROOTS",
          "Requested path is outside all allowedRoots directories",
        );
      }
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        throw new TaskExecutorError("FILE_NOT_FOUND", `File not found: ${input.path}`);
      }
      throw err;
    }

    let realTarget: string;
    try {
      realTarget = await fs.promises.realpath(candidatePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (startedInsideAllowedRoot && lstatInfo.isSymbolicLink() && code === "ENOENT") {
        throw new TaskExecutorError("SYMLINK_ESCAPE", "Dangling or unresolvable symlink is blocked");
      }
      if (!startedInsideAllowedRoot) {
        throw new TaskExecutorError(
          "OUTSIDE_ALLOWED_ROOTS",
          "Requested path is outside all allowedRoots directories",
        );
      }
      if (code === "ENOENT") {
        throw new TaskExecutorError("FILE_NOT_FOUND", `File not found: ${input.path}`);
      }
      throw err;
    }

    // 7. Re-verify containment AFTER fs.realpath to defeat symlink jailbreaks.
    const realInside = realRoots.some((root) => isPathWithinRoot(realTarget, root));
    if (!realInside) {
      if (startedInsideAllowedRoot) {
        throw new TaskExecutorError(
          "SYMLINK_ESCAPE",
          "Symlink target escapes allowedRoots directory jail",
        );
      }
      throw new TaskExecutorError(
        "OUTSIDE_ALLOWED_ROOTS",
        "Requested path is outside all allowedRoots directories",
      );
    }

    // 8. Re-check sensitive path blocklist on the canonical realpath (defeats symlink -> .env).
    assertNotSensitivePath(realTarget);

    // 9. Ensure target is a regular file within the size cap.
    const stat = await fs.promises.stat(realTarget);
    if (!stat.isFile()) {
      throw new TaskExecutorError("NOT_A_REGULAR_FILE", "Target path must be a regular file");
    }
    if (stat.size > effectiveMaxBytes) {
      throw new TaskExecutorError(
        "FILE_TOO_LARGE",
        `File size (${stat.size} bytes) exceeds maximum limit of ${effectiveMaxBytes} bytes`,
      );
    }

    // 10. Bounded, abort-aware file read.
    const buffer = await readBoundedFile(realTarget, effectiveMaxBytes, signal);
    const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");

    return {
      path: realTarget,
      sizeBytes: buffer.byteLength,
      encoding,
      content: encoding === "base64" ? buffer.toString("base64") : buffer.toString("utf8"),
      sha256,
    };
  }

  private async runLocalOllamaChat(
    input: LocalOllamaChatInput,
    signal: AbortSignal,
  ): Promise<LocalOllamaChatOutput> {
    if (!input || typeof input.model !== "string" || !input.model.trim()) {
      throw new TaskExecutorError("INVALID_TASK_INPUT", "local_ollama_chat requires a non-empty model");
    }
    if (!Array.isArray(input.messages) || input.messages.length === 0) {
      throw new TaskExecutorError(
        "INVALID_TASK_INPUT",
        "local_ollama_chat requires at least one chat message",
      );
    }

    const sanitizedMessages: OllamaChatMessage[] = [];
    for (const msg of input.messages) {
      if (
        !msg ||
        (msg.role !== "system" &&
          msg.role !== "user" &&
          msg.role !== "assistant" &&
          msg.role !== "tool") ||
        typeof msg.content !== "string"
      ) {
        throw new TaskExecutorError(
          "INVALID_TASK_INPUT",
          "Each Ollama chat message must have a valid role and string content",
        );
      }
      sanitizedMessages.push({ role: msg.role, content: msg.content });
    }

    // Strict loopback-only endpoint validation (SSRF guard).
    const endpointUrl = assertLoopbackOllamaChatUrl(
      input.endpointUrl ?? `${this.ollamaBaseUrl}${DEFAULT_OLLAMA_CHAT_PATH}`,
    );

    const requestBody: Record<string, unknown> = {
      model: input.model.trim(),
      messages: sanitizedMessages,
      stream: false,
    };
    if (input.options && typeof input.options === "object") {
      requestBody["options"] = input.options;
    }
    if (input.keepAlive !== undefined) {
      requestBody["keep_alive"] = input.keepAlive;
    }

    let resp: Response;
    try {
      resp = await this.fetchImpl(endpointUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": "FDBase-Desktop-TaskExecutor/0.2.0",
        },
        body: JSON.stringify(requestBody),
        redirect: "error",
        signal,
      });
    } catch (err) {
      if (isRedirectFetchError(err)) {
        throw new TaskExecutorError(
          "SSRF_BLOCKED",
          "HTTP redirect blocked on loopback Ollama endpoint (SSRF protection)",
        );
      }
      throw err;
    }

    if (resp.redirected || (resp.status >= 300 && resp.status < 400)) {
      throw new TaskExecutorError(
        "SSRF_BLOCKED",
        `HTTP redirect (${resp.status}) blocked on loopback Ollama endpoint (SSRF protection)`,
      );
    }

    const rawText = await readResponseTextCapped(resp, MAX_OLLAMA_CHAT_RESPONSE_BYTES);
    if (rawText === null) {
      throw new TaskExecutorError(
        "OLLAMA_ERROR",
        `Local Ollama response exceeded ${MAX_OLLAMA_CHAT_RESPONSE_BYTES} byte limit`,
      );
    }
    if (!resp.ok) {
      throw new TaskExecutorError(
        "OLLAMA_ERROR",
        `Local Ollama HTTP ${resp.status}: ${rawText.slice(0, 200) || resp.statusText}`,
      );
    }

    let parsed: {
      model?: unknown;
      message?: { role?: unknown; content?: unknown };
      done?: unknown;
      done_reason?: unknown;
      total_duration?: unknown;
      prompt_eval_count?: unknown;
      eval_count?: unknown;
    };
    try {
      parsed = JSON.parse(rawText) as typeof parsed;
    } catch {
      throw new TaskExecutorError("OLLAMA_ERROR", "Local Ollama returned invalid JSON response");
    }

    const role = typeof parsed.message?.role === "string" ? parsed.message.role : "assistant";
    const content = typeof parsed.message?.content === "string" ? parsed.message.content : "";

    return {
      model: typeof parsed.model === "string" && parsed.model ? parsed.model : input.model.trim(),
      endpointUrl,
      message: { role, content },
      done: parsed.done === undefined ? true : Boolean(parsed.done),
      ...(typeof parsed.done_reason === "string" ? { doneReason: parsed.done_reason } : {}),
      ...(typeof parsed.total_duration === "number" ? { totalDurationNs: parsed.total_duration } : {}),
      ...(typeof parsed.prompt_eval_count === "number"
        ? { promptEvalCount: parsed.prompt_eval_count }
        : {}),
      ...(typeof parsed.eval_count === "number" ? { evalCount: parsed.eval_count } : {}),
    };
  }

  private async runSystemProbe(
    input: SystemProbeInput,
    signal: AbortSignal,
  ): Promise<SystemProbeOutput> {
    const ollamaOrigin = assertLoopbackOllamaBaseUrl(input.ollamaBaseUrl ?? this.ollamaBaseUrl);
    const probeTimeoutMs = Math.max(
      50,
      Math.min(10_000, Math.floor(input.ollamaTimeoutMs ?? this.ollamaProbeTimeoutMs)),
    );

    const hardware = this.hardwareProvider();
    const freeMemBytes = os.freemem();
    const uptimeSec = Math.floor(os.uptime());

    const { reachable, models } = await this.probeLocalOllamaModels(
      ollamaOrigin,
      probeTimeoutMs,
      signal,
    );

    return {
      hardware,
      freeMemBytes,
      freeMemMB: Math.round(freeMemBytes / (1024 * 1024)),
      uptimeSec,
      allowedRootCount: this.allowedRoots.length,
      maxSlots: this.maxSlots,
      activeSlots: this.activeSlots,
      ollamaBaseUrl: ollamaOrigin,
      ollamaReachable: reachable,
      ollamaModels: models,
    };
  }

  private async probeLocalOllamaModels(
    ollamaOrigin: string,
    probeTimeoutMs: number,
    parentSignal: AbortSignal,
  ): Promise<{ reachable: boolean; models: OllamaModelSummary[] }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), probeTimeoutMs);
    if (typeof timer === "object" && "unref" in timer && typeof timer.unref === "function") {
      timer.unref();
    }

    const onParentAbort = () => controller.abort();
    if (parentSignal.aborted) {
      clearTimeout(timer);
      return { reachable: false, models: [] };
    }
    parentSignal.addEventListener("abort", onParentAbort, { once: true });

    try {
      const resp = await this.fetchImpl(`${ollamaOrigin}${DEFAULT_OLLAMA_TAGS_PATH}`, {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "FDBase-Desktop-TaskExecutor/0.2.0",
        },
        redirect: "error",
        signal: controller.signal,
      });

      if (resp.redirected || !resp.ok) {
        return { reachable: false, models: [] };
      }

      const body = (await resp.json()) as {
        models?: Array<{
          name?: unknown;
          model?: unknown;
          size?: unknown;
          digest?: unknown;
          modified_at?: unknown;
        }>;
      };
      if (!Array.isArray(body.models)) {
        return { reachable: true, models: [] };
      }

      const models: OllamaModelSummary[] = [];
      for (const item of body.models) {
        if (!item || typeof item.name !== "string" || !item.name.trim()) {
          continue;
        }
        models.push({
          name: item.name.trim(),
          ...(typeof item.model === "string" ? { model: item.model } : {}),
          ...(typeof item.size === "number" ? { size: item.size } : {}),
          ...(typeof item.digest === "string" ? { digest: item.digest } : {}),
          ...(typeof item.modified_at === "string" ? { modifiedAt: item.modified_at } : {}),
        });
      }
      return { reachable: true, models };
    } catch {
      // Graceful degradation on unreachable/timeout local Ollama instance.
      return { reachable: false, models: [] };
    } finally {
      clearTimeout(timer);
      parentSignal.removeEventListener("abort", onParentAbort);
    }
  }

  private notifySlotAndSnapshot(): void {
    if (this.slotSink) {
      this.slotSink.setActiveSlots(this.activeSlots);
    }
    if (this.onActiveSlotsChange) {
      this.onActiveSlotsChange(this.activeSlots, this.maxSlots);
    }
    this.emitSnapshot();
  }

  private emitSnapshot(): void {
    if (this.onSnapshotChange) {
      this.onSnapshotChange(this.getSnapshot());
    }
  }
}
