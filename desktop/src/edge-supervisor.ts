/**
 * Rust `fdbase-edge` Sidecar Supervisor:
 * - Resolves binary (`FDBASE_EDGE_BIN` -> `Contents/Helpers/fdbase-edge` / `resources/bin/` -> `../edge/target/{release,debug}/`).
 * - Injects CSPRNG 256-bit IPC token via first-line `stdin` JSON (NEVER `argv`), keeping `stdin` open (NEVER `unref()`).
 * - Uses Node `node:http` (`socketPath`) for UDS / Named Pipe HTTP/1.1 + `/v1/events` SSE with bounded buffers & backoff.
 * - Strictly enforces `sidecar_version === appVersion`, bounded crash backoff, and zero-orphan teardown.
 */
import { type ChildProcess, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type * as T from "./ipc-types.js";

export const EDGE_PROTOCOL_VERSION = 1;
export const DEFAULT_IPC_MAX_SOCKETS = 8;
export const DEFAULT_AUDIO_LEVEL_THROTTLE_MS = 50;
export const DEFAULT_LOCAL_RUN_EVENT_BATCH_MS = 16;
export const MAX_READY_LINE_BYTES = 64 * 1024;
export const MAX_IPC_RESPONSE_BYTES = 16 * 1024 * 1024;
export const MAX_SSE_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_PENDING_RUN_EVENTS = 256, MAX_COALESCED_DELTA_CHARS = 65_536, MAX_STDERR_LINE_CHARS = 2_048, MAX_RECENT_LOG_ENTRIES = 50;
const MAX_SSE_BACKOFF_MS = 10_000, CRASH_WINDOW_MS = 60_000, DEFAULT_SHUTDOWN_TIMEOUT_MS = 3_000, DEFAULT_READY_TIMEOUT_MS = 10_000, DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

export interface EdgeReadyAnnouncement { readonly ready: boolean; readonly ipc: string; readonly protocol_version: number; readonly app_version: string; readonly sidecar_version: string; }
export interface EdgeHealthResponse { readonly status: string; readonly protocol_version: number; readonly app_version: string; readonly sidecar_version: string; readonly tls_provider: string; readonly credential_backend: string; }
export interface EdgeEventMessage { readonly kind: string; readonly timestamp: string; readonly payload: unknown; }
export interface EdgeLogEntry { readonly timestamp: string; readonly level: "info" | "warn" | "error"; readonly category: string; readonly message: string; }
export interface EdgeSupervisorOptions {
  readonly appVersion: string; readonly dataDir: string; readonly ipcPath?: string; readonly binaryPath?: string;
  readonly fileKeystore?: boolean; readonly strictVersionCheck?: boolean; readonly readyTimeoutMs?: number; readonly shutdownTimeoutMs?: number;
  readonly ipcMaxSockets?: number; readonly audioLevelThrottleMs?: number; readonly localRunEventBatchMs?: number; readonly isPackaged?: boolean;
  readonly autoRestartOnCrash?: boolean; readonly maxCrashRestarts?: number; readonly crashBackoffBaseMs?: number; readonly sseReconnectBaseMs?: number;
  readonly maxIpcResponseBytes?: number; readonly maxSseBufferBytes?: number; readonly onRestarted?: () => void | Promise<void>;
  readonly onUnexpectedExit?: (info: { readonly code: number | null; readonly signal: NodeJS.Signals | null; readonly recentLogs: readonly EdgeLogEntry[] }) => void;
  readonly logger?: { info(m: string, ...a: unknown[]): void; warn(m: string, ...a: unknown[]): void; error(m: string, ...a: unknown[]): void };
}

export function resolveEdgeBinaryPath(overridePath?: string, opts?: { readonly isPackaged?: boolean }): string {
  const envBin = opts?.isPackaged ? undefined : (overridePath?.trim() || process.env["FDBASE_EDGE_BIN"]?.trim());
  if (envBin) return path.resolve(envBin);
  const exeName = process.platform === "win32" ? "fdbase-edge.exe" : "fdbase-edge";
  const candidates: string[] = [];
  const resourcesPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  if (resourcesPath) {
    if (process.platform === "darwin") candidates.push(path.resolve(resourcesPath, "..", "Helpers", exeName));
    candidates.push(path.join(resourcesPath, "bin", exeName));
  }
  const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  candidates.push(path.resolve(desktopRoot, "..", "edge", "target", "release", exeName), path.resolve(desktopRoot, "..", "edge", "target", "debug", exeName));
  return candidates.find((c) => fs.existsSync(c)) ?? candidates[0] ?? exeName;
}

export class EdgeIpcError extends Error {
  readonly statusCode: number; readonly errorCode: T.DesktopErrorCode; readonly rawDetail: string;
  constructor(statusCode: number, rawDetail: string, explicitCode?: string) {
    const errorCode: T.DesktopErrorCode = (explicitCode && /^[A-Z0-9_]+$/.test(explicitCode) ? explicitCode : statusCode === 404 ? "SERVER_NOT_FOUND" : `HTTP_${statusCode}`) as T.DesktopErrorCode;
    super(`[${errorCode}] ${rawDetail}`);
    this.name = "EdgeIpcError"; this.statusCode = statusCode; this.errorCode = errorCode; this.rawDetail = rawDetail;
  }
}

export class EdgeSupervisor {
  private readonly opts: EdgeSupervisorOptions;
  private child: ChildProcess | null = null;
  private ipcToken: string | null = null;
  private socketPath: string | null = null;
  private healthInfo: EdgeHealthResponse | null = null;
  private ipcAgent: http.Agent | null = null;
  private sseReq: http.ClientRequest | null = null;
  private sseReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private sseReconnectAttempt = 0;
  private restartTimer: ReturnType<typeof setTimeout> | null = null;
  private crashTimestamps: number[] = [];
  private shuttingDown = false;
  private shutdownPromise: Promise<void> | null = null;
  private exitPromise: Promise<number | null> | null = null;
  private readonly recentLogs: EdgeLogEntry[] = [];
  private readonly eventListeners = new Set<(ev: EdgeEventMessage) => void>();
  private readonly audioLevelListeners = new Set<(frame: T.RecordingLevelFrame) => void>();
  private readonly localRunEventListeners = new Set<(ev: T.LocalRunEvent) => void>();
  private lastAudioLevelEmitAt = 0;
  private pendingAudioLevel: T.RecordingLevelFrame | null = null;
  private audioLevelTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingLocalRunEvents: T.LocalRunEvent[] = [];
  private localRunEventTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly onProcessExit = (): void => { if (this.child && this.child.exitCode === null) { try { this.child.kill("SIGTERM"); } catch { /* ignore */ } } };

  constructor(opts: EdgeSupervisorOptions) { this.opts = opts; this.ipcAgent = this.createIpcAgent(); }
  private createIpcAgent(): http.Agent { return new http.Agent({ keepAlive: true, maxSockets: Math.max(1, this.opts.ipcMaxSockets ?? DEFAULT_IPC_MAX_SOCKETS), keepAliveMsecs: 30_000 }); }
  private ensureIpcAgent(): http.Agent { return (this.ipcAgent ??= this.createIpcAgent()); }
  private destroyIpcAgent(): void { if (this.ipcAgent) { try { this.ipcAgent.destroy(); } catch { /* ignore */ } this.ipcAgent = null; } }
  getIpcAgent(): http.Agent { return this.ensureIpcAgent(); }
  get pid(): number | undefined { return this.child?.pid; }
  get isRunning(): boolean { return Boolean(this.child && this.child.exitCode === null && !this.shuttingDown); }
  get endpoint(): string | null { return this.socketPath; }
  get dataDir(): string { return this.opts.dataDir; }
  get sidecarVersion(): string | undefined { return this.healthInfo?.sidecar_version; }
  getRecentLogs(): readonly EdgeLogEntry[] { return [...this.recentLogs]; }
  private subscribe<V>(set: Set<(v: V) => void>, fn: (v: V) => void): () => void { set.add(fn); return () => set.delete(fn); }
  onEvent(fn: (ev: EdgeEventMessage) => void): () => void { return this.subscribe(this.eventListeners, fn); }
  onAudioLevel(fn: (frame: T.RecordingLevelFrame) => void): () => void { return this.subscribe(this.audioLevelListeners, fn); }
  onLocalRunEvent(fn: (ev: T.LocalRunEvent) => void): () => void { return this.subscribe(this.localRunEventListeners, fn); }

  private recordLog(level: EdgeLogEntry["level"], raw: string): void {
    const clean = (this.ipcToken ? raw.replaceAll(this.ipcToken, "[REDACTED]") : raw).trim();
    if (!clean) return;
    const message = clean.length > MAX_STDERR_LINE_CHARS ? `${clean.slice(0, MAX_STDERR_LINE_CHARS)}…` : clean;
    this.recentLogs.push({ timestamp: new Date().toISOString(), level, category: "edge", message });
    if (this.recentLogs.length > MAX_RECENT_LOG_ENTRIES) this.recentLogs.splice(0, this.recentLogs.length - MAX_RECENT_LOG_ENTRIES);
    this.opts.logger?.[level](`[fdbase-edge] ${message}`);
  }

  async start(): Promise<EdgeHealthResponse> {
    if (this.isRunning && this.healthInfo) return this.healthInfo;
    if (this.restartTimer) { clearTimeout(this.restartTimer); this.restartTimer = null; }
    const binPath = resolveEdgeBinaryPath(this.opts.binaryPath, { isPackaged: this.opts.isPackaged });
    if (!fs.existsSync(binPath)) throw new Error(`fdbase-edge binary not found at "${binPath}"`);
    fs.mkdirSync(this.opts.dataDir, { recursive: true, mode: 0o700 });
    this.shuttingDown = false; this.shutdownPromise = null;
    const token = crypto.randomBytes(32).toString("hex");
    this.ipcToken = token;
    const args = ["--data-dir", this.opts.dataDir, ...(this.opts.ipcPath ? ["--ipc-path", this.opts.ipcPath] : []), ...(this.opts.fileKeystore ? ["--file-keystore"] : [])];
    const child = spawn(binPath, args, { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    this.child = child;
    process.removeListener("exit", this.onProcessExit);
    process.once("exit", this.onProcessExit);

    let readyCompleted = false;
    this.exitPromise = new Promise<number | null>((resolve) => {
      child.once("exit", (code, sig) => {
        process.removeListener("exit", this.onProcessExit);
        const unexpected = !this.shuttingDown && readyCompleted && this.child === child;
        if (!this.shuttingDown) this.cleanupSse();
        if (unexpected) {
          this.destroyIpcAgent();
          this.child = this.ipcToken = this.socketPath = this.healthInfo = this.exitPromise = null;
          this.recordLog("warn", `exited unexpectedly (code=${code}, sig=${sig})`);
          try { this.opts.onUnexpectedExit?.({ code, signal: sig, recentLogs: this.getRecentLogs() }); } catch { /* ignore */ }
          this.scheduleCrashRestart();
        }
        resolve(code);
      });
    });

    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (c: string) => { for (const line of c.split(/\r?\n/)) if (line.trim()) this.recordLog("info", line.replaceAll(token, "[REDACTED]")); });
    if (!child.stdin || !child.stdout) { await this.forceKill(); throw new Error("fdbase-edge spawned without stdin/stdout pipes"); }
    child.stdin.on("error", () => {});
    // Inject 256-bit token via stdin first-line JSON; keep stdin open (NEVER end/unref).
    child.stdin.write(`${JSON.stringify({ token, app_version: this.opts.appVersion, protocol_version: EDGE_PROTOCOL_VERSION })}\n`, "utf8");

    try {
      const readyTimeoutMs = this.opts.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS;
      const ready = await this.waitForReadyLine(child, readyTimeoutMs);
      this.socketPath = ready.ipc;
      if (ready.protocol_version !== EDGE_PROTOCOL_VERSION) throw new Error(`fdbase-edge protocol mismatch: sidecar=${ready.protocol_version}, expected=${EDGE_PROTOCOL_VERSION}`);
      const health = await this.waitForHealth(readyTimeoutMs);
      this.healthInfo = health;
      const strict = this.opts.strictVersionCheck ?? process.env["FDBASE_EDGE_ALLOW_VERSION_SKEW"] !== "1";
      if (strict && health.sidecar_version !== this.opts.appVersion) throw new Error(`fdbase-edge version mismatch: sidecar=${health.sidecar_version}, app=${this.opts.appVersion}`);
      if (health.app_version !== this.opts.appVersion) throw new Error(`fdbase-edge handshake app_version mismatch: got=${health.app_version}`);
      readyCompleted = true;
      this.connectSse();
      return health;
    } catch (err) { await this.shutdown(); throw err; }
  }

  private scheduleCrashRestart(): void {
    if (!this.opts.autoRestartOnCrash || this.shuttingDown || this.restartTimer) return;
    const now = Date.now();
    this.crashTimestamps = this.crashTimestamps.filter((t) => now - t < CRASH_WINDOW_MS);
    const maxRestarts = Math.max(0, this.opts.maxCrashRestarts ?? 5);
    if (this.crashTimestamps.length >= maxRestarts) { this.recordLog("error", `crash restart budget exhausted (${maxRestarts} in ${CRASH_WINDOW_MS}ms)`); return; }
    this.crashTimestamps.push(now);
    const delayMs = Math.min(Math.max(25, this.opts.crashBackoffBaseMs ?? 500) * (2 ** (this.crashTimestamps.length - 1)), 15_000);
    this.restartTimer = setTimeout(() => {
      this.restartTimer = null;
      if (this.shuttingDown) return;
      void this.start().then(() => this.opts.onRestarted?.()).catch((err) => { this.recordLog("error", `crash restart failed: ${err instanceof Error ? err.message : String(err)}`); this.scheduleCrashRestart(); });
    }, delayMs);
    this.restartTimer.unref();
  }

  private waitForReadyLine(child: ChildProcess, timeoutMs: number): Promise<EdgeReadyAnnouncement> {
    return new Promise((resolve, reject) => {
      let buf = "", settled = false;
      const timer = setTimeout(() => done(new Error(`Timed out waiting ${timeoutMs}ms for fdbase-edge ready`)), timeoutMs);
      const done = (err?: Error, val?: EdgeReadyAnnouncement) => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        child.stdout?.removeListener("data", onData); child.removeListener("error", onErr); child.removeListener("exit", onExit);
        if (err) reject(err); else if (val) resolve(val);
      };
      const onErr = (e: Error) => done(e);
      const onExit = (c: number | null, s: NodeJS.Signals | null) => done(new Error(`fdbase-edge exited before ready (code=${c}, sig=${s})`));
      const onData = (chunk: Buffer | string) => {
        buf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        const nl = buf.indexOf("\n");
        if (nl < 0) { if (Buffer.byteLength(buf, "utf8") > MAX_READY_LINE_BYTES) done(new Error("fdbase-edge ready line exceeded 64KiB limit")); return; }
        const line = buf.slice(0, nl).trim();
        if (Buffer.byteLength(line, "utf8") > MAX_READY_LINE_BYTES) { done(new Error("fdbase-edge ready line exceeded 64KiB limit")); return; }
        try {
          const parsed = JSON.parse(line) as Partial<EdgeReadyAnnouncement>;
          if (parsed.ready === true && typeof parsed.ipc === "string" && parsed.ipc) done(undefined, parsed as EdgeReadyAnnouncement);
          else done(new Error(`Unexpected fdbase-edge ready payload: ${line.slice(0, 256)}`));
        } catch (e) { done(new Error(`Invalid ready JSON: ${e instanceof Error ? e.message : String(e)}`)); }
      };
      child.stdout?.on("data", onData); child.once("error", onErr); child.once("exit", onExit);
    });
  }

  private async waitForHealth(timeoutMs: number): Promise<EdgeHealthResponse> {
    const deadline = Date.now() + timeoutMs;
    let lastErr: unknown;
    while (Date.now() < deadline) {
      if (this.child?.exitCode !== null && this.child?.exitCode !== undefined) throw new Error(`fdbase-edge exited prematurely (${this.child.exitCode})`);
      try { return await this.requestJson<EdgeHealthResponse>("GET", "/health", undefined, false); }
      catch (err) { lastErr = err; await new Promise((r) => setTimeout(r, 35)); }
    }
    throw new Error(`fdbase-edge /health unreachable: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`);
  }

  requestJson<R>(method: string, urlPath: string, body?: unknown, authenticated = true, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS): Promise<R> {
    const sock = this.socketPath;
    if (!sock) return Promise.reject(new Error("[EDGE_UNAVAILABLE] IPC socket not initialized"));
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;
    const headers: Record<string, string | number> = { Host: "localhost", Accept: "application/json" };
    if (authenticated) {
      if (!this.ipcToken) return Promise.reject(new Error("[EDGE_UNAVAILABLE] Missing IPC token"));
      headers["Authorization"] = `Bearer ${this.ipcToken}`;
    }
    if (payload) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = payload.byteLength; }
    const maxBytes = Math.max(1024, this.opts.maxIpcResponseBytes ?? MAX_IPC_RESPONSE_BYTES);
    return new Promise<R>((resolve, reject) => {
      let settled = false;
      const fail = (err: Error) => { if (!settled) { settled = true; reject(err); } };
      const req = http.request({ agent: this.ensureIpcAgent(), socketPath: sock, path: urlPath, method, headers }, (res) => {
        const chunks: Buffer[] = []; let total = 0;
        res.on("data", (c: Buffer | string) => {
          if (settled) return;
          const b = typeof c === "string" ? Buffer.from(c) : c;
          total += b.byteLength;
          if (total > maxBytes) { fail(new Error(`[IPC_RESPONSE_TOO_LARGE] Edge IPC ${method} ${urlPath}`)); res.destroy(); req.destroy(); return; }
          chunks.push(b);
        });
        res.on("error", fail);
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const status = res.statusCode ?? 500, text = Buffer.concat(chunks).toString("utf8");
          let parsed: unknown = {};
          if (text.trim()) { try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; } }
          if (status >= 200 && status < 300) resolve(parsed as R);
          else { const p = parsed as { code?: string; error?: string; message?: string }; reject(new EdgeIpcError(status, p.error || p.message || `Edge IPC ${method} ${urlPath} failed (${status})`, p.code)); }
        });
      });
      req.setTimeout(timeoutMs, () => { fail(new Error(`[TIMEOUT] Edge IPC ${method} ${urlPath}`)); req.destroy(); });
      req.on("error", fail);
      if (payload) req.write(payload);
      req.end();
    });
  }

  private connectSse(): void {
    this.cleanupSse();
    if (this.shuttingDown || !this.socketPath || !this.ipcToken) return;
    const maxSseBuf = Math.max(4096, this.opts.maxSseBufferBytes ?? MAX_SSE_BUFFER_BYTES);
    const req = http.request({ agent: false, socketPath: this.socketPath, path: "/v1/events", method: "GET", headers: { Host: "localhost", Accept: "text/event-stream", Authorization: `Bearer ${this.ipcToken}` } }, (res) => {
      if ((res.statusCode ?? 500) !== 200) { res.resume(); this.scheduleSseReconnect(); return; }
      this.sseReconnectAttempt = 0;
      let buf = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        buf += chunk.includes("\r") ? chunk.replace(/\r\n/g, "\n") : chunk;
        if (buf.length > maxSseBuf) { this.recordLog("warn", `SSE buffer exceeded ${maxSseBuf} bytes; resetting stream`); buf = ""; this.scheduleSseReconnect(); req.destroy(); return; }
        for (let idx = buf.indexOf("\n\n"); idx >= 0; idx = buf.indexOf("\n\n")) { this.handleSseBlock(buf.slice(0, idx)); buf = buf.slice(idx + 2); }
      });
      res.on("end", () => this.scheduleSseReconnect());
      res.on("error", () => this.scheduleSseReconnect());
    });
    req.on("error", () => this.scheduleSseReconnect());
    req.end();
    this.sseReq = req;
  }

  dispatchEdgeEvent(ev: EdgeEventMessage): void {
    for (const fn of this.eventListeners) fn(ev);
    if (ev.kind === "audio_level" && ev.payload && typeof ev.payload === "object") this.enqueueAudioLevel(ev.payload as T.RecordingLevelFrame);
    else if (ev.kind === "local_run_event" && ev.payload && typeof ev.payload === "object") this.enqueueLocalRunEvent(ev.payload as T.LocalRunEvent);
  }

  private enqueueAudioLevel(frame: T.RecordingLevelFrame): void {
    if (this.audioLevelListeners.size === 0) return;
    const intervalMs = this.opts.audioLevelThrottleMs ?? DEFAULT_AUDIO_LEVEL_THROTTLE_MS, elapsed = Date.now() - this.lastAudioLevelEmitAt;
    if (intervalMs <= 0 || (elapsed >= intervalMs && !this.audioLevelTimer)) { this.lastAudioLevelEmitAt = Date.now(); for (const fn of this.audioLevelListeners) fn(frame); return; }
    this.pendingAudioLevel = frame;
    if (!this.audioLevelTimer) {
      this.audioLevelTimer = setTimeout(() => { this.audioLevelTimer = null; const latest = this.pendingAudioLevel; this.pendingAudioLevel = null; if (latest) { this.lastAudioLevelEmitAt = Date.now(); for (const fn of this.audioLevelListeners) fn(latest); } }, Math.max(1, intervalMs - elapsed));
      this.audioLevelTimer.unref();
    }
  }

  private isCoalescableRunDelta(ev: T.LocalRunEvent): boolean {
    const k = (ev.kind ?? ev.type ?? "").toLowerCase();
    return (k === "delta" || k === "text_delta" || k === "output_delta" || k === "stdout" || k === "assistant_delta" || (!k && typeof ev.delta === "string"))
      && (typeof ev.delta === "string" || typeof ev.text === "string" || typeof ev.content === "string");
  }

  private enqueueLocalRunEvent(ev: T.LocalRunEvent): void {
    if (this.localRunEventListeners.size === 0) return;
    const batchMs = this.opts.localRunEventBatchMs ?? DEFAULT_LOCAL_RUN_EVENT_BATCH_MS;
    if (batchMs <= 0 || !this.isCoalescableRunDelta(ev)) { this.flushLocalRunEvents(); for (const fn of this.localRunEventListeners) fn(ev); return; }
    const last = this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1];
    if (last && last.runId === ev.runId && last.kind === ev.kind && last.type === ev.type) {
      const merged: T.LocalRunEvent = {
        ...last, ...(ev.seq !== undefined ? { seq: ev.seq } : {}), ...(ev.timestamp !== undefined ? { timestamp: ev.timestamp } : {}),
        ...(typeof last.delta === "string" || typeof ev.delta === "string" ? { delta: `${last.delta ?? ""}${ev.delta ?? ""}` } : {}),
        ...(typeof last.text === "string" || typeof ev.text === "string" ? { text: `${last.text ?? ""}${ev.text ?? ""}` } : {}),
        ...(typeof last.content === "string" || typeof ev.content === "string" ? { content: `${last.content ?? ""}${ev.content ?? ""}` } : {}),
      };
      this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1] = merged;
      if ((merged.delta?.length ?? 0) + (merged.text?.length ?? 0) + (merged.content?.length ?? 0) >= MAX_COALESCED_DELTA_CHARS) { this.flushLocalRunEvents(); return; }
    } else {
      this.pendingLocalRunEvents.push(ev);
      if (this.pendingLocalRunEvents.length >= MAX_PENDING_RUN_EVENTS) { this.flushLocalRunEvents(); return; }
    }
    if (!this.localRunEventTimer) { this.localRunEventTimer = setTimeout(() => { this.localRunEventTimer = null; this.flushLocalRunEvents(); }, batchMs); this.localRunEventTimer.unref(); }
  }

  private flushLocalRunEvents(): void {
    if (this.localRunEventTimer) { clearTimeout(this.localRunEventTimer); this.localRunEventTimer = null; }
    if (this.pendingLocalRunEvents.length === 0) return;
    const batch = this.pendingLocalRunEvents; this.pendingLocalRunEvents = [];
    for (const ev of batch) for (const fn of this.localRunEventListeners) fn(ev);
  }

  private handleSseBlock(block: string): void {
    const dataLines = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart());
    if (dataLines.length === 0) return;
    try { this.dispatchEdgeEvent(JSON.parse(dataLines.join("\n")) as EdgeEventMessage); } catch { /* ignore keepalive */ }
  }

  private scheduleSseReconnect(): void {
    if (this.shuttingDown || !this.isRunning || this.sseReconnectTimer) return;
    const baseMs = Math.max(10, this.opts.sseReconnectBaseMs ?? 500);
    const delayMs = Math.min(baseMs * (2 ** Math.min(this.sseReconnectAttempt, 5)), MAX_SSE_BACKOFF_MS);
    this.sseReconnectAttempt += 1;
    this.sseReconnectTimer = setTimeout(() => { this.sseReconnectTimer = null; this.connectSse(); }, delayMs);
    this.sseReconnectTimer.unref();
  }

  private cleanupSse(): void {
    for (const t of [this.sseReconnectTimer, this.audioLevelTimer, this.localRunEventTimer]) if (t) clearTimeout(t);
    this.sseReconnectTimer = this.audioLevelTimer = this.localRunEventTimer = null;
    this.pendingAudioLevel = null; this.pendingLocalRunEvents = [];
    if (this.sseReq) { try { this.sseReq.destroy(); } catch { /* ignore */ } this.sseReq = null; }
  }

  shutdown(): Promise<void> {
    if (this.shutdownPromise) return this.shutdownPromise;
    this.shuttingDown = true;
    if (this.restartTimer) { clearTimeout(this.restartTimer); this.restartTimer = null; }
    this.shutdownPromise = this.performShutdown().finally(() => { this.shutdownPromise = null; });
    return this.shutdownPromise;
  }

  private async performShutdown(): Promise<void> {
    const child = this.child, exitWait = this.exitPromise;
    if (!child) { this.cleanupSse(); this.destroyIpcAgent(); return; }
    if (child.exitCode === null && this.socketPath && this.ipcToken) { try { await this.requestJson("POST", "/v1/shutdown", undefined, true, 1_000); } catch { /* exiting */ } }
    this.destroyIpcAgent();
    try { child.stdin?.end(); } catch { /* ignore */ }
    if (child.exitCode === null && exitWait) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const exited = await Promise.race([exitWait.then(() => true), new Promise<boolean>((r) => { timer = setTimeout(() => r(false), this.opts.shutdownTimeoutMs ?? DEFAULT_SHUTDOWN_TIMEOUT_MS); timer.unref(); })]);
      if (timer) clearTimeout(timer);
      if (!exited) await this.forceKill();
    }
    process.removeListener("exit", this.onProcessExit);
    this.cleanupSse();
    this.child = this.ipcToken = this.socketPath = this.healthInfo = this.exitPromise = null;
  }

  private async forceKill(): Promise<void> {
    const child = this.child;
    if (!child || child.exitCode !== null) return;
    try { child.kill("SIGTERM"); } catch { /* ignore */ }
    let timer: ReturnType<typeof setTimeout> | null = null;
    await Promise.race([this.exitPromise ?? Promise.resolve(null), new Promise<void>((r) => { timer = setTimeout(r, 500); timer.unref(); })]);
    if (timer) clearTimeout(timer);
    if (child.exitCode === null) { try { child.kill("SIGKILL"); } catch { /* ignore */ } }
  }

  getHealth = () => this.requestJson<EdgeHealthResponse>("GET", "/health", undefined, false);
  listServers = () => this.requestJson<{ servers: unknown[] }>("GET", "/v1/servers");
  addServer = (req: { id?: string; name: string; url: string; apiToken?: string; pinnedCertSpkiSha256?: string }) => this.requestJson<unknown>("POST", "/v1/servers", req);
  deleteServer = (id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/servers/${encodeURIComponent(id)}`);
  inspectCert = (url: string, timeoutMs = 5_000) => this.requestJson<T.ServerCertInspectionResult>("POST", "/v1/servers/inspect-cert", { url, timeoutMs });
  getNodeStatus = () => this.requestJson<{ taskExecutor: Record<string, unknown>; computeNode: unknown }>("GET", "/v1/node/status");
  bindNode = (req: { serverId: string; serverUrl?: string; slug: string; nodeToken: string; pinnedCertSpkiSha256?: string }) => this.requestJson<T.NodeBindingStatus>("POST", "/v1/node/bind", req);
  getNodeBinding = (serverId?: string) => this.requestJson<T.NodeBindingStatus>("GET", serverId ? `/v1/node/binding?serverId=${encodeURIComponent(serverId)}` : "/v1/node/binding");
  setNodeEnabled = (enabled: boolean, serverId?: string) => this.requestJson<T.ComputeNodeSnapshot & { wsState?: string }>("POST", "/v1/node/enabled", { enabled, ...(serverId ? { serverId } : {}) });
  setLocalCapabilities = (caps: T.LocalCapabilities) => this.requestJson<{ ok: boolean; localCapabilities: T.LocalCapabilities }>("POST", "/v1/node/capabilities", caps);
  setAllowedRoots = (allowedRoots: readonly string[]) => this.requestJson<{ ok: boolean; allowedRoots: string[] }>("POST", "/v1/node/allowed-roots", { allowedRoots });
  discoverLocalIntelligence = (opts?: { forceRefresh?: boolean }) => this.requestJson<T.LocalIntelligenceDiscoveryResult>("POST", "/v1/node/discover", opts?.forceRefresh ? { forceRefresh: true } : undefined);
  listWatchFolders = () => this.requestJson<{ folders: T.WatchFolderConfig[] }>("GET", "/v1/watch/folders");
  addWatchFolder = (input: { serverId: string; spaceSlug: string; localDir: string; remotePrefix?: string; syncMode?: T.WatchFolderSyncMode; maxFileBytes?: number; stabilityWindowMs?: number; enabled?: boolean }) => this.requestJson<T.WatchFolderConfig>("POST", "/v1/watch/folders", input);
  deleteWatchFolder = (id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/watch/folders/${encodeURIComponent(id)}`);
  syncWatchFolder = (id: string) => this.requestJson<T.WatchFolderSyncResult>("POST", `/v1/watch/folders/${encodeURIComponent(id)}/sync`);
  toggleWatchFolder = (id: string, enabled: boolean) => this.requestJson<T.WatchFolderConfig>("POST", `/v1/watch/folders/${encodeURIComponent(id)}/toggle`, { enabled });
  getTencentMeetingWatchPreset = () => this.requestJson<T.WatchFolderPreset>("GET", "/v1/watch/presets/tencent-meeting");
  getCompanionStatus = (serverId?: string) => this.requestJson<T.CompanionStatus>("GET", serverId ? `/v1/companion/status?serverId=${encodeURIComponent(serverId)}` : "/v1/companion/status");
  syncCompanion = (input?: T.CompanionSyncInput) => this.requestJson<T.CompanionSyncResult>("POST", "/v1/companion/sync", input ?? {});
  unsyncCompanion = (targets?: readonly string[]) => this.requestJson<T.CompanionSyncResult>("POST", "/v1/companion/unsync", targets ? { targets } : {});
  startLocalRun = (input: T.LocalRunStartInput) => this.requestJson<T.LocalRunStartResult>("POST", "/v1/runs/start", input);
  steerLocalRun = (runId: string, prompt: string, mode = "steer") => this.requestJson<{ ok: boolean }>("POST", `/v1/runs/${encodeURIComponent(runId)}/steer`, { prompt, mode });
  cancelLocalRun = (runId: string, reason?: string) => this.requestJson<{ ok: boolean; cancelled: boolean }>("POST", `/v1/runs/${encodeURIComponent(runId)}/cancel`, reason ? { reason } : {});
  respondLocalPermission = (input: T.LocalPermissionResponseInput) => this.requestJson<{ ok: boolean }>("POST", `/v1/runs/${encodeURIComponent(input.runId)}/permission`, input);
  listAudioDevices = () => this.requestJson<{ devices: T.AudioDeviceInfo[] }>("GET", "/v1/audio/devices");
  getAudioStatus = () => this.requestJson<T.NativeRecordingStatus>("GET", "/v1/audio/status");
  listMeetingSessions = () => this.requestJson<{ sessions: T.DetectedMeetingSession[]; autoRecordStarted: false }>("GET", "/v1/audio/meeting-sessions");
  startNativeRecording = (serverId: string, input: T.NativeRecordingStartInput) => this.requestJson<T.NativeRecordingStatus>("POST", "/v1/audio/start", { serverId, ...(input.title ? { title: input.title } : {}), ...(input.spaceSlug ? { spaceSlug: input.spaceSlug } : {}), ...(input.deviceName ? { deviceName: input.deviceName } : {}), captureMode: input.captureMode ?? "mic", encodeFlac: Boolean(input.encodeFlac), consentMode: input.consentMode ?? "explicit_banner", enableCrossMeetingVoiceprint: false, ...(input.targetProcessBundleId ? { targetProcessBundleId: input.targetProcessBundleId } : {}) });
  stopNativeRecording = () => this.requestJson<T.NativeRecordingStopResult>("POST", "/v1/audio/stop");
  listSpooledAudio = (serverId: string) => this.requestJson<{ entries: T.SpooledAudioEntry[] }>("GET", `/v1/audio/spool/${encodeURIComponent(serverId)}`);
  chunkSpooledAudio = (serverId: string, id: string, opts?: { targetMs?: number; maxMs?: number }) => this.requestJson<{ segments: T.AudioSegmentChunk[] }>("POST", `/v1/audio/spool/${encodeURIComponent(serverId)}/${encodeURIComponent(id)}/segments`, opts ?? {});
  deleteSpooledAudio = (serverId: string, id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/audio/spool/${encodeURIComponent(serverId)}/${encodeURIComponent(id)}`);
  getDiagnosticsPreferences = () => this.requestJson<T.DiagnosticsPreferencesIPC>("GET", "/v1/diagnostics/preferences");
  updateDiagnosticsPreferences = (patch: T.DiagnosticsPreferencesPatchIPC) => this.requestJson<T.DiagnosticsPreferencesIPC>("PATCH", "/v1/diagnostics/preferences", patch);
  resetDiagnosticsId = () => this.requestJson<T.DiagnosticsPreferencesIPC>("POST", "/v1/diagnostics/reset-id");
  listPendingCrashes = () => this.requestJson<{ crashes: T.PendingCrashReportIPC[] }>("GET", "/v1/diagnostics/crashes/pending");
  recordCrash = (input: T.RecordCrashInputIPC) => this.requestJson<{ ok: boolean; recorded: boolean; crash: T.PendingCrashReportIPC | null }>("POST", "/v1/diagnostics/crashes/record", input);
  submitPendingCrash = (id: string, input?: T.SubmitCrashInputIPC) => this.requestJson<T.SubmitCrashResultIPC>("POST", `/v1/diagnostics/crashes/${encodeURIComponent(id)}/submit`, input ?? {});
  dismissPendingCrash = (id: string) => this.requestJson<{ ok: boolean; dismissed: boolean }>("DELETE", `/v1/diagnostics/crashes/${encodeURIComponent(id)}`);
  submitFeedback = (input: T.FeedbackSubmitInputIPC) => this.requestJson<T.FeedbackSubmitResultIPC>("POST", "/v1/diagnostics/feedback", input, true, 30_000);
  flushTelemetry = (counts?: Record<string, number>, force?: boolean) => this.requestJson<{ ok: boolean; sent: boolean; reason?: string }>("POST", "/v1/diagnostics/telemetry/flush", counts || force ? { counts: counts ?? {}, force: Boolean(force) } : {});
}
