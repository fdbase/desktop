/**
 * Rust `fdbase-edge` Sidecar Supervisor (UDS / Named Pipe HTTP/1.1 + `/v1/events` SSE with `Last-Event-ID`
 * and `?after_seq=` gap-free replay, CSPRNG 256-bit `stdin` token handshake, and zero-orphan teardown).
 */
import { type ChildProcess, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type * as T from "./ipc-types.js";
import type { EdgeEventMessage, EdgeHealthResponse, EdgeLogEntry, EdgeReadyAnnouncement,
  EdgeSupervisorOptions, EdgeUnexpectedExitInfo, } from "./ipc-types.js";
import { isAllowedNavigation, isAllowedServerFeedUrl, normalizeUpdateFeedUrl } from "./security.js";

export type { EdgeEventMessage, EdgeHealthResponse, EdgeLogEntry, EdgeReadyAnnouncement,
  EdgeSupervisorOptions, EdgeUnexpectedExitInfo, };

export const EDGE_PROTOCOL_VERSION = 1;
export const DEFAULT_IPC_MAX_SOCKETS = 8;
export const DEFAULT_AUDIO_LEVEL_THROTTLE_MS = 50;
export const DEFAULT_LOCAL_RUN_EVENT_BATCH_MS = 16;
export const MAX_READY_LINE_BYTES = 64 * 1024;
export const MAX_IPC_RESPONSE_BYTES = 16 * 1024 * 1024;
export const MAX_SSE_BUFFER_BYTES = 2 * 1024 * 1024;

const MAX_PENDING_RUN_EVENTS = 256;
const MAX_COALESCED_DELTA_CHARS = 65_536;
const MAX_STDERR_LINE_CHARS = 2_048;
const MAX_RECENT_LOG_ENTRIES = 50;
const MAX_SSE_BACKOFF_MS = 10_000;
const CRASH_WINDOW_MS = 60_000;
const DEFAULT_SHUTDOWN_TIMEOUT_MS = 3_000;
const DEFAULT_READY_TIMEOUT_MS = 10_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const enc = encodeURIComponent;

export function resolveEdgeBinaryPath(overridePath?: string, opts?: { readonly isPackaged?: boolean }): string {
  const envBin = opts?.isPackaged ? undefined : (overridePath?.trim() || process.env["FDBASE_EDGE_BIN"]?.trim());
  if (envBin) return path.resolve(envBin);
  const exe = process.platform === "win32" ? "fdbase-edge.exe" : "fdbase-edge";
  const candidates: string[] = [];
  const resPath = (process as NodeJS.Process & { resourcesPath?: string }).resourcesPath;
  if (resPath) { if (process.platform === "darwin") candidates.push(path.resolve(resPath, "..", "Helpers", exe));
    candidates.push(path.join(resPath, "bin", exe)); }
  const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  candidates.push(path.resolve(desktopRoot, "..", "edge", "target", "release", exe),
    path.resolve(desktopRoot, "..", "edge", "target", "debug", exe),);
  return candidates.find((c) => fs.existsSync(c)) ?? candidates[0] ?? exe; }

export class EdgeIpcError extends Error { readonly statusCode: number;
  readonly errorCode: T.DesktopErrorCode;
  readonly rawDetail: string;
  constructor(statusCode: number, rawDetail: string, explicitCode?: string) {
    const fallback = statusCode === 404 ? "SERVER_NOT_FOUND" : `HTTP_${statusCode}`;
    const valid = explicitCode && /^[A-Z0-9_]+$/.test(explicitCode);
    const errorCode = (valid ? explicitCode : fallback) as T.DesktopErrorCode; super(`[${errorCode}] ${rawDetail}`);
    this.name = "EdgeIpcError"; this.statusCode = statusCode; this.errorCode = errorCode; this.rawDetail = rawDetail; }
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
  private lastEventSeq = 0;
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
  private readonly onProcessExit = (): void => { if (this.child && this.child.exitCode === null) {
      try { this.child.kill("SIGTERM"); } catch { /* ignore */ } } };
  constructor(opts: EdgeSupervisorOptions) { this.opts = opts;
    this.ipcAgent = this.createIpcAgent(); }
  private createIpcAgent(): http.Agent {
    const maxSockets = Math.max(1, this.opts.ipcMaxSockets ?? DEFAULT_IPC_MAX_SOCKETS);
    return new http.Agent({ keepAlive: true, maxSockets, keepAliveMsecs: 30_000 }); }
  private ensureIpcAgent(): http.Agent { return (this.ipcAgent ??= this.createIpcAgent()); }
  private destroyIpcAgent(): void { if (!this.ipcAgent) return;
    try { this.ipcAgent.destroy(); } catch { /* ignore */ }
    this.ipcAgent = null; }
  getIpcAgent(): http.Agent { return this.ensureIpcAgent(); }
  get pid(): number | undefined { return this.child?.pid; }
  get isRunning(): boolean { return Boolean(this.child && this.child.exitCode === null && !this.shuttingDown); }
  get endpoint(): string | null { return this.socketPath; }
  get dataDir(): string { return this.opts.dataDir; }
  get sidecarVersion(): string | undefined { return this.healthInfo?.sidecar_version; }
  getLastEventSeq(): number { return this.lastEventSeq; }
  getRecentLogs(): readonly EdgeLogEntry[] { return [...this.recentLogs]; }
  private subscribe<V>(set: Set<(v: V) => void>, fn: (v: V) => void): () => void {
    set.add(fn); return () => set.delete(fn); }
  onEvent(fn: (ev: EdgeEventMessage) => void): () => void { return this.subscribe(this.eventListeners, fn); }
  onAudioLevel = (fn: (f: T.RecordingLevelFrame) => void) => this.subscribe(this.audioLevelListeners, fn);
  onLocalRunEvent = (fn: (ev: T.LocalRunEvent) => void) => this.subscribe(this.localRunEventListeners, fn);
  private recordLog(level: EdgeLogEntry["level"], raw: string): void {
    const clean = (this.ipcToken ? raw.replaceAll(this.ipcToken, "[REDACTED]") : raw).trim(); if (!clean) return;
    const message = clean.length > MAX_STDERR_LINE_CHARS ? `${clean.slice(0, MAX_STDERR_LINE_CHARS)}…` : clean;
    this.recentLogs.push({ timestamp: new Date().toISOString(), level, category: "edge", message });
    if (this.recentLogs.length > MAX_RECENT_LOG_ENTRIES) {
      this.recentLogs.splice(0, this.recentLogs.length - MAX_RECENT_LOG_ENTRIES); }
    this.opts.logger?.[level](`[fdbase-edge] ${message}`); }
  private clearChildRefs(): void { this.child = null; this.ipcToken = null; this.socketPath = null;
    this.healthInfo = null; this.exitPromise = null; this.lastEventSeq = 0; }
  async start(): Promise<EdgeHealthResponse> { if (this.isRunning && this.healthInfo) return this.healthInfo;
    if (this.restartTimer) { clearTimeout(this.restartTimer); this.restartTimer = null; }
    const binPath = resolveEdgeBinaryPath(this.opts.binaryPath, { isPackaged: this.opts.isPackaged });
    if (!fs.existsSync(binPath)) throw new Error(`fdbase-edge binary not found at "${binPath}"`);
    fs.mkdirSync(this.opts.dataDir, { recursive: true, mode: 0o700 });
    this.shuttingDown = false; this.shutdownPromise = null; this.lastEventSeq = 0;
    const token = crypto.randomBytes(32).toString("hex"); this.ipcToken = token; const args = [
      "--data-dir", this.opts.dataDir,...(this.opts.fileCacheDir ? ["--file-cache-dir", this.opts.fileCacheDir] : []),
      ...(this.opts.ipcPath ? ["--ipc-path", this.opts.ipcPath] : []),
      ...(this.opts.fileKeystore ? ["--file-keystore"] : []),];
    const child = spawn(binPath, args, { stdio: ["pipe", "pipe", "pipe"], windowsHide: true }); this.child = child;
    process.removeListener("exit", this.onProcessExit);
    process.once("exit", this.onProcessExit);
    let readyCompleted = false; this.exitPromise = new Promise<number | null>((resolve) => {
      child.once("exit", (code, sig) => { process.removeListener("exit", this.onProcessExit);
        const unexpected = !this.shuttingDown && readyCompleted && this.child === child;
        if (!this.shuttingDown) this.cleanupSse(); if (unexpected) { this.destroyIpcAgent(); this.clearChildRefs();
          this.recordLog("warn", `exited unexpectedly (code=${code}, sig=${sig})`); try {
            this.opts.onUnexpectedExit?.({ code, signal: sig, recentLogs: this.getRecentLogs() });
          } catch { /* ignore */ }
          this.scheduleCrashRestart(); }
        resolve(code); }); });
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (c: string) => { for (const line of c.split(/\r?\n/)) {
        if (line.trim()) this.recordLog("info", line.replaceAll(token, "[REDACTED]")); } });
    if (!child.stdin || !child.stdout) { await this.forceKill();
      throw new Error("fdbase-edge spawned without stdin/stdout pipes"); }
    child.stdin.on("error", () => {});
    const hs = JSON.stringify({ token, app_version: this.opts.appVersion, protocol_version: EDGE_PROTOCOL_VERSION });
    child.stdin.write(`${hs}\n`, "utf8");
    try { const readyTimeoutMs = this.opts.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS;
      const ready = await this.waitForReadyLine(child, readyTimeoutMs); this.socketPath = ready.ipc;
      if (ready.protocol_version !== EDGE_PROTOCOL_VERSION) { throw new Error(
          `fdbase-edge protocol mismatch: sidecar=${ready.protocol_version}, expected=${EDGE_PROTOCOL_VERSION}`,); }
      const health = await this.waitForHealth(readyTimeoutMs); this.healthInfo = health;
      const strict = this.opts.strictVersionCheck ?? process.env["FDBASE_EDGE_ALLOW_VERSION_SKEW"] !== "1";
      if (strict && health.sidecar_version !== this.opts.appVersion) {
        throw new Error(`fdbase-edge version mismatch: sidecar=${health.sidecar_version}, app=${this.opts.appVersion}`);
      }
      if (health.app_version !== this.opts.appVersion) {
        throw new Error(`fdbase-edge handshake app_version mismatch: got=${health.app_version}`); }
      readyCompleted = true;
      this.connectSse(); return health; } catch (err) { await this.shutdown(); throw err; } }
  private scheduleCrashRestart(): void {
    if (!this.opts.autoRestartOnCrash || this.shuttingDown || this.restartTimer) return; const now = Date.now();
    this.crashTimestamps = this.crashTimestamps.filter((t) => now - t < CRASH_WINDOW_MS);
    const maxRestarts = Math.max(0, this.opts.maxCrashRestarts ?? 5); if (this.crashTimestamps.length >= maxRestarts) {
      this.recordLog("error", `crash restart budget exhausted (${maxRestarts} in ${CRASH_WINDOW_MS}ms)`); return; }
    this.crashTimestamps.push(now); const baseMs = Math.max(25, this.opts.crashBackoffBaseMs ?? 500);
    const delayMs = Math.min(baseMs * (2 ** (this.crashTimestamps.length - 1)), 15_000);
    this.restartTimer = setTimeout(() => { this.restartTimer = null; if (this.shuttingDown) return;
      void this.start().then(() => this.opts.onRestarted?.()).catch((err) => {
        this.recordLog("error", `crash restart failed: ${err instanceof Error ? err.message : String(err)}`);
        this.scheduleCrashRestart(); }); }, delayMs);
    this.restartTimer.unref(); }
  private waitForReadyLine(child: ChildProcess, timeoutMs: number): Promise<EdgeReadyAnnouncement> {
    return new Promise((resolve, reject) => { let buf = ""; let settled = false; const timer = setTimeout(
        () => done(new Error(`Timed out waiting ${timeoutMs}ms for fdbase-edge ready`)), timeoutMs,);
      const done = (err?: Error, val?: EdgeReadyAnnouncement) => { if (settled) return; settled = true;
        clearTimeout(timer);
        child.stdout?.removeListener("data", onData);
        child.removeListener("error", onErr);
        child.removeListener("exit", onExit);
        if (err) reject(err); else if (val) resolve(val); };
      const onErr = (e: Error) => done(e); const onExit = (c: number | null, s: NodeJS.Signals | null) =>
        done(new Error(`fdbase-edge exited before ready (code=${c}, sig=${s})`));
      const onData = (chunk: Buffer | string) => { buf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        const nl = buf.indexOf("\n"); const checkStr = nl < 0 ? buf : buf.slice(0, nl).trim();
        if (Buffer.byteLength(checkStr, "utf8") > MAX_READY_LINE_BYTES) {
          return done(new Error("fdbase-edge ready line exceeded 64KiB limit")); }
        if (nl < 0) return; try { const parsed = JSON.parse(checkStr) as Partial<EdgeReadyAnnouncement>;
          if (parsed.ready === true && typeof parsed.ipc === "string" && parsed.ipc) {
            done(undefined, parsed as EdgeReadyAnnouncement);
          } else done(new Error(`Unexpected fdbase-edge ready payload: ${checkStr.slice(0, 256)}`));
        } catch (e) { done(new Error(`Invalid ready JSON: ${e instanceof Error ? e.message : String(e)}`)); } };
      child.stdout?.on("data", onData);
      child.once("error", onErr);
      child.once("exit", onExit); }); }
  private async waitForHealth(timeoutMs: number): Promise<EdgeHealthResponse> { const deadline = Date.now() + timeoutMs;
    let lastErr: unknown; while (Date.now() < deadline) {
      if (this.child?.exitCode !== null && this.child?.exitCode !== undefined) {
        throw new Error(`fdbase-edge exited prematurely (${this.child.exitCode})`); }
      try { return await this.requestJson<EdgeHealthResponse>("GET", "/health", undefined, false); }
      catch (err) { lastErr = err; await new Promise((r) => setTimeout(r, 35)); } }
    throw new Error(`fdbase-edge /health unreachable: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}`);
  }
  requestJson<R>(
    method: string, urlPath: string, body?: unknown, authenticated = true, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  ): Promise<R> { const sock = this.socketPath;
    if (!sock) return Promise.reject(new Error("[EDGE_UNAVAILABLE] IPC socket not initialized"));
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;
    const headers: Record<string, string | number> = { Host: "localhost", Accept: "application/json" };
    if (authenticated) { if (!this.ipcToken) return Promise.reject(new Error("[EDGE_UNAVAILABLE] Missing IPC token"));
      headers["Authorization"] = `Bearer ${this.ipcToken}`; }
    if (payload) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = payload.byteLength; }
    const maxBytes = Math.max(1024, this.opts.maxIpcResponseBytes ?? MAX_IPC_RESPONSE_BYTES);
    return new Promise<R>((resolve, reject) => { let settled = false;
      const fail = (err: Error) => { if (!settled) { settled = true; reject(err); } };
      const reqOpts = { agent: this.ensureIpcAgent(), socketPath: sock, path: urlPath, method, headers };
      const req = http.request(reqOpts, (res) => { const chunks: Buffer[] = []; let total = 0;
        res.on("data", (c: Buffer | string) => { if (settled) return;
          const b = typeof c === "string" ? Buffer.from(c) : c; if ((total += b.byteLength) > maxBytes) {
            fail(new Error(`[IPC_RESPONSE_TOO_LARGE] Edge IPC ${method} ${urlPath}`));
            res.destroy(); req.destroy(); return; }
          chunks.push(b); });
        res.on("error", fail);
        res.on("end", () => { if (settled) return;
          settled = true;
          const status = res.statusCode ?? 500; const text = Buffer.concat(chunks).toString("utf8");
          let parsed: unknown = {};
          if (text.trim()) { try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; } }
          if (status >= 200 && status < 300) resolve(parsed as R); else {
            const p = parsed as { code?: string; error?: string; message?: string };
            const detail = p.error || p.message || `Edge IPC ${method} ${urlPath} failed (${status})`;
            reject(new EdgeIpcError(status, detail, p.code)); } }); });
      req.setTimeout(timeoutMs, () => { fail(new Error(`[TIMEOUT] Edge IPC ${method} ${urlPath}`)); req.destroy(); });
      req.on("error", fail);
      if (payload) req.write(payload); req.end(); }); }
  private connectSse(): void { this.cleanupSse();
    if (this.shuttingDown || !this.socketPath || !this.ipcToken) return;
    const maxSseBuf = Math.max(4096, this.opts.maxSseBufferBytes ?? MAX_SSE_BUFFER_BYTES);
    const afterSeq = this.lastEventSeq;
    const ssePath = afterSeq > 0 ? `/v1/events?after_seq=${afterSeq}` : "/v1/events";
    const headers: Record<string, string> = {
      Host: "localhost", Accept: "text/event-stream", Authorization: `Bearer ${this.ipcToken}`,
      ...(afterSeq > 0 ? { "Last-Event-ID": String(afterSeq) } : {}), };
    const sseOpts = { agent: false, socketPath: this.socketPath, path: ssePath, method: "GET", headers };
    const req = http.request(sseOpts, (res) => {
      if ((res.statusCode ?? 500) !== 200) { res.resume(); this.scheduleSseReconnect(); return; }
      this.sseReconnectAttempt = 0; let buf = ""; res.setEncoding("utf8"); res.on("data", (chunk: string) => {
        buf += chunk.includes("\r") ? chunk.replace(/\r\n/g, "\n") : chunk;
        if (buf.length > maxSseBuf) {
          this.recordLog("warn", `SSE buffer exceeded ${maxSseBuf} bytes; resetting stream`);
          buf = ""; this.scheduleSseReconnect(); req.destroy(); return; }
        for (let idx = buf.indexOf("\n\n"); idx >= 0; idx = buf.indexOf("\n\n")) {
          this.handleSseBlock(buf.slice(0, idx)); buf = buf.slice(idx + 2); } });
      res.on("end", () => this.scheduleSseReconnect());
      res.on("error", () => this.scheduleSseReconnect()); });
    req.on("error", () => this.scheduleSseReconnect());
    req.end();
    this.sseReq = req; }
  dispatchEdgeEvent(ev: EdgeEventMessage): void {
    if (typeof ev.eventSeq === "number" && Number.isFinite(ev.eventSeq) && ev.eventSeq > this.lastEventSeq) {
      this.lastEventSeq = ev.eventSeq; }
    for (const fn of this.eventListeners) fn(ev);
    if (ev.kind === "audio_level" && ev.payload && typeof ev.payload === "object") {
      this.enqueueAudioLevel(ev.payload as T.RecordingLevelFrame);
    } else if (ev.kind === "local_run_event" && ev.payload && typeof ev.payload === "object") {
      this.enqueueLocalRunEvent(ev.payload as T.LocalRunEvent); } }
  private enqueueAudioLevel(frame: T.RecordingLevelFrame): void { if (this.audioLevelListeners.size === 0) return;
    const intervalMs = this.opts.audioLevelThrottleMs ?? DEFAULT_AUDIO_LEVEL_THROTTLE_MS;
    const elapsed = Date.now() - this.lastAudioLevelEmitAt;
    if (intervalMs <= 0 || (elapsed >= intervalMs && !this.audioLevelTimer)) { this.lastAudioLevelEmitAt = Date.now();
      for (const fn of this.audioLevelListeners) fn(frame);
      return; }
    this.pendingAudioLevel = frame; if (!this.audioLevelTimer) { this.audioLevelTimer = setTimeout(() => {
        this.audioLevelTimer = null; const latest = this.pendingAudioLevel; this.pendingAudioLevel = null;
        if (latest) { this.lastAudioLevelEmitAt = Date.now(); for (const fn of this.audioLevelListeners) fn(latest); }
      }, Math.max(1, intervalMs - elapsed));
      this.audioLevelTimer.unref(); } }
  private isCoalescableRunDelta(ev: T.LocalRunEvent): boolean { const k = (ev.kind ?? ev.type ?? "").toLowerCase();
    const isDelta = k === "delta" || k === "text_delta" || k === "output_delta" || k === "stdout"
      || k === "assistant_delta" || (!k && typeof ev.delta === "string");
    return isDelta && (typeof ev.delta === "string" || typeof ev.text === "string" || typeof ev.content === "string"); }
  private enqueueLocalRunEvent(ev: T.LocalRunEvent): void { if (this.localRunEventListeners.size === 0) return;
    const batchMs = this.opts.localRunEventBatchMs ?? DEFAULT_LOCAL_RUN_EVENT_BATCH_MS;
    if (batchMs <= 0 || !this.isCoalescableRunDelta(ev)) { this.flushLocalRunEvents();
      for (const fn of this.localRunEventListeners) fn(ev);
      return; }
    const last = this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1];
    if (last && last.runId === ev.runId && last.kind === ev.kind && last.type === ev.type) {
      const merged: T.LocalRunEvent = {...last,...(ev.seq !== undefined ? { seq: ev.seq } : {}),
        ...(ev.timestamp !== undefined ? { timestamp: ev.timestamp } : {}),
        ...(typeof last.delta === "string" || typeof ev.delta === "string"
          ? { delta: `${last.delta ?? ""}${ev.delta ?? ""}` } : {}),
        ...(typeof last.text === "string" || typeof ev.text === "string"
          ? { text: `${last.text ?? ""}${ev.text ?? ""}` } : {}),
        ...(typeof last.content === "string" || typeof ev.content === "string"
          ? { content: `${last.content ?? ""}${ev.content ?? ""}` } : {}), };
      this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1] = merged;
      const totalChars = (merged.delta?.length ?? 0) + (merged.text?.length ?? 0) + (merged.content?.length ?? 0);
      if (totalChars >= MAX_COALESCED_DELTA_CHARS) { return this.flushLocalRunEvents(); } } else {
      this.pendingLocalRunEvents.push(ev);
      if (this.pendingLocalRunEvents.length >= MAX_PENDING_RUN_EVENTS) return this.flushLocalRunEvents(); }
    if (!this.localRunEventTimer) { this.localRunEventTimer = setTimeout(
        () => { this.localRunEventTimer = null; this.flushLocalRunEvents(); }, batchMs,);
      this.localRunEventTimer.unref(); } }
  private flushLocalRunEvents(): void {
    if (this.localRunEventTimer) { clearTimeout(this.localRunEventTimer); this.localRunEventTimer = null; }
    if (!this.pendingLocalRunEvents.length) return; const batch = this.pendingLocalRunEvents;
    this.pendingLocalRunEvents = []; for (const ev of batch) for (const fn of this.localRunEventListeners) fn(ev); }
  private handleSseBlock(block: string): void { let sseId = 0;
    const dataLines: string[] = []; for (const line of block.split(/\r?\n/)) { if (line.startsWith("id:")) {
        const parsedId = Number(line.slice(3).trim()); if (Number.isInteger(parsedId) && parsedId > 0) sseId = parsedId;
      } else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart()); }
    if (!dataLines.length) return; try { const parsed = JSON.parse(dataLines.join("\n")) as EdgeEventMessage;
      const seq = sseId > 0 ? sseId : parsed.eventSeq;
      this.dispatchEdgeEvent(seq && seq > 0 ? { ...parsed, eventSeq: seq } : parsed); } catch { /* ignore keepalive */ }
  }
  private scheduleSseReconnect(): void { if (this.shuttingDown || !this.isRunning || this.sseReconnectTimer) return;
    const baseMs = Math.max(10, this.opts.sseReconnectBaseMs ?? 500);
    const delayMs = Math.min(baseMs * (2 ** Math.min(this.sseReconnectAttempt++, 5)), MAX_SSE_BACKOFF_MS);
    this.sseReconnectTimer = setTimeout(() => { this.sseReconnectTimer = null; this.connectSse(); }, delayMs);
    this.sseReconnectTimer.unref(); }
  private cleanupSse(): void {
    for (const t of [this.sseReconnectTimer, this.audioLevelTimer, this.localRunEventTimer]) if (t) clearTimeout(t);
    this.sseReconnectTimer = this.audioLevelTimer = this.localRunEventTimer = null; this.pendingAudioLevel = null;
    this.pendingLocalRunEvents = [];
    if (this.sseReq) { try { this.sseReq.destroy(); } catch { /* ignore */ } this.sseReq = null; } }
  shutdown(): Promise<void> { if (this.shutdownPromise) return this.shutdownPromise;
    this.shuttingDown = true; if (this.restartTimer) { clearTimeout(this.restartTimer); this.restartTimer = null; }
    this.shutdownPromise = this.performShutdown().finally(() => { this.shutdownPromise = null; });
    return this.shutdownPromise; }
  private async performShutdown(): Promise<void> { const [child, exitWait] = [this.child, this.exitPromise];
    if (!child) { this.cleanupSse(); this.destroyIpcAgent(); return; }
    if (child.exitCode === null && this.socketPath && this.ipcToken) {
      await this.requestJson("POST", "/v1/shutdown", undefined, true, 1_000).catch(() => {}); }
    this.destroyIpcAgent(); try { child.stdin?.end(); } catch { /* ignore */ }
    if (child.exitCode === null && exitWait) { let timer: ReturnType<typeof setTimeout> | null = null;
      const exited = await Promise.race([exitWait.then(() => true), new Promise<boolean>((r) => {
          timer = setTimeout(() => r(false), this.opts.shutdownTimeoutMs ?? DEFAULT_SHUTDOWN_TIMEOUT_MS);
          timer.unref(); }),]);
      if (timer) clearTimeout(timer); if (!exited) await this.forceKill(); }
    process.removeListener("exit", this.onProcessExit);
    this.cleanupSse(); this.clearChildRefs(); }
  private async forceKill(): Promise<void> { const child = this.child;
    if (!child || child.exitCode !== null) return; try { child.kill("SIGTERM"); } catch { /* ignore */ }
    let timer: ReturnType<typeof setTimeout> | null = null; await Promise.race([
      this.exitPromise ?? Promise.resolve(null),
      new Promise<void>((r) => { timer = setTimeout(r, 500); timer.unref(); }),]);
    if (timer) clearTimeout(timer);
    if (child.exitCode === null) { try { child.kill("SIGKILL"); } catch { /* ignore */ } } }
  private get = <R>(p: string) => this.requestJson<R>("GET", p);
  private post = <R>(p: string, b?: unknown, t?: number) => this.requestJson<R>("POST", p, b, true, t);
  private del = <R>(p: string) => this.requestJson<R>("DELETE", p);
  getHealth = () => this.requestJson<EdgeHealthResponse>("GET", "/health", undefined, false);
  listServers = () => this.get<{ servers: unknown[] }>("/v1/servers");
  addServer = (req: { id?: string; name: string; url: string; apiToken?: string; pinnedCertSpkiSha256?: string }) =>
    this.post<unknown>("/v1/servers", req);
  deleteServer = (id: string) => this.del<{ deleted: boolean }>(`/v1/servers/${enc(id)}`);
  resolveServerUiRoute = (serverId: string, kind: "meetings" | "agent" | "task", cookieHeader?: string) =>
    this.post<T.EdgeResolvedUiRoute>(
      `/v1/servers/${enc(serverId)}/ui-route`, { kind, ...(cookieHeader ? { cookieHeader } : {}) },);
  inspectCert = (url: string, timeoutMs = 5_000) =>
    this.post<T.ServerCertInspectionResult>("/v1/servers/inspect-cert", { url, timeoutMs });
  submitQuickCapture = (input: {
    serverId: string; mode: T.QuickCaptureMode; text: string; title?: string; spaceSlug?: string; cookieHeader?: string;
  }) => this.post<T.EdgeQuickCaptureResult>("/v1/quick-capture/submit", input, 20_000);
  getFileCacheStats = (maxBytes?: number) => this.get<T.FileCacheStats>(
      typeof maxBytes === "number" ? `/v1/file-cache/stats?maxBytes=${maxBytes}` : "/v1/file-cache/stats",);
  clearFileCache = () => this.post<{ ok: boolean; clearedFiles: number; freedBytes: number }>("/v1/file-cache/clear");
  downloadCachedFile = (input: { serverId: string; url: string; filename: string; sha256?: string;
    maxFileBytes?: number; maxTotalBytes?: number; cookieHeader?: string;
  }) => this.post<T.CacheOpenFileResult>("/v1/file-cache/download", input, 65_000);
  getNodeStatus = () => this.get<{ taskExecutor: Record<string, unknown>; computeNode: unknown }>("/v1/node/status");
  bindNode = (req: {
    serverId: string; serverUrl?: string; slug: string; nodeToken: string; pinnedCertSpkiSha256?: string; }) =>
    this.post<T.NodeBindingStatus>("/v1/node/bind", req);
  getNodeBinding = (serverId?: string) =>
    this.get<T.NodeBindingStatus>(serverId ? `/v1/node/binding?serverId=${enc(serverId)}` : "/v1/node/binding");
  setNodeEnabled = (enabled: boolean, serverId?: string) => this.post<T.ComputeNodeSnapshot & { wsState?: string }>(
      "/v1/node/enabled", { enabled, ...(serverId ? { serverId } : {}) },);
  setLocalCapabilities = (caps: T.LocalCapabilities) =>
    this.post<{ ok: boolean; localCapabilities: T.LocalCapabilities }>("/v1/node/capabilities", caps);
  setAllowedRoots = (allowedRoots: readonly string[]) =>
    this.post<{ ok: boolean; allowedRoots: string[] }>("/v1/node/allowed-roots", { allowedRoots });
  discoverLocalIntelligence = (opts?: { forceRefresh?: boolean }) => this.post<T.LocalIntelligenceDiscoveryResult>(
      "/v1/node/discover", opts?.forceRefresh ? { forceRefresh: true } : undefined,);
  listWatchFolders = () => this.get<{ folders: T.WatchFolderConfig[] }>("/v1/watch/folders");
  addWatchFolder = (input: { serverId: string; spaceSlug: string; localDir: string; remotePrefix?: string;
    syncMode?: T.WatchFolderSyncMode; maxFileBytes?: number; stabilityWindowMs?: number; enabled?: boolean;
  }) => this.post<T.WatchFolderConfig>("/v1/watch/folders", input);
  deleteWatchFolder = (id: string) => this.del<{ deleted: boolean }>(`/v1/watch/folders/${enc(id)}`);
  syncWatchFolder = (id: string) => this.post<T.WatchFolderSyncResult>(`/v1/watch/folders/${enc(id)}/sync`);
  toggleWatchFolder = (id: string, enabled: boolean) =>
    this.post<T.WatchFolderConfig>(`/v1/watch/folders/${enc(id)}/toggle`, { enabled });
  getTencentMeetingWatchPreset = () => this.get<T.WatchFolderPreset>("/v1/watch/presets/tencent-meeting");
  getCompanionStatus = (serverId?: string) =>
    this.get<T.CompanionStatus>(serverId ? `/v1/companion/status?serverId=${enc(serverId)}` : "/v1/companion/status");
  syncCompanion = (input?: T.CompanionSyncInput) => this.post<T.CompanionSyncResult>("/v1/companion/sync", input ?? {});
  unsyncCompanion = (targets?: readonly string[]) =>
    this.post<T.CompanionSyncResult>("/v1/companion/unsync", targets ? { targets } : {});
  startLocalRun = (input: T.LocalRunStartInput) => this.post<T.LocalRunStartResult>("/v1/runs/start", input);
  steerLocalRun = (runId: string, prompt: string, mode = "steer") =>
    this.post<{ ok: boolean }>(`/v1/runs/${enc(runId)}/steer`, { prompt, mode });
  cancelLocalRun = (runId: string, reason?: string) =>
    this.post<{ ok: boolean; cancelled: boolean }>(`/v1/runs/${enc(runId)}/cancel`, reason ? { reason } : {});
  respondLocalPermission = (input: T.LocalPermissionResponseInput) =>
    this.post<{ ok: boolean }>(`/v1/runs/${enc(input.runId)}/permission`, input);
  listAudioDevices = () => this.get<{ devices: T.AudioDeviceInfo[] }>("/v1/audio/devices");
  getAudioStatus = () => this.get<T.NativeRecordingStatus>("/v1/audio/status");
  listMeetingSessions = () =>
    this.get<{ sessions: T.DetectedMeetingSession[]; autoRecordStarted: false }>("/v1/audio/meeting-sessions");
  startNativeRecording = (serverId: string, input: T.NativeRecordingStartInput) =>
    this.post<T.NativeRecordingStatus>("/v1/audio/start", { serverId, ...(input.title ? { title: input.title } : {}),
      ...(input.spaceSlug ? { spaceSlug: input.spaceSlug } : {}),
      ...(input.deviceName ? { deviceName: input.deviceName } : {}), captureMode: input.captureMode ?? "mic",
      encodeFlac: Boolean(input.encodeFlac), consentMode: input.consentMode ?? "explicit_banner",
      enableCrossMeetingVoiceprint: false,
      ...(input.targetProcessBundleId ? { targetProcessBundleId: input.targetProcessBundleId } : {}), });
  stopNativeRecording = () => this.post<T.NativeRecordingStopResult>("/v1/audio/stop");
  listSpooledAudio = (serverId: string) =>
    this.get<{ entries: T.SpooledAudioEntry[] }>(`/v1/audio/spool/${enc(serverId)}`);
  chunkSpooledAudio = (serverId: string, id: string, opts?: { targetMs?: number; maxMs?: number }) =>
    this.post<{ segments: T.AudioSegmentChunk[] }>(`/v1/audio/spool/${enc(serverId)}/${enc(id)}/segments`, opts ?? {});
  retrySpooledAudio = (serverId: string, id: string, opts?: { chunkThresholdBytes?: number; cookieHeader?: string }) =>
    this.post<T.EdgeRetrySpooledAudioResult>(`/v1/audio/spool/${enc(serverId)}/${enc(id)}/retry`, opts ?? {}, 300_000);
  deleteSpooledAudio = (serverId: string, id: string) =>
    this.del<{ deleted: boolean }>(`/v1/audio/spool/${enc(serverId)}/${enc(id)}`);
  getDiagnosticsPreferences = () => this.get<T.DiagnosticsPreferencesIPC>("/v1/diagnostics/preferences");
  updateDiagnosticsPreferences = (patch: T.DiagnosticsPreferencesPatchIPC) =>
    this.requestJson<T.DiagnosticsPreferencesIPC>("PATCH", "/v1/diagnostics/preferences", patch);
  resetDiagnosticsId = () => this.post<T.DiagnosticsPreferencesIPC>("/v1/diagnostics/reset-id");
  listPendingCrashes = () => this.get<{ crashes: T.PendingCrashReportIPC[] }>("/v1/diagnostics/crashes/pending");
  recordCrash = (input: T.RecordCrashInputIPC) =>
    this.post<{ ok: boolean; recorded: boolean; crash: T.PendingCrashReportIPC | null }>(
      "/v1/diagnostics/crashes/record", input,);
  submitPendingCrash = (id: string, input?: T.SubmitCrashInputIPC) =>
    this.post<T.SubmitCrashResultIPC>(`/v1/diagnostics/crashes/${enc(id)}/submit`, input ?? {});
  dismissPendingCrash = (id: string) =>
    this.del<{ ok: boolean; dismissed: boolean }>(`/v1/diagnostics/crashes/${enc(id)}`);
  submitFeedback = (input: T.FeedbackSubmitInputIPC) =>
    this.post<T.FeedbackSubmitResultIPC>("/v1/diagnostics/feedback", input, 30_000);
  flushTelemetry = (counts?: Record<string, number>, force?: boolean) =>
    this.post<{ ok: boolean; sent: boolean; reason?: string }>(
      "/v1/diagnostics/telemetry/flush", counts || force ? { counts: counts ?? {}, force: Boolean(force) } : {},); }

const FALLBACK_HOME_RE = new RegExp("(?:/" + "Users|/home)/[^/\\s\"'<>`:]+/", "g");
const FALLBACK_WIN_HOME_RE = new RegExp("[A-Za-z]:\\\\\\\\" + "Users\\\\\\\\[^\\\\\\\\\\s\"'<>`:]+\\\\\\\\", "g");
const TOKEN_REDACT_RE =
  /\b(?:fdb(?:node)?_[A-Za-z0-9_-]{12,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;

export const sanitizeFallbackText = (s: string): string =>
  s.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [REDACTED]").replace(TOKEN_REDACT_RE, "[REDACTED_TOKEN]")
    .replace(FALLBACK_HOME_RE, "<HOME>/").replace(FALLBACK_WIN_HOME_RE, "<HOME>/");

export function recordFallbackCrashFile(dir: string, appVersion: string, input: T.RecordCrashInputIPC,
): T.PendingCrashReportIPC { const crashId = crypto.randomUUID();
  const msg = sanitizeFallbackText(String(input.message || "unexpected desktop error")).slice(0, 4096);
  const stack = input.stackTrace ? sanitizeFallbackText(String(input.stackTrace)).slice(0, 65_536) : undefined;
  const fpSeed = `${input.source}\n${msg.split("\n", 1)[0] ?? ""}`;
  const fingerprint = crypto.createHash("sha256").update(fpSeed).digest("hex").slice(0, 16);
  const metaEntries = input.metadata
    ? Object.entries(input.metadata).slice(0, 16).map(([k, v]) => [k, sanitizeFallbackText(String(v)).slice(0, 512)])
    : null;
  const rep: T.PendingCrashReportIPC = {
    crashId, fingerprint, source: input.source || "electron_main", appVersion, os: process.platform, arch: process.arch,
    message: msg, ...(stack ? { stackTrace: stack } : {}), occurredAt: new Date().toISOString(),
    ...(metaEntries ? { metadata: Object.fromEntries(metaEntries) } : {}), };
  try { fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(dir, `pending-${crashId}.json`), JSON.stringify(rep, null, 2), { mode: 0o600 });
  } catch { /* ignore */ }
  return rep; }

export function readFallbackCrashFiles(dir: string): T.PendingCrashReportIPC[] { if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => f.startsWith("pending-") && f.endsWith(".json")).flatMap((f) => {
    const p = path.join(dir, f);
    try { return fs.lstatSync(p).isFile() ? [JSON.parse(fs.readFileSync(p, "utf8")) as T.PendingCrashReportIPC] : []; }
    catch { return []; } }).sort((a, b) => b.occurredAt.localeCompare(a.occurredAt)); }

export async function drainFallbackCrashFiles(dir: string, edge: EdgeSupervisor): Promise<void> {
  if (typeof edge.recordCrash !== "function" || !fs.existsSync(dir)) return;
  for (const f of fs.readdirSync(dir).filter((n) => n.startsWith("pending-") && n.endsWith(".json"))) {
    const p = path.join(dir, f); try { if (!fs.lstatSync(p).isFile()) continue;
      const rep = JSON.parse(fs.readFileSync(p, "utf8")) as Partial<T.PendingCrashReportIPC>; await edge.recordCrash({
        source: rep.source || "electron_main", message: rep.message || "unexpected crash",
        ...(rep.stackTrace ? { stackTrace: rep.stackTrace } : {}),
        ...(rep.appVersion ? { appVersion: rep.appVersion } : {}),...(rep.metadata ? { metadata: rep.metadata } : {}),
      });
      fs.unlinkSync(p); } catch { /* retry next startup */ } } }

export function writeOfflineFeedbackBundle(opts: {
  exportPath: string; appVersion: string; category: string; message: string;
  contact?: string; includeDiagnostics: boolean; crashDir: string; logTail: readonly string[];
}): T.FeedbackSubmitResultIPC { const feedbackId = crypto.randomUUID();
  const bundle = {
    bundleKind: "fdbase_offline_feedback_bundle", wireVersion: "v1", generatedAt: new Date().toISOString(),
    feedbackId, category: opts.category, message: sanitizeFallbackText(opts.message),
    ...(opts.contact ? { contact: opts.contact } : {}), includeDiagnostics: opts.includeDiagnostics,
    ...(opts.includeDiagnostics ? {
      diagnosticsSummary: { appVersion: opts.appVersion, os: process.platform, arch: process.arch },
      recentCrashes: readFallbackCrashFiles(opts.crashDir).slice(0, 5), logTail: opts.logTail.map(sanitizeFallbackText),
    } : {}), };
  fs.writeFileSync(opts.exportPath, JSON.stringify(bundle, null, 2), { mode: 0o600 });
  return { ok: true, feedbackId, offlineExported: true, exportedPath: opts.exportPath }; }

export function parseSemVer(raw: string): { major: number; minor: number; patch: number; pre: string[] } | null {
  const m = raw.trim().replace(/^v/i, "").split("+", 1)[0]?.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
  return m ? { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ? m[4].split(".") : [] } : null;
}

export function compareSemVer(a: string, b: string): number | null { const [pa, pb] = [parseSemVer(a), parseSemVer(b)];
  if (!pa || !pb) return null;
  for (const [x, y] of [[pa.major, pb.major], [pa.minor, pb.minor], [pa.patch, pb.patch]] as const) {
    if (x !== y) return x < y ? -1 : 1; }
  if (!pa.pre.length || !pb.pre.length) return pa.pre.length === pb.pre.length ? 0 : pa.pre.length ? -1 : 1;
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) { const [sa, sb] = [pa.pre[i], pb.pre[i]];
    if (sa === undefined) return -1; if (sb === undefined) return 1; if (sa === sb) continue;
    const [na, nb] = [/^\d+$/.test(sa), /^\d+$/.test(sb)];
    return na && nb ? (Number(sa) < Number(sb) ? -1 : 1) : na !== nb ? (na ? -1 : 1) : sa < sb ? -1 : 1; }
  return 0; }

export const classifyVersionSkew = (desktopVer: string, minDesktopVer?: string, hardBlockBelow?: string,
): T.VersionSkewStatus => hardBlockBelow && compareSemVer(desktopVer, hardBlockBelow) === -1 ? "hard_blocked"
    : minDesktopVer && compareSemVer(desktopVer, minDesktopVer) === -1 ? "soft_update_recommended" : "compatible";

export function hasBinOnHost(bin: string): boolean { const isWin = process.platform === "win32";
  const exts = isWin ? [".exe", ".cmd", ".bat", ""] : [""];
  const home = os.homedir();
  const extra = isWin
    ? [] : ["/opt/homebrew/bin", "/usr/local/bin", path.join(home, ".orbstack/bin"), path.join(home, ".local/bin")];
  for (const d of [...(process.env["PATH"] || "").split(path.delimiter), ...extra].filter(Boolean)) {
    for (const ext of exts) {
      try { fs.accessSync(path.join(d, bin + ext), isWin ? fs.constants.F_OK : fs.constants.X_OK); return true; }
      catch { /* next dir */ } } }
  return false; }

export async function probeFdbaseOrigin(opts: {
  url: string; fetchFn: typeof globalThis.fetch; desktopVersion: string; allowLoopbackHttp: boolean; timeoutMs?: number;
}): Promise<T.ServerProbeResult> { const { url, fetchFn, desktopVersion, allowLoopbackHttp } = opts;
  const t0 = Date.now();
  const reqInit = { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000) };
  try { let res = await fetchFn(`${url}/api/v1/capabilities`, reqInit);
    if (!res.ok) res = await fetchFn(`${url}/api/v1/health`, reqInit);
    if (res.url && !isAllowedNavigation(res.url, url)) { return {
        ok: false, reachable: false, healthy: false, url, latencyMs: Date.now() - t0,
        errorCode: "ORIGIN_MISMATCH", rawDetail: "redirect_origin_mismatch", }; }
    const b = (await res.json().catch(() => ({}))) as Record<string, string | undefined>;
    const [serverVersion, minDesktopVersion, hardBlockBelow] = [b["server_version"] || b["version"],
      b["min_desktop_version"]?.trim() || undefined, b["hard_block_below"]?.trim() || undefined,];
    const feedOpts = { allowLoopbackHttp };
    const rawFeed = normalizeUpdateFeedUrl(b["desktop_update_feed_url"], feedOpts);
    const desktopUpdateFeedUrl = rawFeed && isAllowedServerFeedUrl(rawFeed, url, feedOpts) ? rawFeed : undefined;
    const versionSkew = res.ok ? classifyVersionSkew(desktopVersion, minDesktopVersion, hardBlockBelow) : undefined;
    return { ok: res.ok, reachable: true, healthy: res.ok, url, status: res.status, latencyMs: Date.now() - t0,
      ...(b["brand_name"] ? { brandName: b["brand_name"] } : {}),
      ...(serverVersion ? { version: serverVersion, serverVersion } : {}),
      ...(minDesktopVersion ? { minDesktopVersion } : {}), ...(hardBlockBelow ? { hardBlockBelow } : {}),
      ...(desktopUpdateFeedUrl ? { desktopUpdateFeedUrl } : {}), ...(versionSkew ? { versionSkew } : {}),
      ...(!res.ok ? { errorCode: `HTTP_${res.status}` as T.DesktopErrorCode, rawDetail: `HTTP ${res.status}` } : {}), };
  } catch (err) {
    type ErrShape = { message?: string; code?: string;
      cause?: { code?: string; message?: string; errors?: Array<{ code?: string; message?: string }> }; };
    const e = err as ErrShape; const sub = (e?.cause?.errors ?? []).flatMap((x) => [x?.code, x?.message]);
    const nested = [e?.code, e?.message, e?.cause?.code, e?.cause?.message, ...sub].filter(Boolean).join(" ");
    const msg = e?.cause?.message || (err instanceof Error ? err.message : String(err));
    const certError = /cert|tls|ssl|self[- ]signed|unable to verify|DEPTH_ZERO_SELF_SIGNED|ERR_TLS/i.test(nested);
    const errorCode: T.DesktopErrorCode = certError ? "CERT_SELF_SIGNED" : /ECONNREFUSED/i.test(nested) ? "ECONNREFUSED"
      : /ENOTFOUND|EAI_AGAIN/i.test(nested) ? "ENOTFOUND"
      : /timeout|abort|ETIMEDOUT/i.test(nested) ? "TIMEOUT" : "SERVER_UNREACHABLE";
    return { ok: false, reachable: false, healthy: false, url, latencyMs: Date.now() - t0,
      errorCode, rawDetail: msg, certError, }; } }
