/**
 * Rust `fdbase-edge` Sidecar Supervisor:
 * - Resolves binary (`FDBASE_EDGE_BIN` -> `Contents/Helpers/fdbase-edge` / `resources/bin/` -> `../edge/target/{release,debug}/`).
 * - Generates CSPRNG 256-bit IPC token via first-line `stdin` JSON (NEVER `argv`), keeping `stdin` open (NEVER `unref()`).
 * - Uses Node built-in `node:http` (`socketPath`) for UDS & Windows Named Pipe HTTP/1.1 + `/v1/events` SSE.
 * - Strictly enforces `sidecar_version === appVersion` on startup and shuts down via `/v1/shutdown` + 3s timeout kill.
 */
import { type ChildProcess, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import type {
  AudioDeviceInfo, CompanionStatus, CompanionSyncInput, CompanionSyncResult, ComputeNodeSnapshot, DesktopErrorCode,
  LocalCapabilities, LocalIntelligenceDiscoveryResult, LocalPermissionResponseInput, LocalRunEvent,
  LocalRunStartInput, LocalRunStartResult, NativeRecordingStartInput, NativeRecordingStatus,
  NativeRecordingStopResult, NodeBindingStatus, RecordingLevelFrame, ServerCertInspectionResult,
  SpooledAudioEntry, WatchFolderConfig, WatchFolderSyncResult,
} from "./ipc-types.js";

export const EDGE_PROTOCOL_VERSION = 1;
export const DEFAULT_IPC_MAX_SOCKETS = 8;
export const DEFAULT_AUDIO_LEVEL_THROTTLE_MS = 50;
export const DEFAULT_LOCAL_RUN_EVENT_BATCH_MS = 16;
const DEFAULT_SHUTDOWN_TIMEOUT_MS = 3_000;
const DEFAULT_READY_TIMEOUT_MS = 10_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

export interface EdgeReadyAnnouncement { readonly ready: boolean; readonly ipc: string; readonly protocol_version: number; readonly app_version: string; readonly sidecar_version: string; }
export interface EdgeHealthResponse { readonly status: string; readonly protocol_version: number; readonly app_version: string; readonly sidecar_version: string; readonly tls_provider: string; readonly credential_backend: string; }
export interface EdgeEventMessage { readonly kind: string; readonly timestamp: string; readonly payload: unknown; }
export interface EdgeSupervisorOptions {
  readonly appVersion: string; readonly dataDir: string; readonly ipcPath?: string; readonly binaryPath?: string;
  readonly fileKeystore?: boolean; readonly strictVersionCheck?: boolean; readonly readyTimeoutMs?: number;
  readonly shutdownTimeoutMs?: number; readonly ipcMaxSockets?: number; readonly audioLevelThrottleMs?: number;
  readonly localRunEventBatchMs?: number; readonly isPackaged?: boolean;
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
  candidates.push(
    path.resolve(desktopRoot, "..", "edge", "target", "release", exeName),
    path.resolve(desktopRoot, "..", "edge", "target", "debug", exeName),
  );
  return candidates.find((c) => fs.existsSync(c)) ?? candidates[0] ?? exeName;
}

export class EdgeIpcError extends Error {
  readonly statusCode: number;
  readonly errorCode: DesktopErrorCode;
  readonly rawDetail: string;
  constructor(statusCode: number, rawDetail: string) {
    const errorCode: DesktopErrorCode = statusCode === 404 ? "SERVER_NOT_FOUND" : (`HTTP_${statusCode}` as DesktopErrorCode);
    super(`[${errorCode}] ${rawDetail}`);
    this.name = "EdgeIpcError";
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.rawDetail = rawDetail;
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
  private shuttingDown = false;
  private exitPromise: Promise<number | null> | null = null;
  private readonly eventListeners = new Set<(ev: EdgeEventMessage) => void>();
  private readonly audioLevelListeners = new Set<(frame: RecordingLevelFrame) => void>();
  private readonly localRunEventListeners = new Set<(ev: LocalRunEvent) => void>();

  // High-frequency SSE coalescing buffers (audio_level ~20Hz, local_run_event delta ~60Hz)
  private lastAudioLevelEmitAt = 0;
  private pendingAudioLevel: RecordingLevelFrame | null = null;
  private audioLevelTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingLocalRunEvents: LocalRunEvent[] = [];
  private localRunEventTimer: ReturnType<typeof setTimeout> | null = null;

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
  private subscribe<T>(set: Set<(v: T) => void>, listener: (v: T) => void): () => void { set.add(listener); return () => set.delete(listener); }
  onEvent(listener: (ev: EdgeEventMessage) => void): () => void { return this.subscribe(this.eventListeners, listener); }
  onAudioLevel(listener: (frame: RecordingLevelFrame) => void): () => void { return this.subscribe(this.audioLevelListeners, listener); }
  onLocalRunEvent(listener: (ev: LocalRunEvent) => void): () => void { return this.subscribe(this.localRunEventListeners, listener); }

  async start(): Promise<EdgeHealthResponse> {
    if (this.isRunning && this.healthInfo) return this.healthInfo;
    const binPath = resolveEdgeBinaryPath(this.opts.binaryPath, { isPackaged: this.opts.isPackaged });
    if (!fs.existsSync(binPath)) throw new Error(`fdbase-edge binary not found at "${binPath}"`);

    fs.mkdirSync(this.opts.dataDir, { recursive: true });
    this.shuttingDown = false;
    const token = crypto.randomBytes(32).toString("hex");
    this.ipcToken = token;

    const args = ["--data-dir", this.opts.dataDir, ...(this.opts.ipcPath ? ["--ipc-path", this.opts.ipcPath] : []), ...(this.opts.fileKeystore ? ["--file-keystore"] : [])];
    const child = spawn(binPath, args, { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    this.child = child;
    this.exitPromise = new Promise<number | null>((resolve) => { child.once("exit", (code) => { if (!this.shuttingDown) this.cleanupSse(); resolve(code); }); });
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (c: string) => { if (c.trim()) this.opts.logger?.info(`[fdbase-edge] ${c.trim()}`); });
    if (!child.stdin || !child.stdout) { await this.forceKill(); throw new Error("fdbase-edge spawned without stdin/stdout pipes"); }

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
      this.connectSse();
      return health;
    } catch (err) { await this.shutdown(); throw err; }
  }

  private waitForReadyLine(child: ChildProcess, timeoutMs: number): Promise<EdgeReadyAnnouncement> {
    return new Promise((resolve, reject) => {
      let buf = "";
      let settled = false;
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
        if (nl < 0) return;
        try {
          const parsed = JSON.parse(buf.slice(0, nl).trim()) as Partial<EdgeReadyAnnouncement>;
          if (parsed.ready === true && typeof parsed.ipc === "string" && parsed.ipc) done(undefined, parsed as EdgeReadyAnnouncement);
          else done(new Error(`Unexpected fdbase-edge ready payload: ${buf.slice(0, nl)}`));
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

  requestJson<T>(method: string, urlPath: string, body?: unknown, authenticated = true, timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS): Promise<T> {
    const sock = this.socketPath;
    if (!sock) return Promise.reject(new Error("[EDGE_UNAVAILABLE] IPC socket not initialized"));
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;
    const headers: Record<string, string | number> = { Host: "localhost", Accept: "application/json" };
    if (authenticated) {
      if (!this.ipcToken) return Promise.reject(new Error("[EDGE_UNAVAILABLE] Missing IPC token"));
      headers["Authorization"] = `Bearer ${this.ipcToken}`;
    }
    if (payload) { headers["Content-Type"] = "application/json"; headers["Content-Length"] = payload.byteLength; }

    return new Promise<T>((resolve, reject) => {
      const req = http.request({ agent: this.ensureIpcAgent(), socketPath: sock, path: urlPath, method, headers }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer | string) => chunks.push(typeof c === "string" ? Buffer.from(c) : c));
        res.on("end", () => {
          const status = res.statusCode ?? 500;
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: unknown = {};
          if (text.trim()) { try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; } }
          if (status >= 200 && status < 300) resolve(parsed as T);
          else {
            const p = parsed as { error?: string; message?: string };
            reject(new EdgeIpcError(status, p.error || p.message || `Edge IPC ${method} ${urlPath} failed (${status})`));
          }
        });
      });
      req.setTimeout(timeoutMs, () => req.destroy(new Error(`[TIMEOUT] Edge IPC ${method} ${urlPath}`)));
      req.once("error", reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  private connectSse(): void {
    this.cleanupSse();
    if (this.shuttingDown || !this.socketPath || !this.ipcToken) return;
    const req = http.request(
      { agent: false, socketPath: this.socketPath, path: "/v1/events", method: "GET", headers: { Host: "localhost", Accept: "text/event-stream", Authorization: `Bearer ${this.ipcToken}` } },
      (res) => {
        if ((res.statusCode ?? 500) !== 200) { res.resume(); this.scheduleSseReconnect(); return; }
        let buf = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          buf += chunk;
          let idx = buf.indexOf("\n\n");
          while (idx >= 0) {
            this.handleSseBlock(buf.slice(0, idx));
            buf = buf.slice(idx + 2);
            idx = buf.indexOf("\n\n");
          }
        });
        res.on("end", () => this.scheduleSseReconnect());
        res.on("error", () => this.scheduleSseReconnect());
      },
    );
    req.on("error", () => this.scheduleSseReconnect());
    req.end();
    this.sseReq = req;
  }

  /** Dispatches a single parsed Edge SSE event (publicly testable for throttling/coalescing verification). */
  dispatchEdgeEvent(ev: EdgeEventMessage): void {
    for (const fn of this.eventListeners) fn(ev);
    if (ev.kind === "audio_level" && ev.payload && typeof ev.payload === "object") this.enqueueAudioLevel(ev.payload as RecordingLevelFrame);
    else if (ev.kind === "local_run_event" && ev.payload && typeof ev.payload === "object") this.enqueueLocalRunEvent(ev.payload as LocalRunEvent);
  }

  private enqueueAudioLevel(frame: RecordingLevelFrame): void {
    if (this.audioLevelListeners.size === 0) return;
    const intervalMs = this.opts.audioLevelThrottleMs ?? DEFAULT_AUDIO_LEVEL_THROTTLE_MS;
    const elapsed = Date.now() - this.lastAudioLevelEmitAt;
    if (intervalMs <= 0 || (elapsed >= intervalMs && !this.audioLevelTimer)) {
      this.lastAudioLevelEmitAt = Date.now();
      for (const fn of this.audioLevelListeners) fn(frame);
      return;
    }
    this.pendingAudioLevel = frame;
    if (!this.audioLevelTimer) {
      this.audioLevelTimer = setTimeout(() => {
        this.audioLevelTimer = null;
        const latest = this.pendingAudioLevel;
        this.pendingAudioLevel = null;
        if (latest) { this.lastAudioLevelEmitAt = Date.now(); for (const fn of this.audioLevelListeners) fn(latest); }
      }, Math.max(1, intervalMs - elapsed));
      this.audioLevelTimer.unref();
    }
  }

  private isCoalescableRunDelta(ev: LocalRunEvent): boolean {
    const k = (ev.kind ?? ev.type ?? "").toLowerCase();
    return (k === "delta" || k === "text_delta" || k === "output_delta" || k === "stdout" || k === "assistant_delta" || (!k && typeof ev.delta === "string"))
      && (typeof ev.delta === "string" || typeof ev.text === "string" || typeof ev.content === "string");
  }

  private enqueueLocalRunEvent(ev: LocalRunEvent): void {
    if (this.localRunEventListeners.size === 0) return;
    const batchMs = this.opts.localRunEventBatchMs ?? DEFAULT_LOCAL_RUN_EVENT_BATCH_MS;
    if (batchMs <= 0 || !this.isCoalescableRunDelta(ev)) { this.flushLocalRunEvents(); for (const fn of this.localRunEventListeners) fn(ev); return; }
    const last = this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1];
    if (last && last.runId === ev.runId && last.kind === ev.kind && last.type === ev.type) {
      this.pendingLocalRunEvents[this.pendingLocalRunEvents.length - 1] = {
        ...last,
        ...(ev.seq !== undefined ? { seq: ev.seq } : {}), ...(ev.timestamp !== undefined ? { timestamp: ev.timestamp } : {}),
        ...(typeof last.delta === "string" || typeof ev.delta === "string" ? { delta: `${last.delta ?? ""}${ev.delta ?? ""}` } : {}),
        ...(typeof last.text === "string" || typeof ev.text === "string" ? { text: `${last.text ?? ""}${ev.text ?? ""}` } : {}),
        ...(typeof last.content === "string" || typeof ev.content === "string" ? { content: `${last.content ?? ""}${ev.content ?? ""}` } : {}),
      };
    } else this.pendingLocalRunEvents.push(ev);
    if (!this.localRunEventTimer) {
      this.localRunEventTimer = setTimeout(() => { this.localRunEventTimer = null; this.flushLocalRunEvents(); }, batchMs);
      this.localRunEventTimer.unref();
    }
  }

  private flushLocalRunEvents(): void {
    if (this.localRunEventTimer) { clearTimeout(this.localRunEventTimer); this.localRunEventTimer = null; }
    if (this.pendingLocalRunEvents.length === 0) return;
    const batch = this.pendingLocalRunEvents;
    this.pendingLocalRunEvents = [];
    for (const ev of batch) for (const fn of this.localRunEventListeners) fn(ev);
  }

  private handleSseBlock(block: string): void {
    const dataLines = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart());
    if (dataLines.length === 0) return;
    try { this.dispatchEdgeEvent(JSON.parse(dataLines.join("\n")) as EdgeEventMessage); } catch { /* ignore keepalive */ }
  }

  private scheduleSseReconnect(): void {
    if (this.shuttingDown || !this.isRunning || this.sseReconnectTimer) return;
    this.sseReconnectTimer = setTimeout(() => { this.sseReconnectTimer = null; this.connectSse(); }, 500);
    this.sseReconnectTimer.unref();
  }

  private cleanupSse(): void {
    for (const t of [this.sseReconnectTimer, this.audioLevelTimer, this.localRunEventTimer]) if (t) clearTimeout(t);
    this.sseReconnectTimer = this.audioLevelTimer = this.localRunEventTimer = null;
    this.pendingAudioLevel = null;
    this.pendingLocalRunEvents = [];
    if (this.sseReq) { try { this.sseReq.destroy(); } catch { /* ignore */ } this.sseReq = null; }
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    const child = this.child;
    const exitWait = this.exitPromise;
    if (!child) { this.cleanupSse(); this.destroyIpcAgent(); return; }

    // Send /v1/shutdown BEFORE closing SSE so active subscribers receive the shutdown event cleanly.
    if (child.exitCode === null && this.socketPath && this.ipcToken) {
      try { await this.requestJson("POST", "/v1/shutdown", undefined, true, 1_000); } catch { /* exiting */ }
    }
    this.destroyIpcAgent();
    try { child.stdin?.end(); } catch { /* ignore */ }

    const timeoutMs = this.opts.shutdownTimeoutMs ?? DEFAULT_SHUTDOWN_TIMEOUT_MS;
    if (child.exitCode === null && exitWait) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const exited = await Promise.race([
        exitWait.then(() => true),
        new Promise<boolean>((r) => { timer = setTimeout(() => r(false), timeoutMs); }),
      ]);
      if (timer) clearTimeout(timer);
      if (!exited) await this.forceKill();
    }

    this.cleanupSse();
    this.child = this.ipcToken = this.socketPath = this.healthInfo = this.exitPromise = null;
  }

  private async forceKill(): Promise<void> {
    const child = this.child;
    if (!child || child.exitCode !== null) return;
    try { child.kill("SIGTERM"); } catch { /* ignore */ }
    await Promise.race([this.exitPromise ?? Promise.resolve(null), new Promise((r) => setTimeout(r, 500))]);
    if (child.exitCode === null) { try { child.kill("SIGKILL"); } catch { /* ignore */ } }
  }

  // Typed /v1/* IPC Proxies
  getHealth = () => this.requestJson<EdgeHealthResponse>("GET", "/health", undefined, false);
  listServers = () => this.requestJson<{ servers: unknown[] }>("GET", "/v1/servers");
  addServer = (req: { id?: string; name: string; url: string; apiToken?: string; pinnedCertSpkiSha256?: string }) => this.requestJson<unknown>("POST", "/v1/servers", req);
  deleteServer = (id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/servers/${encodeURIComponent(id)}`);
  inspectCert = (url: string, timeoutMs = 5_000) => this.requestJson<ServerCertInspectionResult>("POST", "/v1/servers/inspect-cert", { url, timeoutMs });
  getNodeStatus = () => this.requestJson<{ taskExecutor: Record<string, unknown>; computeNode: unknown }>("GET", "/v1/node/status");
  bindNode = (req: { serverId: string; serverUrl?: string; slug: string; nodeToken: string; pinnedCertSpkiSha256?: string }) => this.requestJson<NodeBindingStatus>("POST", "/v1/node/bind", req);
  getNodeBinding = (serverId?: string) => this.requestJson<NodeBindingStatus>("GET", serverId ? `/v1/node/binding?serverId=${encodeURIComponent(serverId)}` : "/v1/node/binding");
  setNodeEnabled = (enabled: boolean, serverId?: string) => this.requestJson<ComputeNodeSnapshot & { wsState?: string }>("POST", "/v1/node/enabled", { enabled, ...(serverId ? { serverId } : {}) });
  setLocalCapabilities = (caps: LocalCapabilities) => this.requestJson<{ ok: boolean; localCapabilities: LocalCapabilities }>("POST", "/v1/node/capabilities", caps);
  setAllowedRoots = (allowedRoots: readonly string[]) => this.requestJson<{ ok: boolean; allowedRoots: string[] }>("POST", "/v1/node/allowed-roots", { allowedRoots });
  discoverLocalIntelligence = (opts?: { forceRefresh?: boolean }) => this.requestJson<LocalIntelligenceDiscoveryResult>("POST", "/v1/node/discover", opts?.forceRefresh ? { forceRefresh: true } : undefined);
  listWatchFolders = () => this.requestJson<{ folders: WatchFolderConfig[] }>("GET", "/v1/watch/folders");
  addWatchFolder = (input: { serverId: string; spaceSlug: string; localDir: string; remotePrefix?: string; enabled?: boolean }) => this.requestJson<WatchFolderConfig>("POST", "/v1/watch/folders", input);
  deleteWatchFolder = (id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/watch/folders/${encodeURIComponent(id)}`);
  syncWatchFolder = (id: string) => this.requestJson<WatchFolderSyncResult>("POST", `/v1/watch/folders/${encodeURIComponent(id)}/sync`);
  toggleWatchFolder = (id: string, enabled: boolean) => this.requestJson<WatchFolderConfig>("POST", `/v1/watch/folders/${encodeURIComponent(id)}/toggle`, { enabled });
  getCompanionStatus = (serverId?: string) => this.requestJson<CompanionStatus>("GET", serverId ? `/v1/companion/status?serverId=${encodeURIComponent(serverId)}` : "/v1/companion/status");
  syncCompanion = (input?: CompanionSyncInput) => this.requestJson<CompanionSyncResult>("POST", "/v1/companion/sync", input ?? {});
  unsyncCompanion = (targets?: readonly string[]) => this.requestJson<CompanionSyncResult>("POST", "/v1/companion/unsync", targets ? { targets } : {});
  startLocalRun = (input: LocalRunStartInput) => this.requestJson<LocalRunStartResult>("POST", "/v1/runs/start", input);
  steerLocalRun = (runId: string, prompt: string, mode = "steer") => this.requestJson<{ ok: boolean }>("POST", `/v1/runs/${encodeURIComponent(runId)}/steer`, { prompt, mode });
  cancelLocalRun = (runId: string, reason?: string) => this.requestJson<{ ok: boolean; cancelled: boolean }>("POST", `/v1/runs/${encodeURIComponent(runId)}/cancel`, reason ? { reason } : {});
  respondLocalPermission = (input: LocalPermissionResponseInput) => this.requestJson<{ ok: boolean }>("POST", `/v1/runs/${encodeURIComponent(input.runId)}/permission`, input);
  listAudioDevices = () => this.requestJson<{ devices: AudioDeviceInfo[] }>("GET", "/v1/audio/devices");
  getAudioStatus = () => this.requestJson<NativeRecordingStatus>("GET", "/v1/audio/status");
  startNativeRecording = (serverId: string, input: NativeRecordingStartInput) => this.requestJson<NativeRecordingStatus>("POST", "/v1/audio/start", { serverId, ...(input.title ? { title: input.title } : {}), ...(input.spaceSlug ? { spaceSlug: input.spaceSlug } : {}), ...(input.deviceName ? { deviceName: input.deviceName } : {}), captureMode: input.captureMode ?? "mic", encodeFlac: Boolean(input.encodeFlac) });
  stopNativeRecording = () => this.requestJson<NativeRecordingStopResult>("POST", "/v1/audio/stop");
  listSpooledAudio = (serverId: string) => this.requestJson<{ entries: SpooledAudioEntry[] }>("GET", `/v1/audio/spool/${encodeURIComponent(serverId)}`);
  deleteSpooledAudio = (serverId: string, id: string) => this.requestJson<{ deleted: boolean }>("DELETE", `/v1/audio/spool/${encodeURIComponent(serverId)}/${encodeURIComponent(id)}`);
}
