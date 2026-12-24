import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { EdgeIpcError, EdgeSupervisor, resolveEdgeBinaryPath } from "../edge-supervisor.js";

function getRealEdgeVersion(binPath: string): string {
  const out = execFileSync(binPath, ["--version"], { encoding: "utf8" }).trim();
  const parts = out.split(/\s+/);
  return parts[parts.length - 1] || "0.3.0";
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitUntil(pred: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!pred()) {
    if (Date.now() >= deadline) throw new Error("waitUntil timed out");
    await new Promise((r) => setTimeout(r, 15));
  }
}

function rawUdsRequest(socketPath: string, reqPath: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ agent: false, socketPath, path: reqPath, method: "GET", headers: { Host: "localhost", ...headers } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

test("EdgeSupervisor real-binary E2E: concurrent IPC burst, 401 auth rejection, oversized IPC response cap & re-entrant shutdown idempotency", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);
  const sidecarVer = getRealEdgeVersion(binPath);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-adv1-"));
  const ipcSock = path.join(tmpDir, "ipc", "edge.sock");
  // Configure a tight 1024-byte IPC response cap so we can trigger IPC_RESPONSE_TOO_LARGE against REAL fdbase-edge!
  const supervisor = new EdgeSupervisor({
    appVersion: sidecarVer,
    dataDir: tmpDir,
    ipcPath: ipcSock,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
    ipcMaxSockets: 8,
    maxIpcResponseBytes: 1024,
  });

  try {
    await supervisor.start();
    const pid = supervisor.pid!;
    assert.ok(pid > 0 && isPidAlive(pid));

    // 1. 401 unauthorized rejection: both missing Authorization header AND wrong Bearer token against real fdbase-edge
    await assert.rejects(
      () => supervisor.requestJson("GET", "/v1/servers", undefined, false),
      (err: unknown) => err instanceof EdgeIpcError && err.statusCode === 401,
    );
    const wrongTokRes = await rawUdsRequest(ipcSock, "/v1/servers", { Authorization: "Bearer deadbeef_wrong_token" });
    assert.equal(wrongTokRes.status, 401, "Real fdbase-edge MUST reject wrong Bearer token with 401");

    // 2. Concurrent IPC burst (16 parallel requests over keep-alive UDS http.Agent)
    const burst = await Promise.all(
      Array.from({ length: 16 }, (_, i) =>
        i % 4 === 0
          ? supervisor.getHealth()
          : i % 4 === 1
            ? supervisor.getNodeStatus()
            : i % 4 === 2
              ? supervisor.listWatchFolders()
              : supervisor.getAudioStatus(),
      ),
    );
    assert.equal(burst.length, 16);

    // 3. Oversized IPC response cap rejection against real fdbase-edge (add 10 servers so /v1/servers > 1024 bytes)
    await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        supervisor.addServer({
          id: `srv-cap-${i}`,
          name: `Capacity Test Workspace Server Number ${i} With Extra Padding`,
          url: `https://box-${i}.capacity.example.com`,
        }),
      ),
    );
    await assert.rejects(
      () => supervisor.listServers(),
      /IPC_RESPONSE_TOO_LARGE/,
      "EdgeSupervisor MUST abort oversized response from real fdbase-edge",
    );

    // 4. Re-entrant shutdown() idempotency: concurrent calls + follow-up sequential call all resolve cleanly
    await Promise.all([supervisor.shutdown(), supervisor.shutdown(), supervisor.shutdown()]);
    await supervisor.shutdown();
    assert.equal(supervisor.isRunning, false);
    assert.equal(isPidAlive(pid), false, "Real fdbase-edge MUST leave zero orphan process after concurrent shutdown()");
  } finally {
    await supervisor.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("EdgeSupervisor real-binary E2E: SSE reconnect after forced disconnect, event coalescing burst & stderr token-scrubbing ring buffer", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);
  const sidecarVer = getRealEdgeVersion(binPath);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-adv2-"));
  const ipcSock = path.join(tmpDir, "ipc", "edge.sock");
  const supervisor = new EdgeSupervisor({
    appVersion: sidecarVer,
    dataDir: tmpDir,
    ipcPath: ipcSock,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
    sseReconnectBaseMs: 30,
    localRunEventBatchMs: 25,
    audioLevelThrottleMs: 40,
  });

  try {
    await supervisor.start();
    const liveToken = (supervisor as any).ipcToken as string;
    assert.equal(liveToken.length, 64, "Expected 256-bit hex IPC token");

    // 1. Force-destroy active SSE client request and verify automatic reconnect still receives real "shutdown" event
    await waitUntil(() => Boolean((supervisor as any).sseReq));
    const initialSseReq = (supervisor as any).sseReq as http.ClientRequest;
    initialSseReq.destroy(new Error("simulated UDS SSE drop"));
    await waitUntil(() => Boolean((supervisor as any).sseReq) && (supervisor as any).sseReq !== initialSseReq);
    // Brief pause for server-side subscriber registration after reconnect handshake
    await new Promise((r) => setTimeout(r, 80));

    // 2. High-frequency SSE event coalescing burst (multi-runId + barrier ordering + 256-item cap)
    const runEvents: Array<{ runId: string; kind?: string; delta?: string }> = [];
    const unsubRun = supervisor.onLocalRunEvent((ev) => runEvents.push({ runId: ev.runId, kind: ev.kind, delta: ev.delta }));
    for (let i = 0; i < 20; i++) {
      supervisor.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r-a", kind: "delta", delta: `a${i}` } });
    }
    for (let i = 0; i < 10; i++) {
      supervisor.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r-b", kind: "delta", delta: `b${i}` } });
    }
    // Non-coalescable barrier MUST flush r-a and r-b in exact arrival order BEFORE delivering "done"
    supervisor.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r-a", kind: "done" } });
    assert.equal(runEvents.length, 3);
    assert.equal(runEvents[0]?.runId, "r-a");
    assert.equal(runEvents[0]?.delta, Array.from({ length: 20 }, (_, i) => `a${i}`).join(""));
    assert.equal(runEvents[1]?.runId, "r-b");
    assert.equal(runEvents[1]?.delta, Array.from({ length: 10 }, (_, i) => `b${i}`).join(""));
    assert.equal(runEvents[2]?.kind, "done");
    unsubRun();

    // 3. Stderr token-scrubbing ring buffer: 50-entry cap, 2048-char truncation & zero raw token leakage
    for (let i = 0; i < 65; i++) {
      (supervisor as any).recordLog("info", `entry-${i} token=${liveToken} ${"Z".repeat(2500)}`);
    }
    const logs = supervisor.getRecentLogs();
    assert.equal(logs.length, 50, "Ring buffer MUST stay capped at 50 entries");
    for (const entry of logs) {
      assert.equal(entry.message.includes(liveToken), false, "Live 256-bit token MUST never appear in logs");
      assert.ok(entry.message.includes("[REDACTED]"));
      assert.ok(entry.message.length <= 2049, `Log entry exceeded truncation cap: ${entry.message.length}`);
    }

    // 4. Trigger real shutdown and assert reconnected SSE stream receives the "shutdown" broadcast
    const kinds: string[] = [];
    const unsubEv = supervisor.onEvent((ev) => kinds.push(ev.kind));
    await supervisor.shutdown();
    unsubEv();
    assert.ok(kinds.includes("shutdown"), `Expected real SSE shutdown event after reconnect, got ${JSON.stringify(kinds)}`);
  } finally {
    await supervisor.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("EdgeSupervisor real-binary E2E: crash auto-restart with exponential backoff cap and zero leaked orphans", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);
  const sidecarVer = getRealEdgeVersion(binPath);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-crashcap-"));
  const ipcSock = path.join(tmpDir, "ipc", "edge.sock");
  let restarts = 0;
  const seenPids: number[] = [];

  const supervisor = new EdgeSupervisor({
    appVersion: sidecarVer,
    dataDir: tmpDir,
    ipcPath: ipcSock,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
    autoRestartOnCrash: true,
    maxCrashRestarts: 2,
    crashBackoffBaseMs: 30,
    onRestarted: () => {
      restarts += 1;
      if (supervisor.pid) seenPids.push(supervisor.pid);
    },
  });

  try {
    await supervisor.start();
    const pid1 = supervisor.pid!;
    seenPids.push(pid1);
    assert.ok(isPidAlive(pid1));

    // Crash #1 -> auto-restarts with new PID #2 and working IPC
    process.kill(pid1, "SIGKILL");
    await waitUntil(() => restarts === 1 && supervisor.isRunning && supervisor.pid !== undefined && supervisor.pid !== pid1);
    const pid2 = supervisor.pid!;
    assert.equal((await supervisor.getHealth()).status, "ok");

    // Crash #2 -> auto-restarts with new PID #3 (backoff doubles)
    process.kill(pid2, "SIGKILL");
    await waitUntil(() => restarts === 2 && supervisor.isRunning && supervisor.pid !== undefined && supervisor.pid !== pid2);
    const pid3 = supervisor.pid!;
    assert.equal((await supervisor.getHealth()).status, "ok");

    // Crash #3 -> exceeds maxCrashRestarts (2): stops restarting and records exhaustion log
    process.kill(pid3, "SIGKILL");
    await waitUntil(() => supervisor.getRecentLogs().some((l) => l.message.includes("crash restart budget exhausted")));
    assert.equal(restarts, 2);
    assert.equal(supervisor.isRunning, false);

    // Every previously spawned real fdbase-edge PID must be dead (0 orphans)
    for (const p of seenPids) {
      assert.equal(isPidAlive(p), false, `Orphan fdbase-edge PID ${p} still alive`);
    }
  } finally {
    await supervisor.shutdown();
    for (const p of seenPids) {
      if (isPidAlive(p)) { try { process.kill(p, "SIGKILL"); } catch {} }
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
