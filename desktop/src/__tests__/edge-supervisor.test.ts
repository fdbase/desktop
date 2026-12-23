import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  EDGE_PROTOCOL_VERSION,
  EdgeIpcError,
  EdgeSupervisor,
  resolveEdgeBinaryPath,
} from "../edge-supervisor.js";

function getRealEdgeVersion(binPath: string): string {
  const out = execFileSync(binPath, ["--version"], { encoding: "utf8" }).trim();
  // e.g. "fdbase-edge 0.2.0"
  const parts = out.split(/\s+/);
  return parts[parts.length - 1] || "0.2.0";
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test("EdgeSupervisor launches real Rust fdbase-edge over UDS with stdin 256-bit token, enforces auth & SSE, and shuts down cleanly", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);
  const sidecarVer = getRealEdgeVersion(binPath);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-int-"));
  const ipcSock = path.join(tmpDir, "ipc", "edge.sock");
  const supervisor = new EdgeSupervisor({
    appVersion: sidecarVer,
    dataDir: tmpDir,
    ipcPath: ipcSock,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
  });

  try {
    const health = await supervisor.start();
    assert.equal(health.status, "ok");
    assert.equal(health.protocol_version, EDGE_PROTOCOL_VERSION);
    assert.equal(health.app_version, sidecarVer);
    assert.equal(health.sidecar_version, sidecarVer);
    assert.equal(health.tls_provider, "ring");
    assert.equal(supervisor.isRunning, true);
    assert.equal(supervisor.endpoint, ipcSock);

    const pid = supervisor.pid!;
    assert.ok(pid > 0 && isPidAlive(pid), "sidecar process should be alive");

    // Socket permissions must be 0600 on Unix
    if (process.platform !== "win32") {
      const mode = fs.statSync(ipcSock).mode & 0o777;
      assert.equal(mode, 0o600, `Expected 0600 UDS permissions, got 0${mode.toString(8)}`);
    }

    // Unauthenticated call to /v1/node/status must be rejected with 401
    await assert.rejects(
      () => supervisor.requestJson("GET", "/v1/node/status", undefined, false),
      (err: unknown) => err instanceof EdgeIpcError && err.statusCode === 401,
    );

    // Authenticated /v1/node/status, /v1/servers CRUD, /v1/audio/status, /v1/watch/folders
    const nodeStatus = await supervisor.getNodeStatus();
    assert.equal(nodeStatus.taskExecutor["failClosed"], true);

    await supervisor.addServer({
      id: "srv-int-1",
      name: "Integration Server",
      url: "https://box.example.com",
      apiToken: "fdb_dt_test_secret_token",
    });
    const srvList = await supervisor.listServers();
    assert.equal(srvList.servers.length, 1);

    const deleted = await supervisor.deleteServer("srv-int-1");
    assert.equal(deleted.deleted, true);

    const audioStatus = await supervisor.getAudioStatus();
    assert.equal(audioStatus.active, false);

    const watchFolders = await supervisor.listWatchFolders();
    assert.deepEqual(watchFolders.folders, []);

    // Subscribe to /v1/events SSE and verify shutdown broadcasts "shutdown" event before clean exit
    const receivedEvents: string[] = [];
    const unsub = supervisor.onEvent((ev) => receivedEvents.push(ev.kind));
    // Give SSE connection a moment to register on the broadcast channel
    await new Promise((r) => setTimeout(r, 80));

    await supervisor.shutdown();
    unsub();

    assert.equal(supervisor.isRunning, false);
    assert.equal(isPidAlive(pid), false, "sidecar process MUST exit cleanly with zero orphan");
    assert.ok(receivedEvents.includes("shutdown"), `Expected SSE shutdown event, got ${JSON.stringify(receivedEvents)}`);
  } finally {
    await supervisor.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("EdgeSupervisor hard-rejects mismatched appVersion vs sidecar_version and leaves zero orphan process", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-skew-"));
  const supervisor = new EdgeSupervisor({
    appVersion: "9.9.9-mismatch",
    dataDir: tmpDir,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
  });

  try {
    await assert.rejects(
      () => supervisor.start(),
      /fdbase-edge version mismatch/,
    );
    assert.equal(supervisor.isRunning, false);
    assert.equal(supervisor.pid, undefined);
  } finally {
    await supervisor.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
