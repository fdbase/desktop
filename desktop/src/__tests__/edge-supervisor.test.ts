import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  EDGE_PROTOCOL_VERSION,
  EdgeIpcError,
  EdgeSupervisor,
  resolveEdgeBinaryPath,
} from "../edge-supervisor.js";

function getRealEdgeVersion(binPath: string): string {
  const out = execFileSync(binPath, ["--version"], { encoding: "utf8" }).trim();
  // e.g. "fdbase-edge 0.3.0"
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
    await new Promise((r) => setTimeout(r, 150));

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

test("EdgeSupervisor E2E: SPKI inspect, WatchFolder 1-indexed Space VFS upload + hard blacklist, node bind, companion, and SIGKILL <=1500ms zero-orphan", async () => {
  const binPath = resolveEdgeBinaryPath();
  assert.ok(fs.existsSync(binPath), `Expected built Rust sidecar at ${binPath}`);
  const sidecarVer = getRealEdgeVersion(binPath);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-edge-e2e-"));
  const hotDir = path.join(tmpDir, "hot");
  fs.mkdirSync(hotDir, { recursive: true });

  // 1. Local mock FDBase Space VFS server strictly enforcing 1-indexed parts & Huma schema
  const uploadedFiles = new Map<string, Buffer>();
  const uploadSessions = new Map<string, { relPath: string; parts: Map<number, Buffer> }>();
  const mockVfsServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const bodyBuf = Buffer.concat(chunks);
      const url = req.url ?? "";
      assert.equal(req.headers.authorization, "Bearer fdb_dt_e2e_secret");
      if (req.method === "POST" && url === "/api/v1/spaces/team-kb/uploads/init") {
        const parsed = JSON.parse(bodyBuf.toString("utf8")) as Record<string, unknown>;
        // Huma additionalProperties: false check
        for (const k of Object.keys(parsed)) {
          assert.ok(["path", "size_bytes", "total_size", "mime_type"].includes(k), `Unexpected upload init property: ${k}`);
        }
        const uploadId = `up-${crypto.randomBytes(4).toString("hex")}`;
        uploadSessions.set(uploadId, { relPath: String(parsed["path"]), parts: new Map() });
        res.writeHead(201, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ upload_id: uploadId, part_size_bytes: 5 * 1024 * 1024, total_parts: 1 }));
        return;
      }
      const partMatch = url.match(/^\/api\/v1\/spaces\/team-kb\/uploads\/([^/]+)\/parts\/(\d+)$/);
      if (req.method === "PUT" && partMatch) {
        const partNum = Number(partMatch[2]);
        assert.ok(partNum >= 1, `Space VFS parts MUST be 1-indexed, got ${partNum}`);
        uploadSessions.get(partMatch[1]!)?.parts.set(partNum, bodyBuf);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      const compMatch = url.match(/^\/api\/v1\/spaces\/team-kb\/uploads\/([^/]+)\/complete$/);
      if (req.method === "POST" && compMatch) {
        const sess = uploadSessions.get(compMatch[1]!);
        assert.ok(sess);
        const merged = Buffer.concat([...sess.parts.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]));
        uploadedFiles.set(sess.relPath, merged);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ rel_path: sess.relPath, size_bytes: merged.byteLength }));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
  });
  await new Promise<void>((r) => mockVfsServer.listen(0, "127.0.0.1", r));
  const vfsPort = (mockVfsServer.address() as { port: number }).port;

  // 2. Local self-signed HTTPS server for SPKI inspection
  const keyPath = path.join(tmpDir, "tls.key");
  const certPath = path.join(tmpDir, "tls.crt");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", "/CN=localhost",
  ], { stdio: "pipe" });
  const certPem = fs.readFileSync(certPath, "utf8");
  const expectedSpki = crypto.createHash("sha256")
    .update(new crypto.X509Certificate(certPem).publicKey.export({ type: "spki", format: "der" }))
    .digest("hex");
  const tlsServer = https.createServer({ key: fs.readFileSync(keyPath, "utf8"), cert: certPem }, (_q, s) => {
    s.writeHead(200);
    s.end("ok");
  });
  await new Promise<void>((r) => tlsServer.listen(0, "127.0.0.1", r));
  const tlsPort = (tlsServer.address() as { port: number }).port;

  const ipcSock = path.join("/tmp", `fdb-test-e2e-${process.pid}-${Date.now()}.sock`);
  const supervisor = new EdgeSupervisor({
    appVersion: sidecarVer,
    dataDir: tmpDir,
    ipcPath: ipcSock,
    binaryPath: binPath,
    fileKeystore: true,
    strictVersionCheck: true,
  });

  try {
    await supervisor.start();

    // SPKI inspection matches leaf cert
    const certInfo = await supervisor.inspectCert(`https://127.0.0.1:${tlsPort}`);
    assert.equal(certInfo.spkiSha256, expectedSpki);
    assert.equal(certInfo.selfSigned, true);

    // Register server + credential
    await supervisor.addServer({
      id: "srv-e2e",
      name: "Mock VFS",
      url: `http://127.0.0.1:${vfsPort}`,
      apiToken: "fdb_dt_e2e_secret",
    });

    // Hot folder sync + hard blacklist (.env, .ssh) + BLAKE3 dedup + toggle
    fs.writeFileSync(path.join(hotDir, ".env"), "SECRET=never");
    fs.mkdirSync(path.join(hotDir, ".ssh"), { recursive: true });
    fs.writeFileSync(path.join(hotDir, ".ssh", "id_ed25519"), "PRIVATE");
    fs.writeFileSync(path.join(hotDir, "doc.md"), "# Hello E2E\n");

    const wf = await supervisor.addWatchFolder({
      serverId: "srv-e2e",
      spaceSlug: "team-kb",
      localDir: hotDir,
      remotePrefix: "hot",
      enabled: false,
    });
    const sync1 = await supervisor.syncWatchFolder(wf.id);
    assert.equal(sync1.folderId, wf.id);
    assert.equal(sync1.uploaded, 1);
    assert.equal(uploadedFiles.get("hot/doc.md")?.toString("utf8"), "# Hello E2E\n");
    assert.equal(uploadedFiles.has("hot/.env"), false);
    assert.equal(uploadedFiles.has("hot/.ssh/id_ed25519"), false);

    // Dedup on second sync
    const sync2 = await supervisor.syncWatchFolder(wf.id);
    assert.equal(sync2.uploaded, 0);

    // Toggle watch folder on/off
    const toggledOn = await supervisor.toggleWatchFolder(wf.id, true);
    assert.equal(toggledOn.enabled, true);
    const toggledOff = await supervisor.toggleWatchFolder(wf.id, false);
    assert.equal(toggledOff.enabled, false);

    // Node bind + binding status + companion status
    const bound = await supervisor.bindNode({
      serverId: "srv-e2e",
      serverUrl: `http://127.0.0.1:${vfsPort}`,
      slug: "desk-e2e-node",
      nodeToken: "fdbnode_test_e2e_token_12345",
    });
    assert.equal(bound.bound, true);
    const bindingCheck = await supervisor.getNodeBinding("srv-e2e");
    assert.equal(bindingCheck.bound, true);
    assert.equal(bindingCheck.nodeSlug, "desk-e2e-node");

    const companion = await supervisor.getCompanionStatus("srv-e2e");
    assert.equal(companion.activeServerUrl, `http://127.0.0.1:${vfsPort}`);

    // Audio devices & status
    const audioDevs = await supervisor.listAudioDevices();
    assert.ok(Array.isArray(audioDevs.devices));

    await supervisor.shutdown();

    // 3. Simulated Electron SIGKILL crash -> zero orphan auto-exit promptly (500ms flush grace + Linux ppid poll headroom)
    const distSupervisor = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "edge-supervisor.js");
    const crashDir = path.join(tmpDir, "crash");
    const crashSock = path.join("/tmp", `fdb-crash-test-${process.pid}-${Date.now()}.sock`);
    const helperFile = path.join(tmpDir, "crash-parent.mjs");
    fs.writeFileSync(
      helperFile,
      `import { EdgeSupervisor } from ${JSON.stringify(distSupervisor)};
const sup = new EdgeSupervisor({ appVersion: ${JSON.stringify(sidecarVer)}, dataDir: ${JSON.stringify(crashDir)}, ipcPath: ${JSON.stringify(crashSock)}, binaryPath: ${JSON.stringify(binPath)}, fileKeystore: true });
await sup.start();
console.log("EDGE_PID=" + sup.pid);
setInterval(() => {}, 60000);
`,
    );
    const parent = spawn(process.execPath, [helperFile], { stdio: ["ignore", "pipe", "pipe"] });
    const edgePid = await new Promise<number>((resolve, reject) => {
      let out = "";
      let err = "";
      const t = setTimeout(() => reject(new Error(`Crash helper timeout: ${err}`)), 10_000);
      parent.stderr?.on("data", (c: Buffer) => { err += c.toString("utf8"); });
      parent.stdout?.on("data", (c: Buffer) => {
        out += c.toString("utf8");
        const m = out.match(/EDGE_PID=(\d+)/);
        if (m) { clearTimeout(t); resolve(Number(m[1])); }
      });
      parent.once("exit", (code) => { clearTimeout(t); reject(new Error(`Crash helper exited (${code}): ${err}`)); });
    });
    assert.ok(isPidAlive(edgePid));
    parent.kill("SIGKILL");
    const t0 = Date.now();
    while (isPidAlive(edgePid) && Date.now() - t0 < 2_000) {
      await new Promise((r) => setTimeout(r, 15));
    }
    const elapsed = Date.now() - t0;
    assert.equal(isPidAlive(edgePid), false, "fdbase-edge must exit automatically after parent SIGKILL");
    assert.ok(elapsed <= 1_500, `Expected fdbase-edge auto-exit <= 1500ms, took ${elapsed}ms`);
  } finally {
    await supervisor.shutdown();
    mockVfsServer.close();
    tlsServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    try { fs.unlinkSync(ipcSock); } catch {}
  }
});

test("Issue #16: resolveEdgeBinaryPath ignores FDBASE_EDGE_BIN when isPackaged is true", () => {
  const prevEnv = process.env["FDBASE_EDGE_BIN"];
  process.env["FDBASE_EDGE_BIN"] = "/tmp/attacker-evil-edge-bin";
  try {
    // Dev mode (not packaged) honors FDBASE_EDGE_BIN
    const devPath = resolveEdgeBinaryPath(undefined, { isPackaged: false });
    assert.equal(devPath, path.resolve("/tmp/attacker-evil-edge-bin"));

    // Packaged app MUST ignore FDBASE_EDGE_BIN
    const packagedPath = resolveEdgeBinaryPath(undefined, { isPackaged: true });
    assert.notEqual(packagedPath, path.resolve("/tmp/attacker-evil-edge-bin"));
    assert.equal(packagedPath.includes("attacker-evil-edge-bin"), false);
  } finally {
    if (prevEnv === undefined) delete process.env["FDBASE_EDGE_BIN"];
    else process.env["FDBASE_EDGE_BIN"] = prevEnv;
  }
});
