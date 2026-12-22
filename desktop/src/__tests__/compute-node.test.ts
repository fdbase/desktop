import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  buildCapabilitiesMap,
  collectHostHardwareInfo,
  COMPUTE_HEARTBEAT_PATH,
  ComputeNodeDaemon,
  ComputeNodeWSClient,
  defaultWebSocketFactory,
  normalizeNodeSlug,
  WS_CLOSE_CODE_TLS_PIN_MISMATCH,
  type ComputeNodeHeartbeatPayload,
  type WebSocketLike,
} from "../compute-node.js";
import { computeCertSpkiSha256 } from "../servers.js";

const GO_RESOURCE_SLUG_RE = /^[a-z][a-z0-9_-]{0,62}[a-z0-9]$|^[a-z]$/;

test("collectHostHardwareInfo reads genuine Node os hardware details", () => {
  const hw = collectHostHardwareInfo();
  assert.ok(hw.hostname.length > 0);
  assert.ok(hw.platform.length > 0);
  assert.ok(hw.arch.length > 0);
  assert.ok(hw.cpuCount >= 1);
  assert.ok(hw.totalMemBytes > 0);
  assert.ok(hw.totalMemMB > 0);
  assert.ok(hw.nodeVersion.startsWith("v"));
});

test("normalizeNodeSlug strictly conforms to devstudio.validateResourceSlug rules", () => {
  const samples = [
    "electron-MacBook-Pro.local",
    "123__weird--HOST!!",
    "___",
    "a".repeat(90),
    "My_Dev_Node",
  ];
  for (const s of samples) {
    const slug = normalizeNodeSlug(s);
    assert.match(slug, GO_RESOURCE_SLUG_RE, `slug "${slug}" must satisfy Go regex`);
    assert.equal(slug.includes("--"), false, `slug "${slug}" must not contain "--"`);
    assert.equal(slug.includes("__"), false, `slug "${slug}" must not contain "__"`);
    assert.ok(slug.length <= 64);
  }
});

test("buildCapabilitiesMap produces Go map[string]any-compatible JSON object", () => {
  const caps = buildCapabilitiesMap(["local_files", "local_llm", "browser_automation"]);
  assert.equal(Array.isArray(caps), false);
  assert.equal(caps["local_files"], true);
  assert.equal(caps["local_llm"], true);
  assert.equal(caps["browser_automation"], true);
  assert.deepEqual(caps["tags"], ["local_files", "local_llm", "browser_automation"]);
});

test("ComputeNodeDaemon heartbeats exact backend contract, handles backoff recovery, and sends graceful offline heartbeat on stop()", async () => {
  interface RecordedRequest {
    method: string;
    url: string;
    authHeader?: string;
    body: ComputeNodeHeartbeatPayload;
  }

  const received: RecordedRequest[] = [];
  let failNextRequests = 0;

  const mockServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      const parsed = JSON.parse(text) as ComputeNodeHeartbeatPayload;
      received.push({
        method: req.method ?? "",
        url: req.url ?? "",
        authHeader: req.headers["authorization"],
        body: parsed,
      });

      if (failNextRequests > 0 && parsed.status !== "offline") {
        failNextRequests -= 1;
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ detail: "temporary unavailable" }));
        return;
      }

      const now = new Date().toISOString();
      const leaseExpires = new Date(Date.now() + (parsed.lease_ttl_sec || 30) * 1000).toISOString();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "00000000-0000-0000-0000-000000000101",
          org_id: "00000000-0000-0000-0000-000000000001",
          slug: parsed.slug,
          name: parsed.name,
          kind: parsed.kind,
          runtime_driver: parsed.runtime_driver,
          labels: parsed.labels,
          capabilities: parsed.capabilities,
          max_slots: parsed.max_slots,
          active_slots: parsed.active_slots,
          endpoint_url: parsed.endpoint_url ?? "",
          status: parsed.status,
          lease_expires_at: leaseExpires,
          last_heartbeat_at: now,
          created_at: now,
          updated_at: now,
        }),
      );
    });
  });

  await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const addr = mockServer.address() as AddressInfo;
  const serverUrl = `http://127.0.0.1:${addr.port}`;

  const statesSeen: string[] = [];
  const daemon = new ComputeNodeDaemon({
    serverUrl,
    apiToken: "fdb_node_token_12345",
    slug: "electron-dev-mac",
    name: "Dev Mac Studio",
    maxSlots: 6,
    capabilities: ["local_files", "local_llm", "browser_automation"],
    leaseTtlSec: 30,
    heartbeatIntervalMs: 60,
    initialBackoffMs: 30,
    maxBackoffMs: 120,
    onStateChange: (snap) => statesSeen.push(snap.state),
  });

  try {
    daemon.setActiveSlots(2);
    await daemon.start();

    // Verify first heartbeat payload strictly matches router.go HeartbeatComputeNodeBodyInput.
    assert.ok(received.length >= 1, "expected immediate online heartbeat on start()");
    const first = received[0]!;
    assert.equal(first.method, "POST");
    assert.equal(first.url, COMPUTE_HEARTBEAT_PATH);
    assert.equal(first.authHeader, "Bearer fdb_node_token_12345");
    assert.equal(first.body.slug, "electron-dev-mac");
    assert.match(first.body.slug, GO_RESOURCE_SLUG_RE);
    assert.equal(first.body.name, "Dev Mac Studio");
    assert.equal(first.body.kind, "electron_local");
    assert.equal(first.body.runtime_driver, "process");
    assert.equal(first.body.status, "online");
    assert.equal(first.body.max_slots, 6);
    assert.equal(first.body.active_slots, 2);
    assert.equal(first.body.lease_ttl_sec, 30);

    // Verify labels carry real hardware metadata.
    assert.equal(typeof first.body.labels["hostname"], "string");
    assert.equal(typeof first.body.labels["platform"], "string");
    assert.equal(typeof first.body.labels["arch"], "string");
    assert.equal(typeof first.body.labels["cpus"], "number");
    assert.equal(typeof first.body.labels["total_mem_bytes"], "number");
    assert.equal(first.body.labels["client"], "fdbase-desktop");

    // Verify capabilities is a JSON object (Go map[string]any), NOT a JSON array.
    assert.equal(Array.isArray(first.body.capabilities), false);
    assert.equal(first.body.capabilities["local_files"], true);
    assert.equal(first.body.capabilities["local_llm"], true);
    assert.equal(first.body.capabilities["browser_automation"], true);
    assert.deepEqual(first.body.capabilities["tags"], [
      "local_files",
      "local_llm",
      "browser_automation",
    ]);

    // Trigger transient 503 failure, wait for backoff and automatic recovery.
    failNextRequests = 1;
    await new Promise((resolve) => setTimeout(resolve, 260));

    assert.ok(statesSeen.includes("backoff"), "daemon should enter backoff state on HTTP 503");
    const snapBeforeStop = daemon.getSnapshot();
    assert.equal(snapBeforeStop.state, "running", "daemon should recover cleanly to running state");
    assert.equal(snapBeforeStop.consecutiveFailures, 0);
    assert.ok(received.length >= 3, "expected multiple heartbeats including retry recovery");

    // Graceful shutdown must emit final `status: "offline"` with `active_slots: 0`.
    await daemon.stop();
    const last = received[received.length - 1]!;
    assert.equal(last.body.status, "offline");
    assert.equal(last.body.active_slots, 0);
    assert.equal(daemon.getSnapshot().state, "stopped");
    assert.equal(daemon.getSnapshot().status, "offline");
  } finally {
    await daemon.stop();
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
  }
});

test("ComputeNodeWSClient supports Ping/Pong keepalive, exposes diagnostics, and stops reconnecting on TLS_PIN_MISMATCH", async () => {
  class KeepaliveMockSocket implements WebSocketLike {
    readyState = 0;
    pingCount = 0;
    terminated = false;
    private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();
    private readonly pongListeners = new Set<() => void>();

    send(_data: string): void {}
    close(code?: number, reason?: string): void {
      this.readyState = 3;
      this.emit("close", { code, reason });
    }
    ping(): void {
      this.pingCount += 1;
    }
    terminate(): void {
      this.terminated = true;
      this.readyState = 3;
      this.emit("close", { code: 1006, reason: "pong_timeout" });
    }
    onPong(listener: () => void): void {
      this.pongListeners.add(listener);
    }
    addEventListener(type: "open", listener: () => void): void;
    addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
    addEventListener(type: "close", listener: (event: { code?: number; reason?: string }) => void): void;
    addEventListener(type: "error", listener: (event: unknown) => void): void;
    addEventListener(type: string, listener: (...args: never[]) => void): void {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type)!.add(listener as (...args: unknown[]) => void);
    }
    triggerOpen(): void {
      this.readyState = 1;
      this.emit("open");
    }
    triggerPong(): void {
      for (const fn of this.pongListeners) fn();
    }
    triggerClose(code: number, reason: string): void {
      this.readyState = 3;
      this.emit("close", { code, reason });
    }
    private emit(type: string, ...args: unknown[]): void {
      for (const fn of this.listeners.get(type) ?? []) fn(...args);
    }
  }

  const sockets: KeepaliveMockSocket[] = [];
  const errors: Array<{ code: string; message: string }> = [];

  const client = new ComputeNodeWSClient({
    serverUrl: "https://box.example.com",
    slug: "desk-node",
    nodeToken: "node_tok_abc",
    pingIntervalMs: 100,
    pongTimeoutMs: 60,
    initialBackoffMs: 40,
    maxBackoffMs: 80,
    getLocalCapabilities: () => ({
      localFiles: false,
      browserAutomation: false,
      localCliAgents: false,
      localModelBridge: false,
    }),
    getAllowedRoots: () => [],
    webSocketFactory: () => {
      const s = new KeepaliveMockSocket();
      sockets.push(s);
      return s;
    },
    onError: (e) => errors.push(e),
  });

  try {
    client.connect();
    assert.equal(sockets.length, 1);
    sockets[0]!.triggerOpen();
    assert.equal(client.lifecycleState, "connected");

    // Wait for first ping, reply with pong -> stays connected and records lastPongAt.
    await new Promise((r) => setTimeout(r, 125));
    assert.ok(sockets[0]!.pingCount >= 1);
    sockets[0]!.triggerPong();
    const diagOnline = client.getDiagnostics();
    assert.equal(diagOnline.state, "connected");
    assert.ok(diagOnline.lastConnectedAt);
    assert.ok(diagOnline.lastPongAt);

    // Do NOT reply to next ping -> socket must be terminated and enter backoff.
    await new Promise((r) => setTimeout(r, 220));
    assert.equal(sockets[0]!.terminated, true);

    // Wait for reconnect socket, then simulate terminal TLS_PIN_MISMATCH close.
    await new Promise((r) => setTimeout(r, 120));
    assert.ok(sockets.length >= 2);
    const latestSock = sockets[sockets.length - 1]!;
    latestSock.triggerClose(WS_CLOSE_CODE_TLS_PIN_MISMATCH, "tls_pin_mismatch");
    assert.equal(client.lifecycleState, "disconnected");
    assert.equal(client.getDiagnostics().lastError, "TLS_PIN_MISMATCH");
    assert.equal(errors[0]?.code, "TLS_PIN_MISMATCH");
  } finally {
    client.disconnect();
  }
});

test("defaultWebSocketFactory verifies SPKI pin BEFORE sending HTTP Upgrade or Bearer node_token", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-ws-pin-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "2",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { stdio: "pipe" },
  );

  let upgradeRequestsSeen = 0;
  let leakedAuth: string | undefined;
  const tlsServer = https.createServer({
    key: fs.readFileSync(keyPath, "utf8"),
    cert: fs.readFileSync(certPath, "utf8"),
  });
  tlsServer.on("upgrade", (req, sock) => {
    upgradeRequestsSeen += 1;
    leakedAuth = req.headers["authorization"];
    sock.destroy();
  });
  tlsServer.on("request", (req, res) => {
    upgradeRequestsSeen += 1;
    leakedAuth = req.headers["authorization"];
    res.writeHead(403);
    res.end();
  });

  await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
  const addr = tlsServer.address() as AddressInfo;
  const wsUrl = `wss://127.0.0.1:${addr.port}/api/v1/compute-nodes/desk-1/ws`;
  const actualPin = computeCertSpkiSha256(fs.readFileSync(certPath, "utf8"));
  assert.equal(actualPin.length, 64);

  try {
    const closeInfo = await new Promise<{ code?: number; reason?: string }>((resolve) => {
      const sock = defaultWebSocketFactory(wsUrl, {
        headers: { Authorization: "Bearer super_secret_node_token_never_leak" },
        pinnedCertSpkiSha256: "f".repeat(64),
      });
      sock.addEventListener("error", () => {});
      sock.addEventListener("close", (ev) => resolve(ev));
    });

    assert.equal(closeInfo.code, WS_CLOSE_CODE_TLS_PIN_MISMATCH);
    assert.equal(closeInfo.reason, "tls_pin_mismatch");
    assert.equal(upgradeRequestsSeen, 0, "mismatched SPKI pin must abort BEFORE any HTTP Upgrade bytes flush");
    assert.equal(leakedAuth, undefined);
  } finally {
    await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
