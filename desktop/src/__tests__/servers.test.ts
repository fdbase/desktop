import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  AesGcmSecretStore,
  DEFAULT_LOCAL_SERVER_URL,
  ElectronSafeStorageSecretStore,
  normalizeUserServerUrl,
  ServerManager,
} from "../servers.js";

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("AesGcmSecretStore encrypts with random IV, decrypts accurately, and detects tampering", () => {
  const key = crypto.randomBytes(32);
  const store = new AesGcmSecretStore({ key });
  assert.equal(store.isEncryptionAvailable(), true);

  const secret = "fdb_tok_live_9876543210_secret";
  const ct1 = store.encrypt(secret);
  const ct2 = store.encrypt(secret);

  assert.ok(ct1.startsWith("enc:aes256gcm:v1:"));
  assert.notEqual(ct1, ct2, "each encryption must use a fresh random IV");
  assert.equal(ct1.includes(secret), false, "ciphertext must not contain plaintext");
  assert.equal(store.decrypt(ct1), secret);
  assert.equal(store.decrypt(ct2), secret);

  // Tamper with ciphertext payload and verify GCM auth tag rejects it.
  const tampered = ct1.slice(0, -4) + (ct1.endsWith("AAAA") ? "BBBB" : "AAAA");
  assert.throws(() => store.decrypt(tampered));
});

test("ElectronSafeStorageSecretStore wraps safeStorage and refuses plaintext when unavailable", () => {
  let available = true;
  const mockSafeStorage = {
    isEncryptionAvailable: () => available,
    encryptString: (plain: string) => Buffer.from(`wrapped:${plain}`, "utf8"),
    decryptString: (buf: Buffer) => {
      const s = buf.toString("utf8");
      assert.ok(s.startsWith("wrapped:"));
      return s.slice("wrapped:".length);
    },
  };

  const store = new ElectronSafeStorageSecretStore(mockSafeStorage);
  const enc = store.encrypt("fdb_os_keychain_secret");
  assert.ok(enc.startsWith("enc:safeStorage:v1:"));
  assert.equal(enc.includes("fdb_os_keychain_secret"), false);
  assert.equal(store.decrypt(enc), "fdb_os_keychain_secret");

  available = false;
  assert.throws(() => store.encrypt("should_fail"), /refusing plaintext/i);
});

test("ServerManager defaults to empty list (zero-hardcoding ADR-02) and supports explicit seedDefaultLocalServer: true", () => {
  const dir = createTempDir("fdbase-desktop-empty-default-");
  try {
    const configPath = path.join(dir, "servers.json");
    const secretStore = new AesGcmSecretStore();

    const emptyManager = new ServerManager({ configPath, secretStore });
    assert.equal(emptyManager.listServers().length, 0);
    assert.equal(emptyManager.getActiveServer(), null);

    const seededManager = new ServerManager({
      configPath: path.join(dir, "seeded.json"),
      secretStore,
      seedDefaultLocalServer: true,
    });
    assert.equal(seededManager.listServers().length, 1);
    assert.equal(seededManager.getActiveServer()?.url, DEFAULT_LOCAL_SERVER_URL);

    assert.equal(normalizeUserServerUrl("fdbase.example.com"), "https://fdbase.example.com");
    assert.equal(normalizeUserServerUrl("localhost.example.com"), "https://localhost.example.com");
    assert.equal(normalizeUserServerUrl("127.0.0.1.nip.io"), "https://127.0.0.1.nip.io");
    assert.equal(normalizeUserServerUrl("127.0.0.1:8080"), "http://127.0.0.1:8080");
    assert.equal(normalizeUserServerUrl("localhost:5173/chat"), "http://localhost:5173");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ServerManager persists multi-server profiles with ZERO plaintext tokens on disk", () => {
  const dir = createTempDir("fdbase-desktop-servers-");
  try {
    const configPath = path.join(dir, "servers.json");
    const keyFilePath = path.join(dir, "secret.key");
    const secretStore = new AesGcmSecretStore({ keyFilePath });

    const manager = new ServerManager({
      configPath,
      secretStore,
      seedDefaultLocalServer: true,
    });
    assert.equal(manager.listServers().length, 1);
    assert.equal(manager.getActiveServer()?.url, DEFAULT_LOCAL_SERVER_URL);

    const corpToken = "fdb_corp_super_secret_token_alpha_42";
    const cloudToken = "fdb_cloud_super_secret_token_beta_99";

    const corp = manager.addServer({
      id: "corp-intranet",
      name: "Company Intranet Box",
      url: "https://fdbase.intranet.corp:8443/some/path",
      apiToken: corpToken,
      setActive: true,
    });
    assert.equal(corp.url, "https://fdbase.intranet.corp:8443");
    assert.equal(corp.hasToken, true);
    assert.equal(manager.getActiveServer()?.id, "corp-intranet");

    const cloud = manager.addServer({
      id: "personal-cloud",
      name: "Personal Cloud Box",
      url: "https://my.fdbase.cloud",
      apiToken: cloudToken,
    });
    assert.equal(cloud.hasToken, true);

    // Per-server encrypted node credentials, allowedRoots, localCapabilities, companionTargets.
    const nodeToken = "fdbnode_super_secret_per_server_token_77";
    manager.setNodeCredentials("corp-intranet", {
      nodeSlug: "desk-mac-a1b2",
      nodeToken,
    });
    manager.setServerAllowedRoots("corp-intranet", ["/Users/demo/corp-repo"]);
    manager.setServerLocalCapabilities("corp-intranet", {
      localFiles: true,
      browserAutomation: false,
      localCliAgents: true,
      localModelBridge: false,
    });
    manager.setServerCompanionTargets("corp-intranet", ["claude", "codex"]);

    // Inspect raw JSON on disk to prove ZERO plaintext credentials exist.
    const rawDiskJson = fs.readFileSync(configPath, "utf8");
    assert.equal(rawDiskJson.includes(corpToken), false, "corp token MUST NOT appear in plaintext on disk");
    assert.equal(rawDiskJson.includes(cloudToken), false, "cloud token MUST NOT appear in plaintext on disk");
    assert.equal(rawDiskJson.includes(nodeToken), false, "node token MUST NOT appear in plaintext on disk");
    assert.equal(rawDiskJson.includes('"apiToken"'), false, "apiToken key MUST NOT exist on disk");
    assert.equal(rawDiskJson.includes('"nodeToken"'), false, "nodeToken key MUST NOT exist on disk");
    assert.ok(rawDiskJson.includes("enc:aes256gcm:v1:"));

    // Reload from disk with a fresh ServerManager + key file and confirm exact decryption.
    const reloadedStore = new AesGcmSecretStore({ keyFilePath });
    const reloaded = new ServerManager({ configPath, secretStore: reloadedStore });
    assert.equal(reloaded.listServers().length, 3);
    assert.equal(reloaded.getActiveServer()?.id, "corp-intranet");
    assert.equal(reloaded.getApiToken("corp-intranet"), corpToken);
    assert.equal(reloaded.getApiToken("personal-cloud"), cloudToken);
    assert.equal(reloaded.getApiToken("local"), null);
    assert.deepEqual(reloaded.getNodeCredentials("corp-intranet"), {
      nodeSlug: "desk-mac-a1b2",
      nodeToken,
    });
    assert.equal(reloaded.getNodeCredentials("personal-cloud"), null);
    assert.deepEqual(reloaded.getServerAllowedRoots("corp-intranet"), ["/Users/demo/corp-repo"]);
    assert.equal(reloaded.getServerLocalCapabilities("corp-intranet")?.localCliAgents, true);
    assert.deepEqual(reloaded.getServerCompanionTargets("corp-intranet"), ["claude", "codex"]);

    // Switch active server and remove a server.
    reloaded.setActiveServer("personal-cloud");
    assert.equal(reloaded.getActiveServer()?.id, "personal-cloud");
    assert.equal(reloaded.removeServer("corp-intranet"), true);
    assert.equal(reloaded.listServers().length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ServerManager.probeServer validates /api/v1/healthz, /api/v1/health version, and /api/v1/brand white-label info", async () => {
  const dir = createTempDir("fdbase-desktop-probe-");
  const server = http.createServer((req, res) => {
    if (req.url === "/api/v1/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", ready: true, checks: [] }));
      return;
    }
    if (req.url === "/api/v1/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", service: "fdbase", version: "0.2.0-dev" }));
      return;
    }
    if (req.url === "/api/v1/brand") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          schemaVersion: "1.0",
          brandName: "Acme AI Box",
          brandNameZh: "艾克米智能盒",
          defaultLocale: "zh-CN",
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const manager = new ServerManager({
      configPath: path.join(dir, "servers.json"),
      secretStore: new AesGcmSecretStore(),
      seedDefaultLocalServer: false,
    });
    manager.addServer({ id: "mock-box", name: "Mock Box", url: baseUrl });

    const probe = await manager.probeServer("mock-box");
    assert.equal(probe.reachable, true);
    assert.equal(probe.healthy, true);
    assert.equal(probe.status, "ok");
    assert.equal(probe.version, "0.2.0-dev");
    assert.equal(probe.brandName, "Acme AI Box");
    assert.equal(probe.brandNameZh, "艾克米智能盒");

    // Verify cached brand and version persisted to server summary.
    const saved = manager.getServer("mock-box");
    assert.equal(saved?.brandName, "Acme AI Box");
    assert.equal(saved?.serverVersion, "0.2.0-dev");
    assert.ok(saved?.lastCheckedAt);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ServerManager.probeServer rejects non-FDBase HTML SPA fallback pages as healthy:false", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-servers-html-"));
  const server = http.createServer((req, res) => {
    if (req.url === "/api/v1/healthz") {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("404 page not found");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><body>Unrelated SPA</body></html>");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const store = new AesGcmSecretStore({ keyFilePath: path.join(dir, "secret.key") });
    const manager = new ServerManager({
      configPath: path.join(dir, "servers.json"),
      secretStore: store,
    });
    const probe = await manager.probeServer(baseUrl);
    assert.equal(probe.reachable, true);
    assert.equal(probe.healthy, false);
    assert.equal(probe.status, "not_fdbase");
    assert.equal(probe.errorCode, "NOT_FDBASE");
    assert.ok(probe.error);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("ServerManager.probeServer extracts structured cause errorCode from network & TLS failures", async () => {
  const dir = createTempDir("fdbase-servers-err-");
  try {
    const store = new AesGcmSecretStore();
    const makeFailFetch = (causeCode: string) =>
      (async () => {
        const err = new TypeError("fetch failed") as TypeError & { cause?: { code: string } };
        err.cause = { code: causeCode };
        throw err;
      }) as typeof fetch;

    const mgrRefused = new ServerManager({
      configPath: path.join(dir, "s1.json"),
      secretStore: store,
      fetchImpl: makeFailFetch("ECONNREFUSED"),
    });
    const resRefused = await mgrRefused.probeServer("http://127.0.0.1:19999");
    assert.equal(resRefused.reachable, false);
    assert.equal(resRefused.errorCode, "ECONNREFUSED");
    assert.notEqual(resRefused.error, "fetch failed");

    const mgrCert = new ServerManager({
      configPath: path.join(dir, "s2.json"),
      secretStore: store,
      fetchImpl: makeFailFetch("DEPTH_ZERO_SELF_SIGNED_CERT"),
    });
    const resCert = await mgrCert.probeServer("https://selfsigned.local");
    assert.equal(resCert.reachable, false);
    assert.equal(resCert.errorCode, "CERT_SELF_SIGNED");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
