import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { MenuItemConstructorOptions, WebPreferences } from "electron";

import {
  EDGE_PROTOCOL_VERSION,
  EdgeIpcError,
  EdgeSupervisor,
  resolveEdgeBinaryPath,
} from "../edge-supervisor.js";
import type { IpcMainInvokeEventLike, IpcRendererEventLike } from "../ipc-types.js";
import {
  FDBaseDesktopApp,
  classifyVersionSkew,
  compareSemVer,
  parseSemVer,
  serverPartitionForId,
  type ElectronRuntimeLike,
} from "../main.js";
import {
  DesktopOidcLoopbackManager,
  generatePkcePair,
  renderLoopbackHtml,
} from "../oidc-loopback.js";
import {
  QUICK_CAPTURE_IPC_CHANNELS,
  exposeQuickCaptureBridge,
} from "../preload-quick-capture.js";
import {
  REMOTE_IPC_CHANNELS,
  createRemotePreloadBridge,
} from "../preload-remote.js";
import {
  SHELL_IPC_CHANNELS,
  exposeShellBridge,
} from "../preload-shell.js";
import {
  FDBDeepLinkError,
  classifyFDBDeepLink,
  computeCertSpkiSha256,
  isAllowedNavigation,
  isPathWithinRoot,
  isSafeExternalUrl,
  isSafeOpenableFilename,
  isShellAppOrigin,
  normalizeServerOrigin,
  normalizeSpkiFingerprint,
  normalizeUpdateFeedUrl,
  parseFDBAuthCallbackDeepLink,
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  SHELL_APP_ORIGIN,
} from "../security.js";
import { DesktopTrayController, buildTrayMenuTemplate } from "../tray.js";

test("oidc-loopback: PKCE S256 generation, bilingual HTML rendering, loopback HTTP errors, success & concurrent double-exchange guard", async () => {
  // 1. PKCE S256 invariant
  const pkce = generatePkcePair();
  assert.equal(pkce.codeVerifier.length, 43);
  const expectedChallenge = crypto
    .createHash("sha256")
    .update(pkce.codeVerifier, "ascii")
    .digest("base64url");
  assert.equal(pkce.codeChallenge, expectedChallenge);

  // 2. Bilingual HTML for every error kind
  for (const kind of [
    "expired",
    "missing_params",
    "invalid_origin",
    "origin_mismatch",
    "exchange_failed",
  ] as const) {
    const enHtml = renderLoopbackHtml(false, "en-US", kind);
    const zhHtml = renderLoopbackHtml(false, "zh-CN", kind);
    assert.ok(enHtml.includes('lang="en"') && enHtml.includes("Sign-in failed"));
    assert.ok(zhHtml.includes('lang="zh-CN"') && zhHtml.includes("无法完成登录"));
  }
  assert.ok(renderLoopbackHtml(true, "zh-CN").includes("已登录到 FDBase"));

  const mgr = new DesktopOidcLoopbackManager();
  assert.equal(mgr.getPendingMeta(), null);

  // 3. Invalid providerSlug rejected without opening browser
  assert.deepEqual(
    await mgr.startLogin({
      serverId: "s1",
      origin: "https://box.example.com",
      providerSlug: "../bad slug",
      openExternal: async () => {
        throw new Error("should not open");
      },
      exchangeCode: async () => ({ ok: true }),
    }),
    { ok: false, errorCode: "INVALID_INPUT" },
  );

  // 4. openExternal failure settles flow and cleans up pending state
  const openFail = await mgr.startLogin({
    serverId: "s1",
    origin: "https://box.example.com",
    providerSlug: "okta",
    openExternal: async () => {
      throw new Error("browser launch failed");
    },
    exchangeCode: async () => ({ ok: true }),
  });
  assert.equal(openFail.ok, false);
  assert.equal(openFail.errorCode, "OIDC_FAILED");
  assert.equal(mgr.getPendingMeta(), null);

  // 5. Real loopback HTTP flow: 404, 400 missing_params, 400 invalid_origin, 403 origin_mismatch, then 200 ok + double-exchange guard
  let openedUrl = "";
  let exchangeCalls = 0;
  let receivedVerifier = "";
  let releaseExchange!: () => void;
  const flowPromise = mgr.startLogin({
    serverId: "srv-okta",
    origin: "https://box.example.com/ignored-path",
    providerSlug: "okta-corp",
    openExternal: async (u) => {
      openedUrl = u;
    },
    exchangeCode: async ({ code, codeVerifier, origin, serverId }) => {
      exchangeCalls += 1;
      receivedVerifier = codeVerifier;
      assert.equal(serverId, "srv-okta");
      assert.equal(origin, "https://box.example.com");
      assert.equal(code, "code-123");
      await new Promise<void>((r) => {
        releaseExchange = r;
      });
      return { ok: true };
    },
    timeoutMs: 10_000,
  });

  // Wait until loopback server is bound
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const meta = mgr.getPendingMeta()!;
  assert.ok(meta && meta.port > 0);
  assert.ok(openedUrl.includes(`/api/v1/auth/oidc/okta-corp/login?client=desktop&code_challenge=${encodeURIComponent(meta.codeChallenge)}&loopback_port=${meta.port}`));

  const base = `http://127.0.0.1:${meta.port}`;
  assert.equal((await fetch(`${base}/unknown`)).status, 404);
  assert.equal((await fetch(`${base}/cb`)).status, 400);
  assert.equal(
    (await fetch(`${base}/cb?code=c1&origin=${encodeURIComponent("javascript:alert(1)")}`)).status,
    400,
  );
  assert.equal(
    (await fetch(`${base}/cb?code=c1&origin=${encodeURIComponent("https://evil.example")}`)).status,
    403,
  );

  // Start legitimate callback and race a manual redeem while exchangeCode is in-flight
  const cbReq = fetch(
    `${base}/cb?code=code-123&origin=${encodeURIComponent("https://box.example.com")}`,
    { headers: { "Accept-Language": "zh-CN" } },
  );
  for (let i = 0; i < 40 && exchangeCalls === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const raceRes = await mgr.redeemManualCode("srv-okta", "code-123");
  assert.equal(raceRes.ok, false);
  assert.equal(raceRes.rawDetail, "already_completed");
  releaseExchange();

  const cbRes = await cbReq;
  assert.equal(cbRes.status, 200);
  assert.equal(cbRes.headers.get("cache-control"), "no-store");
  assert.equal(cbRes.headers.get("x-content-type-options"), "nosniff");
  assert.ok((await cbRes.text()).includes("已登录到 FDBase"));

  const flowRes = await flowPromise;
  assert.deepEqual(flowRes, { ok: true });
  assert.equal(exchangeCalls, 1);
  assert.equal(
    crypto.createHash("sha256").update(receivedVerifier, "ascii").digest("base64url"),
    meta.codeChallenge,
  );
  assert.equal(mgr.getPendingMeta(), null);
});

test("oidc-loopback: deep-link callback, manual redeem, superseding cancel, timeout, and exchange failure", async () => {
  const mgr = new DesktopOidcLoopbackManager();
  // No pending flow -> OIDC_TIMEOUT
  assert.equal((await mgr.handleDeepLinkCallback("https://box.example.com", "abc")).errorCode, "OIDC_TIMEOUT");
  assert.equal((await mgr.redeemManualCode("s1", "abc")).errorCode, "OIDC_TIMEOUT");

  // Start flow 1, supersede with flow 2 -> flow 1 cancelled
  const f1 = mgr.startLogin({
    serverId: "s1",
    origin: "https://box.example.com",
    providerSlug: "github",
    openExternal: async () => {},
    exchangeCode: async () => ({ ok: true }),
    timeoutMs: 10_000,
  });
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i += 1) await new Promise((r) => setTimeout(r, 5));

  const f2 = mgr.startLogin({
    serverId: "s1",
    origin: "https://box.example.com",
    providerSlug: "github",
    openExternal: async () => {},
    exchangeCode: async ({ code }) => {
      if (code === "throw-me") throw new Error("network boom");
      return { ok: true };
    },
    timeoutMs: 10_000,
  });
  assert.equal((await f1).errorCode, "OIDC_CANCELLED");
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i += 1) await new Promise((r) => setTimeout(r, 5));

  // Deep-link validation branches
  assert.equal((await mgr.handleDeepLinkCallback("not-a-url", "c")).errorCode, "INVALID_URL");
  assert.equal((await mgr.handleDeepLinkCallback("https://other.example.com", "c")).errorCode, "ORIGIN_MISMATCH");
  assert.equal((await mgr.handleDeepLinkCallback("https://box.example.com", "   ")).errorCode, "INVALID_INPUT");

  // Manual redeem validation branches
  assert.equal((await mgr.redeemManualCode("other-srv", "c")).errorCode, "ORIGIN_MISMATCH");
  assert.equal((await mgr.redeemManualCode("s1", "  ")).errorCode, "INVALID_INPUT");

  // Exchange exception settles flow cleanly
  const dlErr = await mgr.handleDeepLinkCallback("https://box.example.com", "throw-me");
  assert.equal(dlErr.ok, false);
  assert.equal(dlErr.errorCode, "OIDC_FAILED");
  assert.equal((await f2).errorCode, "OIDC_FAILED");

  // Timeout settlement (clamped min 500ms)
  const fTimeout = await mgr.startLogin({
    serverId: "s1",
    origin: "https://box.example.com",
    providerSlug: "github",
    openExternal: async () => {},
    exchangeCode: async () => ({ ok: true }),
    timeoutMs: 500,
  });
  assert.equal(fTimeout.errorCode, "OIDC_TIMEOUT");
});

test("security.ts: exhaustive edge cases for deep links, SPKI/X509 cert hash, update feeds, and symlink-safe path containment", () => {
  // isShellAppOrigin, normalizeServerOrigin, isAllowedNavigation, isSafeExternalUrl
  assert.equal(isShellAppOrigin(""), false);
  assert.equal(isShellAppOrigin("fdb-app://user:pw@shell/"), false);
  assert.equal(isShellAppOrigin("not-a-url"), false);
  assert.equal(isShellAppOrigin("fdb-app://shell/\x00"), false);

  assert.throws(() => normalizeServerOrigin(""));
  assert.throws(() => normalizeServerOrigin("not a url"));
  assert.throws(() => normalizeServerOrigin("ftp://box.example.com"));
  assert.equal(isAllowedNavigation("https://box.example.com/", "not-valid"), false);
  assert.equal(isAllowedNavigation("https://box.example.com/", "https://box.example.com\n"), false);
  assert.equal(isSafeExternalUrl(""), false);
  assert.equal(isSafeExternalUrl("https://u:p@box.example.com"), false);
  assert.equal(isSafeExternalUrl("not-a-url"), false);

  // normalizeSpkiFingerprint (hex, base64 32-byte, fallback) & real computeCertSpkiSha256
  const raw32 = crypto.randomBytes(32);
  assert.equal(normalizeSpkiFingerprint(raw32.toString("base64")), raw32.toString("hex"));
  assert.equal(normalizeSpkiFingerprint("NOT-VALID-B64!"), "not-valid-b64!");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-sec-edge-"));
  try {
    const keyPath = path.join(tmpDir, "key.pem");
    const certPath = path.join(tmpDir, "cert.pem");
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", "/CN=test.internal",
    ], { stdio: "ignore" });
    const certPem = fs.readFileSync(certPath, "utf8");
    const spkiHex = computeCertSpkiSha256(certPem);
    assert.match(spkiHex, /^[0-9a-f]{64}$/);
    assert.equal(computeCertSpkiSha256(Buffer.from(certPem, "utf8")), spkiHex);

    // isPathWithinRoot: exact, child, non-existent descendant, sibling prefix trick, symlink escape
    const rootDir = path.join(tmpDir, "root");
    const siblingDir = path.join(tmpDir, "root2");
    const outsideFile = path.join(tmpDir, "secret.txt");
    fs.mkdirSync(rootDir, { recursive: true });
    fs.mkdirSync(siblingDir, { recursive: true });
    fs.writeFileSync(outsideFile, "secret");
    const escapeLink = path.join(rootDir, "link-out");
    fs.symlinkSync(outsideFile, escapeLink);

    assert.equal(isPathWithinRoot("", rootDir), false);
    assert.equal(isPathWithinRoot("a\x00b", rootDir), false);
    assert.equal(isPathWithinRoot(rootDir, rootDir), true);
    assert.equal(isPathWithinRoot(path.join(rootDir, "new-sub", "file.txt"), rootDir), true);
    assert.equal(isPathWithinRoot(siblingDir, rootDir), false);
    assert.equal(isPathWithinRoot(escapeLink, rootDir), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // parseFDBDeepLink error codes
  const expectErr = (fn: () => unknown, code: string) => {
    assert.throws(fn, (e: unknown) => e instanceof FDBDeepLinkError && e.code === code, `Expected ${code}`);
  };
  expectErr(() => parseFDBDeepLink(`fdb://s/vfs/file/${"a".repeat(2050)}`), "URI_TOO_LONG");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a\nb"), "CONTROL_CHAR");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a<b"), "DISALLOWED_CHAR");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a%252eb"), "ENCODED_TRAVERSAL");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a#x#y"), "MULTIPLE_ANCHORS");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs"), "INVALID_FORMAT");
  expectErr(() => parseFDBDeepLink("fdb://BAD/vfs/file/a"), "INVALID_SPACE");
  expectErr(() => parseFDBDeepLink("fdb://s/ext:a--b/file/a"), "INVALID_PROVIDER");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/BADKIND/a"), "INVALID_KIND");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a/"), "INVALID_RESOURCE_ID");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/a//b"), "EMPTY_SEGMENT");
  expectErr(() => parseFDBDeepLink("fdb://s/vfs/file/repo:.."), "PATH_TRAVERSAL");
  assert.equal(parseFDBDeepLink("fdb://s/ext:a/doc/123").provider, "ext:a");

  // parseFDBPairDeepLink & parseFDBAuthCallbackDeepLink & classifyFDBDeepLink
  expectErr(() => parseFDBPairDeepLink("fdb://pair"), "INVALID_QUERY_URI");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=https://a.com#frag"), "INVALID_QUERY_URI");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=https://a.com&extra=1"), "UNKNOWN_PARAM");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?code=ABCD"), "MISSING_ORIGIN");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=ftp://a.com"), "INVALID_ORIGIN");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=http://remote.example.com"), "INSECURE_ORIGIN");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=https://a.com&code=no"), "INVALID_PAIR_CODE");
  expectErr(() => parseFDBPairDeepLink("fdb://pair?origin=https://a.com&fp=short"), "INVALID_PAIR_FP");

  const localPair = parseFDBPairDeepLink(`fdb://pair/?origin=http://127.0.0.1:8080&code=PAIR_1234&fp=sha256:${"ab".repeat(32)}`);
  assert.equal(localPair.origin, "http://127.0.0.1:8080");
  assert.equal(localPair.code, "PAIR_1234");
  assert.ok(localPair.fingerprint);

  const authCb = classifyFDBDeepLink("fdb://auth-callback?origin=https://box.example.com&code=AUTH_CODE_1");
  assert.equal(authCb.kind, "auth-callback");
  if (authCb.kind === "auth-callback") assert.equal(authCb.authCallback.code, "AUTH_CODE_1");
  expectErr(() => parseFDBAuthCallbackDeepLink("fdb://auth-callback?origin=https://box.example.com&code=x"), "INVALID_AUTH_CODE");
  assert.equal(classifyFDBDeepLink("fdb://sales/vfs/file/doc1").kind, "resource");

  // normalizeUpdateFeedUrl & isSafeOpenableFilename
  assert.equal(normalizeUpdateFeedUrl(undefined), undefined);
  assert.equal(normalizeUpdateFeedUrl("https://u:p@cdn.example.com/"), undefined);
  assert.equal(normalizeUpdateFeedUrl("https://cdn.example.com/updates/"), "https://cdn.example.com/updates/");
  assert.equal(normalizeUpdateFeedUrl("http://127.0.0.1:9000/updates/"), "http://127.0.0.1:9000/updates/");
  assert.equal(normalizeUpdateFeedUrl("http://insecure.example.com/updates/"), undefined);
  assert.equal(normalizeUpdateFeedUrl("not-a-url"), undefined);
  assert.equal(isSafeOpenableFilename("report.PDF"), true);
  assert.equal(isSafeOpenableFilename("dropper.command"), false);
});

test("edge-supervisor.ts: failure modes, EdgeIpcError, UDS typed proxies, and SSE batch flush/reconnect", async () => {
  const err404 = new EdgeIpcError(404, "missing");
  assert.equal(err404.errorCode, "SERVER_NOT_FOUND");
  const err500 = new EdgeIpcError(500, "boom");
  assert.equal(err500.errorCode, "HTTP_500");

  // resolveEdgeBinaryPath overridePath when unpackaged vs packaged
  assert.equal(resolveEdgeBinaryPath("/tmp/custom-edge", { isPackaged: false }), path.resolve("/tmp/custom-edge"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-sup-unit-"));
  try {
    // 1. Missing binary & requestJson before start()
    const missingSup = new EdgeSupervisor({
      appVersion: "0.3.0",
      dataDir: tmpDir,
      binaryPath: path.join(tmpDir, "does-not-exist"),
    });
    await assert.rejects(() => missingSup.start(), /not found/);
    await assert.rejects(() => missingSup.requestJson("GET", "/v1/servers"), /EDGE_UNAVAILABLE/);

    // 2. Fake sidecar scripts for startup failure paths (exit before ready, bad JSON, ready:false, protocol mismatch)
    const makeFakeBin = (name: string, body: string) => {
      const p = path.join(tmpDir, name);
      fs.writeFileSync(p, `#!/usr/bin/env node\n${body}\n`, { mode: 0o755 });
      return p;
    };
    const exitBin = makeFakeBin("exit-early.mjs", "process.exit(2);");
    const badJsonBin = makeFakeBin("bad-json.mjs", 'process.stdout.write("not-json\\n");');
    const notReadyBin = makeFakeBin("not-ready.mjs", 'process.stdout.write(JSON.stringify({ready:false}) + "\\n");');
    const badProtoBin = makeFakeBin(
      "bad-proto.mjs",
      'process.stdout.write(JSON.stringify({ready:true,ipc:"/tmp/x.sock",protocol_version:99}) + "\\n");',
    );

    for (const [bin, re] of [
      [exitBin, /exited before ready/],
      [badJsonBin, /Invalid ready JSON/],
      [notReadyBin, /Unexpected fdbase-edge ready payload/],
      [badProtoBin, /protocol mismatch/],
    ] as const) {
      const s = new EdgeSupervisor({ appVersion: "0.3.0", dataDir: tmpDir, binaryPath: bin, readyTimeoutMs: 1000 });
      await assert.rejects(() => s.start(), re);
    }

    // 3. Real in-process UDS mock HTTP server exercising ALL typed proxy methods, non-JSON body, and error handling
    const sockPath = path.join(tmpDir, "mock.sock");
    const seenReqs: Array<{ method: string; url: string; auth?: string; body: string }> = [];
    const srv = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        seenReqs.push({ method: req.method ?? "", url: req.url ?? "", auth: req.headers.authorization, body });
        if (req.url === "/v1/plain-ok") {
          res.writeHead(200, { "Content-Type": "text/plain" });
          res.end("raw-text");
          return;
        }
        if (req.url === "/v1/err-500") {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ message: "internal failure" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, deleted: true, cancelled: true, servers: [], folders: [], devices: [], entries: [] }));
      });
    });
    await new Promise<void>((resolve) => srv.listen(sockPath, resolve));

    try {
      const sup = new EdgeSupervisor({
        appVersion: "0.3.0",
        dataDir: tmpDir,
        audioLevelThrottleMs: 0,
        localRunEventBatchMs: 25,
      });
      // Inject socketPath & ipcToken to test typed proxy methods directly over real UDS
      (sup as unknown as { socketPath: string; ipcToken: string }).socketPath = sockPath;
      (sup as unknown as { socketPath: string; ipcToken: string }).ipcToken = "tok-abc";

      const rawResp = await sup.requestJson<{ raw: string }>("GET", "/v1/plain-ok");
      assert.equal(rawResp.raw, "raw-text");
      await assert.rejects(
        () => sup.requestJson("GET", "/v1/err-500"),
        (e: unknown) => e instanceof EdgeIpcError && e.statusCode === 500 && e.rawDetail === "internal failure",
      );

      await sup.getHealth();
      await sup.listServers();
      await sup.addServer({ name: "S", url: "https://s.example" });
      await sup.deleteServer("s/1");
      await sup.inspectCert("https://s.example");
      await sup.getNodeStatus();
      await sup.bindNode({ serverId: "s1", slug: "mac", nodeToken: "nt" });
      await sup.getNodeBinding("s1");
      await sup.getNodeBinding();
      await sup.setNodeEnabled(true, "s1");
      await sup.setLocalCapabilities({ localFiles: true, browserAutomation: false, localCliAgents: false, localModelBridge: false });
      await sup.setAllowedRoots(["/tmp"]);
      await sup.discoverLocalIntelligence({ forceRefresh: true });
      await sup.listWatchFolders();
      await sup.addWatchFolder({ serverId: "s1", spaceSlug: "sp", localDir: "/tmp" });
      await sup.deleteWatchFolder("wf1");
      await sup.syncWatchFolder("wf1");
      await sup.toggleWatchFolder("wf1", false);
      await sup.getCompanionStatus("s1");
      await sup.getCompanionStatus();
      await sup.syncCompanion({ serverId: "s1" });
      await sup.unsyncCompanion(["cursor"]);
      await sup.unsyncCompanion();
      await sup.startLocalRun({ runId: "r1", engine: "pi", prompt: "hi", cwd: "/tmp" });
      await sup.steerLocalRun("r1", "continue");
      await sup.cancelLocalRun("r1", "user");
      await sup.cancelLocalRun("r1");
      await sup.respondLocalPermission({ runId: "r1", requestId: "p1", decision: "allow" });
      await sup.listAudioDevices();
      await sup.getAudioStatus();
      await sup.startNativeRecording("s1", { title: "M", spaceSlug: "sp", deviceName: "Mic", captureMode: "mic", encodeFlac: true });
      await sup.stopNativeRecording();
      await sup.listSpooledAudio("s1");
      await sup.deleteSpooledAudio("s1", "a1");

      assert.ok(seenReqs.some((r) => r.url === "/v1/servers/s%2F1" && r.auth === "Bearer tok-abc"));
      assert.ok(seenReqs.some((r) => r.url === "/v1/runs/r1/steer" && r.body.includes('"mode":"steer"')));
      assert.ok(seenReqs.some((r) => r.url === "/v1/audio/spool/s1/a1" && r.method === "DELETE"));

      // Immediate audio level dispatch (throttleMs: 0) & non-coalescable run event flushes deltas immediately
      const frames: number[] = [];
      const runEvs: Array<{ runId: string; kind?: string; delta?: string }> = [];
      sup.onAudioLevel((f) => frames.push(f.rmsLinear));
      sup.onLocalRunEvent((e) => runEvs.push({ runId: e.runId, kind: e.kind, delta: e.delta }));
      sup.dispatchEdgeEvent({ kind: "audio_level", timestamp: "", payload: { rmsLinear: 0.5 } });
      sup.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r1", kind: "delta", delta: "A" } });
      sup.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r2", kind: "delta", delta: "B" } });
      sup.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r1", kind: "completed" } });

      assert.deepEqual(frames, [0.5]);
      assert.deepEqual(runEvs, [
        { runId: "r1", kind: "delta", delta: "A" },
        { runId: "r2", kind: "delta", delta: "B" },
        { runId: "r1", kind: "completed", delta: undefined },
      ]);
      await sup.shutdown();
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("tray.ts & preloads: ZH/EN states, non-darwin click listeners, and strict preload validation", async () => {
  // 1. tray.ts edge cases
  const clicks: string[] = [];
  const zhMenu = buildTrayMenuTemplate(
    {
      brandName: "FDBase",
      servers: [],
      activeServerId: null,
      locale: "zh-CN",
      computeNode: { state: "reconnecting", enabled: true, maxSlots: 4, activeSlots: 0 },
      updateState: {
        status: "deferred_recording",
        currentVersion: "0.3.0",
        availableVersion: "0.4.0",
        feedSource: "default",
        autoUpdateEnabled: true,
        offlineMode: false,
        deferredByRecording: true,
      },
    },
    {
      onOpenWorkbench: () => clicks.push("open"),
      onOpenQuickCapture: () => clicks.push("qc"),
      onStartMeetingRecording: () => clicks.push("rec"),
      onOpenServerLauncher: () => clicks.push("launcher"),
      onOpenPreferences: () => clicks.push("prefs"),
      onCheckForUpdates: () => clicks.push("check"),
      onInstallUpdate: () => clicks.push("install"),
      onSwitchServer: (id) => clicks.push(`sw:${id}`),
      onToggleComputeNode: (e) => clicks.push(`cmp:${e}`),
      onQuit: () => clicks.push("quit"),
    },
  );
  assert.ok(zhMenu.some((i) => i.id === "compute-status" && i.label?.includes("重连中")));
  assert.ok(zhMenu.some((i) => i.id === "install-update" && i.enabled === false));
  zhMenu.find((i) => i.id === "quick-capture")?.click?.({} as never, undefined, {} as never);
  zhMenu.find((i) => i.id === "start-meeting-recording")?.click?.({} as never, undefined, {} as never);
  zhMenu.find((i) => i.id === "connect-server")?.click?.({} as never, undefined, {} as never);
  zhMenu.find((i) => i.id === "open-preferences")?.click?.({} as never, undefined, {} as never);
  const sub = zhMenu.find((i) => i.id === "switch-server")?.submenu as MenuItemConstructorOptions[];
  assert.equal(sub[0]?.id, "server:empty");
  sub.find((i) => i.id === "server:manage")?.click?.({} as never, undefined, {} as never);
  assert.deepEqual(clicks, ["qc", "rec", "launcher", "prefs", "launcher"]);

  // Non-darwin tray controller registers click & double-click + idempotent init + destroy
  const trayHandlers = new Map<string, () => void>();
  let destroyed = false;
  let openCount = 0;
  class FakeWinTray {
    setToolTip() {}
    setContextMenu() {}
    on(ev: string, fn: () => void) { trayHandlers.set(ev, fn); return this; }
    destroy() { destroyed = true; }
  }
  const ctrl = new DesktopTrayController(
    {
      TrayClass: FakeWinTray as never,
      MenuApi: { buildFromTemplate: (items) => ({ items }) },
      createIcon: () => ({ isEmpty: () => false }),
      platform: "win32",
    },
    { onOpenWorkbench: () => { openCount += 1; }, onSwitchServer: () => {}, onToggleComputeNode: () => {}, onQuit: () => {} },
  );
  const st = { brandName: "FDBase", servers: [], activeServerId: null, computeNode: { state: "running", enabled: true, maxSlots: 2, activeSlots: 1 } };
  ctrl.update(st); // no-op before init
  ctrl.init(st);
  ctrl.init(st); // idempotent second init updates without re-creating
  trayHandlers.get("click")?.();
  trayHandlers.get("double-click")?.();
  assert.equal(openCount, 2);
  ctrl.destroy();
  assert.equal(destroyed, true);

  // 2. Preload bridges validation & subscriptions
  const listeners = new Map<string, Set<(e: IpcRendererEventLike, ...args: unknown[]) => void>>();
  const invoked: string[] = [];
  const mockIpc = {
    invoke: async (ch: string) => { invoked.push(ch); return { ok: true }; },
    on: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (!listeners.has(ch)) listeners.set(ch, new Set());
      listeners.get(ch)!.add(fn);
    },
    removeListener: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      listeners.get(ch)?.delete(fn);
    },
  };

  let qcKey = "";
  const qc = exposeQuickCaptureBridge({ exposeInMainWorld: (k) => { qcKey = k; } }, mockIpc);
  assert.equal(qcKey, "fdbaseQuickCapture");
  await qc.getContext();
  await qc.readClipboard();
  await qc.hide();
  await qc.submit({ mode: "agent", text: "", includeImage: true, title: "Shot", spaceSlug: "sales" });
  await assert.rejects(() => qc.submit(null as never), /INVALID_INPUT/);
  await assert.rejects(() => qc.submit({ mode: "bad" as never, text: "x" }), /INVALID_INPUT/);
  await assert.rejects(() => qc.submit({ mode: "note", text: 123 as never }), /INVALID_INPUT/);
  const noopUnsub = qc.onOpen(null as never);
  noopUnsub();
  let qcOpened = 0;
  const unsubQc = qc.onOpen(() => { qcOpened += 1; });
  for (const fn of listeners.get(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN) ?? []) {
    fn({ senderId: 1 }, { invalid: true });
    fn({ senderId: 1 }, { serverName: "Box" });
  }
  assert.equal(qcOpened, 1);
  unsubQc();

  // Remote preload validation & event subscriptions
  const remote = createRemotePreloadBridge(mockIpc);
  await assert.rejects(() => remote.setLocalCapabilities(null as never), /INVALID_INPUT/);
  await assert.rejects(() => remote.removeAllowedRoot("/tmp/\x00evil"), /INVALID_INPUT/);
  await assert.rejects(() => remote.cacheAndOpenFile({ url: "https://a.com/x", filename: "a.pdf", sha256: "not-hex" }), /INVALID_INPUT/);
  await remote.setLocalCapabilities({ localFiles: true, browserAutomation: false });
  await remote.bindNodeCredentials({ slug: "mac", nodeToken: "tok" });
  await remote.startLocalRun({ runId: "r1", engine: "pi", prompt: "hi" });
  await remote.steerLocalRun("r1", "go");
  await remote.cancelLocalRun("r1", "stop");
  await remote.respondLocalPermission({ runId: "r1", requestId: "req1", decision: "allow" });
  await remote.notifyNative({ title: "Hi", body: "Done", routePath: "/hub", tag: "t1", force: true });
  let deepLinkCount = 0;
  const unsubDl = remote.onDeepLink(() => { deepLinkCount += 1; });
  for (const fn of listeners.get(REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK) ?? []) {
    fn({ senderId: 1 }, { routePath: "/spaces/s/resources/vfs/file/a" });
  }
  assert.equal(deepLinkCount, 1);
  unsubDl();

  // Shell preload expose & validation
  let shellKey = "";
  const shell = exposeShellBridge({ exposeInMainWorld: (k) => { shellKey = k; } }, mockIpc);
  assert.equal(shellKey, "fdbaseShell");
  await assert.rejects(() => shell.addServer({ name: "X", url: "   " }), /INVALID_INPUT/);
  await assert.rejects(() => shell.sendChromeAction({} as never), /INVALID_INPUT/);
  await shell.addServer({ name: "", url: "https://box.example.com" });
  await shell.updateServer("s1", { alias: "Box" });
  await shell.removeServer("s1");
  await shell.switchServer("s1");
  await shell.probeServer("s1");
  await shell.inspectServerCert("https://box.example.com");
  await shell.openPairLink("fdb://pair?origin=https://box.example.com");
  await shell.addWatchFolder({ serverId: "s1", spaceSlug: "sales", localDir: "/tmp" });
  await shell.sendChromeAction({ action: "reload" });
  let routeCount = 0;
  const unsubRoute = shell.onShellRoute(() => { routeCount += 1; });
  for (const fn of listeners.get(SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE) ?? []) {
    fn({ senderId: 1 }, { path: "/preferences" });
  }
  assert.equal(routeCount, 1);
  unsubRoute();
  assert.ok(invoked.includes(SHELL_IPC_CHANNELS.ADD_SERVER));
});

test("main.ts: SemVer prerelease, single-instance lock, fdb-app:// protocol, deep links, quick capture, file cache, permissions, and IPC fleet", async () => {
  // 1. SemVer edge cases
  assert.equal(parseSemVer("invalid"), null);
  assert.equal(compareSemVer("invalid", "1.0.0"), null);
  assert.equal(compareSemVer("1.0.0-alpha.1", "1.0.0-alpha.beta"), -1);
  assert.equal(compareSemVer("1.0.0-alpha", "1.0.0-alpha.1"), -1);
  assert.equal(compareSemVer("1.0.0-alpha.1", "1.0.0-alpha"), 1);
  assert.equal(compareSemVer("1.0.0-1", "1.0.0-2"), -1);
  assert.equal(compareSemVer("1.0.0-alpha", "1.0.0"), -1);
  assert.equal(compareSemVer("1.0.0", "1.0.0-alpha"), 1);
  assert.equal(compareSemVer("1.0.0+build.1", "v1.0.0+build.2"), 0);
  assert.equal(classifyVersionSkew("0.2.0", "0.3.0", "0.2.5"), "hard_blocked");

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-main-cov-"));
  const launcherDir = path.join(userDataDir, "launcher");
  fs.mkdirSync(launcherDir, { recursive: true });
  fs.writeFileSync(path.join(launcherDir, "index.html"), "<html>launcher</html>");
  fs.writeFileSync(path.join(launcherDir, "app.css"), "body{}");

  try {
    // 2. Single-instance lock failure quits immediately
    let quitCalled = false;
    const lockedApp = new FDBaseDesktopApp(
      {
        app: {
          requestSingleInstanceLock: () => false,
          setAsDefaultProtocolClient: () => true,
          whenReady: () => new Promise(() => {}),
          getPath: () => userDataDir,
          getVersion: () => "0.3.0",
          setName: () => {},
          quit: () => { quitCalled = true; },
          on: () => {},
        },
        BrowserWindow: class {} as never,
        BaseWindow: class {} as never,
        WebContentsView: class {} as never,
        Menu: { buildFromTemplate: (items) => ({ items }) },
        Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
        nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
        shell: { openExternal: async () => {} },
        ipcMain: { handle: () => {} },
      },
      { userDataDir, disableEdgeSidecar: true, autoUpdater: { quitAndInstall: () => {} } },
    );
    assert.equal(lockedApp.start(), false);
    assert.equal(quitCalled, true);

    // 3. Full mock ElectronRuntimeLike exercising protocol, IPC, deep links, quick capture, permissions, edge events
    const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
    const permHandlers = new Map<string, (wc: unknown, perm: string, cb: (ok: boolean) => void, d?: { requestingUrl?: string }) => void>();
    const chromeActions: string[] = [];
    const notifications: Array<{ title: string; body: string; click?: () => void }> = [];
    const hooks: {
      protocolHandler: ((req: Request) => Response | Promise<Response>) | null;
      edgeEventCb: ((ev: any) => void) | null;
      audioLevelCb: ((f: any) => void) | null;
      localRunCb: ((e: any) => void) | null;
    } = { protocolHandler: null, edgeEventCb: null, audioLevelCb: null, localRunCb: null };
    let readyResolve!: () => void;
    let nextWcId = 500;
    const wcListeners = new Map<number, Map<string, Array<(...a: any[]) => void>>>();
    let qcVisible = false;
    let qcLoadedUrl = "";
    let serverLoadedUrls: string[] = [];
    let notePostOk = true;

    class MockWebContentsView {
      readonly webContents: any;
      constructor(opts?: { webPreferences?: WebPreferences }) {
        const id = ++nextWcId;
        const ls = new Map<string, Array<(...a: any[]) => void>>();
        wcListeners.set(id, ls);
        let url = opts?.webPreferences?.partition === "fdbase-shell" ? `${SHELL_APP_ORIGIN}/` : "";
        this.webContents = {
          id,
          loadURL: async (u: string) => { url = u; if (!u.startsWith(SHELL_APP_ORIGIN)) serverLoadedUrls.push(u); },
          getURL: () => url,
          send: () => {},
          setWindowOpenHandler: () => {},
          on: (ev: string, fn: (...a: any[]) => void) => {
            if (!ls.has(ev)) ls.set(ev, []);
            ls.get(ev)!.push(fn);
            return this.webContents;
          },
          isDestroyed: () => false,
          close: () => {},
          goBack: () => chromeActions.push("back"),
          goForward: () => chromeActions.push("forward"),
          reload: () => chromeActions.push("reload"),
          reloadIgnoringCache: () => chromeActions.push("force-reload"),
          canGoBack: () => true,
          canGoForward: () => false,
          isLoading: () => false,
        };
      }
      setBounds() {}
    }

    class MockBrowserWindow {
      readonly webContents = {
        loadURL: async (u: string) => { qcLoadedUrl = u; },
        getURL: () => qcLoadedUrl,
        send: () => {},
        setWindowOpenHandler: () => {},
        on: () => {},
        isDestroyed: () => false,
      };
      loadURL(u: string) { return this.webContents.loadURL(u); }
      show() { qcVisible = true; }
      hide() { qcVisible = false; }
      focus() {}
      destroy() { qcVisible = false; }
      isVisible() { return qcVisible; }
      isDestroyed() { return false; }
      on() { return this; }
    }

    class MockBaseWindow {
      readonly contentView = { addChildView() {}, removeChildView() {} };
      getContentBounds() { return { x: 0, y: 0, width: 1200, height: 800 }; }
      show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
      setTitle() {} setBackgroundColor() {} on() { return this; }
    }

    const cacheMap = new Map<string, string>();
    const cacheRoot = path.join(userDataDir, "file-cache");
    const fakeEdge = {
      isRunning: true,
      sidecarVersion: "0.3.0",
      start: async () => ({ status: "ok", protocol_version: EDGE_PROTOCOL_VERSION, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      deleteServer: async () => ({ deleted: true }),
      inspectCert: async (u: string) => ({ origin: u, sha256: "a".repeat(64) }),
      resolveServerUiRoute: async () => ({ route: "/workspace/meetings", pluginSlug: "workspace-meetings", installed: true }),
      submitQuickCapture: async (i: { mode: string }) =>
        i.mode === "note"
          ? (notePostOk ? { ok: true, code: "SAVED" } : { ok: true, code: "OPENED", route: "/spaces" })
          : { ok: true, code: "OPENED", route: i.mode === "agent" ? "/workspace/hub-chat" : "/workspace/projects" },
      downloadCachedFile: async (i: { url: string; filename: string }) => {
        if (i.url.includes("/files/fail")) return { ok: false, errorCode: "DOWNLOAD_FAILED" };
        const hit = cacheMap.get(i.url);
        if (hit && fs.existsSync(hit)) return { ok: true, localPath: hit, fromCache: true, sizeBytes: 10 };
        fs.mkdirSync(cacheRoot, { recursive: true });
        const dst = path.join(cacheRoot, `${cacheMap.size + 1}-${i.filename}`);
        fs.writeFileSync(dst, "cached-doc");
        cacheMap.set(i.url, dst);
        return { ok: true, localPath: dst, fromCache: false, sizeBytes: 10 };
      },
      getFileCacheStats: async () => ({ fileCount: cacheMap.size, totalBytes: cacheMap.size * 10, maxBytes: 512 * 1024 * 1024, cacheDir: cacheRoot }),
      clearFileCache: async () => { const n = cacheMap.size; cacheMap.clear(); return { ok: true, clearedFiles: n, freedBytes: n * 10 }; },
      setLocalCapabilities: async (c: unknown) => ({ ok: true, localCapabilities: c }),
      setAllowedRoots: async (r: string[]) => ({ ok: true, allowedRoots: r }),
      getNodeStatus: async () => ({ taskExecutor: {}, computeNode: { state: "running", enabled: true, maxSlots: 4, activeSlots: 1 } }),
      getNodeBinding: async (sid?: string) => ({ bound: true, serverId: sid ?? "local", nodeSlug: "mac-1", wsState: "connected" }),
      bindNode: async (req: any) => ({ bound: true, serverId: req.serverId, nodeSlug: req.slug, wsState: "connected" }),
      setNodeEnabled: async (enabled: boolean) => ({ state: enabled ? "running" : "stopped", enabled, maxSlots: 4, activeSlots: 0 }),
      discoverLocalIntelligence: async () => ({ discovered_at: "2026-01-01T00:00:00Z", installed_agents: [], cli_agents: [], local_models: [] }),
      listWatchFolders: async () => ({ folders: [{ id: "wf-1", serverId: "local", spaceSlug: "sales", localDir: userDataDir, enabled: true }] }),
      addWatchFolder: async (i: any) => ({ id: "wf-2", ...i, enabled: true }),
      deleteWatchFolder: async () => ({ deleted: true }),
      syncWatchFolder: async () => ({ ok: true, uploaded: 1 }),
      toggleWatchFolder: async (id: string, enabled: boolean) => ({ id, enabled }),
      getCompanionStatus: async () => ({ activeServerUrl: "http://127.0.0.1:8080", activeServerName: "Local", targets: [] }),
      syncCompanion: async () => ({ ok: true, targets: [] }),
      unsyncCompanion: async () => ({ ok: true, targets: [] }),
      steerLocalRun: async () => ({ ok: true }),
      cancelLocalRun: async () => ({ ok: true, cancelled: true }),
      respondLocalPermission: async () => ({ ok: true }),
      listAudioDevices: async () => ({ devices: [{ name: "Built-in Mic", isDefault: true }] }),
      getAudioStatus: async () => ({ active: false }),
      startNativeRecording: async () => ({ active: true, sessionId: "rec-1" }),
      stopNativeRecording: async () => ({ ok: true, sessionId: "rec-1" }),
      listSpooledAudio: async () => ({ entries: [] }),
      retrySpooledAudio: async (_sid: string, id: string) => ({ ok: true, id }),
      deleteSpooledAudio: async () => ({ deleted: true }),
      onEvent: (cb: (ev: any) => void) => { hooks.edgeEventCb = cb; return () => {}; },
      onAudioLevel: (cb: (f: any) => void) => { hooks.audioLevelCb = cb; return () => {}; },
      onLocalRunEvent: (cb: (e: any) => void) => { hooks.localRunCb = cb; return () => {}; },
      shutdown: async () => {},
    } as never;

    const exportFile = path.join(userDataDir, "diag.json");
    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.3.0",
        getLocale: () => "zh-CN",
        setName: () => {},
        setLoginItemSettings: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: MockBrowserWindow as never,
      BaseWindow: MockBaseWindow as never,
      WebContentsView: MockWebContentsView as never,
      protocol: { handle: (_s, h) => { hooks.protocolHandler = h; } },
      session: {
        fromPartition: (part: string) => ({
          protocol: { handle: () => {} },
          clearStorageData: async () => {},
          setPermissionRequestHandler: (h) => { if (h) permHandlers.set(part, h); },
          fetch: async (url: string, init?: RequestInit) => {
            if (url.endsWith("/api/v1/extensions/ui-manifest")) return new Response(JSON.stringify({ extensions: [{ slug: "workspace-hub-chat", enabled: true }, { slug: "workspace-projects", enabled: true }], slots: [{ slot: "view.route", extension: "workspace-hub-chat", path: "/workspace/hub-chat" }, { slot: "view.route", extension: "workspace-projects", path: "/workspace/projects" }] }), { status: 200 });
            if (url.includes("/spaces/") && url.endsWith("/file") && init?.method === "PUT") return new Response("{}", { status: notePostOk ? 200 : 500 });
            if (url.includes("/files/fail")) return new Response("err", { status: 500 });
            return new Response(Buffer.from("cached-doc"), { status: 200 });
          },
        }),
      },
      Menu: { buildFromTemplate: (items) => ({ items }), setApplicationMenu: () => {} },
      Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
      nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
      nativeTheme: { shouldUseDarkColors: false, themeSource: "system", on: () => {} },
      globalShortcut: { register: () => true, unregister: () => {} },
      clipboard: {
        readText: () => "  copied note  ",
        readImage: () => ({ isEmpty: () => false, toDataURL: () => "data:image/png;base64,AA==" }),
      },
      Notification: class {
        private rec: (typeof notifications)[number];
        constructor(o: { title: string; body: string }) {
          this.rec = { title: o.title, body: o.body };
          notifications.push(this.rec);
        }
        on(_e: string, cb: () => void) { this.rec.click = cb; }
        show() {}
      } as never,
      shell: { openExternal: async () => {}, openPath: async () => "", showItemInFolder: () => {} },
      dialog: {
        showOpenDialog: async () => ({ canceled: false, filePaths: [userDataDir] }),
        showSaveDialog: async () => ({ canceled: false, filePath: exportFile }),
        showMessageBox: async () => ({ response: 0 }),
      },
      ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
    };

    let probeBehavior: "cert" | "refused" | "dns" | "timeout" | "other" | "http503" = "http503";
    const app = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      launcherDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { checkForUpdates: async () => ({}), downloadUpdate: async () => ({}), quitAndInstall: () => {} },
      fetchFn: async () => {
        if (probeBehavior === "cert") throw Object.assign(new Error("self signed"), { code: "DEPTH_ZERO_SELF_SIGNED_CERT" });
        if (probeBehavior === "refused") throw Object.assign(new Error("connect"), { code: "ECONNREFUSED" });
        if (probeBehavior === "dns") throw Object.assign(new Error("dns"), { code: "ENOTFOUND" });
        if (probeBehavior === "timeout") throw new Error("request timeout");
        if (probeBehavior === "other") throw new Error("weird socket error");
        return new Response("unavailable", { status: 503 });
      },
    });
    assert.equal(app.start(), true);
    readyResolve();
    await new Promise((r) => setTimeout(r, 30));

    // A. fdb-app:// custom protocol handler security & SPA routing
    assert.ok(hooks.protocolHandler);
    assert.equal((await hooks.protocolHandler(new Request("https://evil.example/index.html"))).status, 403);
    assert.equal((await hooks.protocolHandler(new Request(`${SHELL_APP_ORIGIN}/preferences`))).status, 200);
    assert.equal((await hooks.protocolHandler(new Request(`${SHELL_APP_ORIGIN}/app.css`))).headers.get("content-type"), "text/css; charset=utf-8");
    assert.equal((await hooks.protocolHandler(new Request(`${SHELL_APP_ORIGIN}/missing.js`))).status, 404);
    assert.equal((await hooks.protocolHandler(new Request(`${SHELL_APP_ORIGIN}/..%5csecret`))).status, 403);

    // B. Partition permission handler allows notifications/media for same-origin and blocks cross-origin/geolocation
    const permFn = permHandlers.get(serverPartitionForId("local"))!;
    assert.ok(permFn);
    const askPerm = (perm: string, requestingUrl?: string) =>
      new Promise<boolean>((r) => permFn({}, perm, r, requestingUrl ? { requestingUrl } : undefined));
    assert.equal(await askPerm("notifications", "http://127.0.0.1:8080/hub"), true);
    assert.equal(await askPerm("geolocation", "http://127.0.0.1:8080/hub"), false);
    assert.equal(await askPerm("notifications", "https://evil.example/"), false);

    // C. Deep links: pair -> confirm, pair -> cancel, resource, invalid
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/hub" } };

    assert.equal(await app.handleDeepLink("not-a-valid-deep-link"), null);
    assert.equal(await app.handleDeepLink("fdb://pair?origin=https://paired.example.com&code=CODE1"), null);
    assert.equal((handlers.get(SHELL_IPC_CHANNELS.GET_PENDING_PAIR)!(shellEv) as { origin: string }).origin, "https://paired.example.com");
    await handlers.get(SHELL_IPC_CHANNELS.CANCEL_PAIR)!(shellEv);
    assert.equal(handlers.get(SHELL_IPC_CHANNELS.GET_PENDING_PAIR)!(shellEv), null);

    await handlers.get(SHELL_IPC_CHANNELS.OPEN_PAIR_LINK)!(shellEv, "fdb://pair?origin=https://paired.example.com&code=CODE2");
    const pairedSrv = (await handlers.get(SHELL_IPC_CHANNELS.CONFIRM_PAIR)!(shellEv)) as { id: string; url: string };
    assert.equal(pairedSrv.url, "https://paired.example.com");
    await app.switchServer("local");

    const resLink = await app.handleDeepLink("fdb://sales/vfs/file/spec.md");
    assert.equal(resLink?.id, "spec.md");
    assert.ok(serverLoadedUrls.some((u) => u.endsWith("/spaces/sales/resources/vfs/file/spec.md")));

    // D. Quick capture: toggle, context, clipboard, note API ok, note fallback, agent, task, hide
    assert.equal(await app.toggleQuickCapture(), true);
    assert.equal(qcVisible, true);
    const qcCtx = handlers.get(QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT)!(shellEv) as { hasClipboardText: boolean; hasClipboardImage: boolean };
    assert.equal(qcCtx.hasClipboardText, true);
    assert.equal(qcCtx.hasClipboardImage, true);
    assert.equal((handlers.get(QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD)!(shellEv) as { text: string }).text, "copied note");
    assert.deepEqual(await handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!(shellEv, { mode: "note", text: "Hello" }), { ok: true, code: "SAVED" });
    notePostOk = false;
    assert.deepEqual(await handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!(shellEv, { mode: "note", text: "Fallback" }), { ok: true, code: "OPENED" });
    assert.deepEqual(await handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!(shellEv, { mode: "agent", text: "Analyze" }), { ok: true, code: "OPENED" });
    assert.deepEqual(await handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!(shellEv, { mode: "task", text: "Ship" }), { ok: true, code: "OPENED" });
    assert.equal(await app.toggleQuickCapture(), true); // re-open
    assert.equal(await app.toggleQuickCapture(), false); // toggle hide
    handlers.get(QUICK_CAPTURE_IPC_CHANNELS.HIDE)!(shellEv);

    // E. probeServer error taxonomy + updateServer / removeServer / switchServer errors
    for (const [beh, expectedCode] of [
      ["cert", "CERT_SELF_SIGNED"],
      ["refused", "ECONNREFUSED"],
      ["dns", "ENOTFOUND"],
      ["timeout", "TIMEOUT"],
      ["other", "SERVER_UNREACHABLE"],
      ["http503", "HTTP_503"],
    ] as const) {
      probeBehavior = beh;
      const p = await app.probeServer("https://box.example.com");
      assert.equal(p.errorCode, expectedCode);
    }
    await assert.rejects(() => app.updateServer("missing-id", { name: "X" }), /SERVER_NOT_FOUND/);
    await assert.rejects(() => app.switchServer("missing-id"), /SERVER_NOT_FOUND/);
    const updated = await app.updateServer(pairedSrv.id, { alias: "Paired Alias", envColor: "prod", pinnedCertSpkiSha256: "ab".repeat(32) });
    assert.equal(updated.alias, "Paired Alias");
    assert.equal(await app.removeServer(pairedSrv.id), true);

    // F. File cache stats/hit/miss/origin-mismatch/clear
    const cacheOpen = handlers.get(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE)!;
    assert.equal(((await cacheOpen(remoteEv, { url: "https://evil.example/a.pdf", filename: "a.pdf" })) as { errorCode: string }).errorCode, "ORIGIN_MISMATCH");
    assert.equal(((await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/fail", filename: "a.pdf" })) as { errorCode: string }).errorCode, "DOWNLOAD_FAILED");
    const firstOpen = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/ok.pdf", filename: "ok.pdf" })) as { ok: boolean; fromCache: boolean };
    assert.equal(firstOpen.ok, true);
    assert.equal(firstOpen.fromCache, false);
    const secondOpen = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/ok.pdf", filename: "ok.pdf" })) as { ok: boolean; fromCache: boolean };
    assert.equal(secondOpen.fromCache, true);
    assert.equal(((await handlers.get(SHELL_IPC_CHANNELS.GET_FILE_CACHE_STATS)!(shellEv)) as { fileCount: number }).fileCount, 1);
    assert.equal(((await handlers.get(SHELL_IPC_CHANNELS.CLEAR_FILE_CACHE)!(shellEv)) as { clearedFiles: number }).clearedFiles, 1);

    // G. Chrome actions, preferences, diagnostics, notifications, watch folders, companion, audio, local run IPCs
    for (const action of ["back", "forward", "reload", "force-reload", "open-launcher", "open-prefs"] as const) {
      await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action });
    }
    assert.deepEqual(chromeActions, ["back", "forward", "reload", "force-reload"]);
    assert.ok((handlers.get(SHELL_IPC_CHANNELS.GET_CHROME_STATE)!(shellEv) as { serverId: string }).serverId);

    const prefs = handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!(shellEv, { themeSource: "dark", offlineMode: true }) as { offlineMode: boolean };
    assert.equal(prefs.offlineMode, true);
    assert.equal(app.getUpdateState().status, "disabled");
    handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!(shellEv, { offlineMode: false });
    assert.equal(app.getUpdateState().status, "idle");

    assert.equal(handlers.get(SHELL_IPC_CHANNELS.SEND_TEST_NOTIFICATION)!(shellEv), true);
    assert.equal(handlers.get(REMOTE_IPC_CHANNELS.NOTIFY_NATIVE)!(remoteEv, { title: "Alert", body: "Ready", routePath: "/approvals" }), true);
    notifications[notifications.length - 1]?.click?.();
    assert.ok((await handlers.get(SHELL_IPC_CHANNELS.EXPORT_DIAGNOSTICS)!(shellEv) as { path: string }).path === exportFile);
    assert.equal(fs.existsSync(exportFile), true);
    assert.ok((handlers.get(SHELL_IPC_CHANNELS.GET_DIAGNOSTICS)!(shellEv) as { appVersion: string }).appVersion === "0.3.0");

    assert.equal(((await handlers.get(SHELL_IPC_CHANNELS.LIST_WATCH_FOLDERS)!(shellEv, "local")) as unknown[]).length, 1);
    assert.equal(((await handlers.get(SHELL_IPC_CHANNELS.ADD_WATCH_FOLDER)!(shellEv, { serverId: "local", spaceSlug: "sales" })) as { canceled: boolean }).canceled, false);
    assert.equal(await handlers.get(SHELL_IPC_CHANNELS.REMOVE_WATCH_FOLDER)!(shellEv, "wf-1"), true);
    await handlers.get(SHELL_IPC_CHANNELS.SYNC_WATCH_FOLDER_NOW)!(shellEv, "wf-1");
    await handlers.get(SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER)!(shellEv, "wf-1", false);

    assert.equal(((await handlers.get(SHELL_IPC_CHANNELS.SET_COMPANION_POLICY)!(shellEv, "locked", "local")) as { mode: string }).mode, "locked");
    await handlers.get(SHELL_IPC_CHANNELS.SYNC_COMPANION)!(shellEv, "local");
    await handlers.get(SHELL_IPC_CHANNELS.UNSYNC_COMPANION)!(shellEv);
    await handlers.get(REMOTE_IPC_CHANNELS.GET_COMPANION_STATUS)!(remoteEv);

    await handlers.get(REMOTE_IPC_CHANNELS.GET_COMPUTE_STATUS)!(remoteEv);
    await handlers.get(SHELL_IPC_CHANNELS.GET_SERVERS_COMPUTE_SUMMARY)!(shellEv);
    await handlers.get(SHELL_IPC_CHANNELS.SET_SERVER_COMPUTE_ENABLED)!(shellEv, "local", true);
    await handlers.get(REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS)!(remoteEv, { slug: "mac", nodeToken: "nt" });
    await handlers.get(REMOTE_IPC_CHANNELS.GET_NODE_BINDING_STATUS)!(remoteEv);
    assert.equal(await handlers.get(REMOTE_IPC_CHANNELS.STEER_LOCAL_RUN)!(remoteEv, "r1", "go"), true);
    assert.equal(await handlers.get(REMOTE_IPC_CHANNELS.CANCEL_LOCAL_RUN)!(remoteEv, "r1", "done"), true);
    assert.equal(await handlers.get(REMOTE_IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(remoteEv, { runId: "r1", requestId: "p1", approved: true }), true);
    assert.equal(((await handlers.get(REMOTE_IPC_CHANNELS.GET_AUDIO_DEVICES)!(remoteEv)) as unknown[]).length, 1);
    await handlers.get(REMOTE_IPC_CHANNELS.START_NATIVE_RECORDING)!(remoteEv, { title: "Call" });
    await handlers.get(REMOTE_IPC_CHANNELS.STOP_NATIVE_RECORDING)!(remoteEv);
    await handlers.get(REMOTE_IPC_CHANNELS.LIST_SPOOLED_AUDIO)!(remoteEv);
    await handlers.get(REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO)!(remoteEv, "a1");
    await handlers.get(REMOTE_IPC_CHANNELS.DELETE_SPOOLED_AUDIO)!(remoteEv, "a1");
    assert.equal((handlers.get(REMOTE_IPC_CHANNELS.GET_SERVER_META)!(remoteEv) as { serverId: string }).serverId, "local");
    assert.equal(await handlers.get(REMOTE_IPC_CHANNELS.OPEN_EXTERNAL)!(remoteEv, "javascript:alert(1)"), false);
    assert.equal(await handlers.get(REMOTE_IPC_CHANNELS.OPEN_EXTERNAL)!(remoteEv, "https://docs.fdbase.com"), true);

    // Edge event forwarding (compute_node_state, audio_recording_state, audio_level, local_run_event)
    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: true, activeSlots: 2 } });
    hooks.edgeEventCb?.({ kind: "audio_recording_state", timestamp: "", payload: { active: true } });
    hooks.edgeEventCb?.({ kind: "audio_recording_state", timestamp: "", payload: { active: false } });
    hooks.audioLevelCb?.({ rmsLinear: 0.25 });
    hooks.localRunCb?.({ runId: "r1", kind: "delta", delta: "hi" });

    // did-fail-load main frame populates offlineState
    for (const ls of wcListeners.values()) {
      for (const fn of ls.get("did-fail-load") ?? []) {
        fn({}, -102, "ERR_CONNECTION_REFUSED", "http://127.0.0.1:8080/", true);
      }
    }
    assert.equal((handlers.get(SHELL_IPC_CHANNELS.GET_OFFLINE_STATE)!(shellEv) as { errorCode: number }).errorCode, -102);
    assert.equal(await handlers.get(SHELL_IPC_CHANNELS.RETRY_ACTIVE_SERVER)!(shellEv), true);

    await app.quitCleanly();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #11 E2E regressions: ADD_SERVER with setActive activates server view, and fdb://pair attaches SPKI pin before redeem", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-e2e-reg-"));
  const fetchCalls: Array<{ url: string; method: string; body?: string }> = [];
  const timeline: string[] = [];
  const loadedUrls: string[] = [];
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  let readyResolve!: () => void;
  let nextWcId = 700;

  try {
    const fakeFetch = async (url: string, init?: RequestInit) => {
      fetchCalls.push({ url, method: init?.method ?? "GET", body: typeof init?.body === "string" ? init.body : undefined });
      if (url.endsWith("/api/v1/auth/pair-codes/preview")) {
        timeline.push("preview");
        return new Response(
          JSON.stringify({ org_name: "E2E Org", username: "alice", display_name: "Alice", origin: "https://lan.example.local", expires_at: "2099-01-01T00:00:00Z" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/pair-codes/redeem")) {
        timeline.push("redeem");
        return new Response(
          JSON.stringify({ desktop_token: "fdb_dt_paired_tok_123" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/auth/web-ticket")) {
        return new Response(JSON.stringify({ ticket: "wt_pair_123" }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      if (url.endsWith("/api/v1/auth/web-ticket/exchange")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return new Response("{}", { status: 404 });
    };

    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.3.0",
        getLocale: () => "zh-CN",
        setName: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: class {} as never,
      BaseWindow: class {
        readonly contentView = { addChildView() {}, removeChildView() {} };
        getContentBounds() { return { x: 0, y: 0, width: 1360, height: 860 }; }
        show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
        setTitle() {} setBackgroundColor() {} on() { return this; }
      } as never,
      WebContentsView: class {
        readonly webContents = {
          id: ++nextWcId,
          loadURL: async (u: string) => { loadedUrls.push(u); },
          getURL: () => loadedUrls[loadedUrls.length - 1] ?? `${SHELL_APP_ORIGIN}/`,
          send: () => {},
          setWindowOpenHandler: () => {},
          on: () => {},
          isDestroyed: () => false,
          close: () => {},
        };
        setBounds() {}
      } as never,
      session: {
        fromPartition: (partition: string) => ({
          fetch: fakeFetch as never,
          setCertificateVerifyProc: (proc: unknown) => {
            if (proc) timeline.push(`certPin:${partition}`);
          },
          setPermissionRequestHandler: () => {},
          setPermissionCheckHandler: () => {},
          protocol: { handle: () => {} },
        }),
      },
      Menu: { buildFromTemplate: (items) => ({ items }) },
      Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
      nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
      nativeTheme: { shouldUseDarkColors: false },
      shell: { openExternal: async () => {} },
      ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
    };

    const app = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      disableEdgeSidecar: true,
      fetchFn: fakeFetch as never,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    readyResolve();
    await new Promise((r) => setTimeout(r, 15));

    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };

    // 1. ADD_SERVER with setActive: true MUST activate the new server view immediately (never leave user stuck on ritual!)
    const added = (await handlers.get(SHELL_IPC_CHANNELS.ADD_SERVER)!(shellEv, {
      name: "Local",
      url: "http://127.0.0.1:18080",
      setActive: true,
    })) as { id: string; url: string };
    assert.equal(added.url, "http://127.0.0.1:18080");
    assert.ok(loadedUrls.includes("http://127.0.0.1:18080"), "ADD_SERVER(setActive:true) must activate and load server view");
    assert.ok(app.getActiveServerViewIds().includes(added.id));

    // 2. fdb://pair with SPKI fingerprint MUST attach partition TLS pin BEFORE /pair-codes/redeem is invoked
    const pinHex = "a".repeat(64);
    await app.handleDeepLink(`fdb://pair?origin=${encodeURIComponent("https://lan.example.local")}&code=PAIR_LIVE_99&fp=sha256:${pinHex}`);
    const pending = handlers.get(SHELL_IPC_CHANNELS.GET_PENDING_PAIR)!(shellEv) as {
      origin: string;
      code?: string;
      fingerprint?: string;
      preview?: { orgName?: string; username?: string; displayName?: string; expiresAt?: string };
    };
    assert.equal(pending.origin, "https://lan.example.local");
    assert.equal(pending.fingerprint, `sha256:${pinHex}`);
    assert.equal(pending.preview?.orgName, "E2E Org");
    assert.equal(pending.preview?.username, "alice");
    assert.equal(pending.preview?.expiresAt, "2099-01-01T00:00:00Z");

    const pairedSrv = (await handlers.get(SHELL_IPC_CHANNELS.CONFIRM_PAIR)!(shellEv)) as { id: string; pinnedCertSpkiSha256?: string };
    assert.equal(handlers.get(SHELL_IPC_CHANNELS.GET_PENDING_PAIR)!(shellEv), null);
    assert.equal(pairedSrv.pinnedCertSpkiSha256, pinHex);
    assert.ok(fetchCalls.some((c) => c.url.endsWith("/api/v1/auth/pair-codes/preview")), "handleDeepLink must call /pair-codes/preview");
    assert.ok(fetchCalls.some((c) => c.url.endsWith("/api/v1/auth/pair-codes/redeem")), "CONFIRM_PAIR must call /pair-codes/redeem");
    assert.ok(fetchCalls.some((c) => c.url.endsWith("/api/v1/auth/web-ticket/exchange")), "CONFIRM_PAIR must exchange desktop_token for web session");

    const pinIdx = timeline.findIndex((ev) => ev === `certPin:persist:fdbase-srv-${pairedSrv.id}`);
    const redeemIdx = timeline.indexOf("redeem");
    assert.ok(pinIdx >= 0, "setCertificateVerifyProc must be registered on paired server partition");
    assert.ok(redeemIdx > pinIdx, `SPKI TLS pin (${pinIdx}) MUST be attached BEFORE /pair-codes/redeem (${redeemIdx}): ${JSON.stringify(timeline)}`);

    await app.quitCleanly();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issues #14, #15, #16: Electron 35 navigationHistory, guarded setLoginItemSettings, and Quick Capture menu/tray/IPC triggers", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-issues-14-16-"));
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const loginItemCalls: Array<{ openAtLogin: boolean }> = [];
  const navHistoryCalls: string[] = [];
  const legacyFallbackCalls: string[] = [];
  let appMenuTemplate: MenuItemConstructorOptions[] = [];
  let trayMenuTemplate: MenuItemConstructorOptions[] = [];
  let readyResolve!: () => void;
  let nextWcId = 900;
  let useModernNavHistory = true;
  let qcVisible = false;
  let qcFocusCount = 0;
  let qcOpenEvents = 0;
  let qcBgColor = "";

  try {
    class MockWebContentsView {
      readonly webContents: any;
      constructor(opts?: { webPreferences?: WebPreferences }) {
        const id = ++nextWcId;
        const isServer = opts?.webPreferences?.partition !== "fdbase-shell";
        const modern = isServer && useModernNavHistory;
        this.webContents = {
          id,
          loadURL: async () => {},
          getURL: () => (isServer ? "http://127.0.0.1:8080/" : `${SHELL_APP_ORIGIN}/`),
          send: () => {},
          setWindowOpenHandler: () => {},
          on: () => this.webContents,
          isDestroyed: () => false,
          close: () => {},
          isLoading: () => false,
          ...(modern
            ? {
                navigationHistory: {
                  canGoBack: () => { navHistoryCalls.push("canGoBack"); return true; },
                  canGoForward: () => { navHistoryCalls.push("canGoForward"); return true; },
                  goBack: () => { navHistoryCalls.push("goBack"); },
                  goForward: () => { navHistoryCalls.push("goForward"); },
                },
                canGoBack: () => { throw new Error("Deprecated webContents.canGoBack() must NOT be called when navigationHistory exists"); },
                canGoForward: () => { throw new Error("Deprecated webContents.canGoForward() must NOT be called when navigationHistory exists"); },
                goBack: () => { throw new Error("Deprecated webContents.goBack() must NOT be called when navigationHistory exists"); },
                goForward: () => { throw new Error("Deprecated webContents.goForward() must NOT be called when navigationHistory exists"); },
              }
            : {
                canGoBack: () => { legacyFallbackCalls.push("canGoBack"); return true; },
                canGoForward: () => { legacyFallbackCalls.push("canGoForward"); return false; },
                goBack: () => { legacyFallbackCalls.push("goBack"); },
                goForward: () => { legacyFallbackCalls.push("goForward"); },
              }),
        };
      }
      setBounds() {}
    }

    class MockBrowserWindow {
      readonly webContents = {
        loadURL: async (_u: string) => {},
        getURL: () => `${SHELL_APP_ORIGIN}/quick-capture.html`,
        send: (ch: string) => { if (ch === QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN) qcOpenEvents += 1; },
        setWindowOpenHandler: () => {},
        on: () => {},
        isDestroyed: () => false,
      };
      constructor(opts?: { backgroundColor?: string }) { qcBgColor = opts?.backgroundColor ?? ""; }
      loadURL(u: string) { return this.webContents.loadURL(u); }
      setBackgroundColor(c: string) { qcBgColor = c; }
      isMinimized() { return false; }
      restore() {}
      show() { qcVisible = true; }
      hide() { qcVisible = false; }
      focus() { qcFocusCount += 1; }
      destroy() { qcVisible = false; }
      isVisible() { return qcVisible; }
      isDestroyed() { return false; }
      on() { return this; }
    }

    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.3.0",
        getLocale: () => "zh-CN",
        setName: () => {},
        setLoginItemSettings: (s) => { loginItemCalls.push(s); },
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: MockBrowserWindow as never,
      BaseWindow: class {
        readonly contentView = { addChildView() {}, removeChildView() {} };
        getContentBounds() { return { x: 0, y: 0, width: 1280, height: 800 }; }
        show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
        setTitle() {} setBackgroundColor() {} on() { return this; }
      } as never,
      WebContentsView: MockWebContentsView as never,
      session: {
        fromPartition: () => ({
          protocol: { handle: () => {} },
          setCertificateVerifyProc: () => {},
          setPermissionRequestHandler: () => {},
          setPermissionCheckHandler: () => {},
        }),
      },
      Menu: {
        buildFromTemplate: (items) => ({ items }),
        setApplicationMenu: (menu: any) => { appMenuTemplate = menu?.items ?? []; },
      },
      Tray: class {
        setToolTip() {}
        setContextMenu(menu: any) { trayMenuTemplate = menu?.items ?? []; }
        on() { return this; }
        destroy() {}
      } as never,
      nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
      nativeTheme: { shouldUseDarkColors: false, themeSource: "system", on: () => {} },
      globalShortcut: { register: () => true, unregister: () => {} },
      shell: { openExternal: async () => {} },
      ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
    };

    const app = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      disableEdgeSidecar: true,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    readyResolve();
    await new Promise((r) => setTimeout(r, 20));

    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };

    // Issue #14: Electron 35 navigationHistory used exclusively (zero deprecated calls)
    navHistoryCalls.length = 0;
    const chromeState = handlers.get(SHELL_IPC_CHANNELS.GET_CHROME_STATE)!(shellEv) as { canGoBack: boolean; canGoForward: boolean };
    assert.equal(chromeState.canGoBack, true);
    assert.equal(chromeState.canGoForward, true);
    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action: "back" });
    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action: "forward" });
    assert.deepEqual(navHistoryCalls, ["canGoBack", "canGoForward", "goBack", "goForward"]);

    // Issue #14 fallback: legacy mocked WebContents without navigationHistory still works cleanly
    useModernNavHistory = false;
    const legacySrv = await app.addServer({ id: "legacy-srv", name: "Legacy", url: "https://legacy.example.com" });
    await app.switchServer(legacySrv.id);
    legacyFallbackCalls.length = 0;
    const legacyState = handlers.get(SHELL_IPC_CHANNELS.GET_CHROME_STATE)!(shellEv) as { canGoBack: boolean; canGoForward: boolean };
    assert.equal(legacyState.canGoBack, true);
    assert.equal(legacyState.canGoForward, false);
    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action: "back" });
    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action: "forward" });
    assert.deepEqual(legacyFallbackCalls, ["canGoBack", "canGoForward", "goBack", "goForward"]);

    // Issue #15: setLoginItemSettings MUST NOT fire on unrelated preference updates
    const setPrefs = handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!;
    setPrefs(shellEv, { themeSource: "dark" });
    setPrefs(shellEv, { notificationsEnabled: false });
    setPrefs(shellEv, { showTopChrome: false });
    setPrefs(shellEv, { offlineMode: true });
    setPrefs(shellEv, { quickCaptureEnabled: false });
    assert.equal(loginItemCalls.length, 0, "Unrelated preference updates must not call app.setLoginItemSettings");

    setPrefs(shellEv, { launchAtLogin: true });
    setPrefs(shellEv, { launchAtLogin: false });
    assert.deepEqual(loginItemCalls, [{ openAtLogin: true }, { openAtLogin: false }]);

    // Issue #16: Quick Capture accessible via macOS/app File menu, Tray menu, and CHROME_ACTION IPC
    const fileMenu = appMenuTemplate.find((m) => m.label === "文件" || m.label === "File");
    assert.ok(fileMenu && Array.isArray(fileMenu.submenu), "Application menu must include localized File menu");
    const appMenuQc = (fileMenu.submenu as MenuItemConstructorOptions[]).find((i) => i.id === "quick-capture");
    assert.ok(appMenuQc && appMenuQc.label === "快速速记", "File menu must include 快速速记 item");
    assert.equal(appMenuQc.registerAccelerator, false, "Menu item must not steal global Alt+Space accelerator");
    appMenuQc.click?.({} as never, undefined, {} as never);
    assert.equal(qcVisible, true);
    assert.equal(qcFocusCount, 1);
    assert.equal(qcOpenEvents, 1);
    assert.ok(qcBgColor.length > 0);

    // Calling open-quick-capture via CHROME_ACTION while already visible focuses cleanly
    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEv, { action: "open-quick-capture" });
    assert.equal(qcVisible, true);
    assert.equal(qcFocusCount, 2);
    assert.equal(qcOpenEvents, 2);

    // Hide cleanly via Quick Capture HIDE IPC (Esc path), then re-open via Tray menu item
    handlers.get(QUICK_CAPTURE_IPC_CHANNELS.HIDE)!(shellEv);
    assert.equal(qcVisible, false);
    const trayQc = trayMenuTemplate.find((i) => i.id === "quick-capture");
    assert.ok(trayQc && trayQc.label?.includes("快速速记"), "Tray menu must include 快速速记 item");
    trayQc.click?.({} as never, undefined, {} as never);
    assert.equal(qcVisible, true);
    assert.equal(qcFocusCount, 3);

    await app.quitCleanly();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
