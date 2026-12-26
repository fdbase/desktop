import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { EdgeSupervisor } from "../edge-supervisor.js";
import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { DesktopOidcLoopbackManager } from "../oidc-loopback.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { isSafeExternalUrl, isTrustedReleaseFeedUrl, SHELL_APP_ORIGIN, SHELL_APP_SCHEME } from "../security.js";

function makeRuntime(userDataDir: string, opts?: { fetchResp?: (u: string, init?: RequestInit) => Promise<Response> }) {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const protocolHandlers = new Map<string, (req: Request) => Response | Promise<Response>>();
  const permReq = new Map<string, (wc: unknown, perm: string, cb: (ok: boolean) => void, d?: { requestingUrl?: string }) => void>();
  const permChk = new Map<string, (wc: unknown, perm: string, origin: string, d?: { requestingUrl?: string }) => boolean>();
  const openExternalCalls: string[] = [];
  const revealCalls: string[] = [];
  const navigatedUrls: string[] = [];
  const notifications: Array<{ title: string; body: string; click?: () => void }> = [];
  const views: Array<{ listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any }> = [];
  let confirmCalls = 0;
  let readyResolve!: () => void;
  let nextWcId = 700;

  const makeSession = (key: string) => ({
    protocol: { handle: () => {} },
    fetch: opts?.fetchResp,
    setPermissionRequestHandler: (h: any) => { if (h) permReq.set(key, h); },
    setPermissionCheckHandler: (h: any) => { if (h) permChk.set(key, h); },
  });

  class MockView {
    readonly webContents: any;
    constructor() {
      const id = ++nextWcId;
      const listeners = new Map<string, Array<(...a: any[]) => void>>();
      const rec = { listeners, windowOpenHandler: null as any };
      views.push(rec);
      let url = `${SHELL_APP_ORIGIN}/`;
      this.webContents = {
        id,
        loadURL: async (u: string) => { url = u; navigatedUrls.push(u); },
        getURL: () => url,
        send: () => {},
        setWindowOpenHandler: (fn: any) => { rec.windowOpenHandler = fn; },
        on: (ev: string, fn: (...a: any[]) => void) => {
          if (!listeners.has(ev)) listeners.set(ev, []);
          listeners.get(ev)!.push(fn);
          return this.webContents;
        },
        isDestroyed: () => false,
        close: () => {},
      };
    }
    setBounds() {}
  }

  class MockBaseWindow {
    readonly contentView = { addChildView() {}, removeChildView() {} };
    getContentBounds() { return { x: 0, y: 0, width: 1280, height: 800 }; }
    show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
    setTitle() {} setBackgroundColor() {} on() { return this; }
  }

  const runtime: ElectronRuntimeLike = {
    app: {
      isPackaged: false,
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: () => true,
      whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
      getPath: () => userDataDir,
      getVersion: () => "0.3.0",
      getLocale: () => "en-US",
      setName: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: class {} as never,
    BaseWindow: MockBaseWindow as never,
    WebContentsView: MockView as never,
    protocol: { handle: (s, fn) => { protocolHandlers.set(s, fn); } },
    session: { defaultSession: makeSession("default"), fromPartition: (p) => makeSession(p) },
    Menu: { buildFromTemplate: (items) => ({ items }) },
    Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    nativeTheme: { shouldUseDarkColors: false },
    Notification: class {
      private rec: (typeof notifications)[number];
      constructor(o: { title: string; body: string }) { this.rec = { title: o.title, body: o.body }; notifications.push(this.rec); }
      on(_e: string, cb: () => void) { this.rec.click = cb; }
      show() {}
    } as never,
    shell: {
      openExternal: async (u: string) => { openExternalCalls.push(u); },
      openPath: async () => "",
      showItemInFolder: (p: string) => { revealCalls.push(p); },
    },
    dialog: {
      showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
      showMessageBox: async () => { confirmCalls += 1; return { response: 1 }; },
    } as never,
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };

  return { runtime, handlers, protocolHandlers, permReq, permChk, openExternalCalls, revealCalls, navigatedUrls, notifications, views, getConfirmCalls: () => confirmCalls, resolveReady: () => readyResolve() };
}

test("100x hardening: isSafeExternalUrl (https/http/mailto) and isTrustedReleaseFeedUrl encoded-traversal defense", () => {
  assert.equal(isSafeExternalUrl("https://fdbase.com/docs"), true);
  assert.equal(isSafeExternalUrl("http://127.0.0.1:8080/health"), true);
  assert.equal(isSafeExternalUrl("mailto:support@fdbase.com"), true);
  assert.equal(isSafeExternalUrl("mailto:ops+alerts@sub.fdbase.com?subject=Help"), true);

  for (const bad of [
    "mailto:",
    "mailto:not-an-email",
    "mailto:a@b.com?subject=hi%0abcc:evil@attacker.com",
    "mailto:a@b.com?subject=hi%0d%0a",
    "mailto:a@b.com?subject=hi%00",
    'mailto:a@b.com?body="quote"',
    "mailto:a@b.com\n",
    "file:///etc/passwd",
    "smb://attacker/share",
    "ms-msdt:/id",
    "tel:+15551234",
    "data:text/html,<script>alert(1)</script>",
    "javascript:alert(1)",
  ]) {
    assert.equal(isSafeExternalUrl(bad), false, `should reject external url: ${bad}`);
  }

  assert.equal(isTrustedReleaseFeedUrl("https://github.com/fdbase/desktop/releases/latest/download/"), true);
  assert.equal(isTrustedReleaseFeedUrl("https://github.com/fdbase/fdbase/releases/latest/download/"), true);
  assert.equal(isTrustedReleaseFeedUrl("https://fdbase.com/releases/"), true);
  for (const badFeed of [
    "http://github.com/fdbase/desktop/releases/",
    "https://github.com/fdbase/desktop/%2e%2e/%2e%2e/evil/repo/releases/",
    "https://github.com/fdbase/desktop/%2f/evil",
    "https://github.com/evil/desktop/releases/",
    "https://user:pass@github.com/fdbase/desktop/releases/",
    "https://fdbase.com.evil.com/releases/",
  ]) {
    assert.equal(isTrustedReleaseFeedUrl(badFeed), false, `should reject feed url: ${badFeed}`);
  }
});

test("100x hardening: shell protocol method/encoding/CSP/headers, deny-all shell permissions, and webContents anti-RCE", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-100x-shell-"));
  const launcherDir = path.join(tmpDir, "launcher");
  fs.mkdirSync(launcherDir, { recursive: true });
  fs.writeFileSync(path.join(launcherDir, "index.html"), "<!doctype html><title>FDBase</title>");

  try {
    const mock = makeRuntime(tmpDir);
    const app = new FDBaseDesktopApp(mock.runtime, { userDataDir: tmpDir, launcherDir, disableEdgeSidecar: true, seedDefaultLocalServer: true, autoUpdater: { quitAndInstall: () => {} } });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const handler = mock.protocolHandlers.get(SHELL_APP_SCHEME)!;
    // Non-GET/HEAD -> 405
    const postRes = await handler(new Request(`${SHELL_APP_ORIGIN}/index.html`, { method: "POST" }));
    assert.equal(postRes.status, 405);
    assert.equal(postRes.headers.get("allow"), "GET, HEAD");

    // Encoded traversal, malformed URI encoding, NUL byte -> 403
    for (const badPath of ["/%2e%2e%2fpackage.json", "/%2e%2e%5csecret", "/%E0%A4%A", "/index.html%00.png"]) {
      const res = await handler(new Request(`${SHELL_APP_ORIGIN}${badPath}`));
      assert.equal(res.status, 403, `Expected 403 for ${badPath}`);
    }

    // HEAD returns empty body with strict CSP + security headers
    const headRes = await handler(new Request(`${SHELL_APP_ORIGIN}/index.html`, { method: "HEAD" }));
    assert.equal(headRes.status, 200);
    assert.equal(await headRes.text(), "");
    const csp = headRes.headers.get("content-security-policy") ?? "";
    assert.ok(csp.includes("object-src 'none'"));
    assert.ok(csp.includes("base-uri 'none'"));
    assert.ok(csp.includes("form-action 'none'"));
    assert.ok(csp.includes("font-src 'self'"));
    assert.equal(headRes.headers.get("x-frame-options"), "DENY");
    assert.equal(headRes.headers.get("referrer-policy"), "no-referrer");
    assert.equal(headRes.headers.get("cross-origin-resource-policy"), "same-origin");

    // Both fdbase-shell and defaultSession deny ALL permissions fail-closed
    for (const key of ["fdbase-shell", "default"]) {
      const req = mock.permReq.get(key);
      const chk = mock.permChk.get(key);
      assert.ok(req && chk, `Expected deny-all permission handlers on ${key}`);
      for (const perm of ["notifications", "media", "geolocation", "clipboard-sanitized-write"]) {
        const granted = await new Promise<boolean>((r) => req({}, perm, r, { requestingUrl: `${SHELL_APP_ORIGIN}/` }));
        assert.equal(granted, false, `${key} must deny ${perm}`);
        assert.equal(chk({}, perm, SHELL_APP_ORIGIN), false, `${key} check must deny ${perm}`);
      }
    }

    // will-attach-webview prevented; silent will-redirect does NOT auto-open external browser
    assert.ok(mock.views.length >= 1);
    const v = mock.views[0]!;
    let webviewPrevented = false;
    (v.listeners.get("will-attach-webview") ?? [])[0]!({ preventDefault: () => { webviewPrevented = true; } });
    assert.equal(webviewPrevented, true);

    mock.openExternalCalls.length = 0;
    let redirPrevented = false;
    (v.listeners.get("will-redirect") ?? [])[0]!({ preventDefault: () => { redirPrevented = true; } }, "https://evil.example/302");
    assert.equal(redirPrevented, true);
    assert.equal(mock.openExternalCalls.length, 0, "will-redirect must NOT auto-open external browser");

    // OPEN_EXTERNAL allows mailto: and rejects non-strings
    const openExt = mock.handlers.get(REMOTE_IPC_CHANNELS.OPEN_EXTERNAL)!;
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/" } };
    assert.equal(await openExt(remoteEv, { bad: 1 }), false);
    assert.equal(await openExt(remoteEv, "mailto:support@fdbase.com"), true);
    assert.deepEqual(mock.openExternalCalls, ["mailto:support@fdbase.com"]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("100x hardening: strict IPC input validation, whitelist persistence, symlink cache block, and redirect probe guard", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-100x-ipc-"));
  const allowedDir = path.join(tmpDir, "ws");
  fs.mkdirSync(allowedDir, { recursive: true });
  try {
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: true, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [allowedDir] }),
      startLocalRun: async () => ({ runId: "ok", started: true }),
      downloadCachedFile: async (input: { filename: string; sha256?: string }) => {
        const cacheDir = path.join(tmpDir, "file-cache");
        const candidate = path.join(cacheDir, `${(input.sha256 ?? "").slice(0, 16)}-${input.filename}`);
        if (fs.existsSync(candidate) && fs.lstatSync(candidate).isSymbolicLink()) {
          const realCache = fs.realpathSync(cacheDir);
          const realTarget = fs.realpathSync(candidate);
          return {
            ok: false,
            errorCode: "DOWNLOAD_FAILED" as const,
            rawDetail: realTarget.startsWith(realCache + path.sep) ? "symlink_forbidden" : "path_traversal",
          };
        }
        return { ok: true, localPath: candidate, fromCache: false, sizeBytes: 10 };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;

    const mock = makeRuntime(tmpDir, { fetchResp: async () => new Response("data", { status: 200 }) });
    const redirectFetch: typeof globalThis.fetch = async () => {
      const r = new Response(JSON.stringify({ server_version: "0.9.0", desktop_update_feed_url: "https://evil.example/updates/" }), { status: 200 });
      Object.defineProperty(r, "url", { value: "https://evil.example/api/v1/capabilities" });
      return r;
    };

    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir: tmpDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
      fetchFn: redirectFetch,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/hub" } };

    // 1. BIND_NODE_CREDENTIALS rejects bad input BEFORE prompting user
    await assert.rejects(async () => await mock.handlers.get(REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS)!(remoteEv, { slug: "bad\nslug", nodeToken: "tok" }), /INVALID_INPUT/);
    assert.equal(mock.getConfirmCalls(), 0);

    // 2. START_LOCAL_RUN rejects malformed billingMode, timeoutMs, and NUL-byte args
    await mock.handlers.get(SHELL_IPC_CHANNELS.SET_SERVER_LOCAL_CAPABILITIES)!(shellEv, "local", { localCliAgents: true, injectedKey: true });
    const caps = mock.handlers.get(REMOTE_IPC_CHANNELS.GET_LOCAL_CAPABILITIES)!(remoteEv) as Record<string, unknown>;
    assert.equal("injectedKey" in caps, false, "Unknown capability keys must be stripped");

    (mock.runtime.dialog as any).showOpenDialog = async () => ({ canceled: false, filePaths: [allowedDir] });
    await mock.handlers.get(SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT)!(shellEv, "local");
    const startRun = mock.handlers.get(REMOTE_IPC_CHANNELS.START_LOCAL_RUN)!;
    await assert.rejects(async () => await startRun(remoteEv, { runId: "r1", engine: "pi", prompt: "hi", cwd: allowedDir, billingMode: "free_evil" }), /INVALID_INPUT/);
    await assert.rejects(async () => await startRun(remoteEv, { runId: "r1", engine: "pi", prompt: "hi", cwd: allowedDir, timeoutMs: -5 }), /INVALID_INPUT/);
    await assert.rejects(async () => await startRun(remoteEv, { runId: "r1", engine: "pi", prompt: "hi", cwd: allowedDir, args: ["ok", "bad\0arg"] }), /INVALID_INPUT/);

    // 3. SET_APP_PREFERENCES strips unknown keys & invalid themeSource
    const prefs = mock.handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!(shellEv, { themeSource: "neon-invalid", evilProp: 123, minimizeToTray: false }) as Record<string, unknown>;
    assert.equal("evilProp" in prefs, false);
    assert.notEqual(prefs["themeSource"], "neon-invalid");
    assert.equal(prefs["minimizeToTray"], false);

    // 4. REVEAL_PATH rejects relative/traversal/control-char paths and allows clean absolute paths
    const reveal = mock.handlers.get(SHELL_IPC_CHANNELS.REVEAL_PATH)!;
    assert.equal(reveal(shellEv, "relative/path"), false);
    assert.equal(reveal(shellEv, "/tmp/../etc/passwd"), false);
    assert.equal(reveal(shellEv, "/tmp/bad\0path"), false);
    assert.equal(reveal(shellEv, allowedDir), true);
    assert.equal(mock.revealCalls.length, 1);

    // 5. NOTIFY_NATIVE ignores protocol-relative/external routePath on click
    mock.navigatedUrls.length = 0;
    assert.equal(mock.handlers.get(REMOTE_IPC_CHANNELS.NOTIFY_NATIVE)!(remoteEv, { title: "Hi", body: "Msg", routePath: "//evil.example/phish" }), true);
    mock.notifications[mock.notifications.length - 1]?.click?.();
    assert.equal(mock.navigatedUrls.length, 0);

    // 6. addServer / updateServer reject malformed SPKI pins
    await assert.rejects(() => app.addServer({ name: "Bad", url: "https://bad.example", pinnedCertSpkiSha256: "not-a-sha256" }), /INVALID_INPUT/);
    await assert.rejects(() => app.updateServer("local", { pinnedCertSpkiSha256: "short" }), /INVALID_INPUT/);

    // 7. probeServer rejects cross-origin redirect
    const probed = await app.probeServer("https://orig.example");
    assert.equal(probed.ok, false);
    assert.equal(probed.errorCode, "ORIGIN_MISMATCH");

    // 8. cacheAndOpenFile rejects planted symlinks (both escaping cacheDir and internal symlinks)
    const cacheDir = path.join(tmpDir, "file-cache");
    fs.mkdirSync(cacheDir, { recursive: true });
    const outside = path.join(tmpDir, "secret.txt");
    fs.writeFileSync(outside, "secret");
    const expectedSha = "b".repeat(64);
    fs.symlinkSync(outside, path.join(cacheDir, `${expectedSha.slice(0, 16)}-doc.pdf`));
    const symEscapeRes = (await mock.handlers.get(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE)!(remoteEv, {
      url: "http://127.0.0.1:8080/files/doc.pdf",
      filename: "doc.pdf",
      sha256: expectedSha,
    })) as { ok: boolean; rawDetail?: string };
    assert.equal(symEscapeRes.ok, false);
    assert.equal(symEscapeRes.rawDetail, "path_traversal");

    const insideTarget = path.join(cacheDir, "real-inside.pdf");
    fs.writeFileSync(insideTarget, "inside");
    const insideSha = "c".repeat(64);
    fs.symlinkSync(insideTarget, path.join(cacheDir, `${insideSha.slice(0, 16)}-doc.pdf`));
    const symInsideRes = (await mock.handlers.get(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE)!(remoteEv, {
      url: "http://127.0.0.1:8080/files/doc2.pdf",
      filename: "doc.pdf",
      sha256: insideSha,
    })) as { ok: boolean; rawDetail?: string };
    assert.equal(symInsideRes.ok, false);
    assert.equal(symInsideRes.rawDetail, "symlink_forbidden");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("100x hardening: OIDC loopback rejects non-GET (405), emits strict security headers, and rejects invalid codes", async () => {
  const mgr = new DesktopOidcLoopbackManager();
  const flow = mgr.startLogin({
    serverId: "s1",
    origin: "https://box.example.com",
    providerSlug: "okta",
    openExternal: async () => {},
    exchangeCode: async () => ({ ok: true }),
    timeoutMs: 10_000,
  });
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i++) await new Promise((r) => setTimeout(r, 10));
  const meta = mgr.getPendingMeta()!;
  const base = `http://127.0.0.1:${meta.port}`;

  const postRes = await fetch(`${base}/cb?code=abc&origin=https://box.example.com`, { method: "POST" });
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("allow"), "GET");

  const badRes = await fetch(`${base}/cb`);
  assert.equal(badRes.status, 400);
  assert.equal(badRes.headers.get("x-frame-options"), "DENY");
  assert.equal(badRes.headers.get("referrer-policy"), "no-referrer");
  assert.ok((badRes.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"));

  assert.equal((await mgr.redeemManualCode("s1", "a".repeat(600))).errorCode, "INVALID_INPUT");
  assert.equal((await mgr.handleDeepLinkCallback("https://box.example.com", "bad\ncode")).errorCode, "INVALID_INPUT");

  mgr.cancelAll();
  assert.equal((await flow).errorCode, "OIDC_CANCELLED");
});

test("100x hardening: EdgeSupervisor enforces ready/response/SSE/coalesce caps, token scrubbing, idempotent shutdown, and crash backoff", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-100x-edge-"));
  try {
    // 1. Oversized ready-line rejected (>64KiB)
    const bigReadyBin = path.join(tmpDir, "big-ready.mjs");
    fs.writeFileSync(bigReadyBin, `#!/usr/bin/env node\nprocess.stdout.write("x".repeat(70000));\nsetInterval(() => {}, 5000);\n`, { mode: 0o755 });
    const bigSup = new EdgeSupervisor({ appVersion: "0.3.0", dataDir: tmpDir, binaryPath: bigReadyBin, readyTimeoutMs: 2000, shutdownTimeoutMs: 150 });
    await assert.rejects(() => bigSup.start(), /64KiB/);

    // 2. Oversized IPC HTTP response rejected + SSE CRLF handling + SSE buffer cap + token scrubbing
    const sockPath = path.join(tmpDir, "cap.sock");
    let sseMode: "crlf" | "overflow" = "crlf";
    const srv = http.createServer((req, res) => {
      if (req.url === "/v1/huge") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("a".repeat(8192));
        return;
      }
      if (req.url === "/v1/events") {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        if (sseMode === "crlf") {
          res.write(`data: ${JSON.stringify({ kind: "ping", timestamp: "now", payload: { ok: 1 } })}\r\n\r\n`);
          sseMode = "overflow";
        } else {
          res.write("data: " + "z".repeat(6000));
        }
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end("{}");
    });
    await new Promise<void>((r) => srv.listen(sockPath, r));
    try {
      const sup = new EdgeSupervisor({ appVersion: "0.3.0", dataDir: tmpDir, maxIpcResponseBytes: 2048, maxSseBufferBytes: 4096, localRunEventBatchMs: 500 });
      (sup as any).socketPath = sockPath;
      (sup as any).ipcToken = "secret_256bit_token_value";

      await assert.rejects(() => sup.requestJson("GET", "/v1/huge"), /IPC_RESPONSE_TOO_LARGE/);

      // Token scrubbing & 50-entry log ring bound
      for (let i = 0; i < 60; i++) (sup as any).recordLog("info", `line-${i} leaked=secret_256bit_token_value`);
      const logs = sup.getRecentLogs();
      assert.equal(logs.length, 50);
      assert.equal(logs.some((l) => l.message.includes("secret_256bit_token_value")), false);
      assert.ok(logs[logs.length - 1]!.message.includes("[REDACTED]"));

      // Coalescing buffer flushes immediately when delta >= 64KiB
      const flushed: string[] = [];
      sup.onLocalRunEvent((ev) => flushed.push(ev.delta ?? ""));
      sup.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r1", kind: "delta", delta: "A".repeat(40_000) } });
      sup.dispatchEdgeEvent({ kind: "local_run_event", timestamp: "", payload: { runId: "r1", kind: "delta", delta: "B".repeat(30_000) } });
      assert.equal(flushed.length, 1);
      assert.equal(flushed[0]!.length, 70_000);

      // SSE CRLF parsing works
      const seenKinds: string[] = [];
      sup.onEvent((ev) => seenKinds.push(ev.kind));
      (sup as any).connectSse();
      for (let i = 0; i < 40 && !seenKinds.includes("ping"); i++) await new Promise((r) => setTimeout(r, 15));
      assert.ok(seenKinds.includes("ping"));

      // Concurrent shutdown() calls coalesce cleanly
      await Promise.all([sup.shutdown(), sup.shutdown()]);
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }

    // 3. Auto-restart on unexpected crash with bounded backoff & onRestarted callback
    const countFile = path.join(tmpDir, "starts.txt");
    const crashSock = path.join(tmpDir, "crash.sock");
    const fakeSidecar = path.join(tmpDir, "fake-sidecar.mjs");
    fs.writeFileSync(
      fakeSidecar,
      `#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
const countFile = ${JSON.stringify(countFile)};
const sock = ${JSON.stringify(crashSock)};
const n = (fs.existsSync(countFile) ? Number(fs.readFileSync(countFile, "utf8")) : 0) + 1;
fs.writeFileSync(countFile, String(n));
try { fs.unlinkSync(sock); } catch {}
const srv = http.createServer((req, res) => {
  if (req.url === "/health") { res.writeHead(200, {"Content-Type":"application/json"}); res.end(JSON.stringify({status:"ok",protocol_version:1,app_version:"0.3.0",sidecar_version:"0.3.0",tls_provider:"ring",credential_backend:"file"})); return; }
  if (req.url === "/v1/events") { res.writeHead(200, {"Content-Type":"text/event-stream"}); return; }
  if (req.url === "/v1/shutdown") { res.writeHead(200); res.end("{}"); srv.close(() => process.exit(0)); return; }
  res.writeHead(200); res.end("{}");
});
srv.listen(sock, () => {
  process.stdout.write(JSON.stringify({ready:true,ipc:sock,protocol_version:1,app_version:"0.3.0",sidecar_version:"0.3.0"}) + "\\n");
  if (n === 1) setTimeout(() => process.exit(1), 60);
});
`,
      { mode: 0o755 },
    );

    let restartedCount = 0;
    const crashSup = new EdgeSupervisor({
      appVersion: "0.3.0",
      dataDir: tmpDir,
      binaryPath: fakeSidecar,
      autoRestartOnCrash: true,
      maxCrashRestarts: 2,
      crashBackoffBaseMs: 40,
      onRestarted: () => { restartedCount += 1; },
    });
    try {
      await crashSup.start();
      for (let i = 0; i < 60 && restartedCount === 0; i++) await new Promise((r) => setTimeout(r, 25));
      assert.equal(restartedCount, 1, "EdgeSupervisor must auto-restart after unexpected crash and invoke onRestarted");
      assert.equal(crashSup.isRunning, true);
      assert.equal(Number(fs.readFileSync(countFile, "utf8")), 2);
    } finally {
      await crashSup.shutdown();
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
