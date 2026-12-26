import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import type { IpcMainInvokeEventLike, IpcRendererEventLike } from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { DesktopOidcLoopbackManager } from "../oidc-loopback.js";
import { createQuickCapturePreloadBridge, QUICK_CAPTURE_IPC_CHANNELS } from "../preload-quick-capture.js";
import { createRemotePreloadBridge, REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";
import {
  classifyFDBDeepLink,
  FDBDeepLinkError,
  isAllowedNavigation,
  isSafeExternalUrl,
  isTrustedReleaseFeedUrl,
  normalizeServerOrigin,
  normalizeSpkiFingerprint,
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  SHELL_APP_ORIGIN,
} from "../security.js";
import { buildTrayMenuTemplate, DesktopTrayController } from "../tray.js";

function makeMinimalRuntime(userDataDir: string) {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const externalOpened: string[] = [];
  let readyResolve!: () => void;
  let nextId = 900;

  class MockView {
    readonly webContents: any;
    constructor() {
      const id = ++nextId;
      let cur = `${SHELL_APP_ORIGIN}/`;
      this.webContents = {
        id,
        loadURL: async (u: string) => { cur = u; },
        getURL: () => cur,
        send: () => {},
        setWindowOpenHandler: () => {},
        on: () => this.webContents,
        isDestroyed: () => false,
        close: () => {},
      };
    }
    setBounds() {}
  }

  class MockBaseWindow {
    readonly contentView = { addChildView() {}, removeChildView() {} };
    getContentBounds() { return { x: 0, y: 0, width: 1200, height: 800 }; }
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
    protocol: { handle: () => {} },
    session: { defaultSession: {}, fromPartition: () => ({}) },
    Menu: { buildFromTemplate: (items) => ({ items }) },
    Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    nativeTheme: { shouldUseDarkColors: false },
    shell: { openExternal: async (u) => { externalOpened.push(u); } },
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };
  return { runtime, handlers, externalOpened, resolveReady: () => readyResolve() };
}

test("Security fuzz: percent-encoded traversal, CRLF/NUL external URL injection, non-allowlisted schemes, feed spoofs & SPKI pin formats", async () => {
  // 1. Percent-encoded traversal in fdb:// deep links
  for (const badUri of [
    "fdb://sales/vfs/file/%2e%2e/secret",
    "fdb://sales/vfs/file/%2E%2E/secret",
    "fdb://sales/vfs/file/a%2fb",
    "fdb://sales/vfs/file/a%2Fb",
    "fdb://sales/vfs/file/a%5cb",
    "fdb://sales/vfs/file/a%5Cb",
    "fdb://sales/vfs/file/a%00b",
    "fdb://sales/vfs/file/a%0ab",
    "fdb://sales/vfs/file/a%0db",
    "fdb://sales/vfs/file/%252e%252e/secret",
    "fdb://sales/vfs/file/%252f/secret",
    "fdb://sales/vfs/file/%255c/secret",
    "fdb://sales/vfs/file/repo:..",
    "fdb://sales/vfs/file/repo:.",
    "fdb://sales/ext:a--b/doc/id1",
    "fdbase://sales/vfs/file/doc-1",
    `fdb://sales/vfs/file/${"a".repeat(2050)}`,
  ]) {
    assert.throws(() => parseFDBDeepLink(badUri), FDBDeepLinkError, `Expected deep link rejection: ${badUri}`);
  }

  // 2. CRLF/NUL (literal + percent-encoded) & non-allowlisted schemes in isSafeExternalUrl & normalizeServerOrigin
  for (const crlfOrNul of [
    "https://fdbase.com/path\r\nSet-Cookie: a=1",
    "https://fdbase.com/path\nEvil",
    "https://fdbase.com/path\0null",
    "https://fdbase.com/path%0d%0aInjected",
    "https://fdbase.com/path%0aInjected",
    "https://fdbase.com/path%00null",
    "mailto:user@fdbase.com?subject=hi%0d%0abcc:evil@x.com",
    "mailto:user@fdbase.com?subject=hi%00",
  ]) {
    assert.equal(isSafeExternalUrl(crlfOrNul), false, `isSafeExternalUrl must reject CRLF/NUL: ${crlfOrNul}`);
  }
  for (const badScheme of [
    "file:///etc/passwd",
    "javascript:alert(1)",
    "smb://10.0.0.1/share/payload.exe",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "blob:https://fdbase.com/uuid",
    "ftp://files.fdbase.com/pub",
    "fdbase://open/settings",
    "fdb://sales/vfs/file/1",
  ]) {
    assert.equal(isSafeExternalUrl(badScheme), false, `isSafeExternalUrl must reject: ${badScheme}`);
    assert.equal(isAllowedNavigation(badScheme, "https://fdbase.com"), false, `isAllowedNavigation must reject: ${badScheme}`);
    assert.throws(() => normalizeServerOrigin(badScheme), `normalizeServerOrigin must reject: ${badScheme}`);
  }
  // Literal control chars rejected by isAllowedNavigation too, while same-origin encoded query newlines (Quick Capture) remain allowed
  assert.equal(isAllowedNavigation("https://fdbase.com/hub\r\nEvil", "https://fdbase.com"), false);
  assert.equal(isAllowedNavigation("https://fdbase.com/hub?prompt=line1%0Aline2", "https://fdbase.com"), true);
  // Oversized origin (>4096 chars) rejected
  assert.throws(() => normalizeServerOrigin(`https://${"a".repeat(4100)}.example.com`), /INVALID_URL/);

  // 3. isTrustedReleaseFeedUrl spoofed subdomains, userinfo, non-443 ports, sibling repos & encoded traversal
  for (const badFeed of [
    "https://github.com@evil.com/fdbase/desktop/releases/",
    "https://fdbase.com@evil.com/releases/",
    "https://user:pass@github.com/fdbase/desktop/releases/",
    "https://evil.fdbase.com/releases/",
    "https://fdbase.com.evil.com/releases/",
    "https://github.com.evil.com/fdbase/desktop/releases/",
    "https://github.com:8443/fdbase/desktop/releases/",
    "https://github.com/fdbase/desktop-evil/releases/",
    "https://github.com/fdbase/desktop/../other/releases/",
    "https://github.com/fdbase/desktop/%2e%2e/other/releases/",
    "https://github.com/fdbase/desktop/%252e%252e/other/releases/",
    "https://github.com/fdbase/desktop/releases/%5c/evil",
    "https://github.com/fdbase/desktop/releases/%00",
    "http://fdbase.com/releases/",
    "http://github.com/fdbase/desktop/releases/",
  ]) {
    assert.equal(isTrustedReleaseFeedUrl(badFeed), false, `isTrustedReleaseFeedUrl must reject: ${badFeed}`);
  }
  assert.equal(isTrustedReleaseFeedUrl("https://fdbase.com/releases/latest"), true);
  assert.equal(isTrustedReleaseFeedUrl("https://github.com/fdbase/desktop/releases/latest/download/"), true);

  // 4. SPKI pin format validation: valid hex/colon/base64/base64url vs malformed junk-injected base64
  const raw32 = crypto.randomBytes(32);
  const hex32 = raw32.toString("hex");
  const colonHex = hex32.match(/.{2}/g)!.join(":").toUpperCase();
  const b64 = raw32.toString("base64");
  const b64url = raw32.toString("base64url");

  assert.equal(normalizeSpkiFingerprint(hex32), hex32);
  assert.equal(normalizeSpkiFingerprint(`sha256:${colonHex}`), hex32);
  assert.equal(normalizeSpkiFingerprint(b64), hex32);
  assert.equal(normalizeSpkiFingerprint(`sha256:${b64}`), hex32);
  assert.equal(normalizeSpkiFingerprint(b64url), hex32);

  // Junk chars mixed into valid base64 MUST NOT silently decode to 32-byte hex!
  const junkB64 = `!!!!${b64}`;
  assert.notEqual(normalizeSpkiFingerprint(junkB64), hex32);
  assert.notEqual(normalizeSpkiFingerprint(crypto.randomBytes(31).toString("base64")).length, 64);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-sec-fuzz-"));
  try {
    const mock = makeMinimalRuntime(tmpDir);
    const app = new FDBaseDesktopApp(mock.runtime, { userDataDir: tmpDir, disableEdgeSidecar: true, seedDefaultLocalServer: true });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 15));

    // Verify OPEN_EXTERNAL rejects CRLF/NUL/non-allowlisted schemes end-to-end
    const openExt = mock.handlers.get(REMOTE_IPC_CHANNELS.OPEN_EXTERNAL)!;
    const ev: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/" } };
    assert.equal(await openExt(ev, "https://fdbase.com/ok%0d%0aInject"), false);
    assert.equal(await openExt(ev, "smb://attacker/share"), false);
    assert.equal(await openExt(ev, "file:///etc/passwd"), false);
    assert.equal(mock.externalOpened.length, 0);

    // Verify addServer rejects junk-injected base64 SPKI pin & accepts valid base64url SPKI pin
    await assert.rejects(() => app.addServer({ name: "JunkPin", url: "https://a.example", pinnedCertSpkiSha256: junkB64 }), /INVALID_INPUT/);
    const okSrv = await app.addServer({ name: "B64Pin", url: "https://b.example", pinnedCertSpkiSha256: b64url });
    assert.equal(okSrv.pinnedCertSpkiSha256, hex32);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Preload bridges: strict IPC channel allowlists, prototype-pollution key stripping & listener unsubscribe cleanup", async () => {
  const invoked: Array<{ channel: string; args: unknown[] }> = [];
  const listeners = new Map<string, Set<(e: IpcRendererEventLike, ...args: unknown[]) => void>>();
  let removeCalls = 0;

  const mockIpc = {
    invoke: async (channel: string, ...args: unknown[]) => {
      invoked.push({ channel, args });
      return { ok: true };
    },
    on: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (!listeners.has(ch)) listeners.set(ch, new Set());
      listeners.get(ch)!.add(fn);
    },
    removeListener: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (listeners.get(ch)?.delete(fn)) removeCalls += 1;
    },
  };

  assert.equal(Object.isFrozen(SHELL_IPC_CHANNELS), true);
  assert.equal(Object.isFrozen(REMOTE_IPC_CHANNELS), true);
  assert.equal(Object.isFrozen(QUICK_CAPTURE_IPC_CHANNELS), true);

  const shell = createShellPreloadBridge(mockIpc);
  const remote = createRemotePreloadBridge(mockIpc);
  const qc = createQuickCapturePreloadBridge(mockIpc);
  assert.equal(Object.isFrozen(shell), true);
  assert.equal(Object.isFrozen(remote), true);
  assert.equal(Object.isFrozen(qc), true);

  // Remote & QuickCapture must NEVER expose shell-only CRUD/prefs/system APIs
  for (const forbidden of ["listServers", "addServer", "updateServer", "removeServer", "switchServer", "setAppPreferences", "openDataDir", "revealPath"]) {
    assert.equal(forbidden in remote, false, `remote bridge must not expose ${forbidden}`);
    assert.equal(forbidden in qc, false, `quickCapture bridge must not expose ${forbidden}`);
  }

  // Prototype-pollution & unexpected key stripping across ALL object-accepting methods
  const polluted = <T extends Record<string, unknown>>(fields: T): T =>
    JSON.parse(JSON.stringify({ ...fields, extraEvilKey: "drop", admin: true }).replace(/\}$/, ',"__proto__":{"polluted":true},"constructor":{"bad":1}}'));

  const assertCleanPayload = (obj: unknown, allowedKeys: readonly string[], label: string) => {
    assert.equal(typeof obj, "object", `${label} payload must be object`);
    assert.ok(obj !== null, `${label} payload must not be null`);
    const keys = Object.keys(obj as Record<string, unknown>);
    for (const k of keys) {
      assert.ok(allowedKeys.includes(k), `${label} leaked unexpected key "${k}"`);
    }
    assert.equal(Object.hasOwn(obj as object, "__proto__"), false, `${label} leaked __proto__`);
    assert.equal(Object.hasOwn(obj as object, "constructor"), false, `${label} leaked constructor`);
    assert.equal(({} as Record<string, unknown>)["polluted"], undefined, "Global Object.prototype must remain clean");
  };

  // Shell bridge whitelisting
  invoked.length = 0;
  await shell.addServer(polluted({ url: "https://s.example", name: "S", envColor: "prod" }) as any);
  assertCleanPayload(invoked[0]?.args[0], ["url", "name", "envColor"], "shell.addServer");

  await shell.updateServer("srv-1", polluted({ alias: "A", envColor: "dev", pinnedCertSpkiSha256: null }) as any);
  assertCleanPayload(invoked[1]?.args[1], ["alias", "envColor", "pinnedCertSpkiSha256"], "shell.updateServer");

  await shell.updateServer("srv-1", polluted({ extraPinnedOrigins: [polluted({ origin: "https://wopi.corp.internal:9980", spkiSha256: "a".repeat(64) })] }) as any);
  assertCleanPayload(invoked[2]?.args[1], ["extraPinnedOrigins"], "shell.updateServer(extraPinnedOrigins)");
  assertCleanPayload(((invoked[2]?.args[1] as any).extraPinnedOrigins as unknown[])[0], ["origin", "spkiSha256"], "shell.updateServer(extraPinnedOrigins[0])");

  await shell.probeServer("https://s.example", polluted({ force: true, timeoutMs: 2000 }) as any);
  assertCleanPayload(invoked[3]?.args[1], ["force", "timeoutMs"], "shell.probeServer");

  await shell.setServerLocalCapabilities("srv-1", polluted({ localFiles: true }) as any);
  assertCleanPayload(invoked[4]?.args[1], ["localFiles"], "shell.setServerLocalCapabilities");

  await shell.setAppPreferences(polluted({ themeSource: "dark", minimizeToTray: false }) as any);
  assertCleanPayload(invoked[5]?.args[0], ["themeSource", "minimizeToTray"], "shell.setAppPreferences");

  await shell.addWatchFolder(polluted({ serverId: "srv-1", spaceSlug: "kb", remotePrefix: "in" }) as any);
  assertCleanPayload(invoked[6]?.args[0], ["serverId", "spaceSlug", "remotePrefix"], "shell.addWatchFolder");

  await shell.sendChromeAction(polluted({ action: "reload" }) as any);
  assertCleanPayload(invoked[7]?.args[0], ["action"], "shell.sendChromeAction");
  await assert.rejects(() => shell.sendChromeAction({ action: "exec-shell" as any }), /INVALID_INPUT/);

  await shell.checkForUpdates(polluted({ feedUrl: "https://fdbase.com/releases/" }) as any);
  assertCleanPayload(invoked[8]?.args[0], ["feedUrl"], "shell.checkForUpdates");

  // Remote bridge whitelisting
  invoked.length = 0;
  await remote.setLocalCapabilities(polluted({ localCliAgents: true }) as any);
  assertCleanPayload(invoked[0]?.args[0], ["localCliAgents"], "remote.setLocalCapabilities");

  await remote.bindNodeCredentials(polluted({ slug: "node-1", nodeToken: "tok-1" }) as any);
  assertCleanPayload(invoked[1]?.args[0], ["slug", "nodeToken"], "remote.bindNodeCredentials");

  await remote.startLocalRun(polluted({ runId: "r1", engine: "pi", prompt: "hi", timeoutMs: 5000, args: ["a", 123] }) as any);
  assertCleanPayload(invoked[2]?.args[0], ["runId", "engine", "prompt", "timeoutMs", "args"], "remote.startLocalRun");
  assert.deepEqual((invoked[2]?.args[0] as any).args, ["a"]);

  await remote.respondLocalPermission(polluted({ runId: "r1", requestId: "q1", decision: "allow_once", reason: "ok" }) as any);
  assertCleanPayload(invoked[3]?.args[0], ["runId", "requestId", "decision", "reason"], "remote.respondLocalPermission");
  await assert.rejects(() => remote.respondLocalPermission({ runId: "r1", requestId: "q1", decision: "sudo" as any }), /INVALID_INPUT/);

  await remote.syncCompanion(polluted({ targets: ["cursor", 42], patToken: "p1" }) as any);
  assertCleanPayload(invoked[4]?.args[0], ["targets", "patToken"], "remote.syncCompanion");
  assert.deepEqual((invoked[4]?.args[0] as any).targets, ["cursor"]);

  await remote.cacheAndOpenFile(polluted({ url: "https://s.example/a.pdf", filename: "a.pdf", sha256: "a".repeat(64) }) as any);
  assertCleanPayload(invoked[5]?.args[0], ["url", "filename", "sha256"], "remote.cacheAndOpenFile");

  await remote.startNativeRecording(polluted({ title: "Meet", captureMode: "mic", encodeFlac: true }) as any);
  assertCleanPayload(invoked[6]?.args[0], ["title", "captureMode", "encodeFlac"], "remote.startNativeRecording");

  await remote.notifyNative(polluted({ title: "Hi", body: "Msg", routePath: "/hub" }) as any);
  assertCleanPayload(invoked[7]?.args[0], ["title", "body", "routePath"], "remote.notifyNative");

  // QuickCapture bridge whitelisting & mode validation
  invoked.length = 0;
  await qc.submit(polluted({ mode: "note", text: "Idea", title: "T" }) as any);
  assertCleanPayload(invoked[0]?.args[0], ["mode", "text", "title"], "qc.submit");
  await assert.rejects(() => qc.submit({ mode: "exec" as any, text: "bad" }), /INVALID_INPUT/);

  // Listener subscribe -> filter malformed -> deliver valid -> unsubscribe cleanup across ALL 3 bridges
  const eventChecks: Array<{ ch: string; sub: (cb: (p: any) => void) => () => void; valid: Record<string, unknown> }> = [
    { ch: SHELL_IPC_CHANNELS.EVENT_CHROME_STATE, sub: shell.onChromeState, valid: { serverTitle: "Box" } },
    { ch: SHELL_IPC_CHANNELS.EVENT_SHELL_ROUTE, sub: shell.onShellRoute, valid: { path: "/" } },
    { ch: SHELL_IPC_CHANNELS.EVENT_UPDATE_STATE, sub: shell.onUpdateState, valid: { status: "idle" } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_EVENT, sub: remote.onLocalRunEvent, valid: { runId: "r1" } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_LOCAL_RUN_SYNC_STATUS, sub: remote.onLocalRunSyncStatus, valid: { runId: "r1" } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_RECORDING_LEVEL, sub: remote.onRecordingLevel, valid: { rmsLinear: 0.2 } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_DEEP_LINK, sub: remote.onDeepLink, valid: { routePath: "/spaces/s" } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_COMPUTE_STATE, sub: remote.onComputeNodeState, valid: { state: "connected" } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_TOP_CHROME_STATE, sub: remote.onTopChromeChange, valid: { hasTopChrome: true } },
    { ch: REMOTE_IPC_CHANNELS.EVENT_UPDATE_STATE, sub: remote.onUpdateState, valid: { status: "available" } },
    { ch: QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, sub: qc.onOpen, valid: { serverName: "Box" } },
  ];

  // Non-function listener must return safe no-op without registering
  const beforeReg = [...listeners.values()].reduce((n, s) => n + s.size, 0);
  shell.onChromeState(null as any)();
  remote.onDeepLink("bad" as any)();
  qc.onOpen(undefined as any)();
  assert.equal([...listeners.values()].reduce((n, s) => n + s.size, 0), beforeReg);

  for (const item of eventChecks) {
    const received: unknown[] = [];
    const unsub = item.sub((p) => received.push(p));
    const emit = (payload: unknown) => {
      for (const fn of listeners.get(item.ch) ?? []) fn({ senderId: 1 }, payload);
    };
    emit(null);
    emit("string-payload");
    emit({ wrongKey: 1 });
    assert.equal(received.length, 0, `${item.ch} must ignore malformed payloads`);

    emit(item.valid);
    assert.equal(received.length, 1, `${item.ch} must deliver valid payload`);

    unsub();
    emit(item.valid);
    assert.equal(received.length, 1, `${item.ch} must not deliver after unsubscribe`);
    assert.equal(listeners.get(item.ch)?.size ?? 0, 0, `${item.ch} listener must be removed`);
  }
  assert.equal(removeCalls, eventChecks.length);
});

test("OIDC loopback live HTTP server: PUT/POST 405, missing/oversized code & origin, strict security headers on all statuses, valid callback & timeout clean close", async () => {
  const assertStrictSecurityHeaders = (res: Response, label: string) => {
    assert.equal(res.headers.get("x-frame-options"), "DENY", `${label} missing X-Frame-Options`);
    assert.equal(res.headers.get("referrer-policy"), "no-referrer", `${label} missing Referrer-Policy`);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff", `${label} missing nosniff`);
    assert.equal(res.headers.get("cache-control"), "no-store", `${label} missing Cache-Control: no-store`);
    const csp = res.headers.get("content-security-policy") ?? "";
    assert.ok(csp.includes("default-src 'none'") && csp.includes("frame-ancestors 'none'"), `${label} weak CSP: ${csp}`);
  };

  const mgr = new DesktopOidcLoopbackManager();
  let exchanged: { code: string; codeVerifier: string; origin: string } | null = null;
  const flow1 = mgr.startLogin({
    serverId: "srv-oidc",
    origin: "https://oidc.example.com",
    providerSlug: "google-workspace",
    timeoutMs: 10_000,
    openExternal: async () => {},
    exchangeCode: async (inp) => {
      exchanged = { code: inp.code, codeVerifier: inp.codeVerifier, origin: inp.origin };
      return { ok: true };
    },
  });
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i++) await new Promise((r) => setTimeout(r, 10));
  const meta1 = mgr.getPendingMeta()!;
  const base1 = `http://127.0.0.1:${meta1.port}`;

  // Non-GET methods rejected with 405 + Allow: GET + strict security headers
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    const r = await fetch(`${base1}/cb?code=abc&origin=https://oidc.example.com`, { method });
    assert.equal(r.status, 405, `${method} must return 405`);
    assert.equal(r.headers.get("allow"), "GET");
    assertStrictSecurityHeaders(r, `${method} 405`);
  }

  // 404 unknown route + strict security headers
  const r404 = await fetch(`${base1}/not-cb`);
  assert.equal(r404.status, 404);
  assertStrictSecurityHeaders(r404, "404");

  // Missing/oversized/control-char code or origin -> 400 + strict headers
  for (const qs of [
    "",
    "?origin=https://oidc.example.com",
    "?code=onlycode",
    `?code=${"x".repeat(513)}&origin=https://oidc.example.com`,
    "?code=bad%0acode&origin=https://oidc.example.com",
    "?code=bad%00code&origin=https://oidc.example.com",
    "?code=ok&origin=javascript:alert(1)",
    `?code=ok&origin=https://${"a".repeat(4100)}.example.com`,
  ]) {
    const r = await fetch(`${base1}/cb${qs}`);
    assert.equal(r.status, 400, `Expected 400 for /cb${qs.slice(0, 48)}`);
    assertStrictSecurityHeaders(r, `400 ${qs.slice(0, 24)}`);
  }

  // Origin mismatch -> 403 + strict headers
  const r403 = await fetch(`${base1}/cb?code=good&origin=https://evil.example.com`);
  assert.equal(r403.status, 403);
  assertStrictSecurityHeaders(r403, "403");

  // Valid callback delivers code + matching PKCE verifier, emits 200 + strict headers, and closes server
  const r200 = await fetch(`${base1}/cb?code=valid_code_123&origin=https://oidc.example.com`);
  assert.equal(r200.status, 200);
  assertStrictSecurityHeaders(r200, "200");
  const res1 = await flow1;
  assert.deepEqual(res1, { ok: true });
  assert.ok(exchanged);
  assert.equal((exchanged as any).code, "valid_code_123");
  const computedChallenge = crypto.createHash("sha256").update((exchanged as any).codeVerifier, "ascii").digest("base64url");
  assert.equal(computedChallenge, meta1.codeChallenge);

  // Timeout cleanly closes loopback TCP listener (zero socket leak)
  const flow2 = mgr.startLogin({
    serverId: "srv-timeout",
    origin: "https://oidc.example.com",
    providerSlug: "okta",
    timeoutMs: 500,
    openExternal: async () => {},
    exchangeCode: async () => ({ ok: true }),
  });
  for (let i = 0; i < 40 && !mgr.getPendingMeta(); i++) await new Promise((r) => setTimeout(r, 10));
  const timeoutPort = mgr.getPendingMeta()!.port;
  const res2 = await flow2;
  assert.equal(res2.ok, false);
  assert.equal(res2.errorCode, "OIDC_TIMEOUT");
  assert.equal(mgr.getPendingMeta(), null);

  // Confirm port is closed (ECONNREFUSED)
  const portClosed = await new Promise<boolean>((resolve) => {
    const sock = net.createConnection({ host: "127.0.0.1", port: timeoutPort });
    sock.once("error", () => { sock.destroy(); resolve(true); });
    sock.once("connect", () => { sock.destroy(); resolve(false); });
  });
  assert.equal(portClosed, true, "Timed-out OIDC loopback server MUST close its listening socket");
});

test("Deep-link malicious route rejection, atomic shell-state.json corruption recovery & Tray edge states", async () => {
  // 1. Malicious deep-links rejected by classifyFDBDeepLink & parseFDBPairDeepLink
  for (const bad of [
    "fdbase://sales/vfs/file/1",
    "fdb://pair?origin=http://remote.attacker.com&code=1234",
    "fdb://pair?origin=https://ok.example.com&api_token=secret",
    "fdb://pair?origin=https://ok.example.com&unknown_param=1",
    "fdb://pair?origin=https://ok.example.com#frag",
    "fdb://auth-callback?origin=https://ok.example.com&code=bad",
    "fdb://sales/vfs/file/../../etc/passwd",
  ]) {
    assert.throws(() => classifyFDBDeepLink(bad), FDBDeepLinkError, `Should reject malicious route: ${bad}`);
  }
  assert.equal(parseFDBPairDeepLink("fdb://pair/?origin=http%3A%2F%2F127.0.0.1%3A8080&code=PAIR_01").origin, "http://127.0.0.1:8080");

  // 2. shell-state.json corruption recovery matrix (never crashes, filters corrupt fields, atomic 0600 write with 0 leftover .tmp)
  const corruptPayloads = [
    "{not valid json",
    "",
    "null",
    "[]",
    '"just-a-string"',
    JSON.stringify({
      deviceId: 12345,
      activeServerId: "deleted-srv",
      servers: [null, { id: 999 }, { id: "good", name: "Good Box", url: "https://good.example", trustLevel: "standard", hasToken: false, createdAt: "", updatedAt: "" }],
      preferences: "corrupted-string",
      capabilities: [1, 2, 3],
      allowedRoots: [42, "", "/tmp/valid-root"],
      companionMode: "invalid-mode",
      companionLockedServerId: 99,
    }),
  ];

  for (const [idx, rawState] of corruptPayloads.entries()) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `fdbase-state-rec-${idx}-`));
    try {
      const stateFile = path.join(tmpDir, "shell-state.json");
      fs.writeFileSync(stateFile, rawState, "utf8");
      const mock = makeMinimalRuntime(tmpDir);
      const app = new FDBaseDesktopApp(mock.runtime, { userDataDir: tmpDir, disableEdgeSidecar: true });
      app.start();
      mock.resolveReady();
      await new Promise((r) => setTimeout(r, 15));

      const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
      const list = mock.handlers.get(SHELL_IPC_CHANNELS.LIST_SERVERS)!(shellEv) as Array<{ id: string }>;
      const prefs = mock.handlers.get(SHELL_IPC_CHANNELS.GET_APP_PREFERENCES)!(shellEv) as Record<string, unknown>;
      assert.equal(prefs["minimizeToTray"], true, `Case ${idx}: default preferences must survive corruption`);
      assert.equal("0" in prefs, false, `Case ${idx}: string spread corruption must not pollute preferences`);

      if (idx === corruptPayloads.length - 1) {
        assert.deepEqual(list.map((s) => s.id), ["good"], "Valid server must be preserved while corrupt entries are filtered");
        assert.equal(mock.handlers.get(SHELL_IPC_CHANNELS.GET_ACTIVE_SERVER)!(shellEv), null, "Dangling activeServerId must reset to null");
      } else {
        assert.deepEqual(list, []);
      }

      // Malicious deep links return null without crashing or mutating pendingPair
      assert.equal(await app.handleDeepLink("fdbase://evil/route"), null);
      assert.equal(await app.handleDeepLink("fdb://pair?origin=http://evil.example"), null);
      assert.equal(mock.handlers.get(SHELL_IPC_CHANNELS.GET_PENDING_PAIR)!(shellEv), null);

      // Re-pairing an existing server origin updates in place instead of duplicating
      await app.handleDeepLink("fdb://pair?origin=https%3A%2F%2Fgood.example&code=PAIR1");
      await mock.handlers.get(SHELL_IPC_CHANNELS.CONFIRM_PAIR)!(shellEv);
      const afterPair = mock.handlers.get(SHELL_IPC_CHANNELS.LIST_SERVERS)!(shellEv) as Array<{ id: string; url: string }>;
      assert.equal(afterPair.filter((s) => s.url === "https://good.example").length, 1, "CONFIRM_PAIR must not duplicate existing server origin");

      // Verify atomic saveState leaves zero .tmp-* files and uses 0600 permissions
      const files = fs.readdirSync(tmpDir);
      assert.equal(files.some((f) => f.includes(".tmp-")), false, "Atomic saveState must leave zero .tmp-* files");
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(stateFile).mode & 0o777, 0o600, "shell-state.json must have 0600 permissions");
      }
      assert.doesNotThrow(() => JSON.parse(fs.readFileSync(stateFile, "utf8")));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  // 3. Tray edge states: empty servers, all update states, idempotent init(), destroy() & post-destroy update()
  let trayInstantiations = 0;
  let destroyCount = 0;
  let menuUpdateCount = 0;
  class CountingTray {
    constructor() { trayInstantiations += 1; }
    setToolTip() {}
    setContextMenu() { menuUpdateCount += 1; }
    on() { return this; }
    destroy() { destroyCount += 1; }
  }
  const actions = {
    onOpenWorkbench: () => {},
    onOpenServerLauncher: () => {},
    onCheckForUpdates: () => {},
    onInstallUpdate: () => {},
    onSwitchServer: () => {},
    onToggleComputeNode: () => {},
    onQuit: () => {},
  };
  const baseState = {
    brandName: "FDBase",
    servers: [],
    activeServerId: null,
    computeNode: { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 },
    locale: "zh-CN",
  };
  for (const status of ["idle", "checking", "downloading", "downloaded", "deferred_recording"] as const) {
    const items = buildTrayMenuTemplate(
      { ...baseState, updateState: { status, currentVersion: "0.3.0", availableVersion: "0.4.0", progressPercent: 42, feedSource: "default", autoUpdateEnabled: true, offlineMode: false, deferredByRecording: status === "deferred_recording" } },
      actions,
    );
    assert.ok(items.some((i) => i.id === "check-updates" || i.id === "install-update"));
  }
  const ctrl = new DesktopTrayController(
    { TrayClass: CountingTray as never, MenuApi: { buildFromTemplate: (items) => ({ items }) }, createIcon: () => ({ isEmpty: () => false }), platform: "linux" },
    actions,
  );
  ctrl.init(baseState);
  ctrl.init(baseState); // idempotent: must NOT instantiate a second Tray
  assert.equal(trayInstantiations, 1);
  assert.equal(menuUpdateCount, 2);
  ctrl.destroy();
  assert.equal(destroyCount, 1);
  ctrl.update(baseState); // safe no-op after destroy
  assert.equal(menuUpdateCount, 2);
});
