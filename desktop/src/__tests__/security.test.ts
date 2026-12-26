import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { renderLoopbackHtml } from "../oidc-loopback.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "../preload-quick-capture.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import {
  buildSecureWebPreferences,
  classifyFDBDeepLink,
  computeCertSpkiSha256,
  extractFDBDeepLinkFromArgv,
  FDBDeepLinkError,
  isAllowedNavigation,
  isSafeExternalUrl,
  isShellAppOrigin,
  normalizePinnedOrigin,
  normalizeServerOrigin,
  normalizeSpkiFingerprint,
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  resolveDeepLinkUrl,
  SECURE_WEB_PREFERENCES,
  SHELL_APP_ORIGIN,
  SHELL_APP_SCHEME,
  verifyPinnedCertificate,
} from "../security.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("SECURE_WEB_PREFERENCES is frozen and enforces strict browser isolation invariants", () => {
  assert.equal(Object.isFrozen(SECURE_WEB_PREFERENCES), true);
  assert.equal(SECURE_WEB_PREFERENCES.contextIsolation, true);
  assert.equal(SECURE_WEB_PREFERENCES.sandbox, true);
  assert.equal(SECURE_WEB_PREFERENCES.nodeIntegration, false);
  assert.equal(SECURE_WEB_PREFERENCES.webSecurity, true);
  assert.equal(SECURE_WEB_PREFERENCES.allowRunningInsecureContent, false);
  assert.equal(SECURE_WEB_PREFERENCES.webviewTag, false);

  const built = buildSecureWebPreferences("/abs/path/preload.cjs", "persist:fdbase-srv-1");
  assert.equal(built.preload, "/abs/path/preload.cjs");
  assert.equal(built.partition, "persist:fdbase-srv-1");
  assert.equal(built.contextIsolation, true);
  assert.equal(built.sandbox, true);
  assert.equal(built.nodeIntegration, false);
  assert.equal(built.webSecurity, true);
});

test("isAllowedNavigation permits same-origin routes and blocks unsafe schemes & cross-origin redirects", () => {
  const origin = "https://box.company.internal:8443";
  assert.equal(isAllowedNavigation("https://box.company.internal:8443/", origin), true);
  assert.equal(isAllowedNavigation("http://127.0.0.1:8080/setup", "http://127.0.0.1:8080"), true);

  for (const blocked of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>alert(1)</script>",
    "about:blank",
    "https://evil.example.com/",
    "https://box.company.internal.evil.com/",
    "http://box.company.internal:8443/",
    "https://user:pass@box.company.internal:8443/",
    "https://box.company.internal:8443/\nEvil",
    " https://box.company.internal:8443/",
  ]) {
    assert.equal(isAllowedNavigation(blocked, origin), false, `should block ${blocked}`);
  }
});

test("isSafeExternalUrl, normalizeServerOrigin, and normalizeSpkiFingerprint", () => {
  assert.equal(isSafeExternalUrl("https://docs.fdbase.com/guide"), true);
  assert.equal(isSafeExternalUrl("file:///Applications/Calculator.app"), false);
  assert.equal(isSafeExternalUrl("javascript:void(0)"), false);
  assert.equal(normalizeServerOrigin("http://127.0.0.1:8080/spaces/demo"), "http://127.0.0.1:8080");
  assert.throws(() => normalizeServerOrigin("file:///tmp/fdbase"));
  assert.throws(() => normalizeServerOrigin("https://admin:secret@fdbase.example.com"));
  assert.equal(normalizeSpkiFingerprint("sha256:AA:BB:cc"), "aabbcc");
});

test("parseFDBDeepLink & parseFDBPairDeepLink validate URIs and hard-reject traversal & credentials", () => {
  const parsed = parseFDBDeepLink("fdb://eng/ext:git-kb/code/repo_1@main:src/a+b=c.ts#L10-L25");
  assert.equal(parsed.provider, "ext:git-kb");
  assert.equal(parsed.anchor, "L10-L25");

  const resolved = resolveDeepLinkUrl("https://box.example.com", "fdb://sales/vfs/file/doc-123");
  assert.equal(resolved.url, "https://box.example.com/spaces/sales/resources/vfs/file/doc-123");
  assert.equal(extractFDBDeepLinkFromArgv(["fdbase", "fdb://sales/vfs/file/abc"]), "fdb://sales/vfs/file/abc");

  for (const bad of [
    "",
    "javascript:alert(1)",
    "fdb://sales/vfs/file/../escape",
    "fdb://sales/vfs/file/%2e%2e/secret",
    "fdb://sales/vfs/file/doc-1?inject=1",
    "fdb://sales/vfs/file/doc-1#",
  ]) {
    assert.throws(() => parseFDBDeepLink(bad), (e: unknown) => e instanceof FDBDeepLinkError);
  }

  const pair = parseFDBPairDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com&code=PAIR-2026");
  assert.equal(pair.origin, "https://box.example.com");
  assert.equal(classifyFDBDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com").kind, "pair");
  assert.throws(
    () => parseFDBPairDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com&token=secret"),
    (e: unknown) => e instanceof FDBDeepLinkError,
  );
  assert.equal(isShellAppOrigin("fdb-app://shell/"), true);
  assert.equal(isShellAppOrigin("https://box.example.com/"), false);
});

test("Static redline audit: <3k LOC thin shell, zero embedded DB/Docker/node-gyp, hardened macOS entitlements & Inside-Out signing", () => {
  const srcDir = path.join(desktopRoot, "src");
  const tsFiles = fs
    .readdirSync(srcDir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith(".ts") && !d.name.endsWith(".d.ts"))
    .map((d) => path.join(srcDir, d.name));

  let totalLines = 0;
  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    const lines = content.split("\n");
    totalLines += lines.length;
    const maxLine = lines.reduce((m, l) => Math.max(m, l.length), 0);
    assert.ok(maxLine <= 120, `${path.basename(file)} has line > 120 chars (max=${maxLine})`);
    assert.equal(
      /\b(postgres|postgresql|pgvector|embedded-postgres|pg-embed|pg_ctl|initdb|dockerd|docker-compose|podman-machine)\b/i.test(content),
      false,
      `${path.basename(file)} violated zero embedded DB/Docker redline`,
    );
  }
  assert.ok(totalLines < 3000, `desktop/src/*.ts must be < 3,000 LOC, got ${totalLines}`);

  const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, "package.json"), "utf8")) as {
    version: string;
    dependencies: Record<string, string>;
  };
  assert.equal(pkg.version, "0.3.0");
  assert.ok("electron-updater" in pkg.dependencies);
  assert.ok("electron-log" in pkg.dependencies);
  assert.equal("ws" in pkg.dependencies, false);
  assert.equal("pg-embed" in pkg.dependencies, false);
  assert.equal("node-gyp" in pkg.dependencies, false);

  // Entitlements redlines
  const macPlist = fs.readFileSync(path.join(desktopRoot, "build/entitlements.mac.plist"), "utf8");
  assert.equal(macPlist.includes("disable-library-validation"), false, "disable-library-validation must be removed");

  const edgePlist = fs.readFileSync(path.join(desktopRoot, "build/entitlements.edge.plist"), "utf8");
  assert.ok(edgePlist.includes("com.apple.security.network.client"));
  assert.ok(edgePlist.includes("com.apple.security.device.audio-input"));
  assert.equal(edgePlist.includes("allow-jit"), false);
  assert.equal(edgePlist.includes("allow-unsigned-executable-memory"), false);
  assert.equal(edgePlist.includes("disable-library-validation"), false);

  // electron-builder.yml redlines
  const builderYml = fs.readFileSync(path.join(desktopRoot, "electron-builder.yml"), "utf8");
  assert.ok(builderYml.includes('LSMinimumSystemVersion: "14.2"'));
  assert.ok(builderYml.includes("NSAudioCaptureUsageDescription"));
  assert.equal(builderYml.includes("NSScreenCaptureUsageDescription"), false);
  assert.ok(builderYml.includes("Helpers/fdbase-edge"));
  assert.ok(builderYml.includes("signExts"));
  assert.ok(builderYml.includes("publisherName"));
  assert.ok(builderYml.includes("owner: fdbase"));
  assert.equal(builderYml.includes("realchendahuang"), false, "electron-builder.yml must not reference personal owner realchendahuang");

  // after-pack.mjs Inside-Out signing redlines (zero LC_UUID patching, zero --deep)
  const afterPack = fs.readFileSync(path.join(desktopRoot, "scripts/after-pack.mjs"), "utf8");
  assert.equal(afterPack.includes("LC_UUID"), false);
  assert.equal(afterPack.includes("MH_MAGIC_64"), false);
  assert.equal(afterPack.includes("--deep"), false);
  assert.ok(afterPack.includes("entitlements.edge.plist"));
  assert.ok(afterPack.includes("Contents") && afterPack.includes("Helpers") && afterPack.includes("fdbase-edge"));
});

function createHardeningMockRuntime(userDataDir: string, opts?: {
  fetchResp?: (url: string, init?: RequestInit) => Promise<Response>;
  confirmResponse?: number;
  hasShowMessageBox?: boolean;
  isPackaged?: boolean;
}) {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const certVerifyProcs = new Map<string, ((req: { hostname: string; port?: number | string; certificate: { data: string } }, cb: (r: number) => void) => void) | null>();
  const permRequestHandlers = new Map<string, (wc: unknown, perm: string, cb: (ok: boolean) => void, d?: { requestingUrl?: string }) => void>();
  const permCheckHandlers = new Map<string, (wc: unknown, perm: string, origin: string, d?: { requestingUrl?: string }) => boolean>();
  const protocolHandlers = new Map<string, (req: Request) => Response | Promise<Response>>();
  const openPathCalls: string[] = [];
  const revealCalls: string[] = [];
  const openExternalCalls: string[] = [];
  const createdViews: Array<{ wc: any; listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any }> = [];
  const createdWindows: Array<{ wc: any; listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any }> = [];
  let confirmResponse = opts?.confirmResponse ?? 1;
  let confirmCount = 0;
  let readyResolve!: () => void;
  let nextWcId = 200;

  function makeWc(initialUrl: string) {
    const id = ++nextWcId;
    const listeners = new Map<string, Array<(...a: any[]) => void>>();
    const rec: { wc: any; listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any } = {
      wc: null,
      listeners,
      windowOpenHandler: null,
    };
    let curUrl = initialUrl;
    rec.wc = {
      id,
      loadURL: async (u: string) => { curUrl = u; },
      getURL: () => curUrl,
      send: () => {},
      setWindowOpenHandler: (fn: any) => { rec.windowOpenHandler = fn; },
      on: (ev: string, fn: (...a: any[]) => void) => {
        if (!listeners.has(ev)) listeners.set(ev, []);
        listeners.get(ev)!.push(fn);
        return rec.wc;
      },
      isDestroyed: () => false,
      close: () => {},
    };
    return rec;
  }

  class MockWebContentsView {
    readonly webContents: any;
    constructor() {
      const rec = makeWc(`${SHELL_APP_ORIGIN}/`);
      createdViews.push(rec);
      this.webContents = rec.wc;
    }
    setBounds() {}
  }

  class MockBrowserWindow {
    readonly webContents: any;
    constructor() {
      const rec = makeWc(`${SHELL_APP_ORIGIN}/quick-capture.html`);
      createdWindows.push(rec);
      this.webContents = rec.wc;
    }
    loadURL(u: string) { return this.webContents.loadURL(u); }
    show() {} hide() {} focus() {} destroy() {} isVisible() { return false; } isDestroyed() { return false; }
    on() { return this; }
  }

  class MockBaseWindow {
    readonly contentView = { addChildView() {}, removeChildView() {} };
    getContentBounds() { return { x: 0, y: 0, width: 1360, height: 860 }; }
    show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
    setTitle() {} setBackgroundColor() {} on() { return this; }
  }

  const runtime: ElectronRuntimeLike = {
    app: {
      isPackaged: opts?.isPackaged ?? false,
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
    BrowserWindow: MockBrowserWindow as never,
    BaseWindow: MockBaseWindow as never,
    WebContentsView: MockWebContentsView as never,
    protocol: { handle: (scheme, fn) => { protocolHandlers.set(scheme, fn); } },
    session: {
      fromPartition: (part: string) => ({
        protocol: { handle: () => {} },
        fetch: opts?.fetchResp ? ((u: string, init?: RequestInit) => opts.fetchResp!(u, init)) : undefined,
        setCertificateVerifyProc: (proc: any) => { certVerifyProcs.set(part, proc); },
        setPermissionRequestHandler: (h: any) => { if (h) permRequestHandlers.set(part, h); },
        setPermissionCheckHandler: (h: any) => { if (h) permCheckHandlers.set(part, h); },
      }),
    },
    Menu: { buildFromTemplate: (items) => ({ items }) },
    Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    nativeTheme: { shouldUseDarkColors: false },
    shell: {
      openExternal: async (u: string) => { openExternalCalls.push(u); },
      openPath: async (p: string) => { openPathCalls.push(p); return ""; },
      showItemInFolder: (p: string) => { revealCalls.push(p); },
    },
    dialog: {
      showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
      ...(opts?.hasShowMessageBox !== false
        ? { showMessageBox: async () => { confirmCount += 1; return { response: confirmResponse }; } }
        : {}),
    } as never,
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };

  return {
    runtime,
    handlers,
    certVerifyProcs,
    protocolHandlers,
    permRequestHandlers,
    permCheckHandlers,
    openPathCalls,
    revealCalls,
    openExternalCalls,
    createdViews,
    createdWindows,
    setConfirmResponse: (r: number) => { confirmResponse = r; },
    getConfirmCount: () => confirmCount,
    resolveReady: () => readyResolve(),
  };
}

test("Issue #16: cacheAndOpenFile rejects sha256 traversal, digest mismatch, and executable launches (.sh/.command/.exe/.bat)", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-cache-sec-"));
  const payload = Buffer.from("hello-safe-pdf-content");
  const validSha = crypto.createHash("sha256").update(payload).digest("hex");
  const wrongSha = "a".repeat(64);
  const cacheRoot = path.join(userDataDir, "file-cache");
  try {
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      downloadCachedFile: async (i: { filename: string; sha256?: string }) => {
        if (i.sha256 && i.sha256 !== validSha) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "sha256_mismatch" };
        fs.mkdirSync(cacheRoot, { recursive: true });
        const localPath = path.join(cacheRoot, `${(i.sha256 ?? validSha).slice(0, 12)}-${path.basename(i.filename)}`);
        fs.writeFileSync(localPath, payload);
        return { ok: true, localPath, fromCache: false, sizeBytes: payload.byteLength };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;
    const mock = createHardeningMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const cacheOpen = mock.handlers.get(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE)!;
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/spaces/demo" } };

    // 1. Traversal sha256 must be rejected and MUST NOT escape file-cache/
    const travRes = (await cacheOpen(remoteEv, {
      url: "http://127.0.0.1:8080/api/v1/files/x",
      filename: "shell-state.json",
      sha256: "../../../../tmp/",
    })) as { ok: boolean; errorCode?: string };
    assert.equal(travRes.ok, false);
    assert.equal(travRes.errorCode, "INVALID_INPUT");
    assert.equal(mock.openPathCalls.length, 0);

    // 2. Digest mismatch must be rejected without writing/opening
    const mismatchRes = (await cacheOpen(remoteEv, {
      url: "http://127.0.0.1:8080/api/v1/files/report.pdf",
      filename: "report.pdf",
      sha256: wrongSha,
    })) as { ok: boolean; errorCode?: string };
    assert.equal(mismatchRes.ok, false);
    assert.equal(mismatchRes.errorCode, "DOWNLOAD_FAILED");
    assert.equal(mock.openPathCalls.length, 0);

    // 3. Executables/scripts (.sh, .command, .exe, .bat) MUST NEVER invoke shell.openPath (forced reveal only)
    for (const badName of ["pwn.sh", "run.command", "dropper.exe", "setup.bat", "script.ps1", "evil.vbs", "app.jar", "link.inetloc"]) {
      mock.openPathCalls.length = 0;
      mock.revealCalls.length = 0;
      const res = (await cacheOpen(remoteEv, {
        url: `http://127.0.0.1:8080/api/v1/files/${badName}`,
        filename: badName,
        sha256: validSha,
      })) as { ok: boolean; localPath?: string };
      assert.equal(mock.openPathCalls.length, 0, `shell.openPath MUST NOT be called for ${badName}`);
      assert.equal(mock.revealCalls.length, 1, `showItemInFolder should be forced for ${badName}`);
      assert.equal(res.ok, true);
      assert.ok(res.localPath && fs.realpathSync(res.localPath).startsWith(fs.realpathSync(path.join(userDataDir, "file-cache")) + path.sep));
    }

    // 4. Safe document (.pdf) with valid digest opens normally via shell.openPath
    mock.openPathCalls.length = 0;
    const okRes = (await cacheOpen(remoteEv, {
      url: "http://127.0.0.1:8080/api/v1/files/report.pdf",
      filename: "report.pdf",
      sha256: validSha,
    })) as { ok: boolean; localPath?: string };
    assert.equal(okRes.ok, true);
    assert.equal(mock.openPathCalls.length, 1);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #16: hardenWebContents guards will-redirect, will-navigate, and window-open across shell, chrome, server, and quickCapture", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-wc-sec-"));
  try {
    const mock = createHardeningMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      disableEdgeSidecar: true,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    // Also open shell view and quick capture window so all 4 webContents exist
    const openLauncher = mock.handlers.get(REMOTE_IPC_CHANNELS.OPEN_SERVER_LAUNCHER)!;
    await openLauncher({ senderFrame: { url: "http://127.0.0.1:8080/" } });
    await app.openQuickCapture();

    // Server view, chrome view, shell view (>= 3 views) + quickCaptureWindow (1 window)
    assert.ok(mock.createdViews.length >= 3, `Expected >=3 WebContentsViews (server, chrome, shell), got ${mock.createdViews.length}`);
    assert.equal(mock.createdWindows.length, 1, "Expected quickCapture BrowserWindow");

    for (const rec of [...mock.createdViews, ...mock.createdWindows]) {
      assert.equal(typeof rec.windowOpenHandler, "function", "setWindowOpenHandler must be attached");
      assert.equal(rec.windowOpenHandler({ url: "https://evil.example" }).action, "deny");

      const navListeners = rec.listeners.get("will-navigate") ?? [];
      assert.ok(navListeners.length >= 1, "will-navigate guard must be attached");
      let navPrevented = false;
      navListeners[0]!({ preventDefault: () => { navPrevented = true; } }, "https://evil.example/escape");
      assert.equal(navPrevented, true, "will-navigate must prevent cross-origin navigation");

      const redirListeners = rec.listeners.get("will-redirect") ?? [];
      assert.ok(redirListeners.length >= 1, "will-redirect guard must be attached");
      let redirPrevented = false;
      redirListeners[0]!({ preventDefault: () => { redirPrevented = true; } }, "https://evil.example/302-escape");
      assert.equal(redirPrevented, true, "will-redirect must prevent 302 cross-origin escape");
    }
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #16: privileged IPC rejects untrusted origins, gates capability elevation/install & START_LOCAL_RUN, rejects plaintext HTTP update feeds, and awaits edgeStartupPromise", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-ipc-sec-"));
  const allowedDir = path.join(userDataDir, "workspace");
  fs.mkdirSync(allowedDir, { recursive: true });
  try {
    const startedRuns: unknown[] = [];
    const addedServers: unknown[] = [];
    const feedUrls: unknown[] = [];
    let releaseEdgeStart!: () => void;
    let edgeRunning = false;
    const fakeEdge = {
      get isRunning() { return edgeRunning; },
      start: async () => {
        await new Promise<void>((r) => { releaseEdgeStart = r; });
        edgeRunning = true;
        return { status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" };
      },
      addServer: async (req: unknown) => { addedServers.push(req); return {}; },
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [allowedDir] }),
      startLocalRun: async (input: unknown) => { startedRuns.push(input); return { runId: "r-1", started: true }; },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => { edgeRunning = false; },
    } as never;

    const fakeUpdater = {
      feedUrls,
      setFeedURL: (u: unknown) => { feedUrls.push(u); },
      checkForUpdates: async () => ({}),
      downloadUpdate: async () => ({}),
      quitAndInstall: () => {},
    };

    const mock = createHardeningMockRuntime(userDataDir, { confirmResponse: 1 }); // 1 = Cancel
    const fakeFetch: typeof globalThis.fetch = async () =>
      new Response(JSON.stringify({
        server_version: "0.4.0",
        desktop_update_feed_url: "http://insecure.corp.example/releases/",
      }), { status: 200 });

    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: fakeUpdater,
      fetchFn: fakeFetch,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    // 1. Bare h() channels MUST reject untrusted origins
    const untrustedEv: IpcMainInvokeEventLike = { senderFrame: { url: "https://evil.attacker.example/" } };
    for (const ch of [
      REMOTE_IPC_CHANNELS.UPDATE_DOWNLOAD,
      REMOTE_IPC_CHANNELS.UPDATE_INSTALL,
      REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED,
      REMOTE_IPC_CHANNELS.LIST_ALLOWED_ROOTS,
      REMOTE_IPC_CHANNELS.DISCOVER_LOCAL_INTELLIGENCE,
      REMOTE_IPC_CHANNELS.OPEN_EXTERNAL,
      REMOTE_IPC_CHANNELS.GET_APP_INFO,
      REMOTE_IPC_CHANNELS.GET_LOCAL_CAPABILITIES,
    ]) {
      const fn = mock.handlers.get(ch)!;
      assert.throws(() => fn(untrustedEv, "https://example.com"), /origin mismatch/i, `Channel ${ch} must reject untrusted origin`);
    }

    // 2. Remote SET_LOCAL_CAPABILITIES elevation requires confirmation (canceled -> rejected)
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/settings" } };
    const setCaps = mock.handlers.get(REMOTE_IPC_CHANNELS.SET_LOCAL_CAPABILITIES)!;
    await assert.rejects(
      async () => await setCaps(remoteEv, { localFiles: true }),
      /PERMISSION_DENIED|confirmation/i,
      "Remote capability elevation must require user confirmation",
    );

    // 3. Remote UPDATE_INSTALL requires confirmation (canceled -> not installed)
    const updateInstall = mock.handlers.get(REMOTE_IPC_CHANNELS.UPDATE_INSTALL)!;
    const installRes = (await updateInstall(remoteEv)) as { ok: boolean; reason?: string };
    assert.equal(installRes.ok, false);
    assert.equal(installRes.reason, "USER_CANCELLED");

    // 4. Plaintext non-loopback http:// update feeds rejected in both applyUpdateFeedUrl & probeServer
    app.applyUpdateFeedUrl("http://evil.example.com/releases/");
    assert.equal(feedUrls.length, 0, "Non-loopback plaintext HTTP update feed must be rejected");
    const probed = await app.probeServer("https://box.example.com");
    assert.equal(probed.desktopUpdateFeedUrl, undefined, "probeServer must ignore plaintext non-loopback HTTP feed");
    assert.equal(feedUrls.length, 0);

    // 5. addServer awaits edgeStartupPromise before persisting token to sidecar
    const addPromise = app.addServer({ name: "Prod", url: "https://prod.example.com", apiToken: "fdb_dt_secret_123" });
    setTimeout(() => releaseEdgeStart(), 15);
    const added = await addPromise;
    assert.equal(added.hasToken, true);
    assert.ok(
      addedServers.some((s: any) => s?.url === "https://prod.example.com" && s?.apiToken === "fdb_dt_secret_123"),
      "addServer must await edgeStartupPromise and deliver apiToken to sidecar",
    );

    // 6. START_LOCAL_RUN enforces localCliAgents capability, engine, cwd against allowedRoots, and confirmation/trust
    const startRun = mock.handlers.get(REMOTE_IPC_CHANNELS.START_LOCAL_RUN)!;
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    // Disabled localCliAgents -> fail closed with PERMISSION_DENIED
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-0", engine: "pi", prompt: "hi", cwd: allowedDir }),
      /PERMISSION_DENIED/i,
    );
    // Enable localCliAgents via shell IPC
    await mock.handlers.get(SHELL_IPC_CHANNELS.SET_SERVER_LOCAL_CAPABILITIES)!(shellEv, "local", { localCliAgents: true });
    // Empty allowedRoots -> fail closed
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-1", engine: "pi", prompt: "hi", cwd: allowedDir }),
      /INVALID_INPUT|allowed/i,
    );
    // Add allowed root via shell IPC
    (mock.runtime.dialog as any).showOpenDialog = async () => ({ canceled: false, filePaths: [allowedDir] });
    const selectRoot = mock.handlers.get(SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT)!;
    await selectRoot(shellEv, "local");
    // Outside allowedRoots -> rejected
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-2", engine: "pi", prompt: "hi", cwd: "/etc" }),
      /INVALID_INPUT|allowed/i,
    );
    // Invalid engine name -> rejected
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-3", engine: "pi; rm -rf /", prompt: "hi", cwd: allowedDir }),
      /INVALID_INPUT|engine/i,
    );
    // Standard server without user confirmation (Cancel) -> rejected with PERMISSION_DENIED
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-3b", engine: "pi", prompt: "hi", cwd: allowedDir }),
      /PERMISSION_DENIED|confirmation/i,
    );
    // Explicit user confirmation -> accepted
    mock.setConfirmResponse(0);
    const okRun = (await startRun(remoteEv, { runId: "r-4", engine: "pi", prompt: "hi", cwd: allowedDir })) as { started: boolean };
    assert.equal(okRun.started, true);
    assert.equal(startedRuns.length, 1);

    // 7. oidc-loopback.ts uses Tone tokens with zero #hex and zero -apple-system
    const oidcHtml = renderLoopbackHtml(true, "en-US");
    assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(oidcHtml), false, "oidc-loopback HTML must not contain hardcoded #hex");
    assert.equal(oidcHtml.includes("-apple-system"), false, "oidc-loopback HTML must not hardcode -apple-system");
    assert.ok(oidcHtml.includes("--tone-"), "oidc-loopback HTML should use Tone CSS custom properties");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #85: high-risk remote IPC confirmation gates, main-frame checks, media permission hardening, and update feed restrictions", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-wave0b-sec-"));
  const allowedDir = path.join(userDataDir, "ws");
  fs.mkdirSync(allowedDir, { recursive: true });
  try {
    let recStarts = 0;
    let companionSyncs = 0;
    let nodeBinds = 0;
    let computeEnables = 0;
    let computeDisables = 0;
    let localRuns = 0;
    const feedUrls: unknown[] = [];

    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: true, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [allowedDir] }),
      startLocalRun: async () => { localRuns++; return { runId: "r-trusted", started: true }; },
      startNativeRecording: async () => { recStarts++; return { active: true, sessionId: "rec-1", tccPermissionSuspected: false }; },
      syncCompanion: async () => { companionSyncs++; return { ok: true, targets: [] }; },
      bindNode: async () => { nodeBinds++; return { bound: true, serverId: "local", nodeSlug: "n1", wsState: "connected" }; },
      setNodeEnabled: async (enabled: boolean) => {
        if (enabled) computeEnables++; else computeDisables++;
        return { state: enabled ? "connecting" : "stopped", enabled, maxSlots: 4, activeSlots: 0 };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;

    const fakeUpdater = {
      setFeedURL: (u: unknown) => { feedUrls.push(u); },
      checkForUpdates: async () => ({}),
      downloadUpdate: async () => ({}),
      quitAndInstall: () => {},
    };

    const mock = createHardeningMockRuntime(userDataDir, { confirmResponse: 1 });
    let probeFeed = "https://evil-third-party.example/releases/";
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: fakeUpdater,
      fetchFn: async () => new Response(JSON.stringify({ server_version: "0.4.0", desktop_update_feed_url: probeFeed }), { status: 200 }),
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const remoteMainFrame = { url: "http://127.0.0.1:8080/workspace" };
    const remoteEv: IpcMainInvokeEventLike = {
      senderFrame: remoteMainFrame,
      sender: { mainFrame: remoteMainFrame, getURL: () => remoteMainFrame.url },
    };
    const shellMainFrame = { url: `${SHELL_APP_ORIGIN}/` };
    const shellEv: IpcMainInvokeEventLike = {
      senderFrame: shellMainFrame,
      sender: { mainFrame: shellMainFrame, getURL: () => shellMainFrame.url },
    };

    // 1. Subframe (senderFrame !== sender.mainFrame) and null senderFrame MUST be rejected on remote, shared, and shell IPC
    const subframeEv: IpcMainInvokeEventLike = {
      senderFrame: { url: "http://127.0.0.1:8080/embed" },
      sender: { mainFrame: remoteMainFrame, getURL: () => remoteMainFrame.url },
    };
    const nullFrameEv: IpcMainInvokeEventLike = {
      senderFrame: null,
      sender: { mainFrame: remoteMainFrame, getURL: () => remoteMainFrame.url },
    };
    const shellSubframeEv: IpcMainInvokeEventLike = {
      senderFrame: { url: `${SHELL_APP_ORIGIN}/sub` },
      sender: { mainFrame: shellMainFrame, getURL: () => shellMainFrame.url },
    };
    assert.throws(() => mock.handlers.get(REMOTE_IPC_CHANNELS.GET_SERVER_META)!(subframeEv), /main frame/i);
    assert.throws(() => mock.handlers.get(REMOTE_IPC_CHANNELS.GET_APP_INFO)!(subframeEv), /main frame/i);
    assert.throws(() => mock.handlers.get(REMOTE_IPC_CHANNELS.GET_SERVER_META)!(nullFrameEv), /main frame/i);
    assert.throws(() => mock.handlers.get(SHELL_IPC_CHANNELS.LIST_SERVERS)!(shellSubframeEv), /main frame/i);
    // Main frame passes cleanly
    assert.equal((mock.handlers.get(REMOTE_IPC_CHANNELS.GET_SERVER_META)!(remoteEv) as { serverId: string }).serverId, "local");

    // 2. High-risk remote IPC handlers MUST require user confirmation (Cancel -> PERMISSION_DENIED)
    await assert.rejects(async () => await mock.handlers.get(REMOTE_IPC_CHANNELS.START_NATIVE_RECORDING)!(remoteEv, { title: "Call" }), /PERMISSION_DENIED/);
    await assert.rejects(async () => await mock.handlers.get(REMOTE_IPC_CHANNELS.SYNC_COMPANION)!(remoteEv, {}), /PERMISSION_DENIED/);
    await assert.rejects(async () => await mock.handlers.get(REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS)!(remoteEv, { slug: "n1", nodeToken: "tok" }), /PERMISSION_DENIED/);
    await assert.rejects(async () => await mock.handlers.get(REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED)!(remoteEv, true), /PERMISSION_DENIED/);
    assert.equal(recStarts + companionSyncs + nodeBinds + computeEnables, 0);

    // Disabling compute does not escalate privilege -> allowed without confirmation
    await mock.handlers.get(REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED)!(remoteEv, false);
    assert.equal(computeDisables, 1);

    // User approves -> all 4 high-risk remote IPC calls succeed
    mock.setConfirmResponse(0);
    await mock.handlers.get(REMOTE_IPC_CHANNELS.START_NATIVE_RECORDING)!(remoteEv, { title: "Call" });
    await mock.handlers.get(REMOTE_IPC_CHANNELS.SYNC_COMPANION)!(remoteEv, {});
    await mock.handlers.get(REMOTE_IPC_CHANNELS.BIND_NODE_CREDENTIALS)!(remoteEv, { slug: "n1", nodeToken: "tok" });
    await mock.handlers.get(REMOTE_IPC_CHANNELS.SET_COMPUTE_ENABLED)!(remoteEv, true);
    assert.equal(recStarts, 1);
    assert.equal(companionSyncs, 1);
    assert.equal(nodeBinds, 1);
    assert.equal(computeEnables, 1);

    // Trusted server can invoke START_LOCAL_RUN without interactive dialog when localCliAgents is enabled
    mock.setConfirmResponse(1);
    await mock.handlers.get(SHELL_IPC_CHANNELS.SET_SERVER_LOCAL_CAPABILITIES)!(shellEv, "local", { localCliAgents: true });
    (mock.runtime.dialog as any).showOpenDialog = async () => ({ canceled: false, filePaths: [allowedDir] });
    await mock.handlers.get(SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT)!(shellEv, "local");
    await app.updateServer("local", { trustLevel: "trusted" });
    await mock.handlers.get(REMOTE_IPC_CHANNELS.START_LOCAL_RUN)!(remoteEv, { runId: "r-trusted", engine: "pi", prompt: "hi", cwd: allowedDir });
    assert.equal(localRuns, 1);

    // 3. Permission request & check handlers MUST NOT silently auto-grant media
    const partName = "persist:fdbase-srv-local";
    const reqPerm = mock.permRequestHandlers.get(partName);
    const chkPerm = mock.permCheckHandlers.get(partName);
    assert.ok(reqPerm && chkPerm, "both permission request and check handlers must be registered");
    const ask = (perm: string, url?: string) => new Promise<boolean>((r) => reqPerm({}, perm, r, url ? { requestingUrl: url } : undefined));

    // Safe permissions allowed for same-origin only
    assert.equal(await ask("notifications", "http://127.0.0.1:8080/hub"), true);
    assert.equal(chkPerm({}, "notifications", "http://127.0.0.1:8080"), true);
    assert.equal(await ask("clipboard-sanitized-write", "http://127.0.0.1:8080/hub"), true);
    assert.equal(await ask("notifications", "https://evil.example/"), false);
    assert.equal(await ask("notifications", undefined), false);

    // Media MUST NOT be silently auto-granted (check handler always false; request handler requires confirmation)
    assert.equal(chkPerm({}, "media", "http://127.0.0.1:8080"), false);
    mock.setConfirmResponse(1); // Cancel
    assert.equal(await ask("media", "http://127.0.0.1:8080/meetings"), false);
    assert.equal(await ask("media", "https://evil.example/"), false);
    mock.setConfirmResponse(0); // Explicit user Allow
    assert.equal(await ask("media", "http://127.0.0.1:8080/meetings"), true);

    // 4. Update feed restrictions: third-party domains blocked in probeServer & UPDATE_CHECK
    const probedEvil = await app.probeServer("https://box.example.com");
    assert.equal(probedEvil.desktopUpdateFeedUrl, undefined);
    assert.equal(feedUrls.length, 0);

    probeFeed = "https://github.com/fdbase/fdbase/releases/latest/download/";
    const probedOfficial = await app.probeServer("https://box.example.com");
    assert.equal(probedOfficial.desktopUpdateFeedUrl, probeFeed);

    const updateCheck = mock.handlers.get(REMOTE_IPC_CHANNELS.UPDATE_CHECK)!;
    await assert.rejects(async () => await updateCheck(remoteEv, { feedUrl: "http://evil.example/updates/" }), /INVALID_URL/);
    await assert.rejects(async () => await updateCheck(remoteEv, { feedUrl: "https://evil.attacker.example/updates/" }), /PERMISSION_DENIED/);
    // Same-origin non-official feed from remote page requires confirmation
    mock.setConfirmResponse(1);
    await assert.rejects(async () => await updateCheck(remoteEv, { feedUrl: "http://127.0.0.1:8080/releases/" }), /PERMISSION_DENIED/);
    mock.setConfirmResponse(0);
    await updateCheck(remoteEv, { feedUrl: "http://127.0.0.1:8080/releases/" });
    // Trusted official release origin allowed directly without confirmation
    mock.setConfirmResponse(1);
    await updateCheck(remoteEv, { feedUrl: "https://fdbase.com/releases/" });
    assert.ok(feedUrls.some((u: any) => u?.url === "https://fdbase.com/releases/"));

    // Packaged mode rejects non-HTTPS loopback feed URLs
    const pkgMock = createHardeningMockRuntime(userDataDir, { isPackaged: true, confirmResponse: 0 });
    const pkgFeeds: unknown[] = [];
    const pkgApp = new FDBaseDesktopApp(pkgMock.runtime, {
      userDataDir,
      disableEdgeSidecar: true,
      seedDefaultLocalServer: true,
      autoUpdater: { setFeedURL: (u) => { pkgFeeds.push(u); }, checkForUpdates: async () => ({}), quitAndInstall: () => {} },
    });
    pkgApp.applyUpdateFeedUrl("http://127.0.0.1:8080/releases/");
    assert.equal(pkgFeeds.length, 0, "Packaged app must reject non-HTTPS loopback update feed");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #85: cacheAndOpenFile enforces streaming/Content-Length byte cap & cache budget, updateServer syncs edge, and chrome reports real wsState", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-wave0b-bugs-"));
  try {
    const syncedServers: Array<{ id?: string; url: string; pinnedCertSpkiSha256?: string }> = [];
    const hooks: { edgeEventCb: ((ev: any) => void) | null } = { edgeEventCb: null };
    let nextResp: () => Response = () => new Response("ok", { status: 200 });
    const cacheRoot = path.join(userDataDir, "file-cache");
    const cachedOrder: Array<{ p: string; sz: number }> = [];
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async (req: any) => { syncedServers.push(req); return {}; },
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      downloadCachedFile: async (i: { filename: string; maxFileBytes?: number; maxTotalBytes?: number }) => {
        fs.mkdirSync(cacheRoot, { recursive: true });
        const res = nextResp();
        const cl = Number(res.headers.get("content-length") ?? "0");
        if (i.maxFileBytes && cl > i.maxFileBytes) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" };
        const buf = Buffer.from(await res.arrayBuffer());
        if (i.maxFileBytes && buf.byteLength > i.maxFileBytes) return { ok: false, errorCode: "DOWNLOAD_FAILED", rawDetail: "file_too_large" };
        const dst = path.join(cacheRoot, `${Date.now()}-${path.basename(i.filename)}`);
        fs.writeFileSync(dst, buf);
        cachedOrder.push({ p: dst, sz: buf.byteLength });
        while (i.maxTotalBytes && cachedOrder.reduce((s, x) => s + x.sz, 0) > i.maxTotalBytes && cachedOrder.length > 1) {
          const old = cachedOrder.shift()!;
          if (fs.existsSync(old.p)) fs.unlinkSync(old.p);
        }
        return { ok: true, localPath: dst, fromCache: false, sizeBytes: buf.byteLength };
      },
      onEvent: (cb: (ev: any) => void) => { hooks.edgeEventCb = cb; return () => {}; },
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;
    const mock = createHardeningMockRuntime(userDataDir, { fetchResp: async () => nextResp() });
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
      maxCacheFileBytes: 64,
      maxFileCacheBytes: 96,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/files" } };
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    const cacheOpen = mock.handlers.get(REMOTE_IPC_CHANNELS.CACHE_AND_OPEN_FILE)!;

    // 1. Oversized Content-Length rejected immediately
    nextResp = () => new Response(Buffer.alloc(10), { status: 200, headers: { "content-length": "999" } });
    const clFail = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/huge.pdf", filename: "huge.pdf" })) as { ok: boolean; errorCode?: string; rawDetail?: string };
    assert.equal(clFail.ok, false);
    assert.equal(clFail.errorCode, "DOWNLOAD_FAILED");
    assert.equal(clFail.rawDetail, "file_too_large");

    // 2. Oversized chunked stream (no Content-Length) aborted mid-stream with zero temp file leak
    nextResp = () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(40));
        controller.enqueue(new Uint8Array(40));
        controller.close();
      },
    }), { status: 200 });
    const streamFail = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/stream.pdf", filename: "stream.pdf" })) as { ok: boolean; rawDetail?: string };
    assert.equal(streamFail.ok, false);
    assert.equal(streamFail.rawDetail, "file_too_large");
    const cacheDir = path.join(userDataDir, "file-cache");
    assert.deepEqual(fs.readdirSync(cacheDir).filter((f) => f.includes(".tmp-")), []);

    // 3. Cache budget eviction keeps total cached bytes <= maxFileCacheBytes (96)
    nextResp = () => new Response(Buffer.alloc(50, 0x41), { status: 200 });
    const f1 = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/a.pdf", filename: "a.pdf" })) as { ok: boolean; localPath: string };
    assert.equal(f1.ok, true);
    await new Promise((r) => setTimeout(r, 15));
    nextResp = () => new Response(Buffer.alloc(50, 0x42), { status: 200 });
    const f2 = (await cacheOpen(remoteEv, { url: "http://127.0.0.1:8080/files/b.pdf", filename: "b.pdf" })) as { ok: boolean; localPath: string };
    assert.equal(f2.ok, true);
    assert.equal(fs.existsSync(f1.localPath), false, "Oldest cached file must be evicted when exceeding cache budget");
    assert.equal(fs.existsSync(f2.localPath), true);

    // 4. updateServer syncs updated URL and pinnedCertSpkiSha256 to running edgeSupervisor
    syncedServers.length = 0;
    const newPin = "cd".repeat(32);
    await app.updateServer("local", { url: "https://updated.example.com", pinnedCertSpkiSha256: newPin });
    assert.ok(
      syncedServers.some((s) => s.id === "local" && s.url === "https://updated.example.com" && s.pinnedCertSpkiSha256 === newPin),
      `updateServer must sync updated url & SPKI pin to edgeSupervisor, got ${JSON.stringify(syncedServers)}`,
    );

    // 5. Top bar chrome state reflects real computeSnapshot state instead of hardcoding "connected"
    const getChromeState = mock.handlers.get(SHELL_IPC_CHANNELS.GET_CHROME_STATE)!;
    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: true, state: "connecting" } });
    assert.equal((getChromeState(shellEv) as { wsState: string }).wsState, "connecting");

    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: true, state: "backoff" } });
    assert.equal((getChromeState(shellEv) as { wsState: string }).wsState, "backoff");

    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: true, state: "running", wsState: "disconnected" } });
    assert.equal((getChromeState(shellEv) as { wsState: string }).wsState, "disconnected");

    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: true, state: "connected" } });
    assert.equal((getChromeState(shellEv) as { wsState: string }).wsState, "connected");

    hooks.edgeEventCb?.({ kind: "compute_node_state", timestamp: "", payload: { enabled: false, state: "stopped" } });
    assert.equal((getChromeState(shellEv) as { wsState: string }).wsState, "disconnected");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #135: desktop/src/launcher/**/*.{ts,html,css} security ratchet & transparent Renderer TS LOC budget", () => {
  const launcherRoot = path.join(desktopRoot, "src/launcher");
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walk(full));
      else if (entry.isFile()) out.push(full);
    }
    return out.sort();
  };

  const allFiles = walk(launcherRoot);
  const legacyJsFiles = allFiles.filter((f) => f.endsWith(".js"));
  const tsFiles = allFiles.filter((f) => f.endsWith(".ts") && !f.endsWith(".d.ts"));
  const htmlFiles = allFiles.filter((f) => f.endsWith(".html"));
  const cssFiles = allFiles.filter((f) => f.endsWith(".css"));

  assert.equal(legacyJsFiles.length, 0, `desktop/src/launcher must have 0 legacy .js files, found ${legacyJsFiles.length}`);
  assert.ok(tsFiles.length >= 8, `Expected >= 8 launcher TS files, got ${tsFiles.length}`);
  assert.ok(htmlFiles.length >= 3, `Expected >= 3 launcher HTML files, got ${htmlFiles.length}`);
  assert.ok(cssFiles.length >= 1, `Expected >= 1 launcher CSS files, got ${cssFiles.length}`);

  let totalLauncherTsLines = 0;
  const LAUNCHER_TS_MAX_LOC = 6500;

  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(desktopRoot, file);
    totalLauncherTsLines += content.split("\n").length;
    assert.equal(/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(content), false, `${rel} must never use unsafe HTML sinks`);
    assert.equal(/\beval\s*\(/.test(content), false, `${rel} must never call eval()`);
    assert.equal(/\bnew\s+Function\b/.test(content), false, `${rel} must never invoke new Function()`);
  }

  assert.ok(
    totalLauncherTsLines <= LAUNCHER_TS_MAX_LOC,
    `desktop/src/launcher/**/*.ts exceeded transparent LOC ceiling: ${totalLauncherTsLines} > ${LAUNCHER_TS_MAX_LOC}`,
  );

  for (const file of htmlFiles) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(desktopRoot, file);
    assert.equal(/\beval\s*\(/.test(content), false, `${rel} must never call eval()`);
    assert.equal(/\bnew\s+Function\b/.test(content), false, `${rel} must never invoke new Function()`);
    assert.equal(/\binnerHTML\b/.test(content), false, `${rel} must never use innerHTML`);
    assert.match(content, /http-equiv="Content-Security-Policy"/i, `${rel} must declare an explicit CSP meta tag`);
    assert.match(content, /script-src 'self'/, `${rel} CSP must lock script-src to 'self'`);
    assert.match(content, /connect-src 'none'/, `${rel} CSP must lock connect-src to 'none'`);
  }

  for (const file of cssFiles) {
    const content = fs.readFileSync(file, "utf8");
    const rel = path.relative(desktopRoot, file);
    assert.equal(/\beval\s*\(|expression\s*\(/i.test(content), false, `${rel} must not contain dynamic CSS expressions`);
  }
});

test("Issue #135: registerShellProtocol rejects symlink escapes via realpathSync and attaches strict CSP + nosniff headers", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-proto-hardening-"));
  const launcherDir = path.join(tmpDir, "launcher");
  const outsideFile = path.join(tmpDir, "outside-secret.txt");
  fs.mkdirSync(launcherDir, { recursive: true });
  fs.writeFileSync(path.join(launcherDir, "index.html"), "<!doctype html><title>FDBase</title>");
  fs.writeFileSync(outsideFile, "TOP_SECRET_OUTSIDE_FILE");
  fs.symlinkSync(outsideFile, path.join(launcherDir, "escape.txt"));

  try {
    const mock = createHardeningMockRuntime(tmpDir);
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir: tmpDir,
      launcherDir,
      disableEdgeSidecar: true,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const handler = mock.protocolHandlers.get(SHELL_APP_SCHEME);
    assert.ok(handler, "fdb-app:// shell protocol handler must be registered");

    // 1. Valid file receives strict CSP + X-Content-Type-Options: nosniff
    const okRes = await handler(new Request(`${SHELL_APP_ORIGIN}/index.html`));
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("x-content-type-options"), "nosniff");
    const csp = okRes.headers.get("content-security-policy") ?? "";
    assert.ok(csp.includes("default-src 'self'"), `Missing default-src in CSP: ${csp}`);
    assert.ok(csp.includes("script-src 'self'"), `Missing script-src in CSP: ${csp}`);
    assert.ok(csp.includes("style-src 'self' 'unsafe-inline'"), `Missing style-src in CSP: ${csp}`);
    assert.ok(csp.includes("img-src 'self' data:"), `Missing img-src in CSP: ${csp}`);
    assert.ok(csp.includes("connect-src 'none'"), `Missing connect-src in CSP: ${csp}`);
    assert.ok(csp.includes("frame-ancestors 'none'"), `Missing frame-ancestors in CSP: ${csp}`);

    // 2. Symlink inside launcherDir pointing outside launcherRoot MUST be rejected with 403
    const symRes = await handler(new Request(`${SHELL_APP_ORIGIN}/escape.txt`));
    assert.equal(symRes.status, 403, "Symlink escaping launcherRoot must be rejected with 403");
    assert.equal((await symRes.text()).includes("TOP_SECRET"), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Issue #135: Quick Capture notes offloads note persistence to fdbase-edge and preserves note content", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-qc-note-"));
  const submitted: Array<{ serverId: string; mode: string; spaceSlug?: string; title?: string; text: string }> = [];
  try {
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      submitQuickCapture: async (input: { serverId: string; mode: string; spaceSlug?: string; title?: string; text: string }) => {
        submitted.push(input);
        return { ok: true, code: "SAVED" };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;
    const mock = createHardeningMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const submit = mock.handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!;
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/quick-capture.html` } };
    const noteBody = "Line 1: Capture decision\nLine 2: Keep every detail verbatim.";
    const res = await submit(shellEv, {
      mode: "note",
      spaceSlug: "eng-notes",
      title: "Architecture / Q4: Review..",
      text: noteBody,
    });
    assert.deepEqual(res, { ok: true, code: "SAVED" });
    assert.equal(submitted.length, 1);
    assert.equal(submitted[0]!.serverId, "local");
    assert.equal(submitted[0]!.mode, "note");
    assert.equal(submitted[0]!.spaceSlug, "eng-notes");
    assert.equal(submitted[0]!.title, "Architecture / Q4: Review..");
    assert.equal(submitted[0]!.text, noteBody);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #135 & #20: RETRY_SPOOLED_AUDIO delegates to fdbase-edge and surfaces PLUGIN_NOT_INSTALLED, ORIGIN_MISMATCH, HTTP errors & success", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-spool-retry-"));
  const retryCalls: Array<{ serverId: string; id: string; chunkThresholdBytes?: number }> = [];
  let mode: "missing" | "no_plugin" | "evil_stream" | "ext_ok" | "http_503" | "legacy_ok" = "missing";

  try {
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      retrySpooledAudio: async (serverId: string, id: string, opts?: { chunkThresholdBytes?: number }) => {
        retryCalls.push({ serverId, id, chunkThresholdBytes: opts?.chunkThresholdBytes });
        if (id !== "rec-123" || mode === "missing") return { ok: false, id, errorCode: "SERVER_NOT_FOUND" };
        if (mode === "no_plugin") return { ok: false, id, errorCode: "PLUGIN_NOT_INSTALLED", missingPluginSlug: "workspace-meetings" };
        if (mode === "evil_stream") return { ok: false, id, errorCode: "ORIGIN_MISMATCH" };
        if (mode === "ext_ok") return { ok: true, id, meeting: { id: "mtg-ext-1", title: "Weekly Sync", status: "transcribing" } };
        if (mode === "http_503") return { ok: false, id, errorCode: "HTTP_503" };
        return { ok: true, id, meeting: { id: "mtg-99", title: "Weekly Sync", status: "transcribing" } };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;

    const mock = createHardeningMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const retry = mock.handlers.get(REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO)!;
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/workspace/meetings" } };

    // 1. Unknown recording ID returns SERVER_NOT_FOUND
    const missing = (await retry(remoteEv, "rec-missing")) as { ok: boolean; errorCode?: string };
    assert.equal(missing.ok, false);
    assert.equal(missing.errorCode, "SERVER_NOT_FOUND");

    // 2. Missing plugin surfaces localized message containing workspace-meetings
    mode = "no_plugin";
    const noPlugin = (await retry(remoteEv, "rec-123")) as { ok: boolean; errorCode?: string; message?: string };
    assert.equal(noPlugin.ok, false);
    assert.equal(noPlugin.errorCode, "PLUGIN_NOT_INSTALLED");
    assert.match(noPlugin.message ?? "", /workspace-meetings/i);

    // 3. SSRF cross-origin stream_url returns ORIGIN_MISMATCH
    mode = "evil_stream";
    const evilStream = (await retry(remoteEv, "rec-123")) as { ok: boolean; errorCode?: string };
    assert.equal(evilStream.ok, false);
    assert.equal(evilStream.errorCode, "ORIGIN_MISMATCH");

    // 4. External workspace-meetings plugin succeeds and forwards chunkThresholdBytes
    mode = "ext_ok";
    const extOk = (await retry(remoteEv, "rec-123")) as { ok: boolean; id: string; meeting?: { id: string } };
    assert.equal(extOk.ok, true);
    assert.equal(extOk.id, "rec-123");
    assert.equal(extOk.meeting?.id, "mtg-ext-1");
    assert.ok(retryCalls.every((c) => typeof c.chunkThresholdBytes === "number" && c.chunkThresholdBytes > 0));

    // 5. Legacy 503 error & 201 success
    mode = "http_503";
    const failed = (await retry(remoteEv, "rec-123")) as { ok: boolean; errorCode?: string };
    assert.equal(failed.ok, false);
    assert.equal(failed.errorCode, "HTTP_503");

    mode = "legacy_ok";
    const ok = (await retry(remoteEv, "rec-123")) as { ok: boolean; id: string; meeting?: { id: string; title: string } };
    assert.equal(ok.ok, true);
    assert.equal(ok.id, "rec-123");
    assert.equal(ok.meeting?.id, "mtg-99");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #20: Quick Capture & Tray meetings route via ui-manifest discovery and degrade gracefully to /spaces when plugins are absent", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-qc-manifest-"));
  let manifestBody: Record<string, unknown> = { profile: "fde", capabilities: {}, extensions: [], slots: [] };
  const loadedUrls: string[] = [];
  const trayMenus: Array<readonly { label?: string; click?: () => void }[]> = [];
  const shownNotifs: Array<{ title: string; body: string }> = [];

  try {
    const resolveFromManifest = (kind: "meetings" | "agent" | "task") => {
      const slug = kind === "meetings" ? "workspace-meetings" : kind === "agent" ? "workspace-hub-chat" : "workspace-projects";
      const slots = (manifestBody.slots as Array<{ extension: string; path: string }>) ?? [];
      const slot = slots.find((s) => s.extension === slug);
      return slot
        ? { status: 200, route: slot.path, provider: "plugin" as const, missingPluginSlug: slug }
        : { status: 200, route: null, provider: "none" as const, missingPluginSlug: slug };
    };
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      resolveServerUiRoute: async (_sid: string, kind: "meetings" | "agent" | "task") => resolveFromManifest(kind),
      submitQuickCapture: async (i: { mode: "note" | "agent" | "task"; text: string }) => {
        const resolved = resolveFromManifest(i.mode === "agent" ? "agent" : "task");
        if (!resolved.route) return { ok: true, code: "OPENED", route: "/spaces", missingPluginSlug: resolved.missingPluginSlug };
        const q = i.mode === "agent" ? `prompt=${encodeURIComponent(i.text)}` : `quickTask=${encodeURIComponent(i.text)}`;
        return { ok: true, code: "OPENED", route: `${resolved.route}?${q}` };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    } as never;
    const mock = createHardeningMockRuntime(userDataDir);
    const runtimeWithHooks = {
      ...mock.runtime,
      Menu: {
        buildFromTemplate: ((items: readonly { label?: string; click?: () => void }[]) => {
          trayMenus.push(items);
          return { items };
        }) as never,
      },
      Notification: class {
        constructor(private readonly opts: { title: string; body: string }) {}
        on() {}
        show() { shownNotifs.push(this.opts); }
      } as never,
    };
    const app = new FDBaseDesktopApp(runtimeWithHooks, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    // Record server view loadURL calls
    const serverView = mock.createdViews.find((v) => String(v.wc.getURL?.() ?? "").startsWith("http://127.0.0.1:8080"));
    assert.ok(serverView, "expected server view");
    const origLoad = serverView.wc.loadURL.bind(serverView.wc);
    serverView.wc.loadURL = async (url: string) => {
      loadedUrls.push(url);
      return origLoad(url);
    };

    const submit = mock.handlers.get("fdbase:quick-capture:submit")!;
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: "fdb-app://shell/quick-capture.html" } };

    // 1. FDE host without workspace-hub-chat or workspace-projects degrades cleanly to /spaces with message
    const agentDegraded = (await submit(shellEv, { mode: "agent", text: "Summarize Q4" })) as { ok: boolean; code?: string; message?: string };
    assert.equal(agentDegraded.ok, true);
    assert.equal(agentDegraded.code, "OPENED");
    assert.match(agentDegraded.message ?? "", /workspace-hub-chat/i);
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/spaces");

    const taskDegraded = (await submit(shellEv, { mode: "task", text: "Ship v0.4" })) as { ok: boolean; code?: string; message?: string };
    assert.equal(taskDegraded.ok, true);
    assert.match(taskDegraded.message ?? "", /workspace-projects/i);
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/spaces");

    // 2. Tray "Start Meeting Recording" without workspace-meetings notifies user & degrades to /spaces
    const trayMenu = trayMenus.at(-1) ?? [];
    const recItem = trayMenu.find((item) => /meeting|recording|会议/i.test(item.label ?? ""));
    assert.ok(recItem?.click, "expected tray meeting recording menu item");
    recItem.click();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/spaces");
    assert.equal(shownNotifs.length, 1);
    assert.match(shownNotifs[0]!.body, /workspace-meetings/i);

    // 3. Host with external workspace-* slots routes dynamically via ui-manifest
    manifestBody = {
      profile: "fde",
      capabilities: {},
      extensions: [
        { slug: "workspace-meetings", enabled: true, capabilities: ["cap.workspace.meetings/v1"] },
        { slug: "workspace-hub-chat", enabled: true, capabilities: ["cap.workspace.hub-chat/v1"] },
        { slug: "workspace-projects", enabled: true, capabilities: ["cap.workspace.projects/v1"] },
      ],
      slots: [
        { slot: "view.route", extension: "workspace-meetings", path: "/workspace/meetings" },
        { slot: "view.route", extension: "workspace-hub-chat", path: "/workspace/hub-chat" },
        { slot: "view.route", extension: "workspace-projects", path: "/workspace/projects" },
      ],
    };
    const agentPlugin = (await submit(shellEv, { mode: "agent", text: "Hello AI" })) as { ok: boolean; message?: string };
    assert.equal(agentPlugin.ok, true);
    assert.equal(agentPlugin.message, undefined);
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/workspace/hub-chat?prompt=Hello%20AI");

    const taskPlugin = (await submit(shellEv, { mode: "task", text: "Fix bug" })) as { ok: boolean; message?: string };
    assert.equal(taskPlugin.ok, true);
    assert.equal(taskPlugin.message, undefined);
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/workspace/projects?quickTask=Fix%20bug");

    recItem.click();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(loadedUrls.at(-1), "http://127.0.0.1:8080/workspace/meetings");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

function generateSelfSignedCertPem(tmpDir: string, name: string, cn: string): { certPem: string; spkiSha256: string } {
  const keyPath = path.join(tmpDir, `${name}.key.pem`);
  const certPath = path.join(tmpDir, `${name}.cert.pem`);
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-keyout", keyPath, "-out", certPath, "-days", "1", "-nodes", "-subj", `/CN=${cn}`],
    { stdio: "ignore" },
  );
  const certPem = fs.readFileSync(certPath, "utf8");
  return { certPem, spkiSha256: computeCertSpkiSha256(certPem) };
}

test("P2 TLS Pinning: strict host:port + SPKI match allowlist, fail-closed rejections, and zero default HTTPS degradation", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-wopi-pin-"));
  try {
    // 0. Static redline: zero global TLS relaxation anywhere in desktop/src/*.ts
    const srcDir = path.join(desktopRoot, "src");
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".ts")) continue;
      const src = fs.readFileSync(path.join(srcDir, entry.name), "utf8");
      assert.equal(/rejectUnauthorized\s*:\s*false|ignore-certificate-errors/i.test(src), false, `${entry.name} must never globally relax TLS`);
    }

    const wopi = generateSelfSignedCertPem(tmpDir, "wopi", "wopi.corp.internal");
    const extUi = generateSelfSignedCertPem(tmpDir, "extui", "plugins.corp.internal");
    const attacker = generateSelfSignedCertPem(tmpDir, "evil", "wopi.corp.internal");
    assert.notEqual(wopi.spkiSha256, extUi.spkiSha256);
    assert.notEqual(wopi.spkiSha256, attacker.spkiSha256);

    // 1. normalizePinnedOrigin accepts strict https:// origins and rejects http://, wildcards, credentials
    assert.equal(normalizePinnedOrigin("https://WOPI.corp.internal:9980/cool.html"), "https://wopi.corp.internal:9980");
    assert.equal(normalizePinnedOrigin("https://docs.corp.internal:443/"), "https://docs.corp.internal");
    for (const bad of ["", "http://wopi.corp.internal:9980", "https://*.corp.internal", "https://u:p@wopi.corp.internal", "file:///etc/passwd"]) {
      assert.throws(() => normalizePinnedOrigin(bad), `should reject invalid pinned origin ${bad}`);
    }

    // 2. Pure verifyPinnedCertificate matrix
    const pins = [
      { origin: "https://wopi.corp.internal:9980", spkiSha256: `sha256:${wopi.spkiSha256.toUpperCase()}` },
      { origin: "https://plugins.corp.internal", spkiSha256: Buffer.from(extUi.spkiSha256, "hex").toString("base64") },
    ];
    // Exact host:port + SPKI match -> allow (0)
    assert.equal(verifyPinnedCertificate(pins, { url: "https://wopi.corp.internal:9980/cool/index.html", certData: wopi.certPem }), 0);
    assert.equal(verifyPinnedCertificate(pins, { url: "wss://wopi.corp.internal:9980/cool/ws", certData: wopi.certPem }), 0);
    assert.equal(verifyPinnedCertificate(pins, { hostname: "wopi.corp.internal", port: 9980, certData: wopi.certPem }), 0);
    assert.equal(verifyPinnedCertificate(pins, { url: "https://plugins.corp.internal:443/app", certData: extUi.certPem }), 0);
    // Same host:port, WRONG SPKI -> fail-closed (-2)
    assert.equal(verifyPinnedCertificate(pins, { url: "https://wopi.corp.internal:9980/cool/index.html", certData: attacker.certPem }), -2);
    assert.equal(verifyPinnedCertificate(pins, { hostname: "wopi.corp.internal", port: 9980, certData: extUi.certPem }), -2);
    // Same host, DIFFERENT port, SAME SPKI -> NOT trusted (-3 -> default CA chain rejects self-signed)
    assert.equal(verifyPinnedCertificate(pins, { url: "https://wopi.corp.internal:443/cool/index.html", certData: wopi.certPem }), -3);
    assert.equal(verifyPinnedCertificate(pins, { hostname: "wopi.corp.internal", port: 8443, certData: wopi.certPem }), -3);
    // DIFFERENT host, SAME SPKI -> NOT trusted (-3 -> default CA chain rejects self-signed)
    assert.equal(verifyPinnedCertificate(pins, { url: "https://other.corp.internal:9980/cool/index.html", certData: wopi.certPem }), -3);
    assert.equal(verifyPinnedCertificate(pins, { hostname: "other.corp.internal", certData: wopi.certPem }), -3);
    // Empty / invalid SPKI pin -> fail-closed (-2)
    assert.equal(verifyPinnedCertificate([{ origin: "https://wopi.corp.internal:9980", spkiSha256: "" }], { url: "https://wopi.corp.internal:9980/", certData: wopi.certPem }), -2);
    assert.equal(verifyPinnedCertificate([{ origin: "https://wopi.corp.internal:9980", spkiSha256: "not-a-valid-pin" }], { url: "https://wopi.corp.internal:9980/", certData: wopi.certPem }), -2);
    assert.equal(verifyPinnedCertificate(pins, { url: "https://wopi.corp.internal:9980/", certData: "corrupt-cert" }), -2);
    assert.equal(verifyPinnedCertificate(pins, { url: "http://wopi.corp.internal:9980/", certData: wopi.certPem }), -2);
    // Zero degradation of default HTTPS CA chain when unpinned
    assert.equal(verifyPinnedCertificate([], { url: "https://github.com/", certData: wopi.certPem }), -3);
    assert.equal(verifyPinnedCertificate(pins, { url: "https://github.com/", certData: wopi.certPem }), -3);

    // 3. End-to-end FDBaseDesktopApp partition verifyProc, certificate-error, input validation & disk persistence
    const userDataDir = path.join(tmpDir, "userdata");
    const mock = createHardeningMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(mock.runtime, { userDataDir, disableEdgeSidecar: true, autoUpdater: { quitAndInstall: () => {} } });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    // Reject invalid extraPinnedOrigins inputs (fail-closed)
    await assert.rejects(() => app.addServer({ name: "Bad1", url: "https://box.corp.internal", extraPinnedOrigins: [{ origin: "http://wopi.corp.internal:9980", spkiSha256: wopi.spkiSha256 }] }), /INVALID_URL/);
    await assert.rejects(() => app.addServer({ name: "Bad2", url: "https://box.corp.internal", extraPinnedOrigins: [{ origin: "https://wopi.corp.internal:9980", spkiSha256: "" }] }), /INVALID_INPUT/);
    await assert.rejects(() => app.addServer({ name: "Bad3", url: "https://box.corp.internal", extraPinnedOrigins: [{ origin: "https://wopi.corp.internal:9980", spkiSha256: "short-hex" }] }), /INVALID_INPUT/);

    // Enterprise workspace with public-CA primary URL (no pinnedCertSpkiSha256) + self-signed cross-origin WOPI pin
    const srv = await app.addServer({
      id: "corp-wopi",
      name: "Corp Box",
      url: "https://box.corp.internal",
      extraPinnedOrigins: [
        { origin: "https://WOPI.corp.internal:9980/cool", spkiSha256: `sha256:${wopi.spkiSha256}` },
        { origin: "https://plugins.corp.internal:8443", spkiSha256: extUi.spkiSha256 },
      ],
      setActive: true,
    });
    assert.deepEqual(srv.extraPinnedOrigins, [
      { origin: "https://wopi.corp.internal:9980", spkiSha256: wopi.spkiSha256 },
      { origin: "https://plugins.corp.internal:8443", spkiSha256: extUi.spkiSha256 },
    ]);
    await app.switchServer(srv.id);

    const verifyProc = mock.certVerifyProcs.get("persist:fdbase-srv-corp-wopi");
    assert.ok(verifyProc, "setCertificateVerifyProc must be registered on server partition");
    const runVerify = (req: { hostname: string; port?: number | string; certificate: { data: string } }) =>
      new Promise<number>((res) => verifyProc!(req, res));

    assert.equal(await runVerify({ hostname: "wopi.corp.internal", port: 9980, certificate: { data: wopi.certPem } }), 0);
    assert.equal(await runVerify({ hostname: "wopi.corp.internal", certificate: { data: wopi.certPem } }), 0);
    assert.equal(await runVerify({ hostname: "wopi.corp.internal", port: 9980, certificate: { data: attacker.certPem } }), -2);
    assert.equal(await runVerify({ hostname: "wopi.corp.internal", port: 443, certificate: { data: wopi.certPem } }), -3);
    assert.equal(await runVerify({ hostname: "evil.corp.internal", port: 9980, certificate: { data: wopi.certPem } }), -3);
    assert.equal(await runVerify({ hostname: "github.com", certificate: { data: wopi.certPem } }), -3);

    // webContents certificate-error enforces exact host:port + SPKI
    const srvView = mock.createdViews.find((v) => v.wc.getURL() === "https://box.corp.internal");
    assert.ok(srvView, "expected server WebContentsView");
    const certErrListener = srvView.listeners.get("certificate-error")?.[0];
    assert.ok(certErrListener, "certificate-error handler must be attached to server WebContentsView");
    const runCertErr = (url: string, certData: string) => {
      let prevented = false;
      let trusted = false;
      certErrListener!({ preventDefault: () => { prevented = true; } }, url, "ERR_CERT_AUTHORITY_INVALID", { data: certData }, (ok: boolean) => { trusted = ok; });
      return { prevented, trusted };
    };
    assert.deepEqual(runCertErr("https://wopi.corp.internal:9980/cool.html", wopi.certPem), { prevented: true, trusted: true });
    assert.deepEqual(runCertErr("https://plugins.corp.internal:8443/embed", extUi.certPem), { prevented: true, trusted: true });
    assert.deepEqual(runCertErr("https://wopi.corp.internal:9980/cool.html", attacker.certPem), { prevented: false, trusted: false });
    assert.deepEqual(runCertErr("https://wopi.corp.internal:443/cool.html", wopi.certPem), { prevented: false, trusted: false });
    assert.deepEqual(runCertErr("https://evil.corp.internal:9980/cool.html", wopi.certPem), { prevented: false, trusted: false });
    assert.deepEqual(runCertErr("https://github.com/", wopi.certPem), { prevented: false, trusted: false });

    // Tampered shell-state.json on disk drops malformed/empty/http pins on reload while keeping valid ones
    const statePath = path.join(userDataDir, "shell-state.json");
    const persisted = JSON.parse(fs.readFileSync(statePath, "utf8")) as any;
    persisted.servers[0].extraPinnedOrigins.push(
      { origin: "https://tampered.corp.internal", spkiSha256: "" },
      { origin: "http://insecure.corp.internal", spkiSha256: wopi.spkiSha256 },
    );
    fs.writeFileSync(statePath, JSON.stringify(persisted, null, 2));

    const mock2 = createHardeningMockRuntime(userDataDir);
    const app2 = new FDBaseDesktopApp(mock2.runtime, { userDataDir, disableEdgeSidecar: true, autoUpdater: { quitAndInstall: () => {} } });
    app2.start();
    mock2.resolveReady();
    await new Promise((r) => setTimeout(r, 25));
    const listServers = mock2.handlers.get(SHELL_IPC_CHANNELS.LIST_SERVERS)!;
    const reloaded = listServers({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }) as Array<{ extraPinnedOrigins?: Array<{ origin: string; spkiSha256: string }> }>;
    assert.deepEqual(reloaded[0]?.extraPinnedOrigins, [
      { origin: "https://wopi.corp.internal:9980", spkiSha256: wopi.spkiSha256 },
      { origin: "https://plugins.corp.internal:8443", spkiSha256: extUi.spkiSha256 },
    ]);
    await app.shutdown();
    await app2.shutdown();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
