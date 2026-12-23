import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { renderLoopbackHtml } from "../oidc-loopback.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import {
  buildSecureWebPreferences,
  classifyFDBDeepLink,
  extractFDBDeepLinkFromArgv,
  FDBDeepLinkError,
  isAllowedNavigation,
  isSafeExternalUrl,
  isShellAppOrigin,
  normalizeServerOrigin,
  normalizeSpkiFingerprint,
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  resolveDeepLinkUrl,
  SECURE_WEB_PREFERENCES,
  SHELL_APP_ORIGIN,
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
    .filter((d) => d.isFile() && d.name.endsWith(".ts"))
    .map((d) => path.join(srcDir, d.name));

  let totalLines = 0;
  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    totalLines += content.split("\n").length;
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

  // after-pack.mjs Inside-Out signing redlines (zero LC_UUID patching, zero --deep)
  const afterPack = fs.readFileSync(path.join(desktopRoot, "scripts/after-pack.mjs"), "utf8");
  assert.equal(afterPack.includes("LC_UUID"), false);
  assert.equal(afterPack.includes("MH_MAGIC_64"), false);
  assert.equal(afterPack.includes("--deep"), false);
  assert.ok(afterPack.includes("entitlements.edge.plist"));
  assert.ok(afterPack.includes("Contents") && afterPack.includes("Helpers") && afterPack.includes("fdbase-edge"));
});

function createHardeningMockRuntime(userDataDir: string, opts?: {
  fetchResp?: (url: string) => Promise<Response>;
  confirmResponse?: number;
  hasShowMessageBox?: boolean;
}) {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const openPathCalls: string[] = [];
  const revealCalls: string[] = [];
  const openExternalCalls: string[] = [];
  const createdViews: Array<{ wc: any; listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any }> = [];
  const createdWindows: Array<{ wc: any; listeners: Map<string, Array<(...a: any[]) => void>>; windowOpenHandler: any }> = [];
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
    protocol: { handle: () => {} },
    session: {
      fromPartition: () => ({
        protocol: { handle: () => {} },
        fetch: opts?.fetchResp ? ((u: string) => opts.fetchResp!(u)) : undefined,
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
        ? { showMessageBox: async () => ({ response: opts?.confirmResponse ?? 1 }) }
        : {}),
    } as never,
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };

  return {
    runtime,
    handlers,
    openPathCalls,
    revealCalls,
    openExternalCalls,
    createdViews,
    createdWindows,
    resolveReady: () => readyResolve(),
  };
}

test("Issue #16: cacheAndOpenFile rejects sha256 traversal, digest mismatch, and executable launches (.sh/.command/.exe/.bat)", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-cache-sec-"));
  const payload = Buffer.from("hello-safe-pdf-content");
  const validSha = crypto.createHash("sha256").update(payload).digest("hex");
  const wrongSha = "a".repeat(64);
  try {
    const mock = createHardeningMockRuntime(userDataDir, {
      fetchResp: async () => new Response(payload, { status: 200 }),
    });
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      disableEdgeSidecar: true,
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

    // 6. START_LOCAL_RUN validates engine & cwd against allowedRoots
    const startRun = mock.handlers.get(REMOTE_IPC_CHANNELS.START_LOCAL_RUN)!;
    // Empty allowedRoots -> fail closed
    await assert.rejects(
      async () => await startRun(remoteEv, { runId: "r-1", engine: "pi", prompt: "hi", cwd: allowedDir }),
      /INVALID_INPUT|allowed/i,
    );
    // Add allowed root via shell IPC
    (mock.runtime.dialog as any).showOpenDialog = async () => ({ canceled: false, filePaths: [allowedDir] });
    const selectRoot = mock.handlers.get(SHELL_IPC_CHANNELS.SELECT_SERVER_ALLOWED_ROOT)!;
    await selectRoot({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }, "local");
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
    // Valid engine & cwd inside allowedRoots -> accepted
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
