import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { DesktopUpdateState, IpcMainInvokeEventLike, IpcRendererEventLike } from "../ipc-types.js";
import {
  classifyVersionSkew,
  compareSemVer,
  FDBaseDesktopApp,
  parseSemVer,
  type AutoUpdaterLike,
  type ElectronRuntimeLike,
} from "../main.js";
import { createRemotePreloadBridge, REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { SHELL_APP_ORIGIN } from "../security.js";
import { buildTrayMenuTemplate } from "../tray.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

class FakeAutoUpdater extends EventEmitter implements AutoUpdaterLike {
  autoDownload?: boolean;
  autoInstallOnAppQuit?: boolean;
  readonly feedUrls: Array<{ provider: "generic"; url: string } | string> = [];
  checkCount = 0;
  downloadCount = 0;
  readonly quitCalls: Array<{ silent?: boolean; forceRunAfter?: boolean }> = [];
  onQuitAndInstall?: () => void;

  setFeedURL(opts: { provider: "generic"; url: string } | string): void {
    this.feedUrls.push(opts);
  }
  async checkForUpdates(): Promise<unknown> {
    this.checkCount++;
    return { updateInfo: null };
  }
  async downloadUpdate(): Promise<unknown> {
    this.downloadCount++;
    return [];
  }
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void {
    this.quitCalls.push({ silent: isSilent, forceRunAfter: isForceRunAfter });
    this.onQuitAndInstall?.();
  }
}

function makeMockRuntime(userDataDir: string, appVersion = "0.3.0") {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const sentEvents: Array<{ channel: string; payload: unknown }> = [];
  let readyResolve!: () => void;
  let nextWcId = 100;

  class MockWebContentsView {
    readonly webContents: any;
    constructor() {
      const id = ++nextWcId;
      this.webContents = {
        id,
        loadURL: async () => {},
        getURL: () => `${SHELL_APP_ORIGIN}/`,
        send: (channel: string, payload: unknown) => { sentEvents.push({ channel, payload }); },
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
      getVersion: () => appVersion,
      getLocale: () => "en-US",
      setName: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: class {} as never,
    BaseWindow: MockBaseWindow as never,
    WebContentsView: MockWebContentsView as never,
    protocol: { handle: () => {} },
    session: { fromPartition: () => ({ protocol: { handle: () => {} } }) },
    Menu: { buildFromTemplate: (items) => ({ items }) },
    Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    nativeTheme: { shouldUseDarkColors: false },
    shell: { openExternal: async () => {} },
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };

  return { runtime, handlers, sentEvents, resolveReady: () => readyResolve() };
}

test("parseSemVer, compareSemVer, and classifyVersionSkew handle SemVer 2.0 & 3-state compatibility gate", () => {
  assert.deepEqual(parseSemVer("v0.3.0-rc.1+build.42"), { major: 0, minor: 3, patch: 0, pre: ["rc", "1"] });
  assert.equal(parseSemVer("not-a-semver"), null);

  assert.equal(compareSemVer("0.3.0", "0.3.0"), 0);
  assert.equal(compareSemVer("v0.2.9", "0.3.0"), -1);
  assert.equal(compareSemVer("0.3.0-rc.1", "0.3.0"), -1);
  assert.equal(compareSemVer("0.3.0-2", "0.3.0-10"), -1);
  assert.equal(compareSemVer("0.4.0", "0.3.9"), 1);
  assert.equal(compareSemVer("invalid", "0.3.0"), null);

  assert.equal(classifyVersionSkew("0.3.0", "0.2.0", "0.1.0"), "compatible");
  assert.equal(classifyVersionSkew("0.3.0", "0.4.0", "0.2.0"), "soft_update_recommended");
  assert.equal(classifyVersionSkew("0.3.0", "0.5.0", "0.4.0"), "hard_blocked");
  assert.equal(classifyVersionSkew("0.3.0", "0.3.0", "0.3.0"), "compatible");
  assert.equal(classifyVersionSkew("0.3.0-rc.1", "0.3.0", "0.3.0"), "hard_blocked");
  assert.equal(classifyVersionSkew("0.3.0", undefined, undefined), "compatible");
});

test("probeServer() calls /api/v1/capabilities with compatible, soft-skew, hard-blocked states and falls back to /api/v1/health", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-probe-test-"));
  try {
    const requestedUrls: string[] = [];
    const responses = new Map<string, () => Response>();
    const fakeFetch: typeof globalThis.fetch = async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      const factory = responses.get(url);
      if (factory) return factory();
      throw new Error("self-signed certificate in certificate chain");
    };

    const { runtime } = makeMockRuntime(userDataDir, "0.3.0");
    const fakeUpdater = new FakeAutoUpdater();
    const app = new FDBaseDesktopApp(runtime, {
      userDataDir,
      disableEdgeSidecar: true,
      autoUpdater: fakeUpdater,
      fetchFn: fakeFetch,
    });

    // 1. Compatible server with enterprise intranet feed URL
    responses.set("https://compat.corp/api/v1/capabilities", () =>
      new Response(JSON.stringify({
        server_version: "0.3.2",
        brand_name: "CorpBase",
        min_desktop_version: "0.2.0",
        hard_block_below: "0.1.0",
        desktop_update_feed_url: "https://compat.corp/api/v1/desktop/releases/",
      }), { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    const compat = await app.probeServer("https://compat.corp");
    assert.equal(compat.ok, true);
    assert.equal(compat.reachable, true);
    assert.equal(compat.healthy, true);
    assert.equal(compat.serverVersion, "0.3.2");
    assert.equal(compat.version, "0.3.2");
    assert.equal(compat.brandName, "CorpBase");
    assert.equal(compat.minDesktopVersion, "0.2.0");
    assert.equal(compat.hardBlockBelow, "0.1.0");
    assert.equal(compat.desktopUpdateFeedUrl, "https://compat.corp/api/v1/desktop/releases/");
    assert.equal(compat.versionSkew, "compatible");

    // 2. Soft update recommended (>= hard_block_below && < min_desktop_version)
    responses.set("https://soft.corp/api/v1/capabilities", () =>
      new Response(JSON.stringify({
        server_version: "0.4.0",
        min_desktop_version: "0.4.0",
        hard_block_below: "0.2.0",
      }), { status: 200 }),
    );
    const soft = await app.probeServer("https://soft.corp");
    assert.equal(soft.ok, true);
    assert.equal(soft.versionSkew, "soft_update_recommended");

    // 3. Hard blocked (< hard_block_below)
    responses.set("https://strict.corp/api/v1/capabilities", () =>
      new Response(JSON.stringify({
        server_version: "0.6.0",
        min_desktop_version: "0.5.0",
        hard_block_below: "0.4.0",
        desktop_update_feed_url: "https://strict.corp/api/v1/desktop/releases/",
      }), { status: 200 }),
    );
    const blocked = await app.probeServer("https://strict.corp");
    assert.equal(blocked.ok, true);
    assert.equal(blocked.versionSkew, "hard_blocked");
    assert.equal(blocked.hardBlockBelow, "0.4.0");
    assert.equal(blocked.desktopUpdateFeedUrl, "https://strict.corp/api/v1/desktop/releases/");

    // 4. Graceful fallback to /api/v1/health when /api/v1/capabilities returns 404
    responses.set("https://legacy.corp/api/v1/capabilities", () => new Response("Not Found", { status: 404 }));
    responses.set("https://legacy.corp/api/v1/health", () =>
      new Response(JSON.stringify({ status: "ok", version: "0.2.5", brand_name: "LegacyBox" }), { status: 200 }),
    );
    const legacy = await app.probeServer("https://legacy.corp");
    assert.equal(legacy.ok, true);
    assert.equal(legacy.reachable, true);
    assert.equal(legacy.healthy, true);
    assert.equal(legacy.serverVersion, "0.2.5");
    assert.equal(legacy.brandName, "LegacyBox");
    assert.equal(legacy.versionSkew, "compatible");
    assert.ok(requestedUrls.includes("https://legacy.corp/api/v1/capabilities"));
    assert.ok(requestedUrls.includes("https://legacy.corp/api/v1/health"));

    // 5. Self-signed TLS failure surfaces certError + CERT_SELF_SIGNED
    const tlsFail = await app.probeServer("https://selfsigned.local");
    assert.equal(tlsFail.ok, false);
    assert.equal(tlsFail.reachable, false);
    assert.equal(tlsFail.certError, true);
    assert.equal(tlsFail.errorCode, "CERT_SELF_SIGNED");
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("electron-updater lifecycle, intranet feed switching, offline mode, recording defer, and edge shutdown ordering", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-updater-test-"));
  try {
    const callOrder: string[] = [];
    let recordingActive = true;
    const fakeEdge = {
      isRunning: true,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({ ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } }),
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      getAudioStatus: async () => ({ active: recordingActive, sessionId: recordingActive ? "rec-42" : undefined, tccPermissionSuspected: false }),
      stopNativeRecording: async () => {
        recordingActive = false;
        return { sessionId: "rec-42", wavPath: "/tmp/rec-42.wav", durationMs: 1200, sizeBytes: 4096, tccPermissionSuspected: false };
      },
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => { callOrder.push("edge.shutdown"); },
    } as never;

    const fakeUpdater = new FakeAutoUpdater();
    fakeUpdater.onQuitAndInstall = () => { callOrder.push("updater.quitAndInstall"); };

    const { runtime, handlers, sentEvents, resolveReady } = makeMockRuntime(userDataDir, "0.3.0");
    const fakeFetch: typeof globalThis.fetch = async (input) => {
      if (String(input).endsWith("/api/v1/capabilities")) {
        return new Response(JSON.stringify({
          server_version: "0.5.0",
          min_desktop_version: "0.4.0",
          hard_block_below: "0.2.0",
          desktop_update_feed_url: "http://127.0.0.1:8080/api/v1/desktop/releases/",
        }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };

    const app = new FDBaseDesktopApp(runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      autoUpdater: fakeUpdater,
      seedDefaultLocalServer: true,
      fetchFn: fakeFetch,
    });
    assert.equal(fakeUpdater.autoDownload, false);
    assert.equal(fakeUpdater.autoInstallOnAppQuit, false);

    app.start();
    resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    // Enterprise intranet feed URL discovered via /api/v1/capabilities switches autoUpdater feed
    await app.probeServer("local");
    assert.deepEqual(fakeUpdater.feedUrls[0], {
      provider: "generic",
      url: "http://127.0.0.1:8080/api/v1/desktop/releases/",
    });
    assert.equal(app.getUpdateState().feedSource, "server");

    // Unsafe feed URL schemes are rejected
    app.applyUpdateFeedUrl("file:///etc/passwd");
    assert.equal(fakeUpdater.feedUrls.length, 1);

    // Offline mode strictly disables update checks (0 calls to autoUpdater.checkForUpdates)
    const setPrefs = handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!;
    setPrefs({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }, { offlineMode: true });
    const disabledState = await app.checkForUpdates();
    assert.equal(disabledState.status, "disabled");
    assert.equal(disabledState.offlineMode, true);
    assert.equal(fakeUpdater.checkCount, 0);

    // Re-enable online mode & walk through full updater event lifecycle
    setPrefs({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }, { offlineMode: false, autoUpdateEnabled: true });
    await app.checkForUpdates();
    assert.equal(fakeUpdater.checkCount, 1);

    fakeUpdater.emit("checking-for-update");
    assert.equal(app.getUpdateState().status, "checking");

    fakeUpdater.emit("update-available", { version: "0.5.0", releaseDate: "2026-06-15", releaseNotes: "Security fixes" });
    assert.equal(app.getUpdateState().status, "available");
    assert.equal(app.getUpdateState().availableVersion, "0.5.0");

    await app.downloadUpdate();
    assert.equal(fakeUpdater.downloadCount, 1);

    fakeUpdater.emit("download-progress", { percent: 47.6, bytesPerSecond: 102400, transferred: 476, total: 1000 });
    assert.equal(app.getUpdateState().status, "downloading");
    assert.equal(app.getUpdateState().progressPercent, 47.6);

    fakeUpdater.emit("update-downloaded", { version: "0.5.0" });
    assert.equal(app.getUpdateState().status, "downloaded");
    assert.equal(app.getUpdateState().progressPercent, 100);

    // Verify EVENT_UPDATE_STATE was pushed to views
    assert.ok(sentEvents.some((e) => e.channel === SHELL_IPC_CHANNELS.EVENT_UPDATE_STATE));

    // Recording-aware defer: while recording is active, install is deferred (zero shutdown / quitAndInstall!)
    const deferredRes = await app.installDownloadedUpdate();
    assert.deepEqual(deferredRes, { ok: false, deferred: true, reason: "RECORDING_ACTIVE" });
    assert.equal(app.getUpdateState().status, "deferred_recording");
    assert.equal(app.getUpdateState().deferredByRecording, true);
    assert.deepEqual(callOrder, []);
    assert.equal(fakeUpdater.quitCalls.length, 0);

    // Stopping native recording via IPC unlocks deferred update back to "downloaded"
    const stopRecHandler = handlers.get(REMOTE_IPC_CHANNELS.STOP_NATIVE_RECORDING)!;
    await stopRecHandler({ senderFrame: { url: "http://127.0.0.1:8080/meetings" } });
    assert.equal(app.getUpdateState().status, "downloaded");
    assert.equal(app.getUpdateState().deferredByRecording, false);

    // Installing now strictly awaits edgeSupervisor.shutdown() BEFORE quitAndInstall(false, true)
    const installRes = await app.installDownloadedUpdate();
    assert.deepEqual(installRes, { ok: true });
    assert.deepEqual(callOrder, ["edge.shutdown", "updater.quitAndInstall"]);
    assert.deepEqual(fakeUpdater.quitCalls, [{ silent: false, forceRunAfter: true }]);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Tray menu and preload bridges expose update actions & status in EN/ZH", async () => {
  const actionsCalled: string[] = [];
  const baseState = {
    brandName: "FDBase",
    servers: [],
    activeServerId: null,
    computeNode: { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 },
  };
  const actions = {
    onOpenWorkbench: () => {},
    onSwitchServer: () => {},
    onToggleComputeNode: () => {},
    onCheckForUpdates: () => actionsCalled.push("check"),
    onInstallUpdate: () => actionsCalled.push("install"),
    onQuit: () => {},
  };

  // Idle -> "Check for Updates…"
  const idleMenu = buildTrayMenuTemplate({ ...baseState, locale: "en-US" }, actions);
  const checkItem = idleMenu.find((i) => i.id === "check-updates");
  assert.equal(checkItem?.label, "Check for Updates…");
  checkItem?.click?.({} as never, undefined, {} as never);

  // Downloaded -> "Restart to Install v0.5.0" (EN) & "重启并安装 v0.5.0" (ZH)
  const dlState: DesktopUpdateState = {
    status: "downloaded", currentVersion: "0.3.0", availableVersion: "0.5.0",
    feedSource: "default", autoUpdateEnabled: true, offlineMode: false, deferredByRecording: false,
  };
  const dlMenuEn = buildTrayMenuTemplate({ ...baseState, locale: "en-US", updateState: dlState }, actions);
  const installEn = dlMenuEn.find((i) => i.id === "install-update");
  assert.equal(installEn?.label, "Restart to Install v0.5.0");
  installEn?.click?.({} as never, undefined, {} as never);

  const dlMenuZh = buildTrayMenuTemplate({ ...baseState, locale: "zh-CN", updateState: dlState }, actions);
  assert.equal(dlMenuZh.find((i) => i.id === "install-update")?.label, "重启并安装 v0.5.0");

  // Deferred while recording -> disabled
  const deferredMenu = buildTrayMenuTemplate({
    ...baseState, locale: "en-US",
    updateState: { ...dlState, status: "deferred_recording", deferredByRecording: true },
  }, actions);
  const deferredItem = deferredMenu.find((i) => i.id === "install-update");
  assert.equal(deferredItem?.enabled, false);
  assert.deepEqual(actionsCalled, ["check", "install"]);

  // Preload bridges (shell + remote) wire all 5 update IPC channels
  const invoked: string[] = [];
  const listeners = new Map<string, Set<(e: IpcRendererEventLike, ...args: unknown[]) => void>>();
  const mockIpc = {
    invoke: async (ch: string) => { invoked.push(ch); return { ok: true, status: "idle" }; },
    on: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (!listeners.has(ch)) listeners.set(ch, new Set());
      listeners.get(ch)!.add(fn);
    },
    removeListener: (ch: string, fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {
      listeners.get(ch)?.delete(fn);
    },
  };

  const shell = createShellPreloadBridge(mockIpc);
  const remote = createRemotePreloadBridge(mockIpc);
  await shell.getUpdateState();
  await shell.checkForUpdates({ feedUrl: "https://corp.internal/api/v1/desktop/releases/" });
  await shell.downloadUpdate();
  await shell.installUpdate();
  await remote.getUpdateState();
  await remote.checkForUpdates();
  await remote.downloadUpdate();
  await remote.installUpdate();

  let seenStatus = "";
  const unsub = remote.onUpdateState((s) => { seenStatus = s.status; });
  for (const fn of listeners.get(REMOTE_IPC_CHANNELS.EVENT_UPDATE_STATE) ?? []) {
    fn({ senderId: 1 }, dlState);
  }
  assert.equal(seenStatus, "downloaded");
  unsub();

  assert.deepEqual(invoked, [
    SHELL_IPC_CHANNELS.GET_UPDATE_STATE,
    SHELL_IPC_CHANNELS.UPDATE_CHECK,
    SHELL_IPC_CHANNELS.UPDATE_DOWNLOAD,
    SHELL_IPC_CHANNELS.UPDATE_INSTALL,
    REMOTE_IPC_CHANNELS.GET_UPDATE_STATE,
    REMOTE_IPC_CHANNELS.UPDATE_CHECK,
    REMOTE_IPC_CHANNELS.UPDATE_DOWNLOAD,
    REMOTE_IPC_CHANNELS.UPDATE_INSTALL,
  ]);
});

test("Hard invariants: zero embedded PG/Docker deps in desktop/package.json and GitHub publish configured in electron-builder.yml", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, "package.json"), "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  const allDeps = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies });
  for (const dep of allDeps) {
    assert.equal(
      /postgres|pg-embed|pgvector|docker|podman|node-gyp/i.test(dep),
      false,
      `Forbidden dependency in desktop/package.json: ${dep}`,
    );
  }

  const builderYml = fs.readFileSync(path.join(desktopRoot, "electron-builder.yml"), "utf8");
  assert.ok(builderYml.includes("provider: github"));
  assert.ok(builderYml.includes("owner: fdbase"));
  assert.ok(builderYml.includes("repo: desktop"));
  assert.ok(builderYml.includes("publisherName"));
});
