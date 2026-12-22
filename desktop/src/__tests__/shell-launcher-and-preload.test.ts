import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import type {
  BaseWindowConstructorOptions,
  MenuItemConstructorOptions,
  WebPreferences,
} from "electron";
import { WebSocketServer } from "ws";
import {
  ComputeNodeWSClient,
  validateRunDispatchParams,
  type WebSocketLike,
} from "../compute-node.js";
import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import {
  clampWindowBounds,
  FDBaseDesktopApp,
  loadShellState,
  mapHarnessEventToIPC,
  resolvePermissionDecisionFromWSResponse,
  sanitizeDiagnosticMessage,
  saveShellStateAtomic,
  SERVER_VIEW_LRU_MAX,
  serverPartitionForId,
  SHELL_VIEW_PARTITION,
  TOP_CHROME_HEIGHT,
  type ElectronRuntimeLike,
} from "../main.js";
import { renderLoopbackHtml } from "../oidc-loopback.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_APP_ORIGIN } from "../security.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(currentDir, "..");

test("Compiled CJS preloads (preload-shell.cjs & preload-remote.cjs) run standalone in sandbox:true without local require()", async () => {
  for (const filename of ["preload-shell.cjs", "preload-remote.cjs"]) {
    const filePath = path.join(distDir, filename);
    assert.ok(fs.existsSync(filePath), `Missing compiled CJS preload: ${filePath}`);
    const source = fs.readFileSync(filePath, "utf8");

    // Sandboxed Electron preload MUST NEVER emit relative require("./...") or ESM import statements.
    assert.equal(/require\(\s*["']\./.test(source), false, `${filename} must not require local files`);
    assert.equal(/^\s*import\s+/m.test(source), false, `${filename} must be pure CommonJS`);

    const exposed = new Map<string, Record<string, unknown>>();
    const mockElectron = {
      contextBridge: {
        exposeInMainWorld: (key: string, api: Record<string, unknown>) => {
          exposed.set(key, api);
        },
      },
      ipcRenderer: {
        invoke: async () => ({}),
        on: () => {},
        removeListener: () => {},
      },
    };

    const sandboxModule: { exports: Record<string, unknown> } = { exports: {} };
    const sandboxRequire = (id: string) => {
      if (id === "electron") {
        return mockElectron;
      }
      throw new Error(`Sandboxed preload attempted forbidden require("${id}")`);
    };

    const fn = vm.runInNewContext(
      `(function(exports, require, module, process) {\n${source}\n})`,
      { Object, Error, Promise, Boolean, Array, RegExp, console },
    ) as (
      exports: Record<string, unknown>,
      req: (id: string) => unknown,
      mod: { exports: Record<string, unknown> },
      proc: { versions: { electron: string } },
    ) => void;

    fn(sandboxModule.exports, sandboxRequire, sandboxModule, {
      versions: { electron: "35.0.0" },
    });

    if (filename === "preload-shell.cjs") {
      const api = exposed.get("fdbaseShell");
      assert.ok(api, "preload-shell.cjs must expose window.fdbaseShell");
      assert.equal(Object.isFrozen(api), true);
      assert.equal(typeof api["addServer"], "function");
      assert.equal(typeof api["removeServer"], "function");
      assert.equal(typeof api["switchServer"], "function");
      assert.equal(typeof api["probeServer"], "function");
      assert.equal(typeof api["detectLocalDevServers"], "function");
      assert.equal(typeof api["confirmPair"], "function");
      assert.equal(typeof api["retryActiveServer"], "function");
      assert.equal(typeof api["inspectServerCert"], "function");
      assert.equal(typeof api["getServersComputeSummary"], "function");
      assert.equal(typeof api["openPairLink"], "function");
      assert.equal(typeof api["getDiagnostics"], "function");
      assert.equal(typeof api["exportDiagnostics"], "function");
      assert.equal(typeof api["openDataDir"], "function");
      assert.equal(typeof api["revealPath"], "function");
      assert.equal(typeof api["findInPage"], "function");
      assert.equal(typeof api["stopFindInPage"], "function");
      assert.equal(typeof api["getChromeState"], "function");
      assert.equal(typeof api["sendChromeAction"], "function");
      assert.equal(typeof api["onChromeState"], "function");
      assert.equal(typeof api["onShellRoute"], "function");
    } else {
      const api = exposed.get("fdbaseDesktop");
      assert.ok(api, "preload-remote.cjs must expose window.fdbaseDesktop");
      assert.equal(Object.isFrozen(api), true);
      // Least-privilege check: remote renderer MUST NOT get cross-server write APIs or shell-only diagnostics/chrome/find APIs!
      assert.equal("addServer" in api, false);
      assert.equal("removeServer" in api, false);
      assert.equal("switchServer" in api, false);
      assert.equal("listServers" in api, false);
      assert.equal("confirmPair" in api, false);
      assert.equal("addAllowedRoot" in api, false);
      assert.equal("inspectServerCert" in api, false);
      assert.equal("getDiagnostics" in api, false);
      assert.equal("exportDiagnostics" in api, false);
      assert.equal("openDataDir" in api, false);
      assert.equal("revealPath" in api, false);
      assert.equal("openPairLink" in api, false);
      assert.equal("findInPage" in api, false);
      assert.equal("sendChromeAction" in api, false);
      // Required M1/M2/M2.5 + Client-Server Blueprint remote bridge methods MUST exist.
      for (const method of [
        "getAppInfo",
        "getActiveServer",
        "getServerMeta",
        "openServerLauncher",
        "openDesktopPreferences",
        "startOIDCLogin",
        "redeemManualOidcCode",
        "selectAllowedRoot",
        "removeAllowedRoot",
        "discoverLocalIntelligence",
        "bindNodeCredentials",
        "getNodeBindingStatus",
        "startLocalRun",
        "steerLocalRun",
        "cancelLocalRun",
        "respondLocalPermission",
        "onLocalRunEvent",
        "onLocalRunSyncStatus",
        "getCompanionStatus",
        "syncCompanion",
        "unsyncCompanion",
      ]) {
        assert.equal(typeof api[method], "function", `window.fdbaseDesktop.${method} missing`);
      }
    }
  }
});

test("Launcher static assets are copied to dist/launcher with strict CSP and Tone UI minimalism", () => {
  const htmlPath = path.join(distDir, "launcher", "index.html");
  const cssPath = path.join(distDir, "launcher", "launcher.css");
  const jsPath = path.join(distDir, "launcher", "launcher.js");
  const findHtmlPath = path.join(distDir, "launcher", "find.html");
  const findJsPath = path.join(distDir, "launcher", "find.js");
  const chromeHtmlPath = path.join(distDir, "launcher", "chrome.html");
  const chromeJsPath = path.join(distDir, "launcher", "chrome.js");
  assert.ok(fs.existsSync(htmlPath), "dist/launcher/index.html must exist");
  assert.ok(fs.existsSync(cssPath), "dist/launcher/launcher.css must exist");
  assert.ok(fs.existsSync(jsPath), "dist/launcher/launcher.js must exist");
  assert.ok(fs.existsSync(findHtmlPath), "dist/launcher/find.html must exist");
  assert.ok(fs.existsSync(findJsPath), "dist/launcher/find.js must exist");
  assert.ok(fs.existsSync(chromeHtmlPath), "dist/launcher/chrome.html must exist");
  assert.ok(fs.existsSync(chromeJsPath), "dist/launcher/chrome.js must exist");

  const html = fs.readFileSync(htmlPath, "utf8");
  const css = fs.readFileSync(cssPath, "utf8");
  const js = fs.readFileSync(jsPath, "utf8");
  const styleSource = `${html}\n${css}`;
  assert.ok(html.includes("script-src 'self'"), "Launcher CSP must enforce script-src 'self'");
  assert.equal(styleSource.includes("transition-" + "all"), false, "Tone UI forbids all-property transitions");
  assert.ok(styleSource.includes("#09090b"), "Launcher must use Tone UI v1.3 ink/primary token #09090b");
  assert.ok(styleSource.includes(":focus-visible"), "Launcher must provide visible keyboard focus rings");
  assert.ok(styleSource.includes("tabular-nums"), "Launcher must use tabular-nums for metrics");
  assert.equal(js.includes("innerHTML"), false, "Launcher JS must not use innerHTML");
  assert.ok(js.includes("isComposing"), "Launcher JS must guard IME composition");
  assert.ok(js.includes("local_models"), "Preferences Companion panel must display local_models");
  assert.ok(js.includes("clearPin"), "Preferences Servers panel must support clearing pinned cert");
});

test("BaseWindow + WebContentsView shell: empty boot -> launcher, LRU=3 partitions, fdb://pair confirm, did-fail-load offline, strict shell IPC origin", async () => {
  const userDataDir = makeTempDir("fdbase-basewin-shell-");
  try {
    const handlers = new Map<
      string,
      (event: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>
    >();
    const clearedPartitions: string[] = [];
    const createdViews: Array<{
      prefs?: WebPreferences;
      loadedUrls: string[];
      closed: boolean;
      listeners: Map<string, (...args: any[]) => void>;
    }> = [];
    let attachedViews: unknown[] = [];
    let readyResolve: (() => void) | undefined;
    let protocolHandler: ((req: Request) => Response | Promise<Response>) | undefined;
    const partitionProtocolHandlers = new Map<
      string,
      (req: Request) => Response | Promise<Response>
    >();

    class MockWebContentsView {
      readonly record: (typeof createdViews)[number];
      readonly webContents: {
        loadURL: (url: string) => Promise<void>;
        getURL: () => string;
        send: () => void;
        setWindowOpenHandler: () => void;
        on: (event: string, fn: (...args: any[]) => void) => unknown;
        isDestroyed: () => boolean;
        close: () => void;
      };
      constructor(opts?: { webPreferences?: WebPreferences }) {
        const listeners = new Map<string, (...args: any[]) => void>();
        this.record = {
          prefs: opts?.webPreferences,
          loadedUrls: [],
          closed: false,
          listeners,
        };
        createdViews.push(this.record);
        this.webContents = {
          loadURL: async (url: string) => {
            this.record.loadedUrls.push(url);
          },
          getURL: () => this.record.loadedUrls[this.record.loadedUrls.length - 1] ?? "",
          send: () => {},
          setWindowOpenHandler: () => {},
          on: (event: string, fn: (...args: any[]) => void) => {
            listeners.set(event, fn);
            return this.webContents;
          },
          isDestroyed: () => this.record.closed,
          close: () => {
            this.record.closed = true;
          },
        };
      }
      setBounds() {}
      setBackgroundColor() {}
    }

    class MockBaseWindow {
      readonly contentView = {
        addChildView: (view: unknown) => {
          attachedViews.push(view);
        },
        removeChildView: (view: unknown) => {
          attachedViews = attachedViews.filter((v) => v !== view);
        },
      };
      constructor(_opts?: BaseWindowConstructorOptions) {}
      getContentBounds() {
        return { x: 0, y: 0, width: 1360, height: 860 };
      }
      show() {}
      hide() {}
      focus() {}
      restore() {}
      isMinimized() {
        return false;
      }
      isDestroyed() {
        return false;
      }
      setTitle() {}
      setBackgroundColor() {}
      on() {
        return this;
      }
    }

    class MockTray {
      setToolTip() {}
      setContextMenu() {}
      on() {
        return this;
      }
      destroy() {}
    }

    const runtime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () =>
          new Promise<void>((resolve) => {
            readyResolve = resolve;
          }),
        getPath: () => userDataDir,
        getVersion: () => "0.2.0",
        setName: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: class {} as unknown as ElectronRuntimeLike["BrowserWindow"],
      BaseWindow: MockBaseWindow as unknown as NonNullable<ElectronRuntimeLike["BaseWindow"]>,
      WebContentsView: MockWebContentsView as unknown as NonNullable<
        ElectronRuntimeLike["WebContentsView"]
      >,
      protocol: {
        handle: (_scheme, handler) => {
          protocolHandler = handler;
        },
      },
      session: {
        fromPartition: (partition: string) => ({
          protocol: {
            handle: (_scheme, handler) => {
              partitionProtocolHandlers.set(partition, handler);
            },
          },
          clearStorageData: async () => {
            clearedPartitions.push(partition);
          },
        }),
      },
      Menu: { buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }) },
      Tray: MockTray as unknown as ElectronRuntimeLike["Tray"],
      nativeImage: {
        createEmpty: () => ({ isEmpty: () => true }),
        createFromDataURL: () => ({ isEmpty: () => false }),
        createFromPath: () => ({ isEmpty: () => false }),
      },
      safeStorage: {
        isEncryptionAvailable: () => false,
        encryptString: () => Buffer.alloc(0),
        decryptString: () => "",
      },
      shell: { openExternal: async () => {} },
      ipcMain: {
        handle: (ch, fn) => {
          handlers.set(ch, fn);
        },
        removeHandler: (ch) => {
          handlers.delete(ch);
        },
      },
    };

    const app = new FDBaseDesktopApp(runtime, { userDataDir });
    assert.equal(app.start(), true);
    readyResolve?.();
    await new Promise((r) => setTimeout(r, 20));

    // 1. Empty servers.json -> opens fdb-app://shell/ with preload-shell.cjs (zero hardcoded 127.0.0.1:8080!).
    assert.equal(app.getServerManager().listServers().length, 0);
    assert.equal(createdViews.length, 1);
    assert.equal(createdViews[0]?.loadedUrls[0], `${SHELL_APP_ORIGIN}/`);
    assert.ok(createdViews[0]?.prefs?.preload?.endsWith("preload-shell.cjs"));

    // Verify fdb-app://shell protocol handler is registered on BOTH defaultSession and the shell partition!
    assert.ok(protocolHandler);
    const shellPartitionHandler = partitionProtocolHandlers.get(SHELL_VIEW_PARTITION);
    assert.ok(
      shellPartitionHandler,
      `fdb-app:// handler must also be registered on partition "${SHELL_VIEW_PARTITION}"`,
    );
    const indexResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/confirm-pair`));
    assert.equal(indexResp.status, 200);
    const jsResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/launcher.js`));
    assert.equal(jsResp.status, 200);
    const cssResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/launcher.css`));
    assert.equal(cssResp.status, 200);
    const chromeResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/chrome`));
    assert.equal(chromeResp.status, 200);
    const findResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/find`));
    assert.equal(findResp.status, 200);
    const missingResp = await shellPartitionHandler(new Request(`${SHELL_APP_ORIGIN}/../../etc/passwd`));
    assert.equal(missingResp.status, 404);

    // 2. Shell-only IPC channels reject remote server origins and accept fdb-app://shell.
    const shellEvent: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    const remoteEvent: IpcMainInvokeEventLike = { senderFrame: { url: "https://s1.example.com/" } };

    for (let i = 1; i <= SERVER_VIEW_LRU_MAX + 1; i++) {
      await handlers.get(SHELL_IPC_CHANNELS.ADD_SERVER)!(shellEvent, {
        id: `s${i}`,
        name: `Server ${i}`,
        url: `https://s${i}.example.com`,
        setActive: true,
      });
    }

    // Remote origin MUST be rejected on shell CRUD/switch channels!
    await assert.rejects(
      async () => handlers.get(SHELL_IPC_CHANNELS.ADD_SERVER)!(remoteEvent, { name: "X", url: "https://x.com" }),
      /unauthorized renderer origin/,
    );
    await assert.rejects(
      async () => handlers.get(SHELL_IPC_CHANNELS.SWITCH_SERVER)!(remoteEvent, "s1"),
      /unauthorized renderer origin/,
    );

    // LRU=3 eviction: s1 view must be closed when s4 was created.
    const s1InitialView = createdViews.find((v) => v.prefs?.partition === serverPartitionForId("s1"));
    assert.ok(s1InitialView);
    assert.ok(s1InitialView.prefs?.preload?.endsWith("preload-remote.cjs"));
    assert.equal(s1InitialView.closed, true, "LRU eviction must close oldest server view");

    // Deleting s4 clears its isolated storage partition!
    await handlers.get(SHELL_IPC_CHANNELS.REMOVE_SERVER)!(shellEvent, "s4");
    assert.ok(clearedPartitions.includes(serverPartitionForId("s4")));

    // 3. fdb://pair?... opens confirm-pair WITHOUT auto-adding until human confirms.
    const countBeforePair = app.getServerManager().listServers().length;
    await app.handleDeepLink("fdb://pair?origin=https%3A%2F%2Fpaired.example.com&code=PAIR99");
    assert.equal(app.getServerManager().listServers().length, countBeforePair);
    assert.equal(app.getPendingPairState()?.origin, "https://paired.example.com");
    assert.equal(createdViews[0]?.loadedUrls.at(-1), `${SHELL_APP_ORIGIN}/confirm-pair`);

    // 4a. Background server view did-fail-load MUST NOT hijack foreground shell (/confirm-pair) or active server!
    const s3View = createdViews.find((v) => v.prefs?.partition === serverPartitionForId("s3"))!;
    s3View.listeners.get("did-fail-load")?.({}, -105, "ERR_NAME_NOT_RESOLVED", "https://s3.example.com/", true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(app.getOfflineState(), null, "Background server did-fail-load must not hijack /confirm-pair");
    assert.equal(createdViews[0]?.loadedUrls.at(-1), `${SHELL_APP_ORIGIN}/confirm-pair`);

    // 4b. Dedicated remote serverView MUST NEVER be allowed to navigate to fdb-app://shell even while activeViewMode === "shell".
    let shellNavPrevented = false;
    s3View.listeners.get("will-navigate")?.(
      { preventDefault: () => { shellNavPrevented = true; }, defaultPrevented: false },
      `${SHELL_APP_ORIGIN}/preferences`,
    );
    assert.equal(shellNavPrevented, true, "Remote serverView must be blocked from navigating to fdb-app://shell");

    // 4c. Returning to active server (s1) and firing did-fail-load on the ACTIVE view routes cleanly to /offline.
    app.cancelPendingPair();
    await app.returnToActiveServer();
    const activeView = createdViews.find(
      (v) => v.prefs?.partition === serverPartitionForId("s1") && !v.closed,
    )!;
    // Background s3View failing while s1 is active still MUST NOT hijack!
    s3View.listeners.get("did-fail-load")?.({}, -105, "ERR_NAME_NOT_RESOLVED", "https://s3.example.com/", true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(app.getOfflineState(), null, "Inactive LRU view did-fail-load must not hijack active server");

    activeView.listeners.get("did-fail-load")?.({}, -105, "ERR_NAME_NOT_RESOLVED", "https://s1.example.com/", true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(app.getOfflineState()?.errorDescription, "ERR_NAME_NOT_RESOLVED");
    assert.equal(app.getOfflineState()?.serverId, "s1");
    assert.equal(createdViews[0]?.loadedUrls.at(-1), `${SHELL_APP_ORIGIN}/offline`);

    // Ensure REMOTE_IPC_CHANNELS has zero shell write channels.
    assert.equal(Object.values(REMOTE_IPC_CHANNELS).includes(SHELL_IPC_CHANNELS.ADD_SERVER as never), false);

    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Phase 2 hardening: confirmPendingPair rolls back & retries on transient failure, compute errors fail-closed, and minimizeToTray:false quits on non-macOS", async () => {
  const userDataDir = makeTempDir("fdbase-p2-hardening-");
  let redeemAttempts = 0;
  const mockServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      if (req.url === "/api/v1/capabilities") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ server_version: "0.2.0", api_version: "v1", features: ["pair_codes"] }));
        return;
      }
      if (req.url === "/api/v1/auth/pair-codes/preview") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ org_name: "Retry Org", username: "bob", expires_at: "2026-12-23T10:00:00Z" }));
        return;
      }
      if (req.url === "/api/v1/auth/pair-codes/redeem") {
        redeemAttempts += 1;
        if (redeemAttempts === 1) {
          res.writeHead(503, { "Content-Type": "text/plain" });
          res.end("temporary overload");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ node: { slug: "desk-bob" }, node_token: "fdbnode_retry_ok" }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${(mockServer.address() as AddressInfo).port}`;

  try {
    let quitCount = 0;
    const appListeners = new Map<string, (...args: any[]) => void>();
    let readyResolve: (() => void) | undefined;

    class MiniView {
      readonly webContents = {
        loadURL: async () => {},
        getURL: () => "",
        send: () => {},
        setWindowOpenHandler: () => {},
        on: () => this.webContents,
        isDestroyed: () => false,
        close: () => {},
      };
      setBounds() {}
      setBackgroundColor() {}
    }
    class MiniWindow {
      readonly contentView = { addChildView() {}, removeChildView() {} };
      getContentBounds() { return { x: 0, y: 0, width: 1200, height: 800 }; }
      show() {}
      hide() {}
      focus() {}
      restore() {}
      isMinimized() { return false; }
      isDestroyed() { return false; }
      setTitle() {}
      setBackgroundColor() {}
      on() { return this; }
    }
    class MiniTray {
      setToolTip() {}
      setContextMenu() {}
      on() { return this; }
      destroy() {}
    }

    const runtime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.2.0",
        setName: () => {},
        quit: () => { quitCount += 1; },
        on: (ev, fn) => { appListeners.set(ev, fn); },
      },
      BrowserWindow: class {} as unknown as ElectronRuntimeLike["BrowserWindow"],
      BaseWindow: MiniWindow as unknown as NonNullable<ElectronRuntimeLike["BaseWindow"]>,
      WebContentsView: MiniView as unknown as NonNullable<ElectronRuntimeLike["WebContentsView"]>,
      Menu: { buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }) },
      Tray: MiniTray as unknown as ElectronRuntimeLike["Tray"],
      nativeImage: {
        createEmpty: () => ({ isEmpty: () => true }),
        createFromDataURL: () => ({ isEmpty: () => false }),
        createFromPath: () => ({ isEmpty: () => false }),
      },
      safeStorage: {
        isEncryptionAvailable: () => false,
        encryptString: () => Buffer.alloc(0),
        decryptString: () => "",
      },
      shell: { openExternal: async () => {} },
      ipcMain: { handle: () => {}, removeHandler: () => {} },
    };

    const app = new FDBaseDesktopApp(runtime, { userDataDir, platform: "linux" });
    app.start();
    readyResolve?.();
    await new Promise((r) => setTimeout(r, 15));

    // 1. Pair redeem fails with 503 -> must preserve pendingPair AND roll back newly created server!
    await app.handleDeepLink(`fdb://pair?origin=${encodeURIComponent(origin)}&code=PAIR-RETRY-1`);
    assert.equal(app.getPendingPairState()?.code, "PAIR-RETRY-1");
    await assert.rejects(() => app.confirmPendingPair(), /HTTP 503/);
    assert.equal(app.getPendingPairState()?.code, "PAIR-RETRY-1", "pendingPair must remain for retry");
    assert.equal(app.getServerManager().listServers().length, 0, "Failed new server must be rolled back");

    // Second attempt succeeds cleanly!
    const paired = await app.confirmPendingPair();
    assert.ok(paired);
    assert.equal(app.getPendingPairState(), null);
    assert.equal(app.getServerManager().listServers().length, 1);

    // 2. Enabling compute on an unbound HTTP remote server must fail-closed with explicit error.
    const lanSrv = await app.addAndActivateServer({
      id: "lan-http",
      name: "LAN Box",
      url: "http://192.168.1.50:8080",
      setActive: false,
    });
    const unboundSnap = await app.setComputeNodeEnabled(true, lanSrv.id);
    assert.equal(unboundSnap.enabled, false);
    assert.equal(unboundSnap.lastError, "NODE_UNBOUND");

    app.getServerManager().setNodeCredentials(lanSrv.id, { nodeSlug: "desk-lan", nodeToken: "tok" });
    const insecureSnap = await app.setComputeNodeEnabled(true, lanSrv.id);
    assert.equal(insecureSnap.enabled, false);
    assert.equal(insecureSnap.lastError, "INSECURE_ORIGIN");

    // 3. minimizeToTray: false quits on window-all-closed on non-macOS platforms.
    app.getServerManager().setAppPreferences({ minimizeToTray: true });
    appListeners.get("window-all-closed")?.();
    assert.equal(quitCount, 0);

    app.getServerManager().setAppPreferences({ minimizeToTray: false });
    appListeners.get("window-all-closed")?.();
    assert.equal(quitCount, 1);

    await app.shutdown();
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("ComputeNodeWSClient uses pure-JS ws with Authorization Bearer header, correlates run.permission_request responses, and defaults empty cwd to allowedRoots[0]", async () => {
  const tmpDir = makeTempDir("fdbase-ws-real-");
  try {
    // 1. Empty cwd safely falls back to first allowedRoot.
    const validated = validateRunDispatchParams(
      { run_id: "r-empty-cwd", engine: "codex" },
      {
        localCapabilities: {
          localFiles: false,
          browserAutomation: false,
          localCliAgents: true,
          localModelBridge: false,
        },
        allowedRoots: [tmpDir],
      },
    );
    assert.equal(validated.cwd, fs.realpathSync(tmpDir));

    // 2. Real loopback WS server verifies pure-JS `ws` sends `Authorization: Bearer <token>` header
    // and correlates `run.permission_request` response via `pendingRequests`.
    const server = http.createServer();
    const wss = new WebSocketServer({ server });
    let receivedAuthHeader: string | undefined;

    wss.on("connection", (ws, req) => {
      receivedAuthHeader = req.headers["authorization"];
      ws.on("message", (raw) => {
        const msg = JSON.parse(raw.toString("utf8")) as {
          id?: string;
          method?: string;
          params?: Record<string, unknown>;
        };
        if (msg.method === "run.permission_request" && msg.id) {
          assert.equal(typeof msg.params?.["summary"], "string");
          ws.send(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id,
              result: { approval_id: "appr-1", approved: true, note: "approved_on_mobile" },
            }),
          );
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as AddressInfo;

    const client = new ComputeNodeWSClient({
      serverUrl: `http://127.0.0.1:${addr.port}`,
      slug: "desk-ws-real",
      nodeToken: "fdbnode_real_ws_bearer_token",
      getLocalCapabilities: () => ({
        localFiles: false,
        browserAutomation: false,
        localCliAgents: true,
        localModelBridge: false,
      }),
      getAllowedRoots: () => [tmpDir],
    });

    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("WS connect timeout")), 3000);
        const origConnect = () => {
          const check = setInterval(() => {
            if (client.lifecycleState === "connected") {
              clearInterval(check);
              clearTimeout(timer);
              resolve();
            }
          }, 15);
        };
        client.connect();
        origConnect();
      });

      assert.equal(receivedAuthHeader, "Bearer fdbnode_real_ws_bearer_token");

      const decision = await client.sendPermissionRequest(
        {
          run_id: "run-hitl-1",
          request_id: "perm-1",
          summary: "Run git status",
          title: "Run git status",
          tool_name: "bash",
          payload: { cmd: "git status" },
        },
        3000,
      );
      assert.deepEqual(decision, {
        approval_id: "appr-1",
        approved: true,
        note: "approved_on_mobile",
      });
      assert.equal(client.pendingRequestCount, 0);
    } finally {
      client.disconnect();
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("QA contract fixes: fail-closed WS permission response mapping and tool_result.isError propagation", () => {
  // Server deny `{ approved: false, note: "denied" }` MUST map to deny (NEVER fail-open!).
  assert.deepEqual(
    resolvePermissionDecisionFromWSResponse({ approval_id: "a1", approved: false, note: "denied" }, "req-1"),
    { requestId: "req-1", behavior: "deny", scope: "once", reason: "denied" },
  );
  // Empty / malformed / null responses MUST fail-closed to deny.
  assert.equal(resolvePermissionDecisionFromWSResponse({}, "req-2").behavior, "deny");
  assert.equal(resolvePermissionDecisionFromWSResponse(null, "req-3").behavior, "deny");
  assert.equal(resolvePermissionDecisionFromWSResponse(undefined, "req-4").behavior, "deny");
  // Explicit server approval `{ approved: true }` maps to allow.
  assert.deepEqual(
    resolvePermissionDecisionFromWSResponse({ approval_id: "a2", approved: true, note: "ok" }, "req-5"),
    { requestId: "req-5", behavior: "allow", scope: "once", reason: "ok" },
  );
  // Explicit legacy decision allow_always maps to session scope.
  assert.deepEqual(
    resolvePermissionDecisionFromWSResponse({ decision: "allow_always", reason: "trusted" }, "req-6"),
    { requestId: "req-6", behavior: "allow", scope: "session", reason: "trusted" },
  );

  // tool_result must preserve isError: true and isError: false through mapHarnessEventToIPC.
  const errEvent = mapHarnessEventToIPC({
    runId: "r-err",
    seq: 4,
    timestamp: "2026-12-21T00:00:00.000Z",
    type: "tool_result",
    toolCallId: "tc-1",
    toolName: "bash",
    output: "command failed",
    isError: true,
  });
  assert.equal(errEvent.kind, "tool_result");
  assert.equal(errEvent.isError, true);
  assert.equal(errEvent.toolCallId, "tc-1");
  assert.equal(errEvent.output, "command failed");

  const okEvent = mapHarnessEventToIPC({
    runId: "r-ok",
    seq: 5,
    timestamp: "2026-12-21T00:00:00.000Z",
    type: "tool_result",
    toolCallId: "tc-2",
    output: "ok",
    isError: false,
  });
  assert.equal(okEvent.isError, false);
});

// Keep WebSocketLike imported type referenced cleanly if needed.
export type _EnsureWSLike = WebSocketLike;

test("Round 2 native polish: shell-state persistence, off-screen display clamping, diagnostic redaction, and OIDC loopback HTML", () => {
  const tmpDir = makeTempDir("fdbase-shell-state-");
  try {
    const stateFile = path.join(tmpDir, "shell-state.json");
    saveShellStateAtomic(stateFile, {
      version: 1,
      windowBounds: { x: 120, y: 80, width: 1440, height: 900, isMaximized: false },
      themeSource: "dark",
      showTopChrome: false,
      zoomFactor: 1.2,
    });
    const loaded = loadShellState(stateFile);
    assert.deepEqual(loaded, {
      version: 1,
      windowBounds: { x: 120, y: 80, width: 1440, height: 900, isMaximized: false },
      themeSource: "dark",
      showTopChrome: false,
      zoomFactor: 1.2,
    });
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(stateFile).mode & 0o777, 0o600);
    }

    // Off-screen external display bounds must clamp/re-center onto primary display.
    const primaryDisplay = { workArea: { x: 0, y: 25, width: 1512, height: 957 } };
    const clamped = clampWindowBounds(
      { x: 3200, y: 400, width: 1400, height: 900 },
      [primaryDisplay],
      primaryDisplay,
    );
    assert.ok((clamped.x ?? 0) >= 0 && (clamped.x ?? 0) < primaryDisplay.workArea.width);
    assert.ok((clamped.y ?? 0) >= 25 && (clamped.y ?? 0) < primaryDisplay.workArea.height);
    assert.equal(clamped.width, 1400);
    assert.equal(clamped.height, 900);

    // Visible bounds remain untouched.
    const preserved = clampWindowBounds(
      { x: 60, y: 40, width: 1280, height: 800 },
      [primaryDisplay],
      primaryDisplay,
    );
    assert.equal(preserved.x, 60);
    assert.equal(preserved.y, 40);

    // Diagnostic message sanitizer strips Bearer tokens, query secrets, and fdbnode_/fdb_pat_ keys.
    const redacted = sanitizeDiagnosticMessage(
      "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9 failed on https://srv.test/cb?code=SECRET123&token=TOK999 using fdbnode_abc12345",
    );
    assert.equal(redacted.includes("eyJhbGciOiJIUzI1NiJ9"), false);
    assert.equal(redacted.includes("SECRET123"), false);
    assert.equal(redacted.includes("TOK999"), false);
    assert.equal(redacted.includes("fdbnode_abc12345"), false);
    assert.ok(redacted.includes("[REDACTED]"));

    // OIDC loopback HTML includes inline FDBase geometric brand mark, status badge SVG, Tone UI colors, and category copy.
    const okZh = renderLoopbackHtml(true, "zh-CN,zh;q=0.9");
    assert.ok(okZh.includes('viewBox="0 0 320 320"'));
    assert.ok(okZh.includes("#006fca"));
    assert.ok(okZh.includes("#0a7de0"));
    assert.ok(okZh.includes("FDBase Desktop"));
    assert.ok(okZh.includes("已登录到 FDBase"));
    assert.ok(okZh.includes("#09090b"));
    assert.equal(okZh.includes("transition-" + "all"), false);

    const mismatchEn = renderLoopbackHtml(false, "en-US", "origin_mismatch");
    assert.ok(mismatchEn.includes("callback origin does not match"));
    const expiredZh = renderLoopbackHtml(false, "zh-CN", "expired");
    assert.ok(expiredZh.includes("已过期"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Round 2 native shell: BaseWindow menus, context-menu, open-url after closed window, session permissions, top chrome, find overlay, and shell-only IPCs", async () => {
  const userDataDir = makeTempDir("fdbase-r2-shell-");
  const allowedDir = makeTempDir("fdbase-r2-root-");
  try {
    const handlers = new Map<
      string,
      (event: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>
    >();
    const appListeners = new Map<string, (...args: any[]) => void>();
    const permissionReqHandlers = new Map<
      string,
      (wc: unknown, permission: string, cb: (granted: boolean) => void, details?: { requestingUrl?: string }) => void
    >();
    const permissionCheckHandlers = new Map<
      string,
      (wc: unknown, permission: string, origin: string) => boolean
    >();
    let lastAppMenuTemplate: MenuItemConstructorOptions[] = [];
    let lastContextMenuTemplate: MenuItemConstructorOptions[] = [];
    let contextMenuPopupCount = 0;
    const copiedTexts: string[] = [];
    const openedPaths: string[] = [];
    const revealedPaths: string[] = [];
    const externalOpened: string[] = [];
    let saveDialogPath: string | undefined;
    let readyResolve: (() => void) | undefined;

    interface ViewRecord {
      prefs?: WebPreferences;
      loadedUrls: string[];
      bounds: { x: number; y: number; width: number; height: number } | null;
      sent: Array<{ channel: string; args: unknown[] }>;
      listeners: Map<string, (...args: any[]) => void>;
      reloads: number;
      forceReloads: number;
      zoomFactor: number;
      findCalls: Array<{ text: string; opts?: unknown }>;
      stopFindCalls: string[];
      devtoolsToggles: number;
      wentBack: number;
      wentForward: number;
      closed: boolean;
    }
    const views: ViewRecord[] = [];
    let currentWindow: MockBaseWin | null = null;
    let windowCreateCount = 0;
    let lastWindowOpts: BaseWindowConstructorOptions | undefined;

    class MockView {
      readonly rec: ViewRecord;
      readonly webContents: Record<string, unknown>;
      constructor(opts?: { webPreferences?: WebPreferences }) {
        const listeners = new Map<string, (...args: any[]) => void>();
        this.rec = {
          prefs: opts?.webPreferences,
          loadedUrls: [],
          bounds: null,
          sent: [],
          listeners,
          reloads: 0,
          forceReloads: 0,
          zoomFactor: 1,
          findCalls: [],
          stopFindCalls: [],
          devtoolsToggles: 0,
          wentBack: 0,
          wentForward: 0,
          closed: false,
        };
        views.push(this.rec);
        this.webContents = {
          loadURL: async (url: string) => {
            this.rec.loadedUrls.push(url);
          },
          getURL: () => this.rec.loadedUrls.at(-1) ?? "",
          send: (channel: string, ...args: unknown[]) => {
            this.rec.sent.push({ channel, args });
          },
          setWindowOpenHandler: () => {},
          on: (event: string, fn: (...args: any[]) => void) => {
            listeners.set(event, fn);
            return this.webContents;
          },
          once: (event: string, fn: (...args: any[]) => void) => {
            listeners.set(event, fn);
            return this.webContents;
          },
          isDestroyed: () => this.rec.closed,
          close: () => {
            this.rec.closed = true;
          },
          reload: () => {
            this.rec.reloads += 1;
          },
          reloadIgnoringCache: () => {
            this.rec.forceReloads += 1;
          },
          canGoBack: () => true,
          canGoForward: () => true,
          goBack: () => {
            this.rec.wentBack += 1;
          },
          goForward: () => {
            this.rec.wentForward += 1;
          },
          isLoading: () => false,
          setZoomFactor: (z: number) => {
            this.rec.zoomFactor = z;
          },
          getZoomFactor: () => this.rec.zoomFactor,
          findInPage: (text: string, findOpts?: unknown) => {
            this.rec.findCalls.push({ text, opts: findOpts });
            return 1;
          },
          stopFindInPage: (action: string) => {
            this.rec.stopFindCalls.push(action);
          },
          toggleDevTools: () => {
            this.rec.devtoolsToggles += 1;
          },
          focus: () => {},
          cut: () => {},
          copy: () => {},
          paste: () => {},
          selectAll: () => {},
        };
      }
      setBounds(b: { x: number; y: number; width: number; height: number }) {
        this.rec.bounds = b;
      }
      setBackgroundColor() {}
    }

    class MockBaseWin {
      readonly winListeners = new Map<string, (...args: any[]) => void>();
      attached: MockView[] = [];
      destroyed = false;
      shown = false;
      title = "";
      readonly contentView = {
        addChildView: (v: MockView) => {
          this.attached.push(v);
        },
        removeChildView: (v: MockView) => {
          this.attached = this.attached.filter((x) => x !== v);
        },
      };
      constructor(opts?: BaseWindowConstructorOptions) {
        windowCreateCount += 1;
        lastWindowOpts = opts;
        currentWindow = this;
      }
      getContentBounds() {
        return { x: 0, y: 0, width: 1280, height: 800 };
      }
      getBounds() {
        return { x: 100, y: 60, width: 1280, height: 800 };
      }
      show() {
        this.shown = true;
      }
      hide() {}
      focus() {}
      restore() {}
      isMinimized() {
        return false;
      }
      isMaximized() {
        return false;
      }
      isFullScreen() {
        return false;
      }
      isDestroyed() {
        return this.destroyed;
      }
      setTitle(t: string) {
        this.title = t;
      }
      setBackgroundColor() {}
      on(ev: string, fn: (...args: any[]) => void) {
        this.winListeners.set(ev, fn);
        return this;
      }
    }

    const mockNativeTheme = {
      shouldUseDarkColors: false,
      themeSource: "system" as "system" | "light" | "dark",
      on: () => {},
    };

    const runtime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.2.0",
        getLocale: () => "en-US",
        setName: () => {},
        quit: () => {},
        on: (ev, fn) => {
          appListeners.set(ev, fn);
        },
      },
      BrowserWindow: class {} as unknown as ElectronRuntimeLike["BrowserWindow"],
      BaseWindow: MockBaseWin as unknown as NonNullable<ElectronRuntimeLike["BaseWindow"]>,
      WebContentsView: MockView as unknown as NonNullable<ElectronRuntimeLike["WebContentsView"]>,
      session: {
        fromPartition: (partition: string) => ({
          setPermissionRequestHandler: (fn) => {
            if (fn) permissionReqHandlers.set(partition, fn);
          },
          setPermissionCheckHandler: (fn) => {
            if (fn) permissionCheckHandlers.set(partition, fn);
          },
          clearStorageData: async () => {},
        }),
      },
      Menu: {
        buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({
          items,
          popup: () => {
            lastContextMenuTemplate = items;
            contextMenuPopupCount += 1;
          },
        }),
        setApplicationMenu: (menu: unknown) => {
          const m = menu as { items?: MenuItemConstructorOptions[] };
          if (Array.isArray(m?.items)) {
            lastAppMenuTemplate = m.items;
          }
        },
      },
      Tray: class {
        setToolTip() {}
        setContextMenu() {}
        on() { return this; }
        destroy() {}
      } as unknown as ElectronRuntimeLike["Tray"],
      nativeImage: {
        createEmpty: () => ({ isEmpty: () => true }),
        createFromDataURL: () => ({ isEmpty: () => false }),
        createFromPath: () => ({ isEmpty: () => false }),
        createFromBuffer: () => ({
          isEmpty: () => false,
          addRepresentation: () => {},
          setTemplateImage: () => {},
        }),
      },
      nativeTheme: mockNativeTheme,
      screen: {
        getPrimaryDisplay: () => ({ workArea: { x: 0, y: 25, width: 1512, height: 957 } }),
        getAllDisplays: () => [{ workArea: { x: 0, y: 25, width: 1512, height: 957 } }],
      },
      clipboard: {
        writeText: (text: string) => {
          copiedTexts.push(text);
        },
      },
      safeStorage: {
        isEncryptionAvailable: () => false,
        encryptString: () => Buffer.alloc(0),
        decryptString: () => "",
      },
      shell: {
        openExternal: async (url: string) => {
          externalOpened.push(url);
        },
        openPath: async (p: string) => {
          openedPaths.push(p);
          return "";
        },
        showItemInFolder: (p: string) => {
          revealedPaths.push(p);
        },
      },
      dialog: {
        showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
        showSaveDialog: async () =>
          saveDialogPath ? { canceled: false, filePath: saveDialogPath } : { canceled: true },
        showMessageBox: async () => ({ response: 0 }),
      },
      ipcMain: {
        handle: (ch, fn) => {
          handlers.set(ch, fn);
        },
        removeHandler: (ch) => {
          handlers.delete(ch);
        },
      },
    };

    const app = new FDBaseDesktopApp(runtime, {
      userDataDir,
      platform: "darwin",
      preferAesGcmFallback: true,
    });
    app.start();
    readyResolve?.();
    await new Promise((r) => setTimeout(r, 20));

    // Anti-flicker show:false on initial BaseWindow + centered trafficLightPosition {x:14,y:11}.
    assert.equal(lastWindowOpts?.show, false);
    assert.deepEqual(lastWindowOpts?.trafficLightPosition, { x: 14, y: 11 });

    // Shell partition permission handler denies everything.
    const shellPermCheck = permissionCheckHandlers.get(SHELL_VIEW_PARTITION);
    assert.ok(shellPermCheck);
    assert.equal(shellPermCheck({}, "notifications", SHELL_APP_ORIGIN), false);
    let shellPermGranted = true;
    permissionReqHandlers.get(SHELL_VIEW_PARTITION)?.({}, "media", (g) => {
      shellPermGranted = g;
    });
    assert.equal(shellPermGranted, false);

    const shellEvent: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/` } };
    const srv = await app.addAndActivateServer({
      id: "prod-1",
      name: "Prod Box",
      url: "https://prod.fdbase.test",
      setActive: true,
    });
    app.getServerManager().setApiToken(srv.id, "fdb_pat_super_secret_token_999");
    app.getServerManager().setNodeCredentials(srv.id, {
      nodeSlug: "mac-mini",
      nodeToken: "fdbnode_secret_ws_token_888",
    });
    app.getServerManager().setServerAllowedRoots(srv.id, [allowedDir]);

    // Server partition permission handler: allow matching secure origin notifications/media, deny geolocation & cross-origin!
    const srvPart = serverPartitionForId(srv.id);
    const srvPermReq = permissionReqHandlers.get(srvPart);
    assert.ok(srvPermReq);
    const askPerm = (perm: string, url: string): boolean => {
      let granted = false;
      srvPermReq({}, perm, (g) => {
        granted = g;
      }, { requestingUrl: url });
      return granted;
    };
    assert.equal(askPerm("notifications", "https://prod.fdbase.test/chat"), true);
    assert.equal(askPerm("media", "https://prod.fdbase.test/call"), true);
    assert.equal(askPerm("geolocation", "https://prod.fdbase.test/"), false);
    assert.equal(askPerm("notifications", "https://evil.example.com/"), false);

    // Top Chrome (36px) mounts when viewing server; serverView sits at y=36.
    const chromeViewRec = views.find((v) => v.loadedUrls.includes(`${SHELL_APP_ORIGIN}/chrome`));
    const srvViewRec = views.find((v) => v.prefs?.partition === srvPart);
    assert.ok(chromeViewRec, "chromeView must be created when viewing server");
    assert.ok(srvViewRec);
    assert.deepEqual(chromeViewRec.bounds, { x: 0, y: 0, width: 1280, height: TOP_CHROME_HEIGHT });
    assert.deepEqual(srvViewRec.bounds, {
      x: 0,
      y: TOP_CHROME_HEIGHT,
      width: 1280,
      height: 800 - TOP_CHROME_HEIGHT,
    });

    // GET_CHROME_STATE & CHROME_ACTION
    const chromeState = (await handlers.get(SHELL_IPC_CHANNELS.GET_CHROME_STATE)!(shellEvent)) as {
      serverId: string;
      serverTitle: string;
    };
    assert.equal(chromeState.serverId, "prod-1");
    assert.equal(chromeState.serverTitle, "Prod Box");

    await handlers.get(SHELL_IPC_CHANNELS.CHROME_ACTION)!(shellEvent, { action: "reload" });
    assert.equal(srvViewRec.reloads, 1);

    // Explicit BaseWindow Application Menu (no broken role:"viewMenu") operates on active WebContentsView!
    assert.equal(lastAppMenuTemplate.some((m) => m.role === "viewMenu"), false);
    const viewMenu = lastAppMenuTemplate.find((m) => m.id === "menu-view");
    const historyMenu = lastAppMenuTemplate.find((m) => m.id === "menu-history");
    const serversMenu = lastAppMenuTemplate.find((m) => m.id === "menu-servers");
    assert.ok(Array.isArray(viewMenu?.submenu));
    assert.ok(Array.isArray(historyMenu?.submenu));
    assert.ok(Array.isArray(serversMenu?.submenu));

    viewMenu.submenu.find((i) => i.id === "view-force-reload")?.click?.({} as never, undefined, {} as never);
    viewMenu.submenu.find((i) => i.id === "view-zoom-in")?.click?.({} as never, undefined, {} as never);
    viewMenu.submenu.find((i) => i.id === "view-devtools")?.click?.({} as never, undefined, {} as never);
    historyMenu.submenu.find((i) => i.id === "history-back")?.click?.({} as never, undefined, {} as never);
    historyMenu.submenu.find((i) => i.id === "history-forward")?.click?.({} as never, undefined, {} as never);
    assert.equal(srvViewRec.forceReloads, 1);
    assert.equal(srvViewRec.zoomFactor, 1.1);
    assert.equal(srvViewRec.devtoolsToggles, 1);
    assert.equal(srvViewRec.wentBack, 1);
    assert.equal(srvViewRec.wentForward, 1);
    assert.ok(serversMenu.submenu.some((i) => i.id === "menu-server:prod-1" && i.accelerator === "CommandOrControl+1"));

    // Find in Page overlay (⌘F) + FIND_IN_PAGE + found-in-page -> EVENT_FIND_RESULT + STOP_FIND_IN_PAGE.
    viewMenu.submenu.find((i) => i.id === "view-find")?.click?.({} as never, undefined, {} as never);
    const findViewRec = views.find((v) => v.loadedUrls.includes(`${SHELL_APP_ORIGIN}/find`));
    assert.ok(findViewRec, "findView must mount on Cmd+F");
    await handlers.get(SHELL_IPC_CHANNELS.FIND_IN_PAGE)!(shellEvent, "hello", { forward: true });
    assert.equal(srvViewRec.findCalls.length, 1);
    assert.equal(srvViewRec.findCalls[0]?.text, "hello");
    srvViewRec.listeners.get("found-in-page")?.({}, { activeMatchOrdinal: 2, matches: 5, finalUpdate: true });
    assert.ok(
      findViewRec.sent.some(
        (m) =>
          m.channel === SHELL_IPC_CHANNELS.EVENT_FIND_RESULT &&
          (m.args[0] as { matches: number }).matches === 5,
      ),
    );
    await handlers.get(SHELL_IPC_CHANNELS.STOP_FIND_IN_PAGE)!(shellEvent);
    assert.ok(srvViewRec.stopFindCalls.includes("clearSelection"));

    // Context menu handles selection + safe external links and ignores javascript: links.
    srvViewRec.listeners.get("context-menu")?.(
      {},
      { selectionText: "hello", linkURL: "https://docs.fdbase.test/guide" },
    );
    assert.equal(contextMenuPopupCount, 1);
    lastContextMenuTemplate.find((i) => i.label === "Copy Link Address")?.click?.({} as never, undefined, {} as never);
    assert.deepEqual(copiedTexts, ["https://docs.fdbase.test/guide"]);
    srvViewRec.listeners.get("context-menu")?.({}, { linkURL: "javascript:alert(1)" });
    assert.equal(contextMenuPopupCount, 1, "Unsafe javascript: link alone must not open context menu");

    // SET_APP_PREFERENCES syncs themeSource and showTopChrome (detaching chromeView cleanly).
    const updatedPrefs = (await handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!(shellEvent, {
      themeSource: "dark",
      showTopChrome: false,
    })) as { themeSource?: string; showTopChrome?: boolean };
    assert.equal(updatedPrefs.themeSource, "dark");
    assert.equal(updatedPrefs.showTopChrome, false);
    assert.equal(mockNativeTheme.themeSource, "dark");
    assert.deepEqual(srvViewRec.bounds, { x: 0, y: 0, width: 1280, height: 800 });

    // GET_SERVERS_COMPUTE_SUMMARY
    const summary = (await handlers.get(SHELL_IPC_CHANNELS.GET_SERVERS_COMPUTE_SUMMARY)!(
      shellEvent,
    )) as Array<{ serverId: string; bound: boolean }>;
    assert.equal(summary.length, 1);
    assert.equal(summary[0]?.serverId, "prod-1");
    assert.equal(summary[0]?.bound, true);

    // GET_DIAGNOSTICS & EXPORT_DIAGNOSTICS contain ZERO secrets!
    saveDialogPath = path.join(userDataDir, "exported-diag.json");
    const diag = (await handlers.get(SHELL_IPC_CHANNELS.GET_DIAGNOSTICS)!(shellEvent)) as Record<
      string,
      unknown
    >;
    const diagJson = JSON.stringify(diag);
    assert.equal(diagJson.includes("fdb_pat_super_secret_token_999"), false);
    assert.equal(diagJson.includes("fdbnode_secret_ws_token_888"), false);
    const exported = (await handlers.get(SHELL_IPC_CHANNELS.EXPORT_DIAGNOSTICS)!(shellEvent)) as {
      canceled: boolean;
      filePath?: string;
    };
    assert.equal(exported.canceled, false);
    assert.equal(exported.filePath, saveDialogPath);
    const exportedText = fs.readFileSync(saveDialogPath, "utf8");
    assert.equal(exportedText.includes("fdb_pat_super_secret_token_999"), false);
    assert.equal(exportedText.includes("fdbnode_secret_ws_token_888"), false);

    // OPEN_DATA_DIR & REVEAL_PATH strict allowlist
    assert.equal(await handlers.get(SHELL_IPC_CHANNELS.OPEN_DATA_DIR)!(shellEvent), true);
    assert.deepEqual(openedPaths, [userDataDir]);
    assert.equal(await handlers.get(SHELL_IPC_CHANNELS.REVEAL_PATH)!(shellEvent, allowedDir), true);
    assert.equal(revealedPaths.length, 1);
    await assert.rejects(
      async () => handlers.get(SHELL_IPC_CHANNELS.REVEAL_PATH)!(shellEvent, "/etc/passwd"),
      /outside allowlist/i,
    );

    // OPEN_PAIR_LINK validates pair scheme and rejects non-pair fdb:// URIs.
    await assert.rejects(
      async () =>
        handlers.get(SHELL_IPC_CHANNELS.OPEN_PAIR_LINK)!(shellEvent, "fdb://sales/vfs/file/1"),
      /Only fdb:\/\/pair/i,
    );
    assert.equal(
      await handlers.get(SHELL_IPC_CHANNELS.OPEN_PAIR_LINK)!(
        shellEvent,
        "fdb://pair?origin=https%3A%2F%2Fpair-ok.fdbase.test",
      ),
      true,
    );
    assert.equal(app.getPendingPairState()?.origin, "https://pair-ok.fdbase.test");

    // Remote origin MUST be rejected on every new shell-only channel!
    const remoteEvent: IpcMainInvokeEventLike = { senderFrame: { url: "https://prod.fdbase.test/" } };
    for (const ch of [
      SHELL_IPC_CHANNELS.INSPECT_SERVER_CERT,
      SHELL_IPC_CHANNELS.GET_SERVERS_COMPUTE_SUMMARY,
      SHELL_IPC_CHANNELS.OPEN_PAIR_LINK,
      SHELL_IPC_CHANNELS.GET_DIAGNOSTICS,
      SHELL_IPC_CHANNELS.EXPORT_DIAGNOSTICS,
      SHELL_IPC_CHANNELS.OPEN_DATA_DIR,
      SHELL_IPC_CHANNELS.REVEAL_PATH,
      SHELL_IPC_CHANNELS.FIND_IN_PAGE,
      SHELL_IPC_CHANNELS.STOP_FIND_IN_PAGE,
      SHELL_IPC_CHANNELS.GET_CHROME_STATE,
      SHELL_IPC_CHANNELS.CHROME_ACTION,
    ]) {
      await assert.rejects(
        async () => handlers.get(ch)!(remoteEvent, "https://prod.fdbase.test"),
        /unauthorized renderer origin/,
        `Remote origin must be rejected on ${ch}`,
      );
    }

    // macOS open-url after appReady when window was closed MUST wake window & route immediately!
    app.cancelPendingPair();
    assert.ok(currentWindow);
    (currentWindow as MockBaseWin).destroyed = true;
    (currentWindow as MockBaseWin).winListeners.get("closed")?.();
    const countBeforeWake = windowCreateCount;
    appListeners.get("open-url")?.(
      { preventDefault: () => {} },
      "fdb://pair?origin=https%3A%2F%2Fwake.fdbase.test",
    );
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(windowCreateCount, countBeforeWake + 1, "open-url must recreate window when closed on macOS");
    assert.equal(app.getPendingPairState()?.origin, "https://wake.fdbase.test");

    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(allowedDir, { recursive: true, force: true });
  }
});
