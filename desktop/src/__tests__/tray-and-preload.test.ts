import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type {
  BrowserWindowConstructorOptions,
  Event as ElectronEvent,
  HandlerDetails,
  MenuItemConstructorOptions,
  WebPreferences,
} from "electron";
import { collectHostHardwareInfo, type ComputeNodeSnapshot } from "../compute-node.js";
import type { IpcRendererEventLike } from "../ipc-types.js";
import {
  FDBaseDesktopApp,
  resolveWindowBackgroundColor,
  TONE_WINDOW_BG_DARK,
  TONE_WINDOW_BG_LIGHT,
  type ElectronRuntimeLike,
} from "../main.js";
import { createPreloadBridge, exposeDesktopBridge, IPC_CHANNELS } from "../preload.js";
import { SECURE_WEB_PREFERENCES } from "../security.js";
import { buildTrayMenuTemplate, DesktopTrayController } from "../tray.js";

function makeComputeSnapshot(enabled: boolean): ComputeNodeSnapshot {
  return {
    state: enabled ? "running" : "stopped",
    enabled,
    slug: "electron-test",
    name: "Test Desktop",
    kind: "electron_local",
    runtimeDriver: "process",
    serverUrl: "http://127.0.0.1:8080",
    status: enabled ? "online" : "offline",
    maxSlots: 4,
    activeSlots: enabled ? 1 : 0,
    capabilities: { local_files: true, tags: ["local_files"] },
    consecutiveFailures: 0,
    heartbeatCount: enabled ? 3 : 0,
    hardware: collectHostHardwareInfo(),
  };
}

test("buildTrayMenuTemplate exposes server switching, compute toggle, workbench, and quit actions", () => {
  const calls: string[] = [];
  const servers = [
    {
      id: "local",
      name: "Local FDBase",
      url: "http://127.0.0.1:8080",
      hasToken: false,
      trustLevel: "standard" as const,
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    },
    {
      id: "corp",
      name: "Corp Box",
      url: "https://fdbase.corp.internal",
      hasToken: true,
      trustLevel: "standard" as const,
      brandName: "CorpAI",
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    },
  ];

  const menu = buildTrayMenuTemplate(
    {
      brandName: "FDBase",
      servers,
      activeServerId: "corp",
      computeNode: makeComputeSnapshot(false),
    },
    {
      onOpenWorkbench: () => calls.push("open"),
      onSwitchServer: (id) => calls.push(`switch:${id}`),
      onToggleComputeNode: (enable) => calls.push(`compute:${enable}`),
      onQuit: () => calls.push("quit"),
    },
  );

  const openItem = menu.find((i) => i.id === "open-workbench");
  const switchItem = menu.find((i) => i.id === "switch-server");
  const toggleItem = menu.find((i) => i.id === "compute-toggle");
  const quitItem = menu.find((i) => i.id === "quit");

  assert.ok(openItem?.click);
  assert.ok(Array.isArray(switchItem?.submenu) && switchItem.submenu.length === 2);
  assert.equal(toggleItem?.label, "Start Local Compute Node");
  assert.ok(quitItem?.label?.includes("CorpAI"));

  openItem.click({} as never, undefined, {} as never);
  switchItem.submenu[0]?.click?.({} as never, undefined, {} as never);
  toggleItem?.click?.({} as never, undefined, {} as never);
  quitItem?.click?.({} as never, undefined, {} as never);

  assert.deepEqual(calls, ["open", "switch:local", "compute:true", "quit"]);

  // Verify paused vs running label switch.
  const runningMenu = buildTrayMenuTemplate(
    {
      brandName: "FDBase",
      servers,
      activeServerId: "corp",
      computeNode: makeComputeSnapshot(true),
    },
    {
      onOpenWorkbench: () => {},
      onSwitchServer: () => {},
      onToggleComputeNode: () => {},
      onQuit: () => {},
    },
  );
  assert.equal(
    runningMenu.find((i) => i.id === "compute-toggle")?.label,
    "Pause Local Compute Node",
  );

  // Verify Chinese localization & macOS click-handler avoidance.
  const zhMenu = buildTrayMenuTemplate(
    {
      brandName: "FDBase",
      servers,
      activeServerId: "corp",
      computeNode: makeComputeSnapshot(false),
      locale: "zh-CN",
      discoverySummary: {
        availableCliCount: 2,
        readyCliCount: 1,
        onlineModelCount: 3,
        primaryModelLabel: "Ollama（3 个模型）",
      },
    },
    {
      onOpenWorkbench: () => {},
      onOpenServerLauncher: () => calls.push("launcher"),
      onOpenLocalDiscovery: () => calls.push("engines"),
      onOpenDataDir: () => calls.push("data-dir"),
      onExportDiagnostics: () => calls.push("export-diag"),
      onSwitchServer: () => {},
      onToggleComputeNode: () => {},
      onQuit: () => {},
    },
  );
  assert.equal(zhMenu.find((i) => i.id === "open-workbench")?.label, "打开工作台");
  assert.equal(zhMenu.find((i) => i.id === "compute-toggle")?.label, "启动本机算力节点");
  assert.equal(zhMenu.find((i) => i.id === "connect-server")?.label, "连接新服务器…");
  assert.ok(zhMenu.find((i) => i.id === "discovery-summary")?.label?.includes("2 个 CLI"));
  const diagSub = zhMenu.find((i) => i.id === "diagnostics");
  assert.ok(Array.isArray(diagSub?.submenu) && diagSub.submenu.length === 2);
  zhMenu.find((i) => i.id === "connect-server")?.click?.({} as never, undefined, {} as never);
  zhMenu.find((i) => i.id === "discovery-summary")?.click?.({} as never, undefined, {} as never);
  diagSub.submenu[0]?.click?.({} as never, undefined, {} as never);
  diagSub.submenu[1]?.click?.({} as never, undefined, {} as never);
  assert.deepEqual(calls.slice(-4), ["launcher", "engines", "data-dir", "export-diag"]);

  const darwinEvents: string[] = [];
  let capturedTooltip = "";
  class FakeTray {
    setToolTip(tip: string) { capturedTooltip = tip; }
    setContextMenu() {}
    on(ev: string) { darwinEvents.push(ev); return this; }
    destroy() {}
  }
  const macTray = new DesktopTrayController(
    {
      TrayClass: FakeTray as never,
      MenuApi: { buildFromTemplate: (items) => ({ items }) },
      createIcon: () => ({ isEmpty: () => false }),
      platform: "darwin",
    },
    {
      onOpenWorkbench: () => {},
      onSwitchServer: () => {},
      onToggleComputeNode: () => {},
      onQuit: () => {},
    },
  );
  macTray.init({
    brandName: "FDBase",
    servers: [{ ...servers[1]!, alias: "Prod Alias" }],
    activeServerId: "corp",
    computeNode: makeComputeSnapshot(false),
  });
  assert.deepEqual(darwinEvents, [], "macOS tray must not register click handler that fights context menu");
  assert.ok(capturedTooltip.includes("Prod Alias"), "Tray tooltip must prefer server alias");
});

test("preload bridge exposes strictly allowlisted minimal API with zero Node primitives", async () => {
  const invoked: Array<{ channel: string; args: unknown[] }> = [];
  const listeners = new Map<string, Set<(event: IpcRendererEventLike, ...args: unknown[]) => void>>();

  const mockIpcRenderer = {
    invoke: async (channel: string, ...args: unknown[]) => {
      invoked.push({ channel, args });
      return { ok: true };
    },
    on: (channel: string, fn: (event: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (!listeners.has(channel)) {
        listeners.set(channel, new Set());
      }
      listeners.get(channel)!.add(fn);
    },
    removeListener: (channel: string, fn: (event: IpcRendererEventLike, ...args: unknown[]) => void) => {
      listeners.get(channel)?.delete(fn);
    },
  };

  let exposedKey = "";
  let exposedApi: unknown = null;
  const bridge = exposeDesktopBridge(
    {
      exposeInMainWorld: (key, api) => {
        exposedKey = key;
        exposedApi = api;
      },
    },
    mockIpcRenderer,
  );

  assert.equal(exposedKey, "fdbaseDesktop");
  assert.equal(Object.isFrozen(exposedApi), true);
  assert.equal("ipcRenderer" in (exposedApi as Record<string, unknown>), false);
  assert.equal("require" in (exposedApi as Record<string, unknown>), false);
  assert.equal("process" in (exposedApi as Record<string, unknown>), false);

  await bridge.switchServer("corp");
  await bridge.openExternal("https://fdbase.com");
  await assert.rejects(() => bridge.switchServer("   "));
  await assert.rejects(() => createPreloadBridge(mockIpcRenderer).openExternal(""));

  assert.deepEqual(invoked, [
    { channel: IPC_CHANNELS.SWITCH_SERVER, args: ["corp"] },
    { channel: IPC_CHANNELS.OPEN_EXTERNAL, args: ["https://fdbase.com"] },
  ]);

  let receivedRoute = "";
  const unsubscribe = bridge.onDeepLink((link) => {
    receivedRoute = link.routePath;
  });
  for (const fn of listeners.get(IPC_CHANNELS.EVENT_DEEP_LINK) ?? []) {
    fn({ senderId: 1 }, { routePath: "/spaces/sales/resources/vfs/file/1" });
  }
  assert.equal(receivedRoute, "/spaces/sales/resources/vfs/file/1");
  unsubscribe();
  assert.equal(listeners.get(IPC_CHANNELS.EVENT_DEEP_LINK)?.size, 0);
});

test("FDBaseDesktopApp enforces SECURE_WEB_PREFERENCES, blocks unsafe navigation, and handles fdb:// deep links", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-desktop-main-"));
  try {
    let capturedPrefs: WebPreferences | undefined;
    let capturedBackgroundColor: string | undefined;
    const updatedBackgroundColors: string[] = [];
    let nativeThemeUpdatedHandler: (() => void) | undefined;
    const mockNativeTheme = {
      shouldUseDarkColors: false,
      on: (event: "updated", listener: () => void) => {
        if (event === "updated") {
          nativeThemeUpdatedHandler = listener;
        }
      },
    };
    let willNavigateHandler: ((event: ElectronEvent, url: string) => void) | undefined;
    let windowOpenHandler: ((details: HandlerDetails) => { action: string }) | undefined;
    const loadedUrls: string[] = [];
    const externalOpened: string[] = [];
    const ipcSent: Array<{ channel: string; payload: unknown }> = [];
    const registeredProtocols: string[] = [];
    let readyResolve: (() => void) | undefined;

    class MockBrowserWindow {
      readonly webContents = {
        loadURL: async (url: string) => {
          loadedUrls.push(url);
        },
        getURL: () => loadedUrls[loadedUrls.length - 1] ?? "",
        send: (channel: string, payload: unknown) => {
          ipcSent.push({ channel, payload });
        },
        setWindowOpenHandler: (fn: (details: HandlerDetails) => { action: string }) => {
          windowOpenHandler = fn;
        },
        on: (event: string, fn: (...args: unknown[]) => void) => {
          if (event === "will-navigate") {
            willNavigateHandler = fn as (e: ElectronEvent, url: string) => void;
          }
          return this.webContents;
        },
      };
      constructor(opts?: BrowserWindowConstructorOptions) {
        capturedPrefs = opts?.webPreferences;
        capturedBackgroundColor = opts?.backgroundColor;
      }
      setBackgroundColor(color: string) {
        updatedBackgroundColors.push(color);
      }
      loadURL(url: string) {
        return this.webContents.loadURL(url);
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
      isVisible() {
        return true;
      }
      setTitle() {}
      close() {}
      destroy() {}
      on() {
        return this;
      }
      static getAllWindows() {
        return [];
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

    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: (scheme: string) => {
          registeredProtocols.push(scheme);
          return true;
        },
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
      BrowserWindow: MockBrowserWindow as unknown as typeof import("electron").BrowserWindow,
      Menu: {
        buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }),
      },
      Tray: MockTray as unknown as typeof import("electron").Tray,
      nativeImage: {
        createEmpty: () => ({ isEmpty: () => true }),
        createFromDataURL: () => ({ isEmpty: () => false }),
        createFromPath: () => ({ isEmpty: () => false }),
      },
      nativeTheme: mockNativeTheme,
      safeStorage: {
        isEncryptionAvailable: () => false,
        encryptString: () => Buffer.alloc(0),
        decryptString: () => "",
      },
      shell: {
        openExternal: async (url: string) => {
          externalOpened.push(url);
        },
      },
      ipcMain: {
        handle: () => {},
        removeHandler: () => {},
      },
    };

    const desktopApp = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      preloadPath: "/tmp/preload.js",
      seedDefaultLocalServer: true,
    });
    assert.equal(desktopApp.start(), true);
    assert.deepEqual(registeredProtocols, ["fdb"]);

    readyResolve?.();
    await new Promise((r) => setTimeout(r, 20));

    // Assert BrowserWindow received all hardened security preferences and Tone UI v1.1 boot bg.
    assert.equal(resolveWindowBackgroundColor(false), TONE_WINDOW_BG_LIGHT);
    assert.equal(resolveWindowBackgroundColor(true), TONE_WINDOW_BG_DARK);
    assert.equal(capturedBackgroundColor, "#ffffff");
    mockNativeTheme.shouldUseDarkColors = true;
    nativeThemeUpdatedHandler?.();
    assert.deepEqual(updatedBackgroundColors, ["#0a0a0b"]);

    assert.ok(capturedPrefs);
    assert.equal(capturedPrefs.contextIsolation, SECURE_WEB_PREFERENCES.contextIsolation);
    assert.equal(capturedPrefs.sandbox, SECURE_WEB_PREFERENCES.sandbox);
    assert.equal(capturedPrefs.nodeIntegration, SECURE_WEB_PREFERENCES.nodeIntegration);
    assert.equal(capturedPrefs.webSecurity, SECURE_WEB_PREFERENCES.webSecurity);
    assert.equal(
      capturedPrefs.allowRunningInsecureContent,
      SECURE_WEB_PREFERENCES.allowRunningInsecureContent,
    );

    // Verify navigation guard blocks external https (delegating to shell.openExternal)
    // and blocks javascript: / file:// WITHOUT calling shell.openExternal.
    assert.ok(willNavigateHandler);
    let prevented = false;
    willNavigateHandler(
      { preventDefault: () => { prevented = true; }, defaultPrevented: false },
      "https://evil.example.com/phish",
    );
    assert.equal(prevented, true);
    assert.deepEqual(externalOpened, ["https://evil.example.com/phish"]);

    prevented = false;
    willNavigateHandler(
      { preventDefault: () => { prevented = true; }, defaultPrevented: false },
      "javascript:alert(1)",
    );
    assert.equal(prevented, true);
    assert.equal(externalOpened.length, 1, "javascript: must NEVER be sent to shell.openExternal");

    assert.ok(windowOpenHandler);
    assert.deepEqual(
      windowOpenHandler({
        url: "file:///etc/passwd",
        frameName: "",
        features: "",
        disposition: "foreground-tab",
        referrer: { url: "", policy: "default" },
      }),
      { action: "deny" },
    );
    assert.equal(externalOpened.length, 1, "file:// must NEVER be sent to shell.openExternal");

    // Verify fdb:// deep link resolves within server origin and notifies renderer.
    const parsed = await desktopApp.handleDeepLink("fdb://sales/vfs/file/quote-2026#page=3");
    assert.equal(parsed?.routePath, "/spaces/sales/resources/vfs/file/quote-2026#page%3D3");
    assert.ok(
      loadedUrls.includes("http://127.0.0.1:8080/spaces/sales/resources/vfs/file/quote-2026#page%3D3"),
    );
    assert.equal(ipcSent.length, 1);
    assert.equal(ipcSent[0]?.channel, IPC_CHANNELS.EVENT_DEEP_LINK);

    // Invalid traversal deep link is cleanly rejected (returns null, does not navigate).
    const rejected = await desktopApp.handleDeepLink("fdb://sales/vfs/file/../etc/passwd");
    assert.equal(rejected, null);

    await desktopApp.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
