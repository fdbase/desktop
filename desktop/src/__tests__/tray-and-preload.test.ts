import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { Event as ElectronEvent, HandlerDetails, MenuItemConstructorOptions, WebPreferences } from "electron";

import type { ComputeNodeSnapshot, IpcMainInvokeEventLike, IpcRendererEventLike } from "../ipc-types.js";
import {
  FDBaseDesktopApp,
  resolveWindowBackgroundColor,
  serverPartitionForId,
  TONE_WINDOW_BG_DARK,
  TONE_WINDOW_BG_LIGHT,
  type ElectronRuntimeLike,
} from "../main.js";
import { createQuickCapturePreloadBridge, QUICK_CAPTURE_IPC_CHANNELS } from "../preload-quick-capture.js";
import { createRemotePreloadBridge, exposeRemoteBridge, REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { computeCertSpkiSha256, SECURE_WEB_PREFERENCES, SHELL_APP_ORIGIN } from "../security.js";
import { buildTrayMenuTemplate, DesktopTrayController } from "../tray.js";

function makeComputeSnapshot(enabled: boolean): ComputeNodeSnapshot {
  return { state: enabled ? "running" : "stopped", enabled, maxSlots: 4, activeSlots: enabled ? 1 : 0 };
}

test("buildTrayMenuTemplate & DesktopTrayController handle server switch, compute toggle, and macOS click guard", () => {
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
      alias: "Corp Alias",
      url: "https://fdbase.corp.internal",
      hasToken: true,
      trustLevel: "standard" as const,
      brandName: "CorpAI",
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    },
  ];

  const menu = buildTrayMenuTemplate(
    { brandName: "FDBase", servers, activeServerId: "corp", computeNode: makeComputeSnapshot(false), locale: "en-US" },
    {
      onOpenWorkbench: () => calls.push("open"),
      onOpenQuickCapture: () => calls.push("quick-capture"),
      onSwitchServer: (id) => calls.push(`switch:${id}`),
      onToggleComputeNode: (e) => calls.push(`compute:${e}`),
      onQuit: () => calls.push("quit"),
    },
  );
  const qcItem = menu.find((i) => i.id === "quick-capture");
  assert.ok(qcItem && qcItem.label?.includes("Quick Capture"), "EN tray menu must expose Quick Capture item");
  menu.find((i) => i.id === "open-workbench")?.click?.({} as never, undefined, {} as never);
  qcItem.click?.({} as never, undefined, {} as never);
  (menu.find((i) => i.id === "switch-server")?.submenu as MenuItemConstructorOptions[])?.[0]?.click?.(
    {} as never,
    undefined,
    {} as never,
  );
  menu.find((i) => i.id === "compute-toggle")?.click?.({} as never, undefined, {} as never);
  menu.find((i) => i.id === "quit")?.click?.({} as never, undefined, {} as never);
  assert.deepEqual(calls, ["open", "quick-capture", "switch:local", "compute:true", "quit"]);

  const zhMenu = buildTrayMenuTemplate(
    { brandName: "FDBase", servers, activeServerId: "corp", computeNode: makeComputeSnapshot(false), locale: "zh-CN" },
    {
      onOpenWorkbench: () => {},
      onOpenQuickCapture: () => calls.push("quick-capture-zh"),
      onSwitchServer: () => {},
      onToggleComputeNode: () => {},
      onQuit: () => {},
    },
  );
  const zhQcItem = zhMenu.find((i) => i.id === "quick-capture");
  assert.ok(zhQcItem && zhQcItem.label?.includes("快速速记"), "ZH tray menu must expose 快速速记 item");
  zhQcItem.click?.({} as never, undefined, {} as never);
  assert.equal(calls[calls.length - 1], "quick-capture-zh");

  const darwinEvents: string[] = [];
  let tooltip = "";
  class FakeTray {
    setToolTip(t: string) { tooltip = t; }
    setContextMenu() {}
    on(ev: string) { darwinEvents.push(ev); return this; }
    destroy() {}
  }
  const tray = new DesktopTrayController(
    {
      TrayClass: FakeTray as never,
      MenuApi: { buildFromTemplate: (items) => ({ items }) },
      createIcon: () => ({ isEmpty: () => false }),
      platform: "darwin",
    },
    { onOpenWorkbench: () => {}, onSwitchServer: () => {}, onToggleComputeNode: () => {}, onQuit: () => {} },
  );
  tray.init({ brandName: "FDBase", servers, activeServerId: "corp", computeNode: makeComputeSnapshot(false) });
  assert.deepEqual(darwinEvents, []);
  assert.ok(tooltip.includes("Corp Alias"));
});

test("preload-remote, preload-shell, and preload-quick-capture enforce least privilege and native audio IPC", async () => {
  const invoked: Array<{ channel: string; args: unknown[] }> = [];
  const listeners = new Map<string, Set<(e: IpcRendererEventLike, ...args: unknown[]) => void>>();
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
      listeners.get(ch)?.delete(fn);
    },
  };

  let exposedKey = "";
  let exposedApi: Record<string, unknown> = {};
  const remote = exposeRemoteBridge(
    { exposeInMainWorld: (k, api) => { exposedKey = k; exposedApi = api as Record<string, unknown>; } },
    mockIpc,
  );
  assert.equal(exposedKey, "fdbaseDesktop");
  assert.equal(Object.isFrozen(exposedApi), true);
  // Zero Node primitives, zero cross-server CRUD, zero base64 spoolMeetingAudio, zero addAllowedRoot
  for (const forbidden of ["ipcRenderer", "require", "process", "addServer", "switchServer", "addAllowedRoot", "spoolMeetingAudio"]) {
    assert.equal(forbidden in exposedApi, false, `Remote bridge must never expose ${forbidden}`);
  }

  await remote.startNativeRecording({ title: "Sync", captureMode: "system_and_mic", encodeFlac: true });
  await remote.stopNativeRecording();
  await assert.rejects(() => createRemotePreloadBridge(mockIpc).removeAllowedRoot("../etc"));

  let receivedRms = 0;
  const unsubLevel = remote.onRecordingLevel((f) => { receivedRms = f.rmsLinear; });
  for (const fn of listeners.get(REMOTE_IPC_CHANNELS.EVENT_RECORDING_LEVEL) ?? []) {
    fn({ senderId: 1 }, { sessionId: "cap-1", rmsLinear: 0.42, rmsDbfs: -7.5, peakLinear: 0.8, speechDetected: true, consecutiveSilentMs: 0, tccPermissionSuspected: false, timestampMs: 1 });
  }
  assert.equal(receivedRms, 0.42);
  unsubLevel();

  const shell = createShellPreloadBridge(mockIpc);
  await shell.listServers();
  await shell.sendChromeAction({ action: "open-quick-capture" });
  const qc = createQuickCapturePreloadBridge(mockIpc);
  await qc.submit({ mode: "note", text: "Hello" });
  await assert.rejects(() => qc.submit({ mode: "note", text: "   " }));

  assert.equal(invoked[0]?.channel, REMOTE_IPC_CHANNELS.START_NATIVE_RECORDING);
  assert.equal(invoked[1]?.channel, REMOTE_IPC_CHANNELS.STOP_NATIVE_RECORDING);
  assert.equal(invoked[2]?.channel, SHELL_IPC_CHANNELS.LIST_SERVERS);
  assert.equal(invoked[3]?.channel, SHELL_IPC_CHANNELS.CHROME_ACTION);
  assert.deepEqual(invoked[3]?.args, [{ action: "open-quick-capture" }]);
  assert.equal(invoked[4]?.channel, QUICK_CAPTURE_IPC_CHANNELS.SUBMIT);
});

test("FDBaseDesktopApp enforces multi-server partition isolation, SPKI pinning, web-ticket login, and updater shutdown order", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-thin-shell-"));
  try {
    const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
    const certProcs = new Map<string, (req: any, cb: (r: number) => void) => void>();
    const fetchCalls: Array<{ url: string; method?: string; headers?: any; body?: any }> = [];
    const externalOpened: string[] = [];
    const createdViews: Array<{ partition?: string; prefs?: WebPreferences; loadedUrls: string[]; sent: Array<{ channel: string; payload: unknown }>; listeners: Map<string, (...a: any[]) => void> }> = [];
    let readyResolve!: () => void;
    let nextWcId = 10;

    class MockWebContentsView {
      readonly rec: (typeof createdViews)[number];
      readonly webContents: any;
      constructor(opts?: { webPreferences?: WebPreferences }) {
        const id = ++nextWcId;
        const listeners = new Map<string, (...a: any[]) => void>();
        this.rec = { partition: opts?.webPreferences?.partition, prefs: opts?.webPreferences, loadedUrls: [], sent: [], listeners };
        createdViews.push(this.rec);
        this.webContents = {
          id,
          loadURL: async (u: string) => { this.rec.loadedUrls.push(u); },
          getURL: () => this.rec.loadedUrls[this.rec.loadedUrls.length - 1] ?? "",
          send: (channel: string, payload: unknown) => { this.rec.sent.push({ channel, payload }); },
          setWindowOpenHandler: (fn: (d: HandlerDetails) => any) => { listeners.set("window-open", fn); },
          on: (ev: string, fn: (...a: any[]) => void) => { listeners.set(ev, fn); return this.webContents; },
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

    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.3.0",
        setName: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: class {} as never,
      BaseWindow: MockBaseWindow as never,
      WebContentsView: MockWebContentsView as never,
      protocol: { handle: () => {} },
      session: {
        fromPartition: (partition: string) => ({
          protocol: { handle: () => {} },
          setCertificateVerifyProc: (proc) => {
            if (proc) certProcs.set(partition, proc);
            else certProcs.delete(partition);
          },
          fetch: async (url: string, init?: RequestInit) => {
            fetchCalls.push({ url, method: init?.method, headers: init?.headers, body: init?.body });
            if (url.endsWith("/api/v1/auth/web-ticket")) {
              return new Response(JSON.stringify({ ticket: "wt_one_time_123" }), { status: 201 });
            }
            if (url.endsWith("/api/v1/auth/web-ticket/exchange")) {
              return new Response(JSON.stringify({ ok: true }), { status: 200 });
            }
            return new Response("Not Found", { status: 404 });
          },
        }),
      },
      Menu: { buildFromTemplate: (items) => ({ items }) },
      Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
      nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
      nativeTheme: { shouldUseDarkColors: false },
      shell: { openExternal: async (u) => { externalOpened.push(u); } },
      ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
    };

    const callOrder: string[] = [];
    const fakeEdge = {
      isRunning: false,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => { callOrder.push("edge.shutdown"); },
    } as never;

    const fakeUpdater = {
      quitAndInstall: () => { callOrder.push("updater.quitAndInstall"); },
    };

    const app = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      autoUpdater: fakeUpdater,
      seedDefaultLocalServer: true,
    });
    assert.equal(app.start(), true);
    readyResolve();
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(resolveWindowBackgroundColor(false), TONE_WINDOW_BG_LIGHT);
    assert.equal(resolveWindowBackgroundColor(true), TONE_WINDOW_BG_DARK);

    // Server view received isolated partition and hardened SECURE_WEB_PREFERENCES
    const serverView = createdViews.find((v) => v.partition === serverPartitionForId("local"));
    assert.ok(serverView);
    assert.equal(serverView.prefs?.contextIsolation, SECURE_WEB_PREFERENCES.contextIsolation);
    assert.equal(serverView.prefs?.sandbox, SECURE_WEB_PREFERENCES.sandbox);
    assert.equal(serverView.prefs?.nodeIntegration, false);

    // Cross-origin navigation is blocked and delegated to external browser (while javascript: is NOT)
    let prevented = false;
    serverView.listeners.get("will-navigate")?.({ preventDefault: () => { prevented = true; } } as ElectronEvent, "https://evil.example.com/");
    assert.equal(prevented, true);
    assert.deepEqual(externalOpened, ["https://evil.example.com/"]);

    // One-time Web Session Ticket exchange
    const ticketOk = await app.exchangeWebSessionTicket("local", "fdb_dt_test_bearer");
    assert.equal(ticketOk, true);
    assert.equal(fetchCalls[0]?.url, "http://127.0.0.1:8080/api/v1/auth/web-ticket");
    assert.equal(fetchCalls[1]?.url, "http://127.0.0.1:8080/api/v1/auth/web-ticket/exchange");

    // Native SPKI pinning via session.setCertificateVerifyProc
    const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    assert.ok(privateKey);
    const pinnedSrv = await app.addServer({
      id: "pinned",
      name: "Pinned Box",
      url: "https://pinned.internal",
      pinnedCertSpkiSha256: "a".repeat(64),
    });
    await app.switchServer(pinnedSrv.id);
    const verifyProc = certProcs.get(serverPartitionForId("pinned"));
    assert.ok(verifyProc, "setCertificateVerifyProc must be registered for server partition");
    // Unrelated host falls back to Chromium default (-3)
    const otherHostCode = await new Promise<number>((res) =>
      verifyProc({ hostname: "other.example.com", certificate: { data: "" } }, res),
    );
    assert.equal(otherHostCode, -3);
    // Invalid cert on pinned host fails closed (-2)
    const badCertCode = await new Promise<number>((res) =>
      verifyProc({ hostname: "pinned.internal", certificate: { data: "not-a-cert" } }, res),
    );
    assert.equal(badCertCode, -2);
    assert.equal(typeof computeCertSpkiSha256, "function");

    // Shell IPC channel rejects non-shell sender
    const listServersHandler = handlers.get(SHELL_IPC_CHANNELS.LIST_SERVERS)!;
    assert.throws(() => listServersHandler({ senderFrame: { url: "https://pinned.internal/" } }));
    const servers = listServersHandler({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }) as unknown[];
    assert.equal(servers.length, 2);

    // Every non-event IPC channel across SHELL, REMOTE, and QUICK_CAPTURE MUST have a registered handler!
    for (const [groupName, group] of [
      ["SHELL", SHELL_IPC_CHANNELS],
      ["REMOTE", REMOTE_IPC_CHANNELS],
      ["QUICK_CAPTURE", QUICK_CAPTURE_IPC_CHANNELS],
    ] as const) {
      for (const [k, ch] of Object.entries(group)) {
        if (k.startsWith("EVENT_")) continue;
        assert.equal(handlers.has(ch), true, `Missing ipcMain.handle for ${groupName}.${k} (${ch})`);
      }
    }

    // electron-updater MUST await edgeSupervisor.shutdown() BEFORE quitAndInstall()
    await app.installDownloadedUpdate();
    assert.deepEqual(callOrder, ["edge.shutdown", "updater.quitAndInstall"]);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
