import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  DEFAULT_IPC_MAX_SOCKETS,
  EdgeSupervisor,
} from "../edge-supervisor.js";
import type { IpcMainInvokeEventLike, LocalRunEvent, RecordingLevelFrame } from "../ipc-types.js";
import {
  DEFAULT_MAX_ACTIVE_SERVER_VIEWS,
  FDBaseDesktopApp,
  type ElectronRuntimeLike,
} from "../main.js";
import { SHELL_APP_ORIGIN } from "../security.js";

function makeTrackedMockRuntime(userDataDir: string, appVersion = "0.3.0") {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const closedViewIds: number[] = [];
  const loadedUrls: string[] = [];
  let baseWindowCreatedAt: number | null = null;
  let readyResolve!: () => void;
  let nextWcId = 200;

  class MockWebContentsView {
    readonly webContents: any;
    private destroyed = false;
    constructor() {
      const id = ++nextWcId;
      this.webContents = {
        id,
        loadURL: async (url: string) => { loadedUrls.push(url); },
        getURL: () => `${SHELL_APP_ORIGIN}/`,
        send: () => {},
        setWindowOpenHandler: () => {},
        on: () => this.webContents,
        isDestroyed: () => this.destroyed,
        close: () => {
          this.destroyed = true;
          closedViewIds.push(id);
        },
      };
    }
    setBounds() {}
  }

  class MockBaseWindow {
    readonly contentView = { addChildView() {}, removeChildView() {} };
    constructor() {
      if (baseWindowCreatedAt === null) baseWindowCreatedAt = Date.now();
    }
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

  return {
    runtime,
    handlers,
    closedViewIds,
    loadedUrls,
    getBaseWindowCreatedAt: () => baseWindowCreatedAt,
    resolveReady: () => readyResolve(),
  };
}

test("FDBaseDesktopApp parallel cold-start creates BaseWindow immediately without blocking on slow edgeSupervisor.start()", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-coldstart-test-"));
  try {
    let edgeStartFinishedAt: number | null = null;
    const syncedServers: string[] = [];
    let capsSynced = false;

    const slowEdge = {
      isRunning: false,
      start: async () => {
        await new Promise((r) => setTimeout(r, 220));
        slowEdge.isRunning = true;
        edgeStartFinishedAt = Date.now();
        return {
          status: "ok",
          protocol_version: 1,
          app_version: "0.3.0",
          sidecar_version: "0.3.0",
          tls_provider: "ring",
          credential_backend: "file",
        };
      },
      addServer: async (srv: { id?: string }) => {
        if (srv.id) syncedServers.push(srv.id);
        return {};
      },
      setLocalCapabilities: async () => {
        capsSynced = true;
        return { ok: true, localCapabilities: { localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false } };
      },
      setAllowedRoots: async () => ({ ok: true, allowedRoots: [] }),
      onEvent: () => () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      shutdown: async () => {},
    };

    const { runtime, loadedUrls, getBaseWindowCreatedAt, resolveReady } = makeTrackedMockRuntime(userDataDir);
    const app = new FDBaseDesktopApp(runtime, {
      userDataDir,
      edgeSupervisor: slowEdge as never,
      seedDefaultLocalServer: true,
      autoUpdater: { quitAndInstall() {} },
    });

    const t0 = Date.now();
    app.start();
    resolveReady();
    // Window MUST be constructed almost immediately (<< 220ms sidecar delay)
    await new Promise((r) => setTimeout(r, 30));

    const winAt = getBaseWindowCreatedAt();
    assert.ok(winAt !== null, "BaseWindow must be created before edge sidecar finishes starting");
    assert.ok(winAt - t0 < 100, `BaseWindow creation should be fast (<100ms), took ${winAt - t0}ms`);
    assert.equal(edgeStartFinishedAt, null, "edgeSupervisor.start() should still be running in background");
    assert.ok(loadedUrls.includes("http://127.0.0.1:8080"), "Active server view should already begin loading");

    // Once background startup completes, state sync finishes cleanly in parallel
    await app.waitForEdgeStartup();
    assert.ok(edgeStartFinishedAt !== null && edgeStartFinishedAt >= winAt);
    assert.deepEqual(syncedServers, ["local"]);
    assert.equal(capsSynced, true);
    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("FDBaseDesktopApp enforces serverViews LRU eviction (default max 2 active views) and releases evicted WebContents", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-lru-test-"));
  try {
    const { runtime, closedViewIds } = makeTrackedMockRuntime(userDataDir);
    assert.equal(DEFAULT_MAX_ACTIVE_SERVER_VIEWS, 2);

    const app = new FDBaseDesktopApp(runtime, {
      userDataDir,
      disableEdgeSidecar: true,
      autoUpdater: { quitAndInstall() {} },
    });

    await app.addServer({ id: "srv-1", name: "One", url: "https://one.example.com" });
    await app.addServer({ id: "srv-2", name: "Two", url: "https://two.example.com" });
    await app.addServer({ id: "srv-3", name: "Three", url: "https://three.example.com" });
    await app.addServer({ id: "srv-4", name: "Four", url: "https://four.example.com" });

    await app.switchServer("srv-1");
    assert.deepEqual(app.getActiveServerViewIds(), ["srv-1"]);
    assert.equal(closedViewIds.length, 0);

    await app.switchServer("srv-2");
    assert.deepEqual(app.getActiveServerViewIds(), ["srv-1", "srv-2"]);
    assert.equal(closedViewIds.length, 0);

    // Switching to srv-3 evicts least-recently-used srv-1
    await app.switchServer("srv-3");
    assert.deepEqual(app.getActiveServerViewIds(), ["srv-2", "srv-3"]);
    assert.equal(closedViewIds.length, 1);

    // Touching srv-2 promotes it ahead of srv-3 -> switching to srv-4 evicts srv-3 (not srv-2)
    await app.switchServer("srv-2");
    assert.deepEqual(app.getActiveServerViewIds(), ["srv-3", "srv-2"]);
    await app.switchServer("srv-4");
    assert.deepEqual(app.getActiveServerViewIds(), ["srv-2", "srv-4"]);
    assert.equal(closedViewIds.length, 2);

    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("EdgeSupervisor configures persistent UDS keep-alive http.Agent and throttles/coalesces high-frequency SSE events", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-uds-agent-test-"));
  const sup = new EdgeSupervisor({
    appVersion: "0.3.0",
    dataDir: tmpDir,
    audioLevelThrottleMs: 40,
    localRunEventBatchMs: 20,
  });

  try {
    // 1. Verify persistent keep-alive agent configuration
    const agent = sup.getIpcAgent() as unknown as { keepAlive?: boolean; maxSockets?: number };
    assert.equal(agent.keepAlive, true, "UDS http.Agent MUST enable keepAlive: true");
    assert.equal(agent.maxSockets, DEFAULT_IPC_MAX_SOCKETS);
    assert.equal(DEFAULT_IPC_MAX_SOCKETS, 8);

    // 2. Verify high-frequency audio_level throttling (50 burst frames -> 2 emitted frames with latest payload)
    const receivedLevels: RecordingLevelFrame[] = [];
    sup.onAudioLevel((frame) => receivedLevels.push(frame));
    for (let i = 0; i < 50; i++) {
      sup.dispatchEdgeEvent({
        kind: "audio_level",
        timestamp: new Date().toISOString(),
        payload: {
          sessionId: "cap-1",
          rmsLinear: i / 100,
          rmsDbfs: -20 + i * 0.1,
          peakLinear: i / 50,
          speechDetected: i === 49,
          consecutiveSilentMs: 0,
          tccPermissionSuspected: false,
          timestampMs: 1000 + i,
        } satisfies RecordingLevelFrame,
      });
    }
    assert.equal(receivedLevels.length, 1, "First frame emits immediately");
    assert.equal(receivedLevels[0]!.timestampMs, 1000);
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(receivedLevels.length, 2, "Burst frames coalesce into a single trailing frame");
    assert.equal(receivedLevels[1]!.timestampMs, 1049);
    assert.equal(receivedLevels[1]!.speechDetected, true);

    // 3. Verify local_run_event delta coalescing & strict ordering before non-delta lifecycle event
    const receivedRuns: LocalRunEvent[] = [];
    sup.onLocalRunEvent((ev) => receivedRuns.push(ev));
    for (const piece of ["Hello", ", ", "FDBase", " ", "100x!"]) {
      sup.dispatchEdgeEvent({
        kind: "local_run_event",
        timestamp: new Date().toISOString(),
        payload: { runId: "run-1", kind: "text_delta", delta: piece } satisfies LocalRunEvent,
      });
    }
    // Non-delta event must flush coalesced deltas first, preserving exact order
    sup.dispatchEdgeEvent({
      kind: "local_run_event",
      timestamp: new Date().toISOString(),
      payload: { runId: "run-1", kind: "completed" } satisfies LocalRunEvent,
    });
    assert.equal(receivedRuns.length, 2);
    assert.equal(receivedRuns[0]!.kind, "text_delta");
    assert.equal(receivedRuns[0]!.delta, "Hello, FDBase 100x!");
    assert.equal(receivedRuns[1]!.kind, "completed");
  } finally {
    await sup.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
