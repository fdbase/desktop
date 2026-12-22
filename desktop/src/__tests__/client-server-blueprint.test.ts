import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type {
  BaseWindowConstructorOptions,
  MenuItemConstructorOptions,
  WebPreferences,
} from "electron";
import { WebSocketServer } from "ws";
import { SharedCredentialStore } from "../companion/credentials.js";
import {
  ComputeNodeWSClient,
  type WebSocketLike,
} from "../compute-node.js";
import { LocalHarnessManager } from "../harness/registry.js";
import { TransientRunSpool } from "../harness/spool.js";
import { LocalRunSyncReplayer } from "../harness/sync-replayer.js";
import {
  RunRaceStateMachine,
  type LocalHarnessAdapter,
  type LocalHarnessEventPayload,
  type LocalHarnessSession,
  type PermissionDecision,
} from "../harness/types.js";
import type {
  IpcMainInvokeEventLike,
  LocalRunEventIPC,
  LocalRunSyncStatusIPC,
} from "../ipc-types.js";
import {
  FDBaseDesktopApp,
  serverPartitionForId,
  type ElectronRuntimeLike,
  type NativePermissionPromptContext,
} from "../main.js";
import { DesktopOidcLoopbackManager } from "../oidc-loopback.js";
import { IPC_CHANNELS } from "../preload.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { classifyFDBDeepLink, SHELL_APP_ORIGIN } from "../security.js";
import { AesGcmSecretStore, ServerManager } from "../servers.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

class MockSocket implements WebSocketLike {
  readyState = 0;
  readonly sentFrames: string[] = [];
  closeCalls: Array<{ code?: number; reason?: string }> = [];
  private readonly listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  send(data: string): void {
    this.sentFrames.push(data);
  }

  close(code?: number, reason?: string): void {
    this.closeCalls.push({ code, reason });
    this.readyState = 3;
    this.emit("close", { code, reason });
  }

  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(
    type: "close",
    listener: (event: { code?: number; reason?: string }) => void,
  ): void;
  addEventListener(type: "error", listener: (event: unknown) => void): void;
  addEventListener(type: string, listener: (...args: never[]) => void): void {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, new Set());
    }
    this.listeners.get(type)!.add(listener as (...args: unknown[]) => void);
  }

  triggerOpen(): void {
    this.readyState = 1;
    this.emit("open");
  }

  triggerClose(code: number, reason: string): void {
    this.readyState = 3;
    this.emit("close", { code, reason });
  }

  triggerError(err: unknown): void {
    this.emit("error", err);
  }

  private emit(type: string, ...args: unknown[]): void {
    for (const fn of this.listeners.get(type) ?? []) {
      fn(...args);
    }
  }
}

interface ControlledAdapterHandle {
  emit: (payload: LocalHarnessEventPayload) => void;
  finish: () => void;
  permissionDecisions: PermissionDecision[];
  cancelledReasons: string[];
  stateMachine: RunRaceStateMachine;
}

function createControlledAdapter(): {
  adapter: LocalHarnessAdapter;
  sessions: Map<string, ControlledAdapterHandle>;
} {
  const sessions = new Map<string, ControlledAdapterHandle>();
  const adapter: LocalHarnessAdapter = {
    protocol: "pi-rpc",
    supportedEngines: ["pi", "codex"],
    async start(ctx): Promise<LocalHarnessSession> {
      const stateMachine = new RunRaceStateMachine();
      stateMachine.markStarting();
      stateMachine.markRunning();
      const permissionDecisions: PermissionDecision[] = [];
      const cancelledReasons: string[] = [];
      let resolveExit!: () => void;
      const exitPromise = new Promise<void>((r) => {
        resolveExit = r;
      });

      const handle: ControlledAdapterHandle = {
        emit: (payload) => {
          if (payload.type === "permission_request") {
            stateMachine.registerPermission({
              requestId: payload.requestId,
              toolName: payload.toolName,
              respond: (decision) => {
                permissionDecisions.push(decision);
              },
            });
          }
          ctx.emit(payload);
        },
        finish: () => {
          stateMachine.markCompleted();
          resolveExit();
        },
        permissionDecisions,
        cancelledReasons,
        stateMachine,
      };
      sessions.set(ctx.request.runId, handle);

      return {
        runId: ctx.request.runId,
        engine: ctx.request.engine,
        protocol: "pi-rpc",
        stateMachine,
        async steer() {},
        async respondPermission(decision) {
          const res = await stateMachine.resolvePermission(decision);
          return res.accepted;
        },
        async cancel(reason) {
          cancelledReasons.push(reason ?? "cancelled");
          stateMachine.beginCancel(reason);
          stateMachine.markCancelled();
          resolveExit();
        },
        waitForExit: () => exitPromise,
      };
    },
  };
  return { adapter, sessions };
}

function createMultiViewTestHarness(userDataDir: string, options: {
  partitionFetch?: (partition: string, url: string, init?: RequestInit) => Promise<Response>;
} = {}) {
  const handlers = new Map<
    string,
    (event: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>
  >();
  const clearedPartitions: string[] = [];
  const certVerifyProcs = new Map<string, (req: any, cb: (r: number) => void) => void>();
  const externalOpened: string[] = [];
  let nextWcId = 10;
  let readyResolve: (() => void) | undefined;

  const createdViews: Array<{
    id: number;
    partition?: string;
    prefs?: WebPreferences;
    loadedUrls: string[];
    sent: Array<{ channel: string; payload: unknown }>;
    closed: boolean;
    listeners: Map<string, (...args: any[]) => void>;
  }> = [];

  class MockWebContentsView {
    readonly record: (typeof createdViews)[number];
    readonly webContents: any;
    constructor(opts?: { webPreferences?: WebPreferences }) {
      const id = ++nextWcId;
      const listeners = new Map<string, (...args: any[]) => void>();
      this.record = {
        id,
        partition: opts?.webPreferences?.partition,
        prefs: opts?.webPreferences,
        loadedUrls: [],
        sent: [],
        closed: false,
        listeners,
      };
      createdViews.push(this.record);
      this.webContents = {
        id,
        loadURL: async (url: string) => {
          this.record.loadedUrls.push(url);
        },
        getURL: () => this.record.loadedUrls[this.record.loadedUrls.length - 1] ?? "",
        send: (channel: string, payload: unknown) => {
          this.record.sent.push({ channel, payload });
        },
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
      addChildView: () => {},
      removeChildView: () => {},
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
      setLoginItemSettings: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: class {} as unknown as ElectronRuntimeLike["BrowserWindow"],
    BaseWindow: MockBaseWindow as unknown as NonNullable<ElectronRuntimeLike["BaseWindow"]>,
    WebContentsView: MockWebContentsView as unknown as NonNullable<
      ElectronRuntimeLike["WebContentsView"]
    >,
    protocol: { handle: () => {} },
    session: {
      fromPartition: (partition: string) => ({
        protocol: { handle: () => {} },
        clearStorageData: async () => {
          clearedPartitions.push(partition);
        },
        setCertificateVerifyProc: (proc) => {
          if (proc) {
            certVerifyProcs.set(partition, proc);
          } else {
            certVerifyProcs.delete(partition);
          }
        },
        ...(options.partitionFetch
          ? {
              fetch: (url: string, init?: RequestInit) =>
                options.partitionFetch!(partition, url, init),
            }
          : {}),
      }),
    },
    Menu: {
      buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }),
      setApplicationMenu: () => {},
    },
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
    shell: {
      openExternal: async (url: string) => {
        externalOpened.push(url);
      },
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

  return {
    runtime,
    handlers,
    createdViews,
    clearedPartitions,
    certVerifyProcs,
    externalOpened,
    triggerReady: async () => {
      readyResolve?.();
      await new Promise((r) => setTimeout(r, 20));
    },
  };
}

test("Zero-trust boundary: ADD_ALLOWED_ROOT removed; standard HITL uses native dialog; trusted HITL requires single-use nonce", async () => {
  const userDataDir = makeTempDir("fdbase-zerotrust-");
  const workspaceDir = makeTempDir("fdbase-zt-work-");
  try {
    const harness = createMultiViewTestHarness(userDataDir);
    const { adapter, sessions } = createControlledAdapter();
    const nativePrompts: NativePermissionPromptContext[] = [];
    let nativeApprove = true;

    const localHarness = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      spoolDir: path.join(userDataDir, "spool"),
      binaryOverrides: { pi: process.execPath },
    });
    localHarness.registerAdapter(adapter);

    const app = new FDBaseDesktopApp(harness.runtime, {
      userDataDir,
      harnessManager: localHarness,
      confirmToolGroupEnable: () => true,
      confirmLocalPermission: (ctx) => {
        nativePrompts.push(ctx);
        return nativeApprove;
      },
    });
    // Wire localHarness events into app's private handler via a real-wired harnessManager:
    // Better yet, let's use FDBaseDesktopApp's own harnessManager and register our adapter on it!
    await app.shutdown();

    const app2 = new FDBaseDesktopApp(harness.runtime, {
      userDataDir: makeTempDir("fdbase-zerotrust-2-"),
      confirmToolGroupEnable: () => true,
      confirmLocalPermission: (ctx) => {
        nativePrompts.push(ctx);
        return nativeApprove;
      },
    });
    app2.getLocalHarnessManager().registerAdapter(adapter);
    (app2.getLocalHarnessManager() as unknown as { binaryOverrides: Record<string, string> }).binaryOverrides["pi"] =
      process.execPath;

    assert.equal(app2.start(), true);
    await harness.triggerReady();

    // 1. Assert remote ADD_ALLOWED_ROOT is completely absent from IPC channels & Main handlers.
    assert.equal("ADD_ALLOWED_ROOT" in REMOTE_IPC_CHANNELS, false);
    assert.equal("ADD_ALLOWED_ROOT" in IPC_CHANNELS, false);
    assert.equal(harness.handlers.has("fdbase:compute:allowed-roots:add"), false);

    // 2. Add a server (defaults to trustLevel = "standard").
    const srv = await app2.addAndActivateServer({
      id: "srv-std",
      name: "Work Prod",
      url: "https://work.example.com",
      setActive: true,
    });
    assert.equal(srv.trustLevel, "standard");
    app2.getServerManager().setServerAllowedRoots(srv.id, [workspaceDir]);
    await app2.updateLocalCapabilities({ localCliAgents: true }, srv.id);

    const viewStd = harness.createdViews.find((v) => v.partition === serverPartitionForId(srv.id))!;
    const remoteEv: IpcMainInvokeEventLike = {
      senderFrame: { url: "https://work.example.com/hub" },
      sender: { id: viewStd.id },
    };

    // Start run on standard server & trigger permission_request -> Main arbitrates natively!
    await harness.handlers.get(IPC_CHANNELS.START_LOCAL_RUN)!(remoteEv, {
      runId: "run-std-1",
      conversationId: "conv-1",
      engine: "pi",
      prompt: "run ls",
      cwd: workspaceDir,
    });

    nativeApprove = true;
    const stdSession = sessions.get("run-std-1")!;
    stdSession.emit({
      type: "permission_request",
      requestId: "perm-std-1",
      toolName: "bash",
      title: "Run ls",
      input: { cmd: "ls -la" },
    });

    await new Promise((r) => setTimeout(r, 30));
    assert.equal(nativePrompts.length, 1);
    assert.equal(nativePrompts[0]?.serverId, srv.id);
    assert.equal(nativePrompts[0]?.toolName, "bash");
    assert.equal(stdSession.permissionDecisions[0]?.behavior, "allow");
    assert.equal(stdSession.permissionDecisions[0]?.scope, "once");

    // In standard mode, remote JS calling RESPOND_LOCAL_PERMISSION MUST fail-closed (returns false).
    const spoofedResp = await harness.handlers.get(IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(
      remoteEv,
      { runId: "run-std-1", requestId: "perm-std-1", decision: "allow_always" },
    );
    assert.equal(spoofedResp, false);
    stdSession.finish();

    // 3. Switch server to trustLevel = "trusted" -> Main attaches cryptographic single-use nonce!
    app2.getServerManager().updateServer(srv.id, { trustLevel: "trusted" });
    await harness.handlers.get(IPC_CHANNELS.START_LOCAL_RUN)!(remoteEv, {
      runId: "run-trusted-1",
      conversationId: "conv-1",
      engine: "pi",
      prompt: "run test",
      cwd: workspaceDir,
    });
    const trustedSession = sessions.get("run-trusted-1")!;
    trustedSession.emit({
      type: "permission_request",
      requestId: "perm-tr-1",
      toolName: "bash",
      title: "Run pnpm test",
    });

    const permIpc = viewStd.sent
      .filter((m) => m.channel === IPC_CHANNELS.EVENT_LOCAL_RUN)
      .map((m) => m.payload as LocalRunEventIPC)
      .find((ev) => ev.runId === "run-trusted-1" && ev.kind === "permission_request");
    assert.ok(permIpc?.permissionNonce && permIpc.permissionNonce.length >= 16);

    // Missing or wrong nonce MUST be rejected fail-closed!
    assert.equal(
      await harness.handlers.get(IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(remoteEv, {
        runId: "run-trusted-1",
        requestId: "perm-tr-1",
        decision: "allow_once",
      }),
      false,
    );
    assert.equal(
      await harness.handlers.get(IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(remoteEv, {
        runId: "run-trusted-1",
        requestId: "perm-tr-1",
        decision: "allow_once",
        nonce: "wrong-nonce-value-0000000000000000",
      }),
      false,
    );
    assert.equal(trustedSession.permissionDecisions.length, 0);

    // Matching nonce succeeds ONCE, and replay of the same nonce is rejected!
    assert.equal(
      await harness.handlers.get(IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(remoteEv, {
        runId: "run-trusted-1",
        requestId: "perm-tr-1",
        decision: "allow_once",
        nonce: permIpc!.permissionNonce,
      }),
      true,
    );
    assert.equal(trustedSession.permissionDecisions.length, 1);
    assert.equal(trustedSession.permissionDecisions[0]?.behavior, "allow");

    assert.equal(
      await harness.handlers.get(IPC_CHANNELS.RESPOND_LOCAL_PERMISSION)!(remoteEv, {
        runId: "run-trusted-1",
        requestId: "perm-tr-1",
        decision: "allow_once",
        nonce: permIpc!.permissionNonce,
      }),
      false,
      "replayed single-use nonce must be rejected",
    );

    trustedSession.finish();
    await app2.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  }
});

test("Cross-server isolation: run.serverId routes strictly to owning view & WS with conversation_id, and did-fail-load does not overwrite active run", async () => {
  const userDataDir = makeTempDir("fdbase-cross-srv-");
  const workspaceDir = makeTempDir("fdbase-cross-work-");
  try {
    const harness = createMultiViewTestHarness(userDataDir, {
      partitionFetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });
    const { adapter, sessions } = createControlledAdapter();
    const socketsByUrl = new Map<string, MockSocket>();

    const app = new FDBaseDesktopApp(harness.runtime, {
      userDataDir,
      confirmToolGroupEnable: () => true,
      wsClientFactory: (opts) =>
        new ComputeNodeWSClient({
          ...opts,
          webSocketFactory: (url) => {
            const s = new MockSocket();
            socketsByUrl.set(url, s);
            return s;
          },
        }),
    });
    app.getLocalHarnessManager().registerAdapter(adapter);
    (app.getLocalHarnessManager() as unknown as { binaryOverrides: Record<string, string> }).binaryOverrides["pi"] =
      process.execPath;

    assert.equal(app.start(), true);
    await harness.triggerReady();

    // Add Server A (Company) and Server B (Personal) with independent WS credentials.
    const srvA = await app.addAndActivateServer({
      id: "srv-a",
      name: "Company",
      url: "https://company.example.com",
      setActive: true,
    });
    app.getServerManager().setServerAllowedRoots(srvA.id, [workspaceDir]);
    await app.updateLocalCapabilities({ localCliAgents: true }, srvA.id);
    await app.bindNodeCredentialsForServer(srvA.id, { slug: "node-a", nodeToken: "tok-a" });
    const sockA = socketsByUrl.get("wss://company.example.com/api/v1/compute-nodes/node-a/ws")!;
    sockA.triggerOpen();

    const srvB = await app.addAndActivateServer({
      id: "srv-b",
      name: "Personal",
      url: "https://personal.example.com",
      setActive: true,
    });
    app.getServerManager().setServerAllowedRoots(srvB.id, [workspaceDir]);
    await app.updateLocalCapabilities({ localCliAgents: true }, srvB.id);
    await app.bindNodeCredentialsForServer(srvB.id, { slug: "node-b", nodeToken: "tok-b" });
    const sockB = socketsByUrl.get("wss://personal.example.com/api/v1/compute-nodes/node-b/ws")!;
    sockB.triggerOpen();

    // Switch back to Server A, start a local run on Server A, then switch active view to Server B!
    await app.switchServer(srvA.id);
    const viewA = harness.createdViews.find((v) => v.partition === serverPartitionForId(srvA.id))!;
    const viewB = harness.createdViews.find((v) => v.partition === serverPartitionForId(srvB.id))!;

    const eventFromA: IpcMainInvokeEventLike = {
      senderFrame: { url: "https://company.example.com/hub" },
      sender: { id: viewA.id },
    };
    const eventFromB: IpcMainInvokeEventLike = {
      senderFrame: { url: "https://personal.example.com/hub" },
      sender: { id: viewB.id },
    };

    await harness.handlers.get(IPC_CHANNELS.START_LOCAL_RUN)!(eventFromA, {
      runId: "run-company-secret",
      conversationId: "conv-company-42",
      engine: "pi",
      prompt: "summarize confidential architecture",
      cwd: workspaceDir,
    });

    // Switch active server to Personal (Server B) while Company run is still active!
    await app.switchServer(srvB.id);

    // Emit confidential output on Server A's run.
    const sessA = sessions.get("run-company-secret")!;
    sessA.emit({ type: "text_delta", text: "TOP SECRET COMPANY DATA" });

    // Server A's view MUST receive the event; Server B's view MUST receive ZERO run events!
    const aRunEvents = viewA.sent.filter((m) => m.channel === IPC_CHANNELS.EVENT_LOCAL_RUN);
    const bRunEvents = viewB.sent.filter((m) => m.channel === IPC_CHANNELS.EVENT_LOCAL_RUN);
    assert.equal(aRunEvents.length, 1);
    assert.equal((aRunEvents[0]?.payload as LocalRunEventIPC).text, "TOP SECRET COMPANY DATA");
    assert.equal((aRunEvents[0]?.payload as LocalRunEventIPC).conversationId, "conv-company-42");
    assert.equal(bRunEvents.length, 0, "Server B view MUST NEVER receive Server A run events!");

    // Server A's WS MUST receive run.event WITH conversation_id; Server B's WS MUST receive ZERO run.event frames!
    const aWsRunEvents = sockA.sentFrames
      .map((f) => JSON.parse(f) as { method?: string; params?: Record<string, unknown> })
      .filter((f) => f.method === "run.event");
    const bWsRunEvents = sockB.sentFrames
      .map((f) => JSON.parse(f) as { method?: string; params?: Record<string, unknown> })
      .filter((f) => f.method === "run.event");
    assert.equal(aWsRunEvents.length, 1);
    assert.equal(aWsRunEvents[0]?.params?.["conversation_id"], "conv-company-42");
    assert.equal(bWsRunEvents.length, 0, "Server B WS MUST NEVER receive Server A run.event!");

    // Server B MUST NOT be able to steer or cancel Server A's run!
    await assert.rejects(
      async () =>
        harness.handlers.get(IPC_CHANNELS.STEER_LOCAL_RUN)!(eventFromB, "run-company-secret", "hijack"),
      /belongs to another server/,
    );
    await assert.rejects(
      async () =>
        harness.handlers.get(IPC_CHANNELS.CANCEL_LOCAL_RUN)!(eventFromB, "run-company-secret", "hijack"),
      /belongs to another server/,
    );

    // did-fail-load on Server A while local run is active MUST NOT overwrite view with /offline!
    const shellView = harness.createdViews[0]!;
    const offlineLoadsBefore = shellView.loadedUrls.filter((u) => u.endsWith("/offline")).length;
    viewA.listeners.get("did-fail-load")?.({}, -106, "ERR_INTERNET_DISCONNECTED", "https://company.example.com/", true);
    await new Promise((r) => setTimeout(r, 15));
    const offlineLoadsAfter = shellView.loadedUrls.filter((u) => u.endsWith("/offline")).length;
    assert.equal(offlineLoadsAfter, offlineLoadsBefore, "active local run must block /offline takeover");

    sessA.finish();
    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  }
});

test("3-second offboarding kill switch: WS 4401/4403 and HTTP 401 stop reconnecting permanently, kill local runs, wipe tokens & cookies, reload LoginView", async () => {
  // 1. Unit test ComputeNodeWSClient terminal stop-reconnect on close 4401, close 4403, and HTTP 401 upgrade rejection.
  for (const closeCode of [4401, 4403]) {
    let connectCount = 0;
    let revokedInfo: { code: number; reason: string } | undefined;
    const sock = new MockSocket();
    const client = new ComputeNodeWSClient({
      serverUrl: "https://corp.example.com",
      slug: "desk-1",
      nodeToken: "fdbnode_secret_1",
      initialBackoffMs: 15,
      maxBackoffMs: 30,
      getLocalCapabilities: () => ({
        localFiles: false,
        browserAutomation: false,
        localCliAgents: false,
        localModelBridge: false,
      }),
      getAllowedRoots: () => [],
      webSocketFactory: () => {
        connectCount += 1;
        return sock;
      },
      onAuthRevoked: (info) => {
        revokedInfo = info;
      },
    });
    client.connect();
    sock.triggerOpen();
    sock.triggerClose(closeCode, "account_disabled");

    await new Promise((r) => setTimeout(r, 60));
    assert.equal(connectCount, 1, `WS must STOP reconnecting on close ${closeCode}`);
    assert.equal(client.lifecycleState, "disconnected");
    assert.equal((revokedInfo as { code: number; reason: string } | undefined)?.code, closeCode);
  }

  // Real HTTP 401 upgrade rejection test using Node http.Server.
  const server401 = http.createServer((_req, res) => {
    res.writeHead(401, { "Content-Type": "text/plain" });
    res.end("Unauthorized");
  });
  await new Promise<void>((resolve) => server401.listen(0, "127.0.0.1", resolve));
  const addr401 = server401.address() as AddressInfo;
  let http401Revoked: { code: number; reason: string } | null = null;
  const realClient = new ComputeNodeWSClient({
    serverUrl: `http://127.0.0.1:${addr401.port}`,
    slug: "desk-401",
    nodeToken: "fdbnode_revoked",
    initialBackoffMs: 20,
    maxBackoffMs: 40,
    getLocalCapabilities: () => ({
      localFiles: false,
      browserAutomation: false,
      localCliAgents: false,
      localModelBridge: false,
    }),
    getAllowedRoots: () => [],
    onAuthRevoked: (info) => {
      http401Revoked = info;
    },
  });
  try {
    realClient.connect();
    for (let i = 0; i < 40 && !http401Revoked; i++) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.ok(http401Revoked, "HTTP 401 upgrade rejection must trigger onAuthRevoked");
    assert.equal(http401Revoked!.code, 4401);
    assert.equal(realClient.lifecycleState, "disconnected");
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(realClient.reconnectAttemptCount, 0, "HTTP 401 must NOT schedule backoff reconnect");
  } finally {
    realClient.disconnect();
    await new Promise<void>((resolve) => server401.close(() => resolve()));
  }

  // 2. End-to-end FDBaseDesktopApp offboarding cascade on WS 4403!
  const userDataDir = makeTempDir("fdbase-offboard-");
  const workspaceDir = makeTempDir("fdbase-offboard-work-");
  try {
    const harness = createMultiViewTestHarness(userDataDir);
    const { adapter, sessions } = createControlledAdapter();
    const sharedCreds = new SharedCredentialStore({
      homeDir: path.join(userDataDir, "home"),
      useMacKeychain: false,
    });
    let wsSocket: MockSocket | null = null;

    const app = new FDBaseDesktopApp(harness.runtime, {
      userDataDir,
      sharedCredentialStore: sharedCreds,
      confirmToolGroupEnable: () => true,
      wsClientFactory: (opts) =>
        new ComputeNodeWSClient({
          ...opts,
          webSocketFactory: () => {
            wsSocket = new MockSocket();
            return wsSocket;
          },
        }),
    });
    app.getLocalHarnessManager().registerAdapter(adapter);
    (app.getLocalHarnessManager() as unknown as { binaryOverrides: Record<string, string> }).binaryOverrides["pi"] =
      process.execPath;

    assert.equal(app.start(), true);
    await harness.triggerReady();

    const srv = await app.addAndActivateServer({
      id: "corp-offboard",
      name: "Corp Offboard",
      url: "https://corp.offboard.test",
      setActive: true,
    });
    app.getServerManager().setServerAllowedRoots(srv.id, [workspaceDir]);
    await app.updateLocalCapabilities({ localCliAgents: true }, srv.id);
    sharedCreds.setToken(srv.url, "fdb_companion_pat_secret");
    await app.bindNodeCredentialsForServer(srv.id, { slug: "desk-emp", nodeToken: "fdbnode_emp" });
    wsSocket!.triggerOpen();

    const view = harness.createdViews.find((v) => v.partition === serverPartitionForId(srv.id))!;
    await harness.handlers.get(IPC_CHANNELS.START_LOCAL_RUN)!(
      { senderFrame: { url: "https://corp.offboard.test/hub" }, sender: { id: view.id } },
      { runId: "run-offboard-1", engine: "pi", prompt: "work", cwd: workspaceDir },
    );

    const loadsBefore = view.loadedUrls.length;
    wsSocket!.triggerClose(4403, "user_disabled");
    await new Promise((r) => setTimeout(r, 40));

    // Active run cancelled, nodeToken wiped, Companion PAT wiped, partition cleared, view reloaded, profile URL preserved!
    assert.equal(sessions.get("run-offboard-1")?.cancelledReasons.length, 1);
    assert.equal(app.getServerManager().getNodeCredentials(srv.id), null);
    assert.equal(sharedCreds.getToken(srv.url), null);
    assert.ok(harness.clearedPartitions.includes(serverPartitionForId(srv.id)));
    assert.ok(view.loadedUrls.length > loadsBefore);
    assert.equal(view.loadedUrls.at(-1), srv.url);
    assert.equal(app.getServerManager().getServer(srv.id)?.url, "https://corp.offboard.test");

    await app.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  }
});

test("LocalRunSyncReplayer: retries on network failure, preserves spool until 200 OK ACK, deletes spool on ACK, and replays crashed spools", async () => {
  const spoolDir = makeTempDir("fdbase-sync-replayer-");
  try {
    const spool = new TransientRunSpool({ spoolDir });
    const statuses: LocalRunSyncStatusIPC[] = [];
    const receivedRequests: Array<{
      url: string;
      headers: Record<string, string>;
      body: Record<string, unknown>;
    }> = [];
    let failCount = 1;

    const replayer = new LocalRunSyncReplayer({
      spool,
      getServerOrigin: (id) => (id === "srv-1" ? "https://box.example.com" : null),
      fetchForServer: async (_serverId, url, init) => {
        receivedRequests.push({
          url,
          headers: init.headers,
          body: JSON.parse(init.body) as Record<string, unknown>,
        });
        if (failCount > 0) {
          failCount -= 1;
          return { ok: false, status: 503, text: async () => "Service Unavailable" };
        }
        return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true }) };
      },
      onSyncStatus: (st) => statuses.push(st),
      initialBackoffMs: 25,
      maxBackoffMs: 60,
    });

    // Write spool file and drive run events.
    const ev1 = {
      runId: "run-sync-1",
      serverId: "srv-1",
      conversationId: "conv-99",
      seq: 1,
      timestamp: "2026-12-21T00:00:00.000Z",
      type: "text_delta" as const,
      text: "Hello durable ",
    };
    const ev2 = {
      runId: "run-sync-1",
      serverId: "srv-1",
      conversationId: "conv-99",
      seq: 2,
      timestamp: "2026-12-21T00:00:01.000Z",
      type: "done" as const,
      content: "Hello durable world!",
      usage: { inputTokens: 12, outputTokens: 8 },
    };
    await spool.appendBatch("srv-1", "run-sync-1", [ev1, ev2]);

    replayer.registerRun({
      runId: "run-sync-1",
      serverId: "srv-1",
      conversationId: "conv-99",
      billingMode: "byos_subscription",
    });
    replayer.onEvent(ev1);
    replayer.onEvent(ev2);

    // Wait briefly for first attempt (503 -> spool MUST STILL EXIST on disk!).
    await new Promise((r) => setTimeout(r, 12));
    assert.equal(fs.existsSync(spool.getSpoolPath("srv-1", "run-sync-1")), true);
    assert.ok(statuses.some((s) => s.status === "pending_retry"));

    // Wait for exponential backoff retry (200 OK -> spool MUST BE PHYSICALLY DELETED!).
    for (let i = 0; i < 30 && fs.existsSync(spool.getSpoolPath("srv-1", "run-sync-1")); i++) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(fs.existsSync(spool.getSpoolPath("srv-1", "run-sync-1")), false);
    assert.equal(statuses.at(-1)?.status, "synced");
    assert.equal(receivedRequests.length, 2);
    assert.equal(
      receivedRequests[1]?.url,
      "https://box.example.com/api/v1/conversations/conv-99/runs/run-sync-1/sync",
    );
    assert.equal(
      receivedRequests[1]?.headers["Origin"],
      "https://box.example.com",
      "Main-process sync POST must include Origin header matching server origin for CSRF verification",
    );
    assert.equal(receivedRequests[1]?.body["phase"], "final");
    assert.equal(receivedRequests[1]?.body["status"], "completed");
    assert.equal(receivedRequests[1]?.body["content_md"], "Hello durable world!");

    // Crash recovery replayPending(): spool without terminal done/error replays with status="aborted" & deletes on 200 ACK.
    await spool.append("srv-1", "run-crash-2", {
      runId: "run-crash-2",
      serverId: "srv-1",
      conversationId: "conv-crash",
      seq: 1,
      timestamp: "2026-12-21T00:05:00.000Z",
      type: "text_delta",
      text: "Partial before crash",
    });
    const replayed = await replayer.replayPending("srv-1");
    assert.equal(replayed, 1);
    assert.equal(fs.existsSync(spool.getSpoolPath("srv-1", "run-crash-2")), false);
    const crashReq = receivedRequests.at(-1)!;
    assert.equal(crashReq.body["status"], "aborted");
    assert.equal(crashReq.body["content_md"], "Partial before crash");
    assert.ok(String(crashReq.body["error"]).includes("restarted"));

    replayer.dispose();
  } finally {
    fs.rmSync(spoolDir, { recursive: true, force: true });
  }
});

test("Desktop OIDC loopback PKCE exchange validates S256 & strict origin, supports fdb://auth-callback and manual code fallback", async () => {
  const manager = new DesktopOidcLoopbackManager();
  let openedUrl = "";
  const exchanged: Array<{ code: string; codeVerifier: string; origin: string }> = [];

  const loginPromise = manager.startLogin({
    serverId: "srv-oidc",
    origin: "https://sso.example.com",
    providerSlug: "okta",
    openExternal: async (url) => {
      openedUrl = url;
    },
    exchangeCode: async ({ origin, code, codeVerifier }) => {
      exchanged.push({ origin, code, codeVerifier });
      return { ok: true };
    },
    timeoutMs: 10_000,
  });

  for (let i = 0; i < 30 && !openedUrl; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const parsedAuthUrl = new URL(openedUrl);
  assert.equal(parsedAuthUrl.origin, "https://sso.example.com");
  assert.equal(parsedAuthUrl.pathname, "/api/v1/auth/oidc/okta/login");
  assert.equal(parsedAuthUrl.searchParams.get("client"), "desktop");
  const challenge = parsedAuthUrl.searchParams.get("code_challenge")!;
  const port = Number(parsedAuthUrl.searchParams.get("loopback_port"));
  assert.ok(challenge.length > 20);
  assert.ok(port >= 1024);

  // Mismatched origin on loopback /cb MUST be rejected with 403!
  const badResp = await fetch(
    `http://127.0.0.1:${port}/cb?code=EVIL123&origin=${encodeURIComponent("https://evil.example.com")}`,
  );
  assert.equal(badResp.status, 403);
  assert.equal(exchanged.length, 0);

  // Matching origin succeeds with zh-CN Accept-Language & dark-mode CSS, and S256(codeVerifier) === code_challenge!
  const okResp = await fetch(
    `http://127.0.0.1:${port}/cb?code=OIDC_CODE_99&origin=${encodeURIComponent("https://sso.example.com")}`,
    { headers: { "Accept-Language": "zh-CN,zh;q=0.9" } },
  );
  assert.equal(okResp.status, 200);
  const okHtml = await okResp.text();
  assert.ok(okHtml.includes("prefers-color-scheme:dark"), "OIDC loopback page must adapt to dark mode");
  assert.ok(okHtml.includes("已登录到 FDBase"), "OIDC loopback page must localize for zh-CN");
  const res = await loginPromise;
  assert.deepEqual(res, { ok: true });
  assert.equal(exchanged.length, 1);
  assert.equal(exchanged[0]!.code, "OIDC_CODE_99");
  const computedChallenge = crypto
    .createHash("sha256")
    .update(exchanged[0]!.codeVerifier, "ascii")
    .digest("base64url");
  assert.equal(computedChallenge, challenge);

  // Verify classifyFDBDeepLink handles fdb://auth-callback and manual redeem works.
  const classified = classifyFDBDeepLink(
    "fdb://auth-callback?origin=https%3A%2F%2Fsso.example.com&code=MANUAL77",
  );
  assert.equal(classified.kind, "auth-callback");
  if (classified.kind === "auth-callback") {
    assert.equal(classified.authCallback.origin, "https://sso.example.com");
    assert.equal(classified.authCallback.code, "MANUAL77");
  }

  let manualCodeSeen = "";
  const manualFlow = manager.startLogin({
    serverId: "srv-oidc",
    origin: "https://sso.example.com",
    providerSlug: "google",
    openExternal: async () => {},
    exchangeCode: async ({ code }) => {
      manualCodeSeen = code;
      return { ok: true };
    },
    timeoutMs: 10_000,
  });
  await new Promise((r) => setTimeout(r, 20));
  const manualRes = await manager.redeemManualCode("srv-oidc", "CODE-MANUAL-1");
  assert.deepEqual(manualRes, { ok: true });
  assert.deepEqual(await manualFlow, { ok: true });
  assert.equal(manualCodeSeen, "CODE-MANUAL-1");
});

test("Real fdb://pair preview + redeem persists node_token & fingerprint, capabilities probe computes versionSkew, and Domain A preferences work offline", async () => {
  const userDataDir = makeTempDir("fdbase-pair-caps-");
  let redeemBody: Record<string, unknown> | null = null;
  let partitionUsedForRedeem = "";

  const mockServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      if (req.method === "GET" && req.url === "/api/v1/capabilities") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            server_version: "0.2.0",
            api_version: "v1",
            min_desktop_version: "0.2.0",
            ws_protocol_version: 1,
            setup_required: false,
            oidc_enabled: true,
            features: ["capabilities", "pair_codes", "desktop_oidc_exchange", "electron_local_sync"],
          }),
        );
        return;
      }
      if (req.method === "GET" && req.url === "/api/v1/brand") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ brandName: "Acme Workspace" }));
        return;
      }
      if (req.method === "POST" && req.url === "/api/v1/auth/pair-codes/preview") {
        const parsed = JSON.parse(rawBody) as { code: string };
        assert.equal(parsed.code, "PAIR-LIVE-88");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            org_name: "Acme Corp",
            username: "alice",
            display_name: "Alice Chen",
            origin: `http://127.0.0.1:${(mockServer.address() as AddressInfo).port}`,
            expires_at: "2026-12-21T22:00:00Z",
          }),
        );
        return;
      }
      if (req.method === "POST" && req.url === "/api/v1/auth/pair-codes/redeem") {
        redeemBody = JSON.parse(rawBody) as Record<string, unknown>;
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Set-Cookie": "fdbase_session=sess_123; HttpOnly; Path=/",
        });
        res.end(
          JSON.stringify({
            user: { id: "u1", username: "alice" },
            org: { id: "o1", name: "Acme Corp" },
            node: { slug: "desk-alice-paired" },
            node_token: "fdbnode_paired_token_xyz",
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const addr = mockServer.address() as AddressInfo;
  const origin = `http://127.0.0.1:${addr.port}`;

  // Also test versionSkew = upgrade_required on a server requiring 9.0.0.
  const futureServer = http.createServer((req, res) => {
    if (req.url === "/api/v1/capabilities") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          server_version: "9.1.0",
          min_desktop_version: "9.0.0",
          setup_required: false,
          oidc_enabled: false,
          features: ["capabilities"],
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => futureServer.listen(0, "127.0.0.1", resolve));
  const futureAddr = futureServer.address() as AddressInfo;

  try {
    const harness = createMultiViewTestHarness(userDataDir, {
      partitionFetch: async (partition, url, init) => {
        if (url.endsWith("/api/v1/auth/pair-codes/redeem")) {
          partitionUsedForRedeem = partition;
        }
        return fetch(url, init);
      },
    });

    const app = new FDBaseDesktopApp(harness.runtime, { userDataDir });
    assert.equal(app.start(), true);
    await harness.triggerReady();

    // 1. Capabilities handshake probe + version-skew classification.
    const probeOk = await app.getServerManager().probeServer(origin);
    assert.equal(probeOk.healthy, true);
    assert.equal(probeOk.version, "0.2.0");
    assert.equal(probeOk.minDesktopVersion, "0.2.0");
    assert.equal(probeOk.oidcEnabled, true);
    assert.equal(probeOk.versionSkew, "compatible");
    assert.ok(probeOk.features?.includes("electron_local_sync"));

    const probeUpgrade = await app
      .getServerManager()
      .probeServer(`http://127.0.0.1:${futureAddr.port}`);
    assert.equal(probeUpgrade.versionSkew, "upgrade_required");

    // 2. Real fdb://pair preview + redeem!
    const fpHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    await app.handleDeepLink(
      `fdb://pair?origin=${encodeURIComponent(origin)}&code=PAIR-LIVE-88&fp=sha256:${fpHex}`,
    );
    const pending = app.getPendingPairState();
    assert.equal(pending?.code, "PAIR-LIVE-88");
    assert.equal(pending?.fingerprint, `sha256:${fpHex}`);
    assert.equal(pending?.preview?.orgName, "Acme Corp");
    assert.equal(pending?.preview?.username, "alice");
    assert.equal(pending?.preview?.displayName, "Alice Chen");

    const pairedServer = await app.confirmPendingPair();
    assert.ok(pairedServer);
    assert.equal(partitionUsedForRedeem, serverPartitionForId(pairedServer!.id));
    assert.equal(redeemBody?.["code"], "PAIR-LIVE-88");
    assert.equal(redeemBody?.["enroll_node"], true);
    assert.equal(redeemBody?.["device_id"], app.getDeviceId());
    assert.equal(pairedServer!.pinnedCertSpkiSha256, fpHex);
    assert.deepEqual(app.getServerManager().getNodeCredentials(pairedServer!.id), {
      nodeSlug: "desk-alice-paired",
      nodeToken: "fdbnode_paired_token_xyz",
    });

    // 3. GET_APP_INFO exposes hostname, stable deviceId, serverId, serverOrigin, serverAlias, trustLevel.
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/preferences` } };
    const appInfo = (await harness.handlers.get(IPC_CHANNELS.GET_APP_INFO)!(shellEv)) as Record<
      string,
      unknown
    >;
    assert.equal(appInfo["hostname"], os.hostname());
    assert.equal(appInfo["deviceId"], app.getDeviceId());
    assert.equal(appInfo["serverId"], pairedServer!.id);
    assert.equal(appInfo["serverOrigin"], origin);
    assert.equal(appInfo["trustLevel"], "standard");

    // 4. Domain A Preferences shell IPCs work offline (update alias/envColor/trustLevel, preferences, companion lock).
    const updatedSrv = (await harness.handlers.get(SHELL_IPC_CHANNELS.UPDATE_SERVER)!(
      shellEv,
      pairedServer!.id,
      { alias: "Prod Box", envColor: "prod", trustLevel: "trusted" },
    )) as { alias?: string; envColor?: string; trustLevel: string };
    assert.equal(updatedSrv.alias, "Prod Box");
    assert.equal(updatedSrv.envColor, "prod");
    assert.equal(updatedSrv.trustLevel, "trusted");

    const prefs = (await harness.handlers.get(SHELL_IPC_CHANNELS.SET_APP_PREFERENCES)!(shellEv, {
      launchAtLogin: true,
      minimizeToTray: false,
    })) as { launchAtLogin: boolean; minimizeToTray: boolean };
    assert.deepEqual(prefs, { launchAtLogin: true, minimizeToTray: false });

    // Remote view can open Domain A preferences cleanly.
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: `${origin}/settings` } };
    assert.equal(
      await harness.handlers.get(IPC_CHANNELS.OPEN_DESKTOP_PREFERENCES)!(remoteEv),
      true,
    );
    assert.equal(harness.createdViews[0]?.loadedUrls.at(-1), `${SHELL_APP_ORIGIN}/preferences`);

    // 5. Companion sync locked mode preserves desktop-active.json across server switches.
    const srv2 = await app.addAndActivateServer({
      id: "srv-second",
      name: "Second",
      url: "https://second.example.com",
      setActive: false,
    });
    await harness.handlers.get(SHELL_IPC_CHANNELS.SET_COMPANION_POLICY)!(
      shellEv,
      "locked",
      pairedServer!.id,
    );
    await app.switchServer(srv2.id);
    await new Promise((r) => setTimeout(r, 20));
    const activePointer = JSON.parse(
      fs.readFileSync(path.join(userDataDir, "home", ".fdbase", "desktop-active.json"), "utf8"),
    ) as { server_url: string };
    assert.equal(activePointer.server_url, origin);

    await app.shutdown();
  } finally {
    await new Promise<void>((resolve) => mockServer.close(() => resolve()));
    await new Promise<void>((resolve) => futureServer.close(() => resolve()));
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("SharedCredentialStore persists per-origin Companion PAT in canonical Go CLI schema (0600) and uses macOS security CLI when enabled", () => {
  const homeDir = makeTempDir("fdbase-shared-creds-");
  try {
    // 1. Pre-seed a Go CLI credentials.json with default_url + sibling entry and verify Desktop preserves both!
    const fileStore = new SharedCredentialStore({ homeDir, useMacKeychain: false });
    fs.mkdirSync(path.dirname(fileStore.credentialsFilePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      fileStore.credentialsFilePath,
      JSON.stringify(
        {
          default_url: "https://cli.fdbase.dev",
          entries: {
            "https://cli.fdbase.dev": {
              token: "fdb_cli_existing",
              token_id: "tok_cli_1",
              updated_at: "2026-12-20T00:00:00Z",
            },
          },
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );

    assert.equal(
      fileStore.setToken("https://hq.fdbase.dev/path", "fdb_pat_abc123", "tok_hq_2"),
      "file",
    );
    assert.equal(fileStore.getToken("https://hq.fdbase.dev"), "fdb_pat_abc123");
    assert.equal(fileStore.getToken("https://cli.fdbase.dev"), "fdb_cli_existing");
    const mode = fs.statSync(fileStore.credentialsFilePath).mode & 0o777;
    assert.equal(mode, 0o600);

    // Verify exact canonical Go CLI schema on disk (NO legacy "tokens" top-level key!).
    const disk = JSON.parse(fs.readFileSync(fileStore.credentialsFilePath, "utf8")) as {
      default_url?: string;
      entries: Record<string, { token: string; token_id?: string; updated_at?: string }>;
      tokens?: unknown;
    };
    assert.equal(disk.tokens, undefined);
    assert.equal(disk.default_url, "https://cli.fdbase.dev");
    assert.equal(disk.entries["https://cli.fdbase.dev"]?.token, "fdb_cli_existing");
    assert.equal(disk.entries["https://hq.fdbase.dev"]?.token, "fdb_pat_abc123");
    assert.equal(disk.entries["https://hq.fdbase.dev"]?.token_id, "tok_hq_2");
    assert.ok(disk.entries["https://hq.fdbase.dev"]?.updated_at);

    // Deleting one origin preserves sibling entries and default_url.
    fileStore.deleteToken("https://hq.fdbase.dev");
    assert.equal(fileStore.getToken("https://hq.fdbase.dev"), null);
    assert.equal(fileStore.getToken("https://cli.fdbase.dev"), "fdb_cli_existing");
    const afterDelete = JSON.parse(fs.readFileSync(fileStore.credentialsFilePath, "utf8")) as {
      default_url?: string;
      entries: Record<string, { token: string }>;
    };
    assert.equal(afterDelete.default_url, "https://cli.fdbase.dev");
    assert.equal(afterDelete.entries["https://cli.fdbase.dev"]?.token, "fdb_cli_existing");

    // 2. macOS Keychain CLI path (mocked runner).
    const cliCalls: Array<readonly string[]> = [];
    const kcStore = new SharedCredentialStore({
      homeDir,
      useMacKeychain: true,
      runSecurityCli: (args) => {
        cliCalls.push(args);
        if (args[0] === "find-generic-password") {
          return { status: 0, stdout: "fdb_kc_token_999\n" };
        }
        return { status: 0, stdout: "" };
      },
    });
    assert.equal(kcStore.setToken("https://corp.fdbase.com", "fdb_kc_token_999"), "keychain");
    assert.equal(kcStore.getToken("https://corp.fdbase.com"), "fdb_kc_token_999");
    kcStore.deleteToken("https://corp.fdbase.com");

    assert.deepEqual(cliCalls[0], [
      "add-generic-password",
      "-U",
      "-s",
      "io.fdbase.fdbase",
      "-a",
      "https://corp.fdbase.com",
      "-w",
      "fdb_kc_token_999",
    ]);
    assert.equal(cliCalls[1]?.[0], "find-generic-password");
    assert.equal(cliCalls[2]?.[0], "delete-generic-password");
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("Multi-server allowedRoots isolation: LocalHarnessManager validates per-server roots without cross-server mutation", async () => {
  const rootA = makeTempDir("fdbase-root-a-");
  const rootB = makeTempDir("fdbase-root-b-");
  try {
    const { adapter } = createControlledAdapter();
    const rootsByServer = new Map<string, string[]>([
      ["srv-a", [rootA]],
      ["srv-b", [rootB]],
    ]);
    const manager = new LocalHarnessManager({
      allowedRoots: (serverId) => (serverId ? rootsByServer.get(serverId) ?? [] : []),
      binaryOverrides: { pi: process.execPath },
    });
    manager.registerAdapter(adapter);

    // Server B run inside rootB succeeds even when Server A has different roots.
    const runB = await manager.startRun({
      runId: "run-b-ok",
      serverId: "srv-b",
      engine: "pi",
      prompt: "ok",
      cwd: rootB,
    });
    assert.equal(runB.resolvedCwd, fs.realpathSync(rootB));
    await manager.cancelRun("run-b-ok");

    // Server B run attempting to use Server A's rootA MUST be rejected (OUTSIDE_ALLOWED_ROOTS)!
    await assert.rejects(
      () =>
        manager.startRun({
          runId: "run-b-escape",
          serverId: "srv-b",
          engine: "pi",
          prompt: "escape",
          cwd: rootA,
        }),
      /outside configured allowedRoots/i,
    );
  } finally {
    fs.rmSync(rootA, { recursive: true, force: true });
    fs.rmSync(rootB, { recursive: true, force: true });
  }
});

// Keep WebSocketServer & ServerManager referenced cleanly.
export type _EnsureRefs = [typeof WebSocketServer, typeof ServerManager, typeof AesGcmSecretStore];
