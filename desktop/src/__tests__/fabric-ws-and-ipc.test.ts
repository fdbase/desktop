import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type {
  BrowserWindowConstructorOptions,
  MenuItemConstructorOptions,
} from "electron";
import {
  buildComputeNodeWsUrl,
  ComputeNodeDaemon,
  ComputeNodeWSClient,
  parseComputeNodeWSFrame,
  validateLocalLlmProxyParams,
  validateRunDispatchParams,
  WSFrameError,
  type ComputeNodeHeartbeatPayload,
  type WebSocketLike,
} from "../compute-node.js";
import {
  DEFAULT_LOCAL_CAPABILITY_FLAGS,
  type AllowedRootsSnapshot,
  type IpcMainInvokeEventLike,
  type LocalIntelligenceDiscoveryResult,
  type LocalCapabilities,
  type SelectAllowedRootResult,
  type TaskExecutorStatusIPC,
} from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { createPreloadBridge, IPC_CHANNELS } from "../preload.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeSampleDiscovery(): LocalIntelligenceDiscoveryResult {
  return {
    discovered_at: "2026-12-18T00:00:00.000Z",
    installed_agents: [
      {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        binary: "codex",
        available: true,
        version: "0.44.0",
        protocol: "codex-app-server",
        auth_ready: true,
        capabilities: ["streaming", "app_server", "mcp", "byos_local"],
      },
      {
        id: "opencode",
        display_name: "OpenCode",
        binary: "opencode",
        available: true,
        version: "0.9.4",
        protocol: "acp-stdio",
        auth_ready: false,
        capabilities: ["streaming", "acp", "mcp", "byok"],
      },
    ],
    cli_agents: [
      {
        id: "codex",
        display_name: "OpenAI Codex CLI",
        binary: "codex",
        available: true,
        version: "0.44.0",
        protocol: "codex-app-server",
        auth_ready: true,
        capabilities: ["streaming", "app_server", "mcp", "byos_local"],
      },
      {
        id: "opencode",
        display_name: "OpenCode",
        binary: "opencode",
        available: true,
        version: "0.9.4",
        protocol: "acp-stdio",
        auth_ready: false,
        capabilities: ["streaming", "acp", "mcp", "byok"],
      },
    ],
    local_models: [
      {
        engine: "ollama",
        base_url: "http://127.0.0.1:11434",
        probe_url: "http://127.0.0.1:11434/api/tags",
        protocol: "ollama",
        status: "online",
        latency_ms: 8,
        models: ["qwen2.5:14b"],
      },
      {
        engine: "mlx",
        base_url: "http://127.0.0.1:8080",
        probe_url: "http://127.0.0.1:8080/v1/models",
        protocol: "openai",
        status: "unreachable",
        models: [],
      },
    ],
  };
}

class MockSocket implements WebSocketLike {
  readyState = 0; // CONNECTING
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
    this.readyState = 1; // OPEN
    this.emit("open");
  }

  triggerMessage(data: string): void {
    this.emit("message", { data });
  }

  triggerUnexpectedClose(code = 1006, reason = "network_drop"): void {
    this.readyState = 3;
    this.emit("close", { code, reason });
  }

  private emit(type: string, ...args: unknown[]): void {
    for (const fn of this.listeners.get(type) ?? []) {
      fn(...args);
    }
  }
}

test("FDBaseDesktopApp registers every non-event IPC channel, enforces assertAuthorizedSender, and fixes all 4 P0 handlers + discovery", async () => {
  const userDataDir = makeTempDir("fdbase-ipc-completeness-");
  const workspaceDir = makeTempDir("fdbase-ipc-allowed-root-");
  try {
    const handlers = new Map<
      string,
      (event: IpcMainInvokeEventLike, ...args: unknown[]) => unknown | Promise<unknown>
    >();
    const ipcSent: Array<{ channel: string; payload: unknown }> = [];
    let readyResolve: (() => void) | undefined;
    let dialogOpenResult: { canceled: boolean; filePaths: string[] } = {
      canceled: false,
      filePaths: [workspaceDir],
    };
    let confirmResponse = 1; // 1 = Allow

    class MockBrowserWindow {
      readonly webContents = {
        loadURL: async () => {},
        getURL: () => "http://127.0.0.1:8080/",
        send: (channel: string, payload: unknown) => {
          ipcSent.push({ channel, payload });
        },
        setWindowOpenHandler: () => {},
        on: () => this.webContents,
      };
      constructor(_opts?: BrowserWindowConstructorOptions) {}
      loadURL() {
        return Promise.resolve();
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
      BrowserWindow: MockBrowserWindow as unknown as typeof import("electron").BrowserWindow,
      Menu: { buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }) },
      Tray: MockTray as unknown as typeof import("electron").Tray,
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
        openExternal: async () => {},
      },
      ipcMain: {
        handle: (channel, listener) => {
          handlers.set(channel, listener);
        },
        removeHandler: (channel) => {
          handlers.delete(channel);
        },
      },
      dialog: {
        showOpenDialog: async () => dialogOpenResult,
        showMessageBox: async () => ({ response: confirmResponse }),
      },
    };

    const sampleDiscovery = makeSampleDiscovery();
    const desktopApp = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      preloadPath: "/tmp/preload.js",
      seedDefaultLocalServer: true,
      discoveryProvider: async () => sampleDiscovery,
    });
    assert.equal(desktopApp.start(), true);
    readyResolve?.();
    await new Promise((r) => setTimeout(r, 20));

    // 1. Assert EVERY non-event channel declared in IPC_CHANNELS has a registered handler in main.ts!
    const invokeChannels = Object.entries(IPC_CHANNELS)
      .filter(([key]) => !key.startsWith("EVENT_"))
      .map(([, channel]) => channel);

    for (const ch of invokeChannels) {
      assert.ok(handlers.has(ch), `Missing ipcMain.handle registration for channel "${ch}"`);
    }

    // 2. Assert EVERY registered handler rejects unauthorized sender origins via assertAuthorizedSender.
    const unauthorizedEvents: IpcMainInvokeEventLike[] = [
      { senderFrame: { url: "https://evil.example.com/" } },
      { senderFrame: { url: "file:///etc/passwd" } },
      { senderFrame: null },
    ];
    for (const ch of invokeChannels) {
      const handler = handlers.get(ch)!;
      for (const badEvent of unauthorizedEvents) {
        await assert.rejects(
          async () => handler(badEvent, "arg"),
          /unauthorized renderer origin/,
          `Channel "${ch}" MUST reject unauthorized sender`,
        );
      }
    }

    // 3. Exercise the 4 previously missing P0 handlers + selectAllowedRoot + discovery + toolGroups via preload bridge.
    const authorizedEvent: IpcMainInvokeEventLike = {
      senderFrame: { url: "http://127.0.0.1:8080/settings" },
    };
    const bridge = createPreloadBridge({
      invoke: async (channel, ...args) => {
        const handler = handlers.get(channel);
        assert.ok(handler, `Handler missing for ${channel}`);
        return await handler(authorizedEvent, ...args);
      },
      on: () => {},
      removeListener: () => {},
    });

    const execStatus: TaskExecutorStatusIPC = await bridge.getTaskExecutorStatus();
    assert.equal(execStatus.failClosed, true);
    assert.equal(execStatus.allowedRootCount, 0);

    const emptyRoots: AllowedRootsSnapshot = await bridge.listAllowedRoots();
    assert.equal(emptyRoots.failClosed, true);
    assert.equal(emptyRoots.count, 0);

    // Zero-trust invariant: remote renderer MUST NOT have ADD_ALLOWED_ROOT!
    assert.equal("addAllowedRoot" in bridge, false);
    assert.equal(handlers.has("fdbase:compute:allowed-roots:add"), false);

    // Native directory selector adds selected root cleanly.
    const selectedRes: SelectAllowedRootResult = await bridge.selectAllowedRoot();
    assert.equal(selectedRes.canceled, false);
    assert.equal(selectedRes.snapshot.count, 1);

    // Verify EVENT_TASK_EXECUTOR_STATE was broadcast when allowedRoots changed.
    assert.ok(
      ipcSent.some((ev) => ev.channel === IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE),
      "expected EVENT_TASK_EXECUTOR_STATE broadcast on allowedRoots update",
    );

    const removedRoots = await bridge.removeAllowedRoot(workspaceDir);
    assert.equal(removedRoots.failClosed, true);
    assert.equal(removedRoots.count, 0);

    // Re-add via native directory selector.
    const reselectedRes: SelectAllowedRootResult = await bridge.selectAllowedRoot();
    assert.equal(reselectedRes.canceled, false);
    assert.equal(reselectedRes.snapshot.count, 1);

    // Read-only local intelligence discovery IPC.
    const discovered = await bridge.discoverLocalIntelligence();
    assert.equal(discovered.installed_agents.length, 2);
    assert.equal(discovered.local_models[0]?.engine, "ollama");

    // localCapabilities default to ALL false (fail-closed).
    const initialGroups: LocalCapabilities = await bridge.getLocalCapabilities();
    assert.deepEqual(initialGroups, DEFAULT_LOCAL_CAPABILITY_FLAGS);
    assert.equal(initialGroups.localCliAgents, false);
    assert.equal(initialGroups.localModelBridge, false);

    // If user declines confirmation dialog (response: 0), privileged groups remain false!
    confirmResponse = 0;
    const declinedGroups = await bridge.setLocalCapabilities({ localCliAgents: true });
    assert.equal(declinedGroups.localCliAgents, false);

    // If user confirms (response: 1) on loopback origin, privileged groups enable cleanly.
    confirmResponse = 1;
    const enabledGroups = await bridge.setLocalCapabilities({
      localCliAgents: true,
      localModelBridge: true,
    });
    assert.equal(enabledGroups.localCliAgents, true);
    assert.equal(enabledGroups.localModelBridge, true);

    await desktopApp.shutdown();
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
    fs.rmSync(workspaceDir, { recursive: true, force: true });
  }
});

test("ComputeNodeDaemon gates installed_agents and local_models behind localCapabilities (default closed)", async () => {
  const sampleDiscovery = makeSampleDiscovery();
  const daemon = new ComputeNodeDaemon({
    serverUrl: "http://127.0.0.1:8080",
    slug: "electron-gate-test",
    discoveryProvider: async () => sampleDiscovery,
  });

  // Default state: both switches MUST be false.
  assert.equal(daemon.getLocalCapabilities().localCliAgents, false);
  assert.equal(daemon.getLocalCapabilities().localModelBridge, false);

  // Even after discovery runs, heartbeat payload MUST NOT leak installed_agents or local_models while disabled.
  await daemon.refreshLocalIntelligence();
  const closedPayload = daemon.buildPayload("online");
  assert.equal(closedPayload.installed_agents, undefined);
  assert.equal(closedPayload.local_models, undefined);

  // Enable ONLY localCliAgents -> reports installed_agents, still omits local_models.
  daemon.setLocalCapabilities({ localCliAgents: true });
  const agentsOnlyPayload = daemon.buildPayload("online");
  assert.equal(agentsOnlyPayload.installed_agents?.length, 2);
  assert.equal(agentsOnlyPayload.local_models, undefined);

  // Enable localModelBridge too -> reports online local_models only (filters unreachable).
  daemon.setLocalCapabilities({ localModelBridge: true });
  const bothPayload = daemon.buildPayload("online");
  assert.equal(bothPayload.installed_agents?.length, 2);
  assert.equal(bothPayload.local_models?.length, 1);
  assert.equal(bothPayload.local_models?.[0]?.engine, "ollama");

  // Disable both again -> immediately stops reporting both.
  daemon.setLocalCapabilities({ localCliAgents: false, localModelBridge: false });
  const resetPayload = daemon.buildPayload("online");
  assert.equal(resetPayload.installed_agents, undefined);
  assert.equal(resetPayload.local_models, undefined);
});

test("ComputeNodeDaemon reports discovered intelligence over HTTP heartbeat when switches are enabled", async () => {
  const received: ComputeNodeHeartbeatPayload[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as ComputeNodeHeartbeatPayload;
      received.push(parsed);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          id: "n1",
          org_id: "o1",
          slug: parsed.slug,
          name: parsed.name,
          kind: parsed.kind,
          runtime_driver: parsed.runtime_driver,
          labels: parsed.labels,
          capabilities: parsed.capabilities,
          max_slots: parsed.max_slots,
          active_slots: parsed.active_slots,
          status: parsed.status,
          lease_expires_at: new Date(Date.now() + 30_000).toISOString(),
          last_heartbeat_at: new Date().toISOString(),
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        }),
      );
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;

  const daemon = new ComputeNodeDaemon({
    serverUrl: `http://127.0.0.1:${addr.port}`,
    slug: "electron-hb-intel",
    heartbeatIntervalMs: 5_000,
    localCapabilities: { localCliAgents: true, localModelBridge: true },
    discoveryProvider: async () => makeSampleDiscovery(),
  });

  try {
    await daemon.start();
    assert.ok(received.length >= 1);
    assert.equal(received[0]?.installed_agents?.length, 2);
    assert.equal(received[0]?.local_models?.length, 1);
    assert.equal(received[0]?.local_models?.[0]?.engine, "ollama");
  } finally {
    await daemon.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("FDBaseDesktopApp refuses enabling privileged localCapabilities on remote plaintext HTTP server", async () => {
  const userDataDir = makeTempDir("fdbase-insecure-http-");
  try {
    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>(() => {}),
        getPath: () => userDataDir,
        getVersion: () => "0.2.0",
        setName: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: class {} as unknown as typeof import("electron").BrowserWindow,
      Menu: { buildFromTemplate: (items: MenuItemConstructorOptions[]) => ({ items }) },
      Tray: class {} as unknown as typeof import("electron").Tray,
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

    // Seed servers.json with a non-loopback plaintext HTTP server as active.
    fs.writeFileSync(
      path.join(userDataDir, "servers.json"),
      JSON.stringify({
        schemaVersion: 1,
        activeServerId: "remote-http",
        servers: [
          {
            id: "remote-http",
            name: "Remote Plain HTTP",
            url: "http://192.168.1.50:8080",
            createdAt: "2026-01-01T00:00:00.000Z",
            updatedAt: "2026-01-01T00:00:00.000Z",
          },
        ],
      }),
      "utf8",
    );

    const desktopApp = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      confirmToolGroupEnable: () => true,
    });

    await assert.rejects(
      () => desktopApp.updateLocalCapabilities({ localCliAgents: true }),
      /requires HTTPS\/tsnet or loopback/,
    );
    await assert.rejects(
      () => desktopApp.updateLocalCapabilities({ localModelBridge: true }),
      /requires HTTPS\/tsnet or loopback/,
    );
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("ComputeNodeWSClient validates WS URL, connects with Bearer token, auto-registers capabilities, and reconnects with exponential backoff", async () => {
  assert.equal(
    buildComputeNodeWsUrl("https://box.company.internal:8443", "mac-studio"),
    "wss://box.company.internal:8443/api/v1/compute-nodes/mac-studio/ws",
  );
  assert.equal(
    buildComputeNodeWsUrl("http://127.0.0.1:8080", "local-node"),
    "ws://127.0.0.1:8080/api/v1/compute-nodes/local-node/ws",
  );
  assert.throws(
    () => buildComputeNodeWsUrl("http://box.company.internal:8080", "mac-studio"),
    (err: unknown) => err instanceof WSFrameError && err.errorCode === "INSECURE_TRANSPORT",
  );
  assert.throws(
    () => buildComputeNodeWsUrl("https://box.company.internal", "../bad"),
    (err: unknown) => err instanceof WSFrameError && err.errorCode === "INVALID_SLUG",
  );

  const createdSockets: Array<{ url: string; headers: Readonly<Record<string, string>>; socket: MockSocket }> = [];
  const states: string[] = [];

  const client = new ComputeNodeWSClient({
    serverUrl: "https://box.company.internal",
    slug: "dev-mac",
    nodeToken: "fdb_node_secret_abc",
    initialBackoffMs: 25,
    maxBackoffMs: 80,
    getLocalCapabilities: () => ({
      localFiles: false,
      browserAutomation: false,
      localCliAgents: true,
      localModelBridge: false,
    }),
    getAllowedRoots: () => [],
    getDiscoverySnapshot: () => makeSampleDiscovery(),
    webSocketFactory: (url, opts) => {
      const socket = new MockSocket();
      createdSockets.push({ url, headers: opts.headers, socket });
      return socket;
    },
    onStateChange: (s) => states.push(s),
  });

  client.connect();
  assert.equal(createdSockets.length, 1);
  assert.equal(createdSockets[0]?.url, "wss://box.company.internal/api/v1/compute-nodes/dev-mac/ws");
  assert.equal(createdSockets[0]?.headers["Authorization"], "Bearer fdb_node_secret_abc");
  assert.equal(createdSockets[0]?.url.includes("fdb_node_secret_abc"), false, "token must never appear in URL");

  // Trigger open -> auto-sends node.register_capabilities with localCliAgents=true, localModelBridge=false.
  createdSockets[0]!.socket.triggerOpen();
  assert.equal(client.lifecycleState, "connected");
  assert.equal(createdSockets[0]!.socket.sentFrames.length, 1);
  const regFrame = JSON.parse(createdSockets[0]!.socket.sentFrames[0]!) as {
    method: string;
    params: { installed_agents: unknown[]; local_models: unknown[] };
  };
  assert.equal(regFrame.method, "node.register_capabilities");
  assert.equal(regFrame.params.installed_agents.length, 2);
  assert.equal(regFrame.params.local_models.length, 0);

  // Unexpected close triggers backoff reconnect.
  createdSockets[0]!.socket.triggerUnexpectedClose();
  assert.equal(client.lifecycleState, "backoff");
  assert.equal(client.reconnectAttemptCount, 1);

  await new Promise((r) => setTimeout(r, 60));
  assert.equal(createdSockets.length, 2);
  createdSockets[1]!.socket.triggerOpen();
  assert.equal(client.lifecycleState, "connected");
  assert.equal(client.reconnectAttemptCount, 0);

  client.disconnect();
  assert.equal(client.lifecycleState, "disconnected");
  assert.ok(states.includes("backoff"));
});

test("ComputeNodeWSClient enforces anti-injection, allowedRoots realpath jail, run.dispatch/cancel, and local_llm.proxy", async () => {
  const baseDir = makeTempDir("fdbase-ws-jail-");
  const allowedDir = path.join(baseDir, "allowed");
  const outsideDir = path.join(baseDir, "outside");
  const sshDir = path.join(allowedDir, ".ssh");
  fs.mkdirSync(allowedDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.mkdirSync(sshDir, { recursive: true });
  const escapeLink = path.join(allowedDir, "escape-link");
  fs.symlinkSync(outsideDir, escapeLink);

  try {
    // 1. Direct validator security checks for run.dispatch.
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: allowedDir },
          { localCapabilities: DEFAULT_LOCAL_CAPABILITY_FLAGS, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "TOOL_GROUP_DISABLED",
    );

    const enabledGroups: LocalCapabilities = {
      localFiles: false,
      browserAutomation: false,
      localCliAgents: true,
      localModelBridge: true,
    };

    // Disallowed engines (arbitrary shell/binary injection).
    for (const badEngine of ["bash", "sh", "/bin/sh", "python3", "codex; rm -rf /"]) {
      assert.throws(
        () =>
          validateRunDispatchParams(
            { run_id: "r1", engine: badEngine, cwd: allowedDir },
            { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
          ),
        (err: unknown) => err instanceof WSFrameError && err.errorCode === "INVALID_ENGINE",
      );
    }

    // Forbidden shell/command/binary override fields.
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: allowedDir, shell: true },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "INJECTION_BLOCKED",
    );
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: allowedDir, command: "/bin/sh -c id" },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "INJECTION_BLOCKED",
    );

    // Forbidden env keys (LD_PRELOAD, PATH, CLAUDE_CODE_OAUTH_TOKEN, FDBASE_MASTER_KEY).
    for (const badKey of ["PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "CLAUDE_CODE_OAUTH_TOKEN", "FDBASE_MASTER_KEY"]) {
      assert.throws(
        () =>
          validateRunDispatchParams(
            { run_id: "r1", engine: "codex", cwd: allowedDir, env: { [badKey]: "injected" } },
            { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
          ),
        (err: unknown) => err instanceof WSFrameError && err.errorCode === "INJECTION_BLOCKED",
      );
    }

    // Empty allowedRoots (fail-closed), outside root, traversal, sensitive dir, and symlink escape.
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: allowedDir },
          { localCapabilities: enabledGroups, allowedRoots: [] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "ALLOWED_ROOTS_EMPTY",
    );
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: outsideDir },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "OUTSIDE_ALLOWED_ROOTS",
    );
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: `${allowedDir}/../outside` },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "INJECTION_BLOCKED",
    );
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: sshDir },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "INJECTION_BLOCKED",
    );
    assert.throws(
      () =>
        validateRunDispatchParams(
          { run_id: "r1", engine: "codex", cwd: escapeLink },
          { localCapabilities: enabledGroups, allowedRoots: [allowedDir] },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "SYMLINK_ESCAPE",
    );

    // 2. Direct validator security checks for local_llm.proxy.
    assert.throws(
      () =>
        validateLocalLlmProxyParams(
          { engine: "ollama", path: "/api/tags", method: "GET" },
          { localCapabilities: DEFAULT_LOCAL_CAPABILITY_FLAGS },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "TOOL_GROUP_DISABLED",
    );
    assert.throws(
      () =>
        validateLocalLlmProxyParams(
          { engine: "ollama", path: "/api/tags", url: "http://169.254.169.254/latest/meta-data" },
          { localCapabilities: enabledGroups },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "SSRF_BLOCKED",
    );
    assert.throws(
      () =>
        validateLocalLlmProxyParams(
          { engine: "ollama", path: "/admin/shutdown", method: "POST" },
          { localCapabilities: enabledGroups },
        ),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "SSRF_BLOCKED",
    );

    // 3. End-to-end WS frame handling: run.dispatch + run.event + run.cancel + local_llm.proxy + error frames.
    const socket = new MockSocket();
    let releaseDispatch: (() => void) | undefined;
    let dispatchAborted = false;

    const client = new ComputeNodeWSClient({
      serverUrl: "http://127.0.0.1:8080",
      slug: "local-ws-node",
      nodeToken: "fdb_node_tok",
      getLocalCapabilities: () => enabledGroups,
      getAllowedRoots: () => [allowedDir],
      webSocketFactory: () => socket,
      onRunDispatch: async (params, signal, emitEvent) => {
        emitEvent("started", { engine: params.engine, cwd: params.cwd });
        await new Promise<void>((resolve, reject) => {
          releaseDispatch = resolve;
          signal.addEventListener("abort", () => {
            dispatchAborted = true;
            reject(new WSFrameError(-32020, "RUN_CANCELLED", "Run cancelled"));
          });
        });
        return { run_id: params.run_id, status: "completed" };
      },
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : String(input);
        assert.equal(url, "http://127.0.0.1:11434/api/tags");
        assert.equal(init?.redirect, "error");
        return new Response(JSON.stringify({ models: [{ name: "qwen2.5:14b" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    client.connect();
    socket.triggerOpen();

    // Start run.dispatch and cancel it in-flight via run.cancel.
    const dispatchPromise = client.handleRawMessage(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "req-1",
        method: "run.dispatch",
        params: {
          run_id: "run-abc-1",
          engine: "opencode",
          args: ["acp"],
          cwd: allowedDir,
        },
      }),
    );

    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(client.activeRunIds, ["run-abc-1"]);

    const cancelResp = await client.handleRawMessage(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "req-2",
        method: "run.cancel",
        params: { run_id: "run-abc-1", reason: "user_stop" },
      }),
    );
    assert.deepEqual(cancelResp?.result, { run_id: "run-abc-1", cancelled: true });
    const dispatchResp = await dispatchPromise;
    assert.equal(dispatchAborted, true);
    assert.equal(dispatchResp?.error?.data?.["error_code"], "RUN_CANCELLED");
    assert.equal(releaseDispatch !== undefined, true);

    // Verify run.event was emitted to socket.
    assert.ok(
      socket.sentFrames.some((f) => f.includes('"method":"run.event"') && f.includes('"run-abc-1"')),
      "expected run.event notification frame",
    );

    // Valid local_llm.proxy succeeds against loopback mock.
    const proxyResp = await client.handleRawMessage(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "req-3",
        method: "local_llm.proxy",
        params: { engine: "ollama", method: "GET", path: "/api/tags" },
      }),
    );
    assert.equal(proxyResp?.error, undefined);
    assert.deepEqual(proxyResp?.result, {
      status: 200,
      content_type: "application/json",
      body: { models: [{ name: "qwen2.5:14b" }] },
    });

    // Unknown method -> -32601 METHOD_NOT_FOUND.
    const unknownResp = await client.handleRawMessage(
      JSON.stringify({ jsonrpc: "2.0", id: "req-4", method: "shell.exec", params: { cmd: "id" } }),
    );
    assert.equal(unknownResp?.error?.code, -32601);

    // Malformed JSON -> -32700 PARSE_ERROR.
    const badJsonResp = await client.handleRawMessage("{not-valid-json");
    assert.equal(badJsonResp?.error?.code, -32700);

    // Frame parser rejects non-2.0 frames.
    assert.throws(
      () => parseComputeNodeWSFrame(JSON.stringify({ jsonrpc: "1.0", method: "run.cancel" })),
      (err: unknown) => err instanceof WSFrameError && err.errorCode === "INVALID_REQUEST",
    );

    client.disconnect();
  } finally {
    fs.rmSync(baseDir, { recursive: true, force: true });
  }
});
