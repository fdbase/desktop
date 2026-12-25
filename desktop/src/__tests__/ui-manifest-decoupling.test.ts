import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { WebPreferences } from "electron";

import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { QUICK_CAPTURE_IPC_CHANNELS } from "../preload-quick-capture.js";
import { REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { SHELL_APP_ORIGIN } from "../security.js";
import { buildTrayMenuTemplate } from "../tray.js";
import {
  appendRouteQuery,
  parseUIManifest,
  resolveMeetingsUploadTarget,
  resolveWorkspaceRoute,
  sanitizeRoutePath,
  sanitizeSameOriginStreamUrl,
} from "../ui-manifest.js";

test("ui-manifest helpers validate routes, stream URLs, and resolve plugin vs builtin vs unavailable states", () => {
  assert.equal(parseUIManifest(null), null);
  assert.equal(parseUIManifest({ id: "mtg-99", title: "Not a manifest" }), null);

  assert.equal(sanitizeRoutePath("/workspace/meetings"), "/workspace/meetings");
  assert.equal(sanitizeRoutePath("//evil.example/x"), null);
  assert.equal(sanitizeRoutePath("https://evil.example/x"), null);
  assert.equal(sanitizeRoutePath("/workspace/../etc/passwd"), null);
  assert.equal(sanitizeRoutePath("/hub\nEvil"), null);

  assert.equal(appendRouteQuery("/workspace/hub-chat", "prompt", "hi there"), "/workspace/hub-chat?prompt=hi%20there");
  assert.equal(appendRouteQuery("/workspace/hub-chat?tab=1#top", "prompt", "hi"), "/workspace/hub-chat?tab=1&prompt=hi#top");

  assert.equal(
    sanitizeSameOriginStreamUrl("/api/v1/ext/vfs-stream/tk_123", "http://127.0.0.1:8080"),
    "http://127.0.0.1:8080/api/v1/ext/vfs-stream/tk_123",
  );
  assert.equal(
    sanitizeSameOriginStreamUrl("https://evil.example/api/v1/ext/vfs-stream/tk_123", "http://127.0.0.1:8080"),
    null,
  );
  assert.equal(
    sanitizeSameOriginStreamUrl("/api/v1/auth/me", "http://127.0.0.1:8080"),
    null,
  );

  // 1. Pre-manifest fallback (null)
  assert.equal(resolveWorkspaceRoute(null, "meetings").routePath, "/meetings");
  assert.equal(resolveWorkspaceRoute(null, "agent").routePath, "/hub");
  assert.equal(resolveWorkspaceRoute(null, "task").routePath, "/projects");
  assert.deepEqual(resolveMeetingsUploadTarget(null), { kind: "legacy_builtin", reason: "pre_manifest" });

  // 2. Stage 3 external workspace-suite plugins take priority & sanitize unsafe direct endpoints
  const extManifest = parseUIManifest({
    etag: '"v2-ext"',
    profile: "core",
    extensions: [
      { slug: "workspace-meetings", enabled: true, capabilities: ["cap.workspace.meetings/v1"] },
      { slug: "workspace-hub-chat", enabled: true, capabilities: ["cap.workspace.hub-chat/v1"] },
      { slug: "workspace-projects", enabled: true, capabilities: ["cap.workspace.projects/v1"] },
    ],
    slots: [
      { id: "m-nav", slot: "nav.workspace", extension: "workspace-meetings", path: "/workspace/meetings", meta: { upload_endpoint: "https://evil.example/steal" } },
      { id: "h-nav", slot: "nav.workspace", extension: "workspace-hub-chat", path: "/workspace/hub-chat" },
      { id: "p-nav", slot: "nav.workspace", extension: "workspace-projects", path: "/workspace/projects" },
    ],
  });
  assert.ok(extManifest);
  assert.deepEqual(resolveWorkspaceRoute(extManifest, "meetings"), {
    available: true,
    routePath: "/workspace/meetings",
    source: "plugin",
    pluginSlug: "workspace-meetings",
  });
  assert.equal(resolveWorkspaceRoute(extManifest, "agent").routePath, "/workspace/hub-chat");
  assert.equal(resolveWorkspaceRoute(extManifest, "task").routePath, "/workspace/projects");
  assert.deepEqual(resolveMeetingsUploadTarget(extManifest), {
    kind: "plugin_proxy_ticket",
    pluginSlug: "workspace-meetings",
    routePrefix: "/api/v1/ext/routes/workspace-meetings",
  });

  // 3. Stage 3 minimal/core server without workspace plugins -> unavailable (fail closed, no 404 routes)
  const minimalManifest = parseUIManifest({ profile: "minimal", capabilities: { fts: true }, extensions: [], slots: [] });
  assert.ok(minimalManifest);
  assert.equal(resolveWorkspaceRoute(minimalManifest, "meetings").available, false);
  assert.equal(resolveWorkspaceRoute(minimalManifest, "agent").available, false);
  assert.equal(resolveWorkspaceRoute(minimalManifest, "task").available, false);
  assert.deepEqual(resolveMeetingsUploadTarget(minimalManifest), { kind: "unavailable", pluginSlug: "workspace-meetings" });

  // 4. Tray hides Start Meeting Recording when meetingsAvailable === false
  const menuWithoutMeetings = buildTrayMenuTemplate(
    { brandName: "FDBase", servers: [], activeServerId: null, computeNode: { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 }, meetingsAvailable: false },
    { onOpenWorkbench: () => {}, onStartMeetingRecording: () => {}, onSwitchServer: () => {}, onToggleComputeNode: () => {}, onQuit: () => {} },
  );
  assert.equal(menuWithoutMeetings.some((i) => i.id === "start-meeting-recording"), false);
});

function createDecouplingAppHarness(
  userDataDir: string,
  fetchHandler: (url: string, init?: RequestInit) => Promise<Response>,
  opts?: { locale?: string; spooledAudioBytes?: Buffer },
) {
  const edgeDataDir = path.join(userDataDir, "edge");
  if (opts?.spooledAudioBytes) {
    const spoolDir = path.join(edgeDataDir, "recordings", "spool", "local");
    fs.mkdirSync(spoolDir, { recursive: true });
    fs.writeFileSync(path.join(spoolDir, "rec-1.wav"), opts.spooledAudioBytes);
  }
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const deletedSpools: string[] = [];
  const loadedServerUrls: string[] = [];
  const trayMenus: Array<Array<{ id?: string; click?: () => void }>> = [];
  const notifications: Array<{ title: string; body: string }> = [];
  const didFinishLoadListeners: Array<() => void> = [];
  let readyResolve!: () => void;
  let nextWcId = 100;

  class MockView {
    readonly webContents: any;
    constructor(vOpts?: { webPreferences?: WebPreferences }) {
      const id = ++nextWcId;
      const isServer = Boolean(vOpts?.webPreferences?.partition?.startsWith("persist:"));
      this.webContents = {
        id,
        loadURL: async (u: string) => { if (isServer) loadedServerUrls.push(u); },
        getURL: () => loadedServerUrls[loadedServerUrls.length - 1] ?? "",
        send: () => {},
        setWindowOpenHandler: () => {},
        on: (ev: string, fn: () => void) => {
          if (isServer && ev === "did-finish-load") didFinishLoadListeners.push(fn);
          return this.webContents;
        },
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
  class MockBrowserWindow {
    readonly webContents = { loadURL: async () => {}, send: () => {}, setWindowOpenHandler: () => {}, on: () => {}, isDestroyed: () => false };
    show() {} hide() {} focus() {} isVisible() { return true; } isDestroyed() { return false; } on() { return this; }
  }
  class MockNotification {
    constructor(cfg: { title: string; body: string }) { notifications.push(cfg); }
    on() {}
    show() {}
  }

  const fakeEdge = {
    isRunning: true,
    dataDir: edgeDataDir,
    start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
    addServer: async () => ({}),
    setLocalCapabilities: async () => ({ ok: true }),
    setAllowedRoots: async () => ({ ok: true }),
    listSpooledAudio: async () => ({
      entries: opts?.spooledAudioBytes
        ? [{ id: "rec-1", serverId: "local", title: "Stage 3 Standup", spaceSlug: "eng", mimeType: "audio/wav", filename: "rec-1.wav", sizeBytes: opts.spooledAudioBytes.byteLength, captureMode: "mic", createdAt: "2026-12-25T00:00:00Z" }]
        : [],
    }),
    deleteSpooledAudio: async (_srvId: string, id: string) => { deletedSpools.push(id); return { deleted: true }; },
    onEvent: () => () => {},
    onAudioLevel: () => () => {},
    onLocalRunEvent: () => () => {},
    shutdown: async () => {},
  } as never;

  const runtime: ElectronRuntimeLike = {
    app: {
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: () => true,
      whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
      getPath: () => userDataDir,
      getVersion: () => "0.3.0",
      getLocale: () => opts?.locale ?? "en-US",
      setName: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: MockBrowserWindow as never,
    BaseWindow: MockBaseWindow as never,
    WebContentsView: MockView as never,
    protocol: { handle: () => {} },
    session: {
      fromPartition: () => ({
        protocol: { handle: () => {} },
        fetch: fetchHandler,
      }),
    },
    Menu: {
      buildFromTemplate: (items) => {
        trayMenus.push(items as Array<{ id?: string; click?: () => void }>);
        return { items };
      },
    },
    Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    nativeTheme: { shouldUseDarkColors: false },
    Notification: MockNotification as never,
    shell: { openExternal: async () => {} },
    ipcMain: { handle: (ch, fn) => { handlers.set(ch, fn); } },
  };

  const app = new FDBaseDesktopApp(runtime, {
    userDataDir,
    edgeSupervisor: fakeEdge,
    seedDefaultLocalServer: true,
    autoUpdater: { quitAndInstall: () => {} },
  });
  app.start();
  readyResolve();
  return { app, handlers, deletedSpools, loadedServerUrls, trayMenus, notifications, emitServerLoaded: () => { for (const fn of didFinishLoadListeners) fn(); } };
}

test("Issue #20: retrySpooledAudio discovers workspace-meetings proxy + scoped-ticket streaming upload and rejects cross-origin ticket URLs", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-issue20-retry-"));
  const audioBytes = Buffer.from("RIFF0000WAVEfmt-stage3-audio");
  const requests: Array<{ method: string; url: string; bodyText?: string }> = [];
  let manifestMode: "plugin" | "plugin_host_ticket" | "evil_stream_url" | "missing" = "plugin";

  try {
    const { handlers, deletedSpools } = createDecouplingAppHarness(
      userDataDir,
      async (url, init) => {
        const method = init?.method ?? "GET";
        const bodyText = typeof init?.body === "string" ? init.body : undefined;
        requests.push({ method, url, ...(bodyText ? { bodyText } : {}) });

        if (url.endsWith("/api/v1/extensions/ui-manifest")) {
          if (manifestMode === "missing") {
            return new Response(JSON.stringify({ profile: "core", extensions: [], slots: [], capabilities: { fts: true } }), { status: 200 });
          }
          return new Response(
            JSON.stringify({
              profile: "core",
              etag: `"${manifestMode}"`,
              extensions: [{ slug: "workspace-meetings", enabled: true, capabilities: ["cap.workspace.meetings/v1"] }],
              slots: [{ id: "workspace-meetings-nav", slot: "nav.workspace", extension: "workspace-meetings", path: "/workspace/meetings" }],
            }),
            { status: 200, headers: { ETag: `"${manifestMode}"` } },
          );
        }
        if (url.endsWith("/api/v1/ext/routes/workspace-meetings/meetings") && method === "POST") {
          return new Response(JSON.stringify({ id: "mtg-ext-1", title: "Stage 3 Standup" }), { status: 201 });
        }
        if (url.endsWith("/api/v1/ext/routes/workspace-meetings/meetings/mtg-ext-1/audio/ticket") && method === "POST") {
          if (manifestMode === "plugin_host_ticket") return new Response("not found", { status: 404 });
          if (manifestMode === "evil_stream_url") {
            return new Response(JSON.stringify({ stream_url: "https://evil.example/api/v1/ext/vfs-stream/tk-bad" }), { status: 200 });
          }
          return new Response(JSON.stringify({ ticket: "tk-1", attachment: { stream_url: "/api/v1/ext/vfs-stream/tk-1" } }), { status: 200 });
        }
        if (url.endsWith("/api/v1/spaces/eng/files/scoped-ticket") && method === "POST") {
          return new Response(JSON.stringify({ ticket: "tk-host", stream_url: "/api/v1/ext/vfs-stream/tk-host" }), { status: 200 });
        }
        if (url.includes("/api/v1/ext/vfs-stream/") && method === "PUT") {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response("Not Found", { status: 404 });
      },
      { spooledAudioBytes: audioBytes },
    );
    await new Promise((r) => setTimeout(r, 30));

    const retry = handlers.get(REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO)!;
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/workspace/meetings" } };

    // 1. Missing workspace-meetings plugin -> clear PLUGIN_NOT_INSTALLED message, zero legacy transcribe call, spool preserved
    manifestMode = "missing";
    requests.length = 0;
    const missingRes = (await retry(remoteEv, "rec-1")) as { ok: boolean; errorCode?: string; message?: string };
    assert.equal(missingRes.ok, false);
    assert.equal(missingRes.errorCode, "PLUGIN_NOT_INSTALLED");
    assert.ok(missingRes.message?.includes("workspace-meetings"));
    assert.equal(requests.some((r) => r.url.includes("/meetings/transcribe")), false);
    assert.equal(deletedSpools.length, 0);

    // 2. Evil cross-origin stream_url -> fail closed with ORIGIN_MISMATCH, spool preserved
    manifestMode = "evil_stream_url";
    const evilRes = (await retry(remoteEv, "rec-1")) as { ok: boolean; errorCode?: string };
    assert.equal(evilRes.ok, false);
    assert.equal(evilRes.errorCode, "ORIGIN_MISMATCH");
    assert.equal(deletedSpools.length, 0);

    // 3. External workspace-meetings proxy + host DECISIONS #26 scoped-ticket fallback -> PUT raw audio bytes & delete spool
    manifestMode = "plugin_host_ticket";
    requests.length = 0;
    const hostTicketRes = (await retry(remoteEv, "rec-1")) as { ok: boolean; meeting?: { id: string } };
    assert.equal(hostTicketRes.ok, true);
    assert.equal(hostTicketRes.meeting?.id, "mtg-ext-1");
    assert.ok(requests.some((r) => r.method === "POST" && r.url.endsWith("/api/v1/spaces/eng/files/scoped-ticket")));
    assert.ok(requests.some((r) => r.method === "PUT" && r.url.endsWith("/api/v1/ext/vfs-stream/tk-host")));
    assert.equal(requests.some((r) => r.url.includes("/meetings/transcribe")), false);
    assert.deepEqual(deletedSpools, ["rec-1"]);

    // 4. Direct plugin ticket -> PUT /api/v1/ext/vfs-stream/tk-1
    manifestMode = "plugin";
    requests.length = 0;
    const pluginRes = (await retry(remoteEv, "rec-1")) as { ok: boolean };
    assert.equal(pluginRes.ok, true);
    assert.ok(requests.some((r) => r.method === "PUT" && r.url.endsWith("/api/v1/ext/vfs-stream/tk-1")));
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Issue #20: tray recording & quick-capture route via ui-manifest and degrade gracefully when plugins are uninstalled", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-issue20-routes-"));
  let installed = true;
  let manifestFetches = 0;

  try {
    const { handlers, loadedServerUrls, trayMenus, notifications, emitServerLoaded } = createDecouplingAppHarness(
      userDataDir,
      async (url, init) => {
        if (url.endsWith("/api/v1/extensions/ui-manifest")) {
          manifestFetches++;
          const hdrs = init?.headers as Record<string, string> | undefined;
          const curEtag = installed ? '"ext-v1"' : '"min-v1"';
          if (hdrs?.["If-None-Match"] === curEtag) return new Response(null, { status: 304 });
          if (!installed) {
            return new Response(JSON.stringify({ profile: "minimal", etag: curEtag, extensions: [], slots: [], capabilities: { fts: true } }), {
              status: 200,
              headers: { ETag: curEtag },
            });
          }
          return new Response(
            JSON.stringify({
              profile: "core",
              etag: curEtag,
              extensions: [
                { slug: "workspace-meetings", enabled: true },
                { slug: "workspace-hub-chat", enabled: true },
                { slug: "workspace-projects", enabled: true },
              ],
              slots: [
                { id: "m", slot: "nav.workspace", extension: "workspace-meetings", path: "/workspace/meetings" },
                { id: "h", slot: "nav.workspace", extension: "workspace-hub-chat", path: "/workspace/hub-chat" },
                { id: "p", slot: "nav.workspace", extension: "workspace-projects", path: "/workspace/projects" },
              ],
            }),
            { status: 200, headers: { ETag: curEtag } },
          );
        }
        return new Response("Not Found", { status: 404 });
      },
      { locale: "en-US" },
    );
    await new Promise((r) => setTimeout(r, 40));

    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/quick-capture.html` } };
    const submitQc = handlers.get(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT)!;

    // 1. Installed plugins: quick-capture routes to discovered plugin paths (never hardcoded /hub or /projects)
    const agentRes = (await submitQc(shellEv, { mode: "agent", text: "Summarize Q4" })) as { ok: boolean; code?: string };
    assert.deepEqual(agentRes, { ok: true, code: "OPENED" });
    assert.equal(loadedServerUrls[loadedServerUrls.length - 1], "http://127.0.0.1:8080/workspace/hub-chat?prompt=Summarize%20Q4");

    const taskRes = (await submitQc(shellEv, { mode: "task", text: "Ship Stage 3" })) as { ok: boolean; code?: string };
    assert.deepEqual(taskRes, { ok: true, code: "OPENED" });
    assert.equal(loadedServerUrls[loadedServerUrls.length - 1], "http://127.0.0.1:8080/workspace/projects?quickTask=Ship%20Stage%203");

    // Tray click navigates to discovered /workspace/meetings
    const latestMenu = trayMenus[trayMenus.length - 1]!;
    const recItem = latestMenu.find((i) => i.id === "start-meeting-recording");
    assert.ok(recItem);
    recItem.click?.();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(loadedServerUrls[loadedServerUrls.length - 1], "http://127.0.0.1:8080/workspace/meetings");
    assert.ok(manifestFetches >= 1);

    // 2. Uninstalled plugins (minimal Stage 3 server): quick-capture degrades gracefully with PLUGIN_NOT_INSTALLED
    installed = false;
    // Trigger cache invalidation via updateServer and did-finish-load tray refresh
    const updateSrv = handlers.get(SHELL_IPC_CHANNELS.UPDATE_SERVER)!;
    await updateSrv({ senderFrame: { url: `${SHELL_APP_ORIGIN}/` } }, "local", { name: "Local Minimal" });
    emitServerLoaded();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(trayMenus[trayMenus.length - 1]!.some((i) => i.id === "start-meeting-recording"), false, "tray must hide Start Meeting Recording once ui-manifest reports meetings unavailable");
    const countBefore = loadedServerUrls.length;

    const noAgent = (await submitQc(shellEv, { mode: "agent", text: "Hello" })) as { ok: boolean; errorCode?: string; message?: string };
    assert.equal(noAgent.ok, false);
    assert.equal(noAgent.errorCode, "PLUGIN_NOT_INSTALLED");
    assert.ok(noAgent.message?.includes("workspace-hub-chat"));

    const noTask = (await submitQc(shellEv, { mode: "task", text: "Todo" })) as { ok: boolean; errorCode?: string; message?: string };
    assert.equal(noTask.ok, false);
    assert.equal(noTask.errorCode, "PLUGIN_NOT_INSTALLED");
    assert.ok(noTask.message?.includes("workspace-projects"));
    assert.equal(loadedServerUrls.length, countBefore, "must not navigate to 404 /hub or /projects");

    // Clicking stale tray recording item degrades gracefully to notification + /extensions (never /meetings)
    recItem.click?.();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(loadedServerUrls[loadedServerUrls.length - 1], "http://127.0.0.1:8080/extensions");
    assert.ok(notifications.some((n) => n.body.includes("workspace-meetings")));
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
