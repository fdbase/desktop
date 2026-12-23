import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type {
  BaseWindowConstructorOptions,
  BrowserWindowConstructorOptions,
  MenuItemConstructorOptions,
  WebPreferences,
} from "electron";
import {
  RunRaceStateMachine,
  type LocalHarnessAdapter,
  type LocalHarnessEventPayload,
  type LocalHarnessSession,
} from "../harness/types.js";
import type { IpcMainInvokeEventLike, IpcRendererEventLike } from "../ipc-types.js";
import {
  FDBaseDesktopApp,
  sanitizeSafeHashRoute,
  serverPartitionForId,
  type ElectronRuntimeLike,
  type NotificationLike,
} from "../main.js";
import { IPC_CHANNELS } from "../preload.js";
import {
  createQuickCapturePreloadBridge,
  QUICK_CAPTURE_IPC_CHANNELS,
} from "../preload-quick-capture.js";
import { createRemotePreloadBridge, REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { SECURE_WEB_PREFERENCES, SHELL_APP_ORIGIN } from "../security.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

interface PartitionFetchCall {
  readonly partition: string;
  readonly url: string;
  readonly method: string;
  readonly body?: unknown;
}

interface MockNotificationRecord {
  readonly title: string;
  readonly body: string;
  shown: boolean;
  triggerClick(): void;
}

function createSuperpowersHarness(options?: {
  platform?: NodeJS.Platform;
  partitionFetchHandler?: (
    partition: string,
    url: string,
    init?: RequestInit,
  ) => Promise<Response> | Response;
  dialogFilePaths?: string[];
  clipboardText?: string;
  clipboardImageDataUrl?: string;
  windowFocused?: boolean;
  launcherDir?: string;
}) {
  const userDataDir = makeTempDir("fdbase-superpowers-");
  const launcherDir = options?.launcherDir ?? path.resolve(process.cwd(), "src/launcher");
  const appListeners = new Map<string, Array<(...args: any[]) => void>>();
  const ipcHandlers = new Map<
    string,
    (event: IpcMainInvokeEventLike, ...args: any[]) => unknown | Promise<unknown>
  >();
  const protocolHandlers = new Map<string, (req: Request) => Response | Promise<Response>>();
  const registeredShortcuts = new Map<string, () => void>();
  const displayMediaHandlers = new Map<
    string,
    (
      request: { frame?: { url?: string } | null; audioRequested?: boolean; videoRequested?: boolean },
      callback: (streams: { video?: unknown; audio?: unknown }) => void,
    ) => void
  >();
  const partitionFetches: PartitionFetchCall[] = [];
  const notifications: MockNotificationRecord[] = [];
  const createdBrowserWindows: Array<{
    options?: BrowserWindowConstructorOptions;
    loadedUrls: string[];
    sentMessages: Array<{ channel: string; args: unknown[] }>;
    shown: boolean;
    focused: boolean;
    destroyed: boolean;
    emit(event: string, ...args: unknown[]): void;
  }> = [];
  const createdViews: Array<{
    webPreferences?: WebPreferences;
    loadedUrls: string[];
    sentMessages: Array<{ channel: string; args: unknown[] }>;
  }> = [];
  let lastTrayMenuTemplate: MenuItemConstructorOptions[] = [];
  let baseWindowFocused = options?.windowFocused ?? false;
  let baseWindowShown = false;

  let readyResolve!: () => void;
  const readyPromise = new Promise<void>((resolve) => {
    readyResolve = resolve;
  });

  class FakeWebContents {
    readonly loadedUrls: string[] = [];
    readonly sentMessages: Array<{ channel: string; args: unknown[] }> = [];
    private currentUrl = "";
    private destroyed = false;
    private readonly listeners = new Map<string, Array<(...args: any[]) => void>>();

    async loadURL(url: string): Promise<void> {
      this.currentUrl = url;
      this.loadedUrls.push(url);
    }
    getURL(): string {
      return this.currentUrl;
    }
    send(channel: string, ...args: unknown[]): void {
      this.sentMessages.push({ channel, args });
    }
    setWindowOpenHandler(): void {}
    on(event: string, fn: (...args: any[]) => void): this {
      const list = this.listeners.get(event) ?? [];
      list.push(fn);
      this.listeners.set(event, list);
      return this;
    }
    once(event: string, fn: (...args: any[]) => void): this {
      return this.on(event, fn);
    }
    isDestroyed(): boolean {
      return this.destroyed;
    }
    close(): void {
      this.destroyed = true;
    }
    focus(): void {}
  }

  class FakeWebContentsView {
    readonly webContents = new FakeWebContents();
    readonly webPreferences?: WebPreferences;
    constructor(opts?: { webPreferences?: WebPreferences }) {
      this.webPreferences = opts?.webPreferences;
      createdViews.push({
        webPreferences: opts?.webPreferences,
        loadedUrls: this.webContents.loadedUrls,
        sentMessages: this.webContents.sentMessages,
      });
    }
    setBounds(): void {}
    setBackgroundColor(): void {}
  }

  class FakeBaseWindow {
    readonly options?: BaseWindowConstructorOptions;
    readonly contentView = {
      children: [] as unknown[],
      addChildView(v: unknown) {
        this.children.push(v);
      },
      removeChildView(v: unknown) {
        this.children = this.children.filter((x) => x !== v);
      },
    };
    private destroyed = false;
    private minimized = false;
    private title = "";
    constructor(opts?: BaseWindowConstructorOptions) {
      this.options = opts;
    }
    on(): this {
      return this;
    }
    setTitle(t: string): void {
      this.title = t;
    }
    getTitle(): string {
      return this.title;
    }
    show(): void {
      baseWindowShown = true;
    }
    hide(): void {
      baseWindowShown = false;
    }
    focus(): void {
      baseWindowFocused = true;
    }
    isFocused(): boolean {
      return baseWindowFocused;
    }
    restore(): void {
      this.minimized = false;
    }
    isMinimized(): boolean {
      return this.minimized;
    }
    isDestroyed(): boolean {
      return this.destroyed;
    }
    setBackgroundColor(): void {}
    getContentBounds() {
      return { x: 0, y: 0, width: 1200, height: 800 };
    }
    getBounds() {
      return { x: 0, y: 0, width: 1200, height: 800 };
    }
  }

  class FakeBrowserWindow {
    readonly webContents = new FakeWebContents();
    readonly options?: BrowserWindowConstructorOptions;
    private readonly listeners = new Map<string, Array<(...args: any[]) => void>>();
    private readonly record: (typeof createdBrowserWindows)[number];

    constructor(opts?: BrowserWindowConstructorOptions) {
      this.options = opts;
      this.record = {
        options: opts,
        loadedUrls: this.webContents.loadedUrls,
        sentMessages: this.webContents.sentMessages,
        shown: Boolean(opts?.show),
        focused: false,
        destroyed: false,
        emit: (ev: string, ...args: unknown[]) => {
          for (const fn of this.listeners.get(ev) ?? []) {
            fn(...args);
          }
        },
      };
      createdBrowserWindows.push(this.record);
    }
    async loadURL(url: string): Promise<void> {
      await this.webContents.loadURL(url);
    }
    on(event: string, fn: (...args: any[]) => void): this {
      const list = this.listeners.get(event) ?? [];
      list.push(fn);
      this.listeners.set(event, list);
      return this;
    }
    setTitle(): void {}
    show(): void {
      this.record.shown = true;
    }
    hide(): void {
      this.record.shown = false;
    }
    focus(): void {
      this.record.focused = true;
    }
    isVisible(): boolean {
      return this.record.shown;
    }
    isFocused(): boolean {
      return this.record.focused;
    }
    isMinimized(): boolean {
      return false;
    }
    restore(): void {}
    isDestroyed(): boolean {
      return this.record.destroyed;
    }
    destroy(): void {
      this.record.destroyed = true;
      this.record.emit("closed");
    }
  }

  class FakeTray {
    setToolTip(): void {}
    setContextMenu(): void {}
    on(): this {
      return this;
    }
    destroy(): void {}
  }

  class FakeNotification implements NotificationLike {
    private readonly listeners = new Map<string, Array<() => void>>();
    private readonly rec: MockNotificationRecord;

    static isSupported(): boolean {
      return true;
    }

    constructor(opts: { title: string; body: string }) {
      this.rec = {
        title: opts.title,
        body: opts.body,
        shown: false,
        triggerClick: () => {
          for (const fn of this.listeners.get("click") ?? []) {
            fn();
          }
        },
      };
      notifications.push(this.rec);
    }

    on(event: "click" | "close" | "show", listener: () => void): this {
      const list = this.listeners.get(event) ?? [];
      list.push(listener);
      this.listeners.set(event, list);
      return this;
    }

    show(): void {
      this.rec.shown = true;
    }
  }

  const runtime: ElectronRuntimeLike = {
    app: {
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: () => true,
      whenReady: () => readyPromise,
      getPath: () => userDataDir,
      getVersion: () => "0.2.0",
      getLocale: () => "zh-CN",
      setName: () => {},
      quit: () => {},
      on: (event, fn) => {
        const list = appListeners.get(event) ?? [];
        list.push(fn);
        appListeners.set(event, list);
      },
    },
    BrowserWindow: FakeBrowserWindow as never,
    BaseWindow: FakeBaseWindow as never,
    WebContentsView: FakeWebContentsView as never,
    protocol: {
      handle: (scheme, handler) => {
        protocolHandlers.set(scheme, handler);
      },
    },
    session: {
      fromPartition: (partition: string) => ({
        fetch: async (url: string, init?: RequestInit) => {
          partitionFetches.push({
            partition,
            url,
            method: init?.method ?? "GET",
            body: init?.body,
          });
          if (options?.partitionFetchHandler) {
            return options.partitionFetchHandler(partition, url, init);
          }
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
        setCertificateVerifyProc: () => {},
        setPermissionRequestHandler: () => {},
        setPermissionCheckHandler: () => {},
        setDisplayMediaRequestHandler: (handler) => {
          if (handler) {
            displayMediaHandlers.set(partition, handler);
          } else {
            displayMediaHandlers.delete(partition);
          }
        },
        clearStorageData: async () => {},
      }),
    },
    Menu: {
      buildFromTemplate: (template) => {
        if (template.some((i) => i.id === "open-workbench")) {
          lastTrayMenuTemplate = template;
        }
        return { items: template };
      },
      setApplicationMenu: () => {},
    },
    Tray: FakeTray as never,
    nativeImage: {
      createEmpty: () => ({ isEmpty: () => true }),
      createFromDataURL: () => ({ isEmpty: () => false }),
      createFromPath: () => ({ isEmpty: () => false }),
    },
    nativeTheme: {
      shouldUseDarkColors: false,
      themeSource: "system",
    },
    screen: {
      getPrimaryDisplay: () => ({ workArea: { x: 0, y: 0, width: 1440, height: 900 } }),
      getAllDisplays: () => [{ workArea: { x: 0, y: 0, width: 1440, height: 900 } }],
    },
    globalShortcut: {
      register: (accel, cb) => {
        registeredShortcuts.set(accel, cb);
        return true;
      },
      unregister: (accel) => {
        registeredShortcuts.delete(accel);
      },
      isRegistered: (accel) => registeredShortcuts.has(accel),
    },
    desktopCapturer: {
      getSources: async () => [
        { id: "screen:0:0", name: "Built-in Retina Display" },
        { id: "screen:1:0", name: "External Monitor" },
      ],
    },
    Notification: FakeNotification as never,
    clipboard: {
      writeText: () => {},
      readText: () => options?.clipboardText ?? "",
      readImage: () => ({
        isEmpty: () => !options?.clipboardImageDataUrl,
        toDataURL: () => options?.clipboardImageDataUrl ?? "",
      }),
    },
    safeStorage: {
      isEncryptionAvailable: () => false,
      encryptString: (s) => Buffer.from(s, "utf8"),
      decryptString: (b) => b.toString("utf8"),
    },
    shell: {
      openExternal: async () => {},
      openPath: async () => "",
      showItemInFolder: () => {},
    },
    ipcMain: {
      handle: (channel, listener) => {
        ipcHandlers.set(channel, listener);
      },
      removeHandler: (channel) => {
        ipcHandlers.delete(channel);
      },
    },
    dialog: {
      showOpenDialog: async () => ({
        canceled: !(options?.dialogFilePaths && options.dialogFilePaths.length > 0),
        filePaths: options?.dialogFilePaths ?? [],
      }),
      showMessageBox: async () => ({ response: 1 }),
    },
  };

  return {
    userDataDir,
    launcherDir,
    runtime,
    ipcHandlers,
    protocolHandlers,
    registeredShortcuts,
    displayMediaHandlers,
    partitionFetches,
    notifications,
    createdBrowserWindows,
    createdViews,
    getLastTrayMenuTemplate: () => lastTrayMenuTemplate,
    getBaseWindowShown: () => baseWindowShown,
    setBaseWindowFocused: (v: boolean) => {
      baseWindowFocused = v;
    },
    markReady: async () => {
      readyResolve();
      await new Promise((r) => setTimeout(r, 15));
    },
    emitAppEvent: (name: string, ...args: unknown[]) => {
      for (const fn of appListeners.get(name) ?? []) {
        fn(...args);
      }
    },
    invokeIpc: async (channel: string, senderUrl: string, ...args: unknown[]) => {
      const fn = ipcHandlers.get(channel);
      assert.ok(fn, `Expected IPC handler for ${channel}`);
      return fn({ senderFrame: { url: senderUrl } }, ...args);
    },
  };
}

test("Capability 1: macOS display media loopback handler, audio spool IPC retry/delete, and tray start recording", async () => {
  let retryCalls = 0;
  const h = createSuperpowersHarness({
    platform: "darwin",
    partitionFetchHandler: async (_partition, url, init) => {
      if (url.endsWith("/api/v1/spaces/eng/meetings/transcribe") && init?.method === "POST") {
        retryCalls += 1;
        if (retryCalls === 1) {
          return new Response("upstream timeout", { status: 503 });
        }
        return new Response(JSON.stringify({ meeting: { id: "mtg-99", title: "Weekly Sync" } }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  const app = new FDBaseDesktopApp(h.runtime, {
    userDataDir: h.userDataDir,
    launcherDir: h.launcherDir,
    platform: "darwin",
    preferAesGcmFallback: true,
    fetchImpl: async () => new Response(JSON.stringify({ status: "ok" }), { status: 200 }),
  });

  try {
    const srv = app.getServerManager().addServer({
      id: "work",
      name: "Work FDBase",
      url: "https://work.fdbase.test",
      setActive: true,
    });
    app.start();
    await h.markReady();

    // 1. Display media handler grants macOS ScreenCaptureKit loopback ONLY to same-origin HTTPS frame
    const dmHandler = h.displayMediaHandlers.get(serverPartitionForId(srv.id));
    assert.ok(dmHandler, "Expected displayMediaRequestHandler on server partition");

    const granted = await new Promise<{ video?: unknown; audio?: unknown }>((resolve) => {
      dmHandler({ frame: { url: "https://work.fdbase.test/#/meetings" }, audioRequested: true }, resolve);
    });
    assert.deepEqual(granted.video, { id: "screen:0:0", name: "Built-in Retina Display" });
    assert.equal(granted.audio, "loopback");

    const crossOriginDenied = await new Promise<{ video?: unknown; audio?: unknown }>((resolve) => {
      dmHandler({ frame: { url: "https://evil.example.com/steal" }, audioRequested: true }, resolve);
    });
    assert.equal(crossOriginDenied.video, undefined);
    assert.equal(crossOriginDenied.audio, undefined);

    // 2. Audio spool IPC: save, list, retry failure keeps file, retry success deletes file
    await assert.rejects(
      () =>
        h.invokeIpc(IPC_CHANNELS.SPOOL_MEETING_AUDIO, "https://evil.example.com", {
          title: "Bad",
          mimeType: "audio/webm",
          audioBase64: Buffer.from("abc").toString("base64"),
        }),
      /unauthorized renderer origin/i,
    );

    const saved = (await h.invokeIpc(IPC_CHANNELS.SPOOL_MEETING_AUDIO, "https://work.fdbase.test/#/meetings", {
      id: "rec-sync-1",
      title: "Weekly Sync",
      spaceSlug: "eng",
      mimeType: "audio/webm",
      audioBase64: Buffer.from("fake-webm-audio").toString("base64"),
      durationMs: 12_500,
      captureMode: "system_and_mic",
    })) as { id: string; sizeBytes: number; captureMode: string };
    assert.equal(saved.id, "rec-sync-1");
    assert.equal(saved.captureMode, "system_and_mic");

    const listed = (await h.invokeIpc(
      IPC_CHANNELS.LIST_SPOOLED_AUDIO,
      "https://work.fdbase.test/#/meetings",
    )) as Array<{ id: string }>;
    assert.equal(listed.length, 1);
    assert.equal(listed[0]?.id, "rec-sync-1");

    const firstRetry = (await h.invokeIpc(
      IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
      "https://work.fdbase.test/#/meetings",
      "rec-sync-1",
    )) as { ok: boolean; error?: string };
    assert.equal(firstRetry.ok, false);
    assert.match(firstRetry.error ?? "", /503/);
    assert.equal(app.getAudioSpool().listRecordings(srv.id).length, 1, "Failed upload must keep spool");

    const secondRetry = (await h.invokeIpc(
      IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
      "https://work.fdbase.test/#/meetings",
      "rec-sync-1",
    )) as { ok: boolean; meeting?: { id: string } };
    assert.equal(secondRetry.ok, true);
    assert.equal(secondRetry.meeting?.id, "mtg-99");
    assert.equal(app.getAudioSpool().listRecordings(srv.id).length, 0, "ACK must delete spooled file");

    // 3. Explicit delete IPC
    await h.invokeIpc(IPC_CHANNELS.SPOOL_MEETING_AUDIO, "https://work.fdbase.test/#/meetings", {
      id: "rec-del-1",
      title: "Discard Me",
      mimeType: "audio/webm",
      audioBase64: Buffer.from("discard").toString("base64"),
    });
    const deleted = await h.invokeIpc(
      IPC_CHANNELS.DELETE_SPOOLED_AUDIO,
      "https://work.fdbase.test/#/meetings",
      "rec-del-1",
    );
    assert.equal(deleted, true);

    // 4. Tray "开始会议录音" navigates active server view to #/meetings?record=1
    const trayItem = h.getLastTrayMenuTemplate().find((item) => item.id === "start-meeting-recording");
    assert.ok(trayItem?.click, "Expected start-meeting-recording tray item");
    assert.equal(trayItem.label, "开始会议录音");
    trayItem.click({} as never, undefined, {} as never);
    await new Promise((r) => setTimeout(r, 15));
    const serverView = h.createdViews.find((v) =>
      v.loadedUrls.some((u) => u.includes("work.fdbase.test")),
    );
    assert.ok(
      serverView?.loadedUrls.includes("https://work.fdbase.test/#/meetings?record=1"),
      `Expected navigation to #/meetings?record=1, got ${JSON.stringify(serverView?.loadedUrls)}`,
    );
  } finally {
    await app.shutdown();
    fs.rmSync(h.userDataDir, { recursive: true, force: true });
  }
});

test("Capability 2: Watch Folder Shell IPC, native picker, 3-step VFS sync, and offboarding stop", async () => {
  const watchDir = makeTempDir("fdbase-watch-src-");
  fs.writeFileSync(path.join(watchDir, "notes.md"), "# Watch Sync\nHello FDBase\n", "utf8");
  fs.writeFileSync(path.join(watchDir, ".env"), "SECRET=do-not-upload\n", "utf8");

  const uploadedUrls: string[] = [];
  const h = createSuperpowersHarness({
    dialogFilePaths: [watchDir],
    partitionFetchHandler: async (_partition, url, init) => {
      uploadedUrls.push(`${init?.method ?? "GET"} ${url}`);
      if (url.endsWith("/uploads/init")) {
        return new Response(
          JSON.stringify({ upload_id: "upl-1", part_size_bytes: 5 * 1024 * 1024, total_parts: 1 }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });

  const app = new FDBaseDesktopApp(h.runtime, {
    userDataDir: h.userDataDir,
    launcherDir: h.launcherDir,
    preferAesGcmFallback: true,
    watchFolderDebounceMs: 30,
    fetchImpl: async () => new Response(JSON.stringify({ status: "ok" }), { status: 200 }),
  });

  try {
    const srv = app.getServerManager().addServer({
      id: "work",
      name: "Work FDBase",
      url: "https://work.fdbase.test",
      setActive: true,
    });
    app.start();
    await h.markReady();

    // Remote origin must be rejected on privileged shell watch folder IPC
    await assert.rejects(
      () => h.invokeIpc(SHELL_IPC_CHANNELS.LIST_WATCH_FOLDERS, "https://work.fdbase.test"),
      /unauthorized renderer origin/i,
    );

    // Add via native folder picker dialog (no localDir passed)
    const added = (await h.invokeIpc(
      SHELL_IPC_CHANNELS.ADD_WATCH_FOLDER,
      `${SHELL_APP_ORIGIN}/preferences`,
      { serverId: srv.id, spaceSlug: "eng", remotePrefix: "inbox" },
    )) as { canceled: boolean; folder?: { id: string; localDir: string; enabled: boolean } };
    assert.equal(added.canceled, false);
    assert.ok(added.folder?.id);
    assert.equal(added.folder?.localDir, fs.realpathSync(watchDir));

    // Sync now: uploads notes.md via 3-step resumable VFS upload, ignores .env
    const syncRes = (await h.invokeIpc(
      SHELL_IPC_CHANNELS.SYNC_WATCH_FOLDER_NOW,
      `${SHELL_APP_ORIGIN}/preferences`,
      added.folder!.id,
    )) as { ok: boolean; uploaded: number; failed: number };
    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.uploaded, 1);
    assert.equal(syncRes.failed, 0);
    assert.ok(uploadedUrls.some((u) => u.includes("/api/v1/spaces/eng/uploads/init")));
    assert.ok(uploadedUrls.some((u) => u.includes("/api/v1/spaces/eng/uploads/upl-1/parts/0")));
    assert.ok(uploadedUrls.some((u) => u.includes("/api/v1/spaces/eng/uploads/upl-1/complete")));

    // Toggle off & back on
    const disabled = (await h.invokeIpc(
      SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER,
      `${SHELL_APP_ORIGIN}/preferences`,
      added.folder!.id,
      false,
    )) as { enabled: boolean; watching?: boolean };
    assert.equal(disabled.enabled, false);
    assert.equal(disabled.watching, false);

    // Offboarding kill switch stops server watchers
    await h.invokeIpc(
      SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER,
      `${SHELL_APP_ORIGIN}/preferences`,
      added.folder!.id,
      true,
    );
    await app.handleServerAuthRevoked(srv.id, 4401, "revoked");
    const afterRevoke = app.getWatchFolderManager().list(srv.id);
    assert.equal(afterRevoke[0]?.watching, false);

    // Remove cleanly
    const removed = await h.invokeIpc(
      SHELL_IPC_CHANNELS.REMOVE_WATCH_FOLDER,
      `${SHELL_APP_ORIGIN}/preferences`,
      added.folder!.id,
    );
    assert.equal(removed, true);
    assert.equal(app.getWatchFolderManager().list(srv.id).length, 0);
  } finally {
    await app.shutdown();
    fs.rmSync(watchDir, { recursive: true, force: true });
    fs.rmSync(h.userDataDir, { recursive: true, force: true });
  }
});

test("Capability 3: Global Alt+Space Quick Capture window, shortcut toggle, and note/agent/task submit", async () => {
  const savedFiles: Array<{ url: string; body: { path: string; content: string } }> = [];
  const h = createSuperpowersHarness({
    clipboardText: "Clipboard draft text",
    clipboardImageDataUrl: "data:image/png;base64,iVBORw0KGgo=",
    partitionFetchHandler: async (_partition, url, init) => {
      if (url.endsWith("/api/v1/spaces")) {
        return new Response(
          JSON.stringify({ items: [{ slug: "personal", kind: "personal" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (init?.method === "PUT" && url.includes("/file")) {
        savedFiles.push({
          url,
          body: JSON.parse(String(init.body)) as { path: string; content: string },
        });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    },
  });

  const app = new FDBaseDesktopApp(h.runtime, {
    userDataDir: h.userDataDir,
    launcherDir: h.launcherDir,
    preferAesGcmFallback: true,
    fetchImpl: async () => new Response(JSON.stringify({ status: "ok" }), { status: 200 }),
  });

  try {
    app.getServerManager().addServer({
      id: "work",
      name: "Work FDBase",
      url: "https://work.fdbase.test",
      setActive: true,
    });
    app.start();
    await h.markReady();

    // 1. Shortcut registered by default & preference toggle unregisters / re-registers
    assert.equal(h.registeredShortcuts.has("Alt+Space"), true);
    await h.invokeIpc(
      SHELL_IPC_CHANNELS.SET_APP_PREFERENCES,
      `${SHELL_APP_ORIGIN}/preferences`,
      { quickCaptureEnabled: false },
    );
    assert.equal(h.registeredShortcuts.has("Alt+Space"), false);
    await h.invokeIpc(
      SHELL_IPC_CHANNELS.SET_APP_PREFERENCES,
      `${SHELL_APP_ORIGIN}/preferences`,
      { quickCaptureEnabled: true },
    );
    assert.equal(h.registeredShortcuts.has("Alt+Space"), true);

    // 2. Shell protocol serves quick-capture.html and quick-capture.js
    const proto = h.protocolHandlers.get("fdb-app");
    assert.ok(proto);
    const htmlResp = await proto(new Request(`${SHELL_APP_ORIGIN}/quick-capture.html`));
    assert.equal(htmlResp.status, 200);
    const jsResp = await proto(new Request(`${SHELL_APP_ORIGIN}/quick-capture.js`));
    assert.equal(jsResp.status, 200);

    // 3. Triggering Alt+Space opens a single hardened floating BrowserWindow and auto-hides on blur
    h.registeredShortcuts.get("Alt+Space")!();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(h.createdBrowserWindows.length, 1);
    const qcWin = h.createdBrowserWindows[0]!;
    assert.equal(qcWin.options?.width, 580);
    assert.equal(qcWin.options?.height, 220);
    assert.equal(qcWin.options?.frame, false);
    assert.equal(qcWin.options?.alwaysOnTop, true);
    assert.equal(qcWin.options?.skipTaskbar, true);
    assert.equal(qcWin.options?.webPreferences?.sandbox, SECURE_WEB_PREFERENCES.sandbox);
    assert.equal(qcWin.options?.webPreferences?.contextIsolation, SECURE_WEB_PREFERENCES.contextIsolation);
    assert.equal(qcWin.shown, true);
    assert.equal(qcWin.loadedUrls[0], `${SHELL_APP_ORIGIN}/quick-capture.html`);
    assert.ok(qcWin.sentMessages.some((m) => m.channel === QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN));

    qcWin.emit("blur");
    assert.equal(qcWin.shown, false, "Quick capture window must auto-hide on blur");

    // 4. Tray action opens quick capture
    const trayQc = h.getLastTrayMenuTemplate().find((i) => i.id === "quick-capture");
    assert.ok(trayQc?.click);
    trayQc.click({} as never, undefined, {} as never);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(qcWin.shown, true);

    // 5. IPC origin guard + GET_CONTEXT + READ_CLIPBOARD
    await assert.rejects(
      () => h.invokeIpc(QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT, "https://work.fdbase.test"),
      /unauthorized renderer origin/i,
    );
    const ctx = (await h.invokeIpc(
      QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT,
      `${SHELL_APP_ORIGIN}/quick-capture.html`,
    )) as { serverName: string; hasClipboardText: boolean; hasClipboardImage: boolean };
    assert.equal(ctx.serverName, "Work FDBase");
    assert.equal(ctx.hasClipboardText, true);
    assert.equal(ctx.hasClipboardImage, true);

    const clip = (await h.invokeIpc(
      QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD,
      `${SHELL_APP_ORIGIN}/quick-capture.html`,
    )) as { text?: string; imageDataUrl?: string };
    assert.equal(clip.text, "Clipboard draft text");
    assert.equal(clip.imageDataUrl, "data:image/png;base64,iVBORw0KGgo=");

    // 6. SUBMIT mode="note" -> saves quick-notes/YYYY-MM-DD-HHmmss.md to resolved space
    const noteRes = (await h.invokeIpc(
      QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
      `${SHELL_APP_ORIGIN}/quick-capture.html`,
      { mode: "note", text: "Capture architecture idea", includeImage: true },
    )) as { ok: boolean };
    assert.equal(noteRes.ok, true);
    assert.equal(savedFiles.length, 1);
    assert.ok(savedFiles[0]!.url.endsWith("/api/v1/spaces/personal/file"));
    assert.match(savedFiles[0]!.body.path, /^quick-notes\/\d{4}-\d{2}-\d{2}-\d{6}\.md$/);
    assert.ok(savedFiles[0]!.body.content.includes("Capture architecture idea"));
    assert.ok(savedFiles[0]!.body.content.includes("data:image/png;base64,iVBORw0KGgo="));
    assert.equal(qcWin.shown, false);

    // 7. SUBMIT mode="task" -> saves quick-notes/tasks-YYYY-MM-DD.md + fires native toast
    const taskRes = (await h.invokeIpc(
      QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
      `${SHELL_APP_ORIGIN}/quick-capture.html`,
      { mode: "task", text: "Follow up on Q3 budget" },
    )) as { ok: boolean };
    assert.equal(taskRes.ok, true);
    assert.equal(savedFiles.length, 2);
    assert.match(savedFiles[1]!.body.path, /^quick-notes\/tasks-\d{4}-\d{2}-\d{2}\.md$/);
    assert.ok(savedFiles[1]!.body.content.includes("- [ ] Follow up on Q3 budget"));
    assert.ok(h.notifications.some((n) => n.shown && n.body.includes("Follow up on Q3 budget")));

    // 8. SUBMIT mode="agent" -> navigates active server view to #/hub?prompt=...
    const agentRes = (await h.invokeIpc(
      QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
      `${SHELL_APP_ORIGIN}/quick-capture.html`,
      { mode: "agent", text: "Summarize latest contract" },
    )) as { ok: boolean };
    assert.equal(agentRes.ok, true);
    const serverView = h.createdViews.find((v) =>
      v.loadedUrls.some((u) => u.includes("work.fdbase.test")),
    );
    assert.ok(
      serverView?.loadedUrls.some((u) =>
        u === `https://work.fdbase.test/#/hub?prompt=${encodeURIComponent("Summarize latest contract")}`,
      ),
    );

    // 9. will-quit cleanly unregisters global shortcut
    h.emitAppEvent("will-quit");
    assert.equal(h.registeredShortcuts.has("Alt+Space"), false);
  } finally {
    await app.shutdown();
    fs.rmSync(h.userDataDir, { recursive: true, force: true });
  }
});

test("Capability 4: Native notifications sanitize, rate-limit per tag, navigate on click, and fire on unfocused HITL", async () => {
  // Route sanitizer safety checks
  assert.equal(sanitizeSafeHashRoute("/approvals"), "#/approvals");
  assert.equal(sanitizeSafeHashRoute("#/meetings?record=1"), "#/meetings?record=1");
  assert.equal(sanitizeSafeHashRoute("https://evil.example.com/phish"), null);
  assert.equal(sanitizeSafeHashRoute("javascript:alert(1)"), null);
  assert.equal(sanitizeSafeHashRoute("//evil.example.com"), null);
  assert.equal(sanitizeSafeHashRoute("/../etc/passwd"), null);

  let emitHarness!: (payload: LocalHarnessEventPayload) => void;
  const mockAdapter: LocalHarnessAdapter = {
    protocol: "pi-rpc",
    supportedEngines: ["pi"],
    async start(ctx): Promise<LocalHarnessSession> {
      const stateMachine = new RunRaceStateMachine();
      stateMachine.markStarting();
      stateMachine.markRunning();
      emitHarness = ctx.emit;
      let finish!: () => void;
      const done = new Promise<void>((r) => {
        finish = r;
      });
      return {
        runId: ctx.request.runId,
        engine: "pi",
        protocol: "pi-rpc",
        stateMachine,
        async steer() {},
        async respondPermission(d) {
          await stateMachine.resolvePermission(d);
          return true;
        },
        async cancel() {
          stateMachine.markCancelled();
          finish();
        },
        waitForExit: () => done,
      };
    },
  };

  const h = createSuperpowersHarness({ windowFocused: false });
  const allowedDir = makeTempDir("fdbase-hitl-cwd-");

  const app = new FDBaseDesktopApp(h.runtime, {
    userDataDir: h.userDataDir,
    launcherDir: h.launcherDir,
    preferAesGcmFallback: true,
    notificationRateLimitMs: 5_000,
    confirmLocalPermission: async () => true,
    fetchImpl: async () => new Response(JSON.stringify({ status: "ok" }), { status: 200 }),
  });
  app.getLocalHarnessManager().registerAdapter(mockAdapter);
  (app.getLocalHarnessManager() as unknown as { binaryOverrides: Record<string, string> }).binaryOverrides["pi"] =
    process.execPath;

  try {
    const srv = app.getServerManager().addServer({
      id: "work",
      name: "Work FDBase",
      url: "https://work.fdbase.test",
      setActive: true,
    });
    app.getServerManager().setServerAllowedRoots(srv.id, [allowedDir]);
    app.getServerManager().setServerLocalCapabilities(srv.id, {
      localFiles: true,
      browserAutomation: false,
      localCliAgents: true,
      localModelBridge: false,
    });

    app.start();
    await h.markReady();

    // 1. NOTIFY_NATIVE sanitizes control chars, rate-limits per tag, and navigates on click
    const first = await h.invokeIpc(IPC_CHANNELS.NOTIFY_NATIVE, "https://work.fdbase.test/#/hub", {
      title: "FDBase\u0007 · 待我拍板",
      body: "有 1 条新审批\u0000需要处理",
      routePath: "/approvals",
      tag: "approvals-pending",
    });
    assert.equal(first, true);
    assert.equal(h.notifications.length, 1);
    assert.equal(h.notifications[0]?.title, "FDBase  · 待我拍板");
    assert.equal(h.notifications[0]?.body, "有 1 条新审批 需要处理");

    // Duplicate tag within 5s must be rate-limited
    const dup = await h.invokeIpc(IPC_CHANNELS.NOTIFY_NATIVE, "https://work.fdbase.test/#/hub", {
      title: "FDBase · 待我拍板",
      body: "duplicate",
      routePath: "/approvals",
      tag: "approvals-pending",
    });
    assert.equal(dup, false);
    assert.equal(h.notifications.length, 1);

    // Different tag passes immediately
    const other = await h.invokeIpc(IPC_CHANNELS.NOTIFY_NATIVE, "https://work.fdbase.test/#/hub", {
      title: "FDBase · 会议完成",
      body: "转写已完成",
      routePath: "https://evil.example.com/nope",
      tag: "meeting-done",
    });
    assert.equal(other, true);
    assert.equal(h.notifications.length, 2);

    // Clicking notification #0 navigates active server view to #/approvals
    h.notifications[0]!.triggerClick();
    await new Promise((r) => setTimeout(r, 15));
    const serverView = h.createdViews.find((v) =>
      v.loadedUrls.some((u) => u.includes("work.fdbase.test")),
    );
    assert.ok(serverView?.loadedUrls.includes("https://work.fdbase.test/#/approvals"));

    // Clicking notification #1 (with invalid external routePath) must NOT navigate to evil.example.com
    h.notifications[1]!.triggerClick();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      serverView?.loadedUrls.some((u) => u.includes("evil.example.com")),
      false,
    );

    // 2. Unfocused local-agent HITL permission_request fires native OS notification
    h.setBaseWindowFocused(false);
    const prevCount = h.notifications.length;
    await h.invokeIpc(IPC_CHANNELS.START_LOCAL_RUN, "https://work.fdbase.test/#/hub", {
      runId: "run-hitl-1",
      engine: "pi",
      prompt: "run bash",
      cwd: allowedDir,
    });
    emitHarness({
      type: "permission_request",
      requestId: "perm-1",
      toolName: "shell_exec",
      title: "Run rm -rf build",
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(h.notifications.length, prevCount + 1);
    assert.match(h.notifications[h.notifications.length - 1]!.body, /Run rm -rf build/);
  } finally {
    await app.shutdown();
    fs.rmSync(allowedDir, { recursive: true, force: true });
    fs.rmSync(h.userDataDir, { recursive: true, force: true });
  }
});

test("Preload bridges expose new audio spool, notification, watch folder, and quick capture channels cleanly", async () => {
  const calls: Array<{ channel: string; args: unknown[] }> = [];
  const ipc = {
    invoke: async (channel: string, ...args: unknown[]) => {
      calls.push({ channel, args });
      return { ok: true };
    },
    on: (_channel: string, _fn: (e: IpcRendererEventLike, ...args: unknown[]) => void) => {},
    removeListener: (
      _channel: string,
      _fn: (e: IpcRendererEventLike, ...args: unknown[]) => void,
    ) => {},
  };

  const remote = createRemotePreloadBridge(ipc);
  await remote.spoolMeetingAudio({
    title: "Standup",
    mimeType: "audio/webm",
    audioBase64: "YWJj",
  });
  await remote.listSpooledAudio();
  await remote.retrySpooledAudio("rec-1");
  await remote.deleteSpooledAudio("rec-1");
  await remote.notifyNative({ title: "Hi", body: "Body", routePath: "/approvals", tag: "t1" });

  const shell = createShellPreloadBridge(ipc);
  await shell.listWatchFolders("srv-1");
  await shell.addWatchFolder({ serverId: "srv-1", spaceSlug: "personal" });
  await shell.toggleWatchFolder("wf-1", true);
  await shell.syncWatchFolderNow("wf-1");
  await shell.removeWatchFolder("wf-1");

  const qc = createQuickCapturePreloadBridge(ipc);
  await qc.getContext();
  await qc.readClipboard();
  await qc.submit({ mode: "note", text: "Hello" });
  await qc.hide();

  const channels = calls.map((c) => c.channel);
  assert.deepEqual(channels, [
    REMOTE_IPC_CHANNELS.SPOOL_MEETING_AUDIO,
    REMOTE_IPC_CHANNELS.LIST_SPOOLED_AUDIO,
    REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO,
    REMOTE_IPC_CHANNELS.DELETE_SPOOLED_AUDIO,
    REMOTE_IPC_CHANNELS.NOTIFY_NATIVE,
    SHELL_IPC_CHANNELS.LIST_WATCH_FOLDERS,
    SHELL_IPC_CHANNELS.ADD_WATCH_FOLDER,
    SHELL_IPC_CHANNELS.TOGGLE_WATCH_FOLDER,
    SHELL_IPC_CHANNELS.SYNC_WATCH_FOLDER_NOW,
    SHELL_IPC_CHANNELS.REMOVE_WATCH_FOLDER,
    QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT,
    QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD,
    QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
    QUICK_CAPTURE_IPC_CHANNELS.HIDE,
  ]);
});
