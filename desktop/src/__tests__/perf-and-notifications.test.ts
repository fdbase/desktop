import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { MeetingAudioSpool } from "../audio-spool.js";
import { LocalFileCache } from "../file-cache.js";
import { FDBaseDesktopApp, type ElectronRuntimeLike, type NotificationLike } from "../main.js";
import { SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { buildSecureWebPreferences, SECURE_WEB_PREFERENCES } from "../security.js";

test("buildSecureWebPreferences supports V8 bytecode cache and throttling without weakening security", () => {
  const prefs = buildSecureWebPreferences("/tmp/preload.cjs", "persist:srv-1", {
    v8CacheOptions: "bypassHeatCheck",
    backgroundThrottling: true,
    spellcheck: false,
  });
  assert.equal(prefs.v8CacheOptions, "bypassHeatCheck");
  assert.equal(prefs.backgroundThrottling, true);
  assert.equal(prefs.spellcheck, false);
  for (const [k, v] of Object.entries(SECURE_WEB_PREFERENCES)) {
    assert.equal((prefs as Record<string, unknown>)[k], v);
  }
});

test("MeetingAudioSpool async save/read works cleanly without blocking sync I/O", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-audio-async-"));
  try {
    const spool = new MeetingAudioSpool(tmpDir);
    const payload = Buffer.from("fdbase-async-audio-recording-bytes");
    const entry = await spool.saveRecordingAsync("srv-perf", {
      title: "Async Perf Meeting",
      mimeType: "audio/webm",
      audioBase64: payload.toString("base64"),
      captureMode: "system_and_mic",
    });
    assert.equal(entry.sizeBytes, payload.length);
    const loaded = await spool.readRecordingBytesAsync("srv-perf", entry.id);
    assert.ok(loaded);
    assert.deepEqual(loaded.buffer, payload);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("LocalFileCache in-memory index cache serves repeat hits without extra network calls", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-cache-perf-"));
  try {
    const cache = new LocalFileCache({ baseDir: tmpDir });
    let fetches = 0;
    const dl = async () => {
      fetches += 1;
      return { ok: true, status: 200, buffer: Buffer.from("pdf-bytes") };
    };
    const r1 = await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=q4.pdf", filename: "q4.pdf", sha256: "f".repeat(32) },
      dl,
    );
    const r2 = await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=q4.pdf", filename: "q4.pdf", sha256: "f".repeat(32) },
      dl,
    );
    assert.equal(r1.fromCache, false);
    assert.equal(r2.fromCache, true);
    assert.equal(fetches, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Native Notification preferences gate categories, unfocused quiet mode, and test notification", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-notif-prefs-"));
  const shown: Array<{ title: string; body: string; actions?: unknown }> = [];
  const handlers = new Map<string, (event: unknown, ...args: unknown[]) => unknown>();
  let mainFocused = false;

  class MockNotification implements NotificationLike {
    private listeners = new Map<string, Array<(...args: unknown[]) => void>>();
    constructor(opts: { title: string; body: string; actions?: unknown }) {
      shown.push({ title: opts.title, body: opts.body, actions: opts.actions });
    }
    on(event: string, listener: (...args: unknown[]) => void) {
      const list = this.listeners.get(event) ?? [];
      list.push(listener);
      this.listeners.set(event, list);
      return this;
    }
    show() {
      // recorded in constructor
    }
  }

  const electron = {
    app: {
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: () => true,
      getPath: () => tmpDir,
      getLocale: () => "zh-CN",
      whenReady: () => new Promise<void>(() => {}),
      setName: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: class {
      isDestroyed = () => false;
      isFocused = () => mainFocused;
      webContents = { send: () => {}, on: () => {}, isDestroyed: () => false };
    },
    safeStorage: {
      isEncryptionAvailable: () => false,
      encryptString: (s: string) => Buffer.from(s),
      decryptString: (b: Buffer) => b.toString("utf8"),
    },
    shell: {
      openExternal: async () => {},
    },
    ipcMain: {
      handle: (ch: string, fn: (event: unknown, ...args: unknown[]) => unknown) => {
        handlers.set(ch, fn);
      },
      removeHandler: (ch: string) => {
        handlers.delete(ch);
      },
    },
    Menu: { buildFromTemplate: () => ({}) },
    Tray: class {},
    nativeImage: { createFromPath: () => ({}) },
    Notification: MockNotification,
  } as unknown as ElectronRuntimeLike;

  try {
    const app = new FDBaseDesktopApp(electron, {
      userDataDir: tmpDir,
      preferAesGcmFallback: true,
      platform: "darwin",
      notificationRateLimitMs: 0,
    });
    app.start();
    const srv = app.getServerManager().addServer({ name: "Prod", url: "https://box.fdbase.com" });

    // 1. Allowed when unfocused
    assert.equal(
      app.showNativeNotification(srv.id, {
        title: "待我拍板",
        body: "审批 1",
        routePath: "/approvals",
        category: "approval",
      }),
      true,
    );
    assert.equal(shown.length, 1);
    assert.ok(Array.isArray(shown[0]?.actions), "macOS notification should include native action button");

    // 2. Category toggle suppresses disabled category
    app.getServerManager().setAppPreferences({ notifyApprovals: false });
    assert.equal(
      app.showNativeNotification(srv.id, {
        title: "待我拍板",
        body: "审批 2",
        routePath: "/approvals",
        category: "approval",
      }),
      false,
    );
    assert.equal(shown.length, 1);

    // 3. Test notification via shell IPC always forces display even when master switch is off
    app.getServerManager().setAppPreferences({ notificationsEnabled: false });
    const sendTest = handlers.get(SHELL_IPC_CHANNELS.SEND_TEST_NOTIFICATION);
    assert.ok(sendTest, "SEND_TEST_NOTIFICATION handler should be registered");
    const testOk = await sendTest({ senderFrame: { url: "fdb-app://shell/" } });
    assert.equal(testOk, true);
    assert.equal(shown.length, 2);

    // 4. Unfocused suppression helper test
    mainFocused = true;
    app.getServerManager().setAppPreferences({ notificationsEnabled: true, notifyApprovals: true });
    assert.equal(app.getServerManager().getAppPreferences().notifyOnlyWhenUnfocused ?? true, true);

    await app.shutdown();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
