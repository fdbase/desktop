import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { EdgeEventMessage, EdgeSupervisor } from "../edge-supervisor.js";
import type { IpcMainInvokeEventLike } from "../ipc-types.js";
import {
  COMPLIANCE_NOTICE_EN,
  COMPLIANCE_NOTICE_ZH,
  FDBaseDesktopApp,
  type ElectronRuntimeLike,
} from "../main.js";
import { createRemotePreloadBridge, REMOTE_IPC_CHANNELS } from "../preload-remote.js";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";
import { SHELL_APP_ORIGIN } from "../security.js";

const desktopSrcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../src");

function createMockRuntime(opts?: {
  locale?: string;
  confirmResponse?: number;
  partitionFetch?: (input: string, init?: RequestInit) => Promise<Response>;
}) {
  const handlers = new Map<string, (ev: IpcMainInvokeEventLike, ...args: unknown[]) => unknown>();
  const notifications: Array<{ title: string; body: string; onClick?: () => void }> = [];
  const clipboardWrites: string[] = [];
  const sentEvents: Array<{ channel: string; args: unknown[] }> = [];
  const loadedUrls: string[] = [];
  let readyResolve: (() => void) | null = null;
  const readyPromise = new Promise<void>((resolve) => {
    readyResolve = resolve;
  });

  class FakeWebContents {
    id = 1;
    url = "http://127.0.0.1:8080/";
    async loadURL(u: string) {
      this.url = u;
      loadedUrls.push(u);
    }
    getURL() {
      return this.url;
    }
    send(channel: string, ...args: unknown[]) {
      sentEvents.push({ channel, args });
    }
    setWindowOpenHandler() {}
    on() {}
    isDestroyed() {
      return false;
    }
  }
  class FakeWebContentsView {
    webContents = new FakeWebContents();
    setBounds() {}
  }
  class FakeBaseWindow {
    contentView = { addChildView() {}, removeChildView() {} };
    on() {}
    isDestroyed() {
      return false;
    }
    isMinimized() {
      return false;
    }
    restore() {}
    show() {}
    focus() {}
    hide() {}
    setTitle() {}
    setBackgroundColor() {}
    getContentBounds() {
      return { x: 0, y: 0, width: 1280, height: 800 };
    }
  }
  class FakeTray {
    setToolTip() {}
    setContextMenu() {}
    on() {}
    destroy() {}
  }
  class FakeNotification {
    private readonly rec: { title: string; body: string; onClick?: () => void };
    constructor(o: { title: string; body: string }) {
      this.rec = { title: o.title, body: o.body };
    }
    on(ev: string, cb: () => void) {
      if (ev === "click") this.rec.onClick = cb;
    }
    show() {
      notifications.push(this.rec);
    }
  }

  const runtime: ElectronRuntimeLike = {
    app: {
      requestSingleInstanceLock: () => true,
      setAsDefaultProtocolClient: () => true,
      whenReady: () => readyPromise,
      getPath: () => os.tmpdir(),
      getVersion: () => "0.3.0",
      getLocale: () => opts?.locale ?? "zh-CN",
      setName: () => {},
      quit: () => {},
      on: () => {},
    },
    BrowserWindow: FakeBaseWindow as never,
    BaseWindow: FakeBaseWindow as never,
    WebContentsView: FakeWebContentsView as never,
    session: {
      fromPartition: () => ({
        ...(opts?.partitionFetch ? { fetch: opts.partitionFetch } : {}),
        setCertificateVerifyProc: () => {},
        setPermissionRequestHandler: () => {},
        setPermissionCheckHandler: () => {},
      }),
    },
    Menu: { buildFromTemplate: () => ({}), setApplicationMenu: () => {} },
    Tray: FakeTray as never,
    nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
    clipboard: {
      readText: () => clipboardWrites[clipboardWrites.length - 1] ?? "",
      writeText: (t: string) => {
        clipboardWrites.push(t);
      },
      readImage: () => ({ isEmpty: () => true, toDataURL: () => "" }),
    },
    Notification: FakeNotification as never,
    shell: { openExternal: async () => {} },
    dialog: {
      showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
      showMessageBox: async () => ({ response: opts?.confirmResponse ?? 0 }),
    },
    ipcMain: {
      handle: (ch, fn) => {
        handlers.set(ch, fn);
      },
    },
  };

  return {
    runtime,
    handlers,
    notifications,
    clipboardWrites,
    sentEvents,
    loadedUrls,
    resolveReady: () => readyResolve?.(),
  };
}

test("Phase 3 compliance: preload & main reject consentMode='none' and voiceprint=true, forward targeted Tap, and copy notice", async () => {
  const invoked: Array<{ ch: string; args: unknown[] }> = [];
  const mockIpc = {
    invoke: async (ch: string, ...args: unknown[]) => {
      invoked.push({ ch, args });
      return { ok: true, text: COMPLIANCE_NOTICE_ZH };
    },
    on: () => {},
    removeListener: () => {},
  };
  const remote = createRemotePreloadBridge(mockIpc);
  const shell = createShellPreloadBridge(mockIpc);

  // Preload rejects consentMode="none" and enableCrossMeetingVoiceprint=true
  await assert.rejects(() => remote.startNativeRecording({ consentMode: "none" as never }), /INVALID_INPUT/);
  await assert.rejects(
    () => remote.startNativeRecording({ enableCrossMeetingVoiceprint: true as never }),
    /INVALID_INPUT/,
  );
  await assert.rejects(
    () => remote.startNativeRecording({ targetProcessBundleId: "../bad" }),
    /INVALID_INPUT/,
  );

  // Valid targeted Tap + compliance mode passes preload cleanly
  await remote.startNativeRecording({
    title: "Tencent Sync",
    captureMode: "system_and_mic",
    consentMode: "announced_notice",
    targetProcessBundleId: "com.tencent.meeting",
  });
  assert.deepEqual(invoked[invoked.length - 1]?.args[0], {
    title: "Tencent Sync",
    captureMode: "system_and_mic",
    consentMode: "announced_notice",
    targetProcessBundleId: "com.tencent.meeting",
  });

  // Shell preset + watch folder stabilityWindowMs passthrough
  await shell.getTencentMeetingWatchPreset();
  await shell.addWatchFolder({
    serverId: "srv-1",
    spaceSlug: "personal",
    remotePrefix: "meetings/tencent-recordings",
    syncMode: "audio_import",
    stabilityWindowMs: 3000,
  });
  assert.deepEqual(invoked[invoked.length - 1]?.args[0], {
    serverId: "srv-1",
    spaceSlug: "personal",
    remotePrefix: "meetings/tencent-recordings",
    syncMode: "audio_import",
    stabilityWindowMs: 3000,
  });

  // Main process enforcement + clipboard compliance notice copy
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdb-p3-compliance-"));
  try {
    const startCalls: unknown[] = [];
    const fakeEdge = {
      isRunning: true,
      dataDir: path.join(userDataDir, "edge"),
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      shutdown: async () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      onEvent: () => () => {},
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({}),
      startNativeRecording: async (_sid: string, inp: unknown) => {
        startCalls.push(inp);
        return { active: true, sessionId: "cap-tm", tapScope: "targeted_process", consentMode: "announced_notice", enableCrossMeetingVoiceprint: false, tccPermissionSuspected: false };
      },
      listMeetingSessions: async () => ({ sessions: [], autoRecordStarted: false as const }),
    } as unknown as EdgeSupervisor;

    const mock = createMockRuntime({ locale: "zh-CN", confirmResponse: 0 });
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/meetings" } };
    const shellEv: IpcMainInvokeEventLike = { senderFrame: { url: `${SHELL_APP_ORIGIN}/preferences` } };
    const startHandler = mock.handlers.get(REMOTE_IPC_CHANNELS.START_NATIVE_RECORDING)!;

    // Main rejects consentMode="none" and enableCrossMeetingVoiceprint=true even if renderer bypasses preload
    await assert.rejects(() => Promise.resolve(startHandler(remoteEv, { consentMode: "none" })), /INVALID_INPUT/);
    await assert.rejects(
      () => Promise.resolve(startHandler(remoteEv, { enableCrossMeetingVoiceprint: true })),
      /PERMISSION_DENIED/,
    );

    // Valid call forwards targeted bundle ID & hard-locks enableCrossMeetingVoiceprint=false
    await startHandler(remoteEv, {
      title: "Product Review",
      captureMode: "system_and_mic",
      consentMode: "announced_notice",
      targetProcessBundleId: "com.tencent.meeting",
    });
    assert.equal(startCalls.length, 1);
    assert.deepEqual(startCalls[0], {
      title: "Product Review",
      captureMode: "system_and_mic",
      consentMode: "announced_notice",
      targetProcessBundleId: "com.tencent.meeting",
      enableCrossMeetingVoiceprint: false,
    });

    // One-click copy compliance notice (ZH & EN)
    const zhCopy = (await mock.handlers.get(SHELL_IPC_CHANNELS.COPY_COMPLIANCE_NOTICE)!(shellEv, "zh-CN")) as { ok: boolean; text: string };
    assert.equal(zhCopy.ok, true);
    assert.equal(zhCopy.text, COMPLIANCE_NOTICE_ZH);
    assert.equal(mock.clipboardWrites[0], COMPLIANCE_NOTICE_ZH);

    const enCopy = (await mock.handlers.get(REMOTE_IPC_CHANNELS.COPY_COMPLIANCE_NOTICE)!(remoteEv, "en-US")) as { ok: boolean; text: string };
    assert.equal(enCopy.ok, true);
    assert.equal(enCopy.text, COMPLIANCE_NOTICE_EN);
    assert.equal(mock.clipboardWrites[1], COMPLIANCE_NOTICE_EN);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Phase 3 meeting detection: emits non-intrusive prompt ONLY and NEVER auto-starts recording (PIPL redline)", async () => {
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdb-p3-detect-"));
  try {
    const eventListeners: Array<(ev: EdgeEventMessage) => void> = [];
    let recordingStarts = 0;
    const fakeEdge = {
      isRunning: true,
      dataDir: path.join(userDataDir, "edge"),
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      shutdown: async () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      onEvent: (fn: (ev: EdgeEventMessage) => void) => {
        eventListeners.push(fn);
        return () => {};
      },
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({}),
      startNativeRecording: async () => {
        recordingStarts += 1;
        return { active: true, sessionId: "forbidden", tccPermissionSuspected: false };
      },
    } as unknown as EdgeSupervisor;

    const mock = createMockRuntime({ locale: "zh-CN" });
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(eventListeners.length, 1, "edge event listener must be registered");
    eventListeners[0]!({
      kind: "meeting_detected",
      timestamp: new Date().toISOString(),
      payload: {
        appId: "tencent_meeting",
        appName: "Tencent Meeting",
        processId: 9001,
        bundleOrExe: "com.tencent.meeting",
        audioActive: true,
        autoRecordStarted: false,
      },
    });

    assert.equal(recordingStarts, 0, "MUST NEVER start recording automatically on meeting_detected");
    assert.equal(mock.notifications.length, 1, "must show non-intrusive OS notification prompt");
    assert.ok(mock.notifications[0]!.title.includes("腾讯会议"));
    assert.ok(mock.notifications[0]!.body.includes("不会自动静默录音"));

    // Clicking notification opens /meetings for explicit user confirmation — still ZERO auto-recording
    mock.notifications[0]!.onClick?.();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(recordingStarts, 0, "clicking notification must still require explicit confirmation");
    assert.ok(mock.loadedUrls.some((u) => u.endsWith("/meetings")));
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("Phase 3 streaming upload: replaces fs.readFileSync with openAsBlob + StreamingAudioChunker segments for >threshold files", async () => {
  // Static check: retrySpooledAudio must never call fs.readFileSync
  const mainTs = fs.readFileSync(path.join(desktopSrcDir, "main.ts"), "utf8");
  const retryStart = mainTs.indexOf("private async retrySpooledAudio(");
  const retryEnd = mainTs.indexOf("private async updateLocalCapabilities(", retryStart);
  assert.ok(retryStart > 0 && retryEnd > retryStart);
  const retryBody = mainTs.slice(retryStart, retryEnd);
  assert.equal(retryBody.includes("readFileSync"), false, "retrySpooledAudio must not buffer full audio via fs.readFileSync");
  assert.ok(retryBody.includes("openAsBlob"), "retrySpooledAudio must stream audio via fs.openAsBlob");

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdb-p3-stream-"));
  try {
    const edgeDataDir = path.join(userDataDir, "edge");
    const spoolDir = path.join(edgeDataDir, "recordings", "spool", "local");
    const chunksDir = path.join(edgeDataDir, "recordings", "chunks", "rec-big");
    fs.mkdirSync(spoolDir, { recursive: true });
    fs.mkdirSync(chunksDir, { recursive: true });

    // Simulated large recording (> custom 1024-byte test threshold mimicking >64 MiB cap)
    const bigWav = path.join(spoolDir, "rec-big.wav");
    fs.writeFileSync(bigWav, Buffer.alloc(4096, 0x55));
    const seg0 = path.join(chunksDir, "rec-big-seg-00000.flac");
    const seg1 = path.join(chunksDir, "rec-big-seg-00001.flac");
    fs.writeFileSync(seg0, Buffer.from("fLaC-segment-0"));
    fs.writeFileSync(seg1, Buffer.from("fLaC-segment-1"));

    const uploadedForms: FormData[] = [];
    const uploadedBodies: string[] = [];
    let chunkCalls = 0;
    let deleted = false;
    const fakeEdge = {
      isRunning: true,
      dataDir: edgeDataDir,
      start: async () => ({ status: "ok", protocol_version: 1, app_version: "0.3.0", sidecar_version: "0.3.0", tls_provider: "ring", credential_backend: "file" }),
      shutdown: async () => {},
      onAudioLevel: () => () => {},
      onLocalRunEvent: () => () => {},
      onEvent: () => () => {},
      addServer: async () => ({}),
      setLocalCapabilities: async () => ({}),
      listSpooledAudio: async () => ({
        entries: [{
          id: "rec-big",
          serverId: "local",
          title: "Long Strategy Meeting",
          spaceSlug: "eng",
          mimeType: "audio/wav",
          filename: "rec-big.wav",
          sizeBytes: 4096,
          captureMode: "system_and_mic",
          consentMode: "local_private",
          enableCrossMeetingVoiceprint: false,
          createdAt: new Date().toISOString(),
        }],
      }),
      chunkSpooledAudio: async () => {
        chunkCalls += 1;
        return {
          segments: [
            { segmentSeq: 0, path: seg0, mimeType: "audio/flac", channelLayout: "dual_track_lr", sampleRate: 16000, channels: 2, startMs: 0, endMs: 30000, durationMs: 30000, sizeBytes: 14 },
            { segmentSeq: 1, path: seg1, mimeType: "audio/flac", channelLayout: "dual_track_lr", sampleRate: 16000, channels: 2, startMs: 30000, endMs: 55000, durationMs: 25000, sizeBytes: 14 },
          ],
        };
      },
      deleteSpooledAudio: async () => {
        deleted = true;
        return { deleted: true };
      },
    } as unknown as EdgeSupervisor;

    const mock = createMockRuntime({
      partitionFetch: async (url, init) => {
        if (url.endsWith("/api/v1/extensions/ui-manifest")) {
          return new Response(JSON.stringify({ capabilities: { meetings: true } }), { status: 200 });
        }
        const form = init?.body as FormData;
        uploadedForms.push(form);
        const blob = form.get("file") as Blob;
        uploadedBodies.push(Buffer.from(await blob.arrayBuffer()).toString("utf8"));
        return new Response(JSON.stringify({ id: "mtg-stream-1", status: "transcribing" }), { status: 201 });
      },
    });
    const app = new FDBaseDesktopApp(mock.runtime, {
      userDataDir,
      edgeSupervisor: fakeEdge,
      seedDefaultLocalServer: true,
      audioChunkThresholdBytes: 1024,
    });
    app.start();
    mock.resolveReady();
    await new Promise((r) => setTimeout(r, 25));

    const retry = mock.handlers.get(REMOTE_IPC_CHANNELS.RETRY_SPOOLED_AUDIO)!;
    const remoteEv: IpcMainInvokeEventLike = { senderFrame: { url: "http://127.0.0.1:8080/meetings" } };
    const res = (await retry(remoteEv, "rec-big")) as { ok: boolean; segmentsUploaded?: number };
    assert.equal(res.ok, true);
    assert.equal(res.segmentsUploaded, 2);
    assert.equal(chunkCalls, 1, "must invoke StreamingAudioChunker endpoint when file exceeds threshold");
    assert.equal(uploadedForms.length, 2, "must stream upload each FLAC segment individually");
    assert.equal(deleted, true);

    assert.equal(uploadedForms[0]!.get("segment_seq"), "0");
    assert.equal(uploadedForms[0]!.get("total_segments"), "2");
    assert.equal(uploadedForms[0]!.get("consent_ack"), "true");
    assert.equal(uploadedForms[0]!.get("consent_mode"), "local_private");
    assert.equal(uploadedForms[0]!.get("retention_policy"), "burn_24h");
    assert.equal(uploadedForms[0]!.get("enable_cross_meeting_voiceprint"), "false");
    assert.equal(uploadedForms[1]!.get("segment_seq"), "1");
    assert.equal(uploadedForms[1]!.get("offset_start_ms"), "30000");
    assert.deepEqual(uploadedBodies, ["fLaC-segment-0", "fLaC-segment-1"]);
    assert.equal(fs.existsSync(seg0), false, "temporary segment files must be cleaned up after upload");
    assert.equal(fs.existsSync(seg1), false);
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
