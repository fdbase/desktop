import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  DEFAULT_AUDIO_SPOOL_MAX_BYTES,
  extensionForAudioMime,
  MeetingAudioSpool,
  sanitizeSpoolServerId,
} from "../audio-spool.js";

test("MeetingAudioSpool saves, lists newest-first, reads bytes, deletes, and clears server cleanly", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-audio-spool-"));
  try {
    const spool = new MeetingAudioSpool({ baseDir: tmpDir });
    const bytesA = Buffer.from("RIFF-fake-wav-payload-alpha", "utf8");
    const bytesB = Buffer.from("WEBM-fake-opus-payload-beta", "utf8");

    const entryA = spool.saveRecording("srv-prod-1", {
      id: "rec_alpha_01",
      title: "Q4 Architecture Sync",
      spaceSlug: "engineering",
      mimeType: "audio/wav",
      audioBase64: bytesA.toString("base64"),
      durationMs: 12_345,
      captureMode: "mic",
    });

    const entryB = spool.saveRecording("srv-prod-1", {
      title: "Customer Demo Dual Track",
      spaceSlug: "sales",
      mimeType: "audio/webm;codecs=opus",
      audioBase64: `data:audio/webm;base64,${bytesB.toString("base64")}`,
      durationMs: 45_000,
      captureMode: "system_and_mic",
    });

    assert.equal(entryA.id, "rec_alpha_01");
    assert.equal(entryA.filename, "rec_alpha_01.wav");
    assert.equal(entryA.sizeBytes, bytesA.length);
    assert.equal(entryA.captureMode, "mic");
    assert.equal(entryA.spaceSlug, "engineering");

    assert.ok(entryB.id.startsWith("rec-"));
    assert.ok(entryB.filename.endsWith(".webm"));
    assert.equal(entryB.sizeBytes, bytesB.length);
    assert.equal(entryB.captureMode, "system_and_mic");

    // Verify private 0700/0600 permissions on POSIX
    if (process.platform !== "win32") {
      const serverDir = path.join(tmpDir, "srv-prod-1");
      const dirMode = fs.statSync(serverDir).mode & 0o777;
      const audioMode = fs.statSync(path.join(serverDir, entryA.filename)).mode & 0o777;
      const metaMode = fs.statSync(path.join(serverDir, `${entryA.id}.json`)).mode & 0o777;
      assert.equal(dirMode, 0o700);
      assert.equal(audioMode, 0o600);
      assert.equal(metaMode, 0o600);
    }

    // List returns newest first
    const listed = spool.listRecordings("srv-prod-1");
    assert.equal(listed.length, 2);
    assert.equal(listed[0]?.id, entryB.id);
    assert.equal(listed[1]?.id, entryA.id);

    // Other server is isolated
    assert.deepEqual(spool.listRecordings("srv-other"), []);

    // Read bytes matches exact buffer
    const readA = spool.readRecordingBytes("srv-prod-1", entryA.id);
    assert.ok(readA);
    assert.equal(readA.entry.title, "Q4 Architecture Sync");
    assert.deepEqual(readA.buffer, bytesA);

    const readB = spool.readRecordingBytes("srv-prod-1", entryB.id);
    assert.ok(readB);
    assert.deepEqual(readB.buffer, bytesB);

    // Delete removes both audio and metadata files
    assert.equal(spool.deleteRecording("srv-prod-1", entryA.id), true);
    assert.equal(spool.deleteRecording("srv-prod-1", entryA.id), false);
    assert.equal(spool.readRecordingBytes("srv-prod-1", entryA.id), null);
    assert.equal(fs.existsSync(path.join(tmpDir, "srv-prod-1", entryA.filename)), false);
    assert.equal(fs.existsSync(path.join(tmpDir, "srv-prod-1", `${entryA.id}.json`)), false);
    assert.equal(spool.listRecordings("srv-prod-1").length, 1);

    // Clear server removes remaining recordings and returns count
    const clearedCount = spool.clearServer("srv-prod-1");
    assert.equal(clearedCount, 1);
    assert.deepEqual(spool.listRecordings("srv-prod-1"), []);
    assert.equal(spool.clearServer("srv-prod-1"), 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MeetingAudioSpool enforces max recording size guard and rejects empty/invalid base64", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-audio-spool-size-"));
  try {
    assert.equal(DEFAULT_AUDIO_SPOOL_MAX_BYTES, 150 * 1024 * 1024);

    const spool = new MeetingAudioSpool({
      baseDir: tmpDir,
      maxRecordingBytes: 1024, // 1 KiB limit for fast test
    });

    const exact = Buffer.alloc(1024, 0x2a);
    const saved = spool.saveRecording("srv-1", {
      title: "Exact Boundary",
      mimeType: "audio/webm",
      audioBase64: exact.toString("base64"),
    });
    assert.equal(saved.sizeBytes, 1024);

    const oversized = Buffer.alloc(1025, 0x2b);
    assert.throws(
      () =>
        spool.saveRecording("srv-1", {
          title: "Too Large",
          mimeType: "audio/webm",
          audioBase64: oversized.toString("base64"),
        }),
      /exceeds maximum spool size/i,
    );

    assert.throws(
      () =>
        spool.saveRecording("srv-1", {
          title: "Empty",
          mimeType: "audio/webm",
          audioBase64: "",
        }),
      /must not be empty/i,
    );

    assert.throws(
      () =>
        spool.saveRecording("srv-1", {
          title: "Malformed",
          mimeType: "audio/webm",
          audioBase64: "!!!not-base64!!!",
        }),
      /Invalid base64/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MeetingAudioSpool blocks path traversal in serverId, recording id, and symlinked spool files", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-audio-spool-sec-"));
  try {
    const spool = new MeetingAudioSpool({ baseDir: tmpDir });
    const sampleB64 = Buffer.from("safe-audio-data").toString("base64");

    // Traversal in serverId rejected across all operations
    for (const badServer of ["", "   ", "..", "../escape", "a/b", "a\\b", ".hidden", "srv\u0000x"]) {
      assert.throws(() => sanitizeSpoolServerId(badServer));
      assert.throws(() =>
        spool.saveRecording(badServer, {
          title: "Bad Server",
          mimeType: "audio/webm",
          audioBase64: sampleB64,
        }),
      );
      assert.throws(() => spool.listRecordings(badServer));
      assert.throws(() => spool.readRecordingBytes(badServer, "valid-id"));
      assert.throws(() => spool.deleteRecording(badServer, "valid-id"));
      assert.throws(() => spool.clearServer(badServer));
    }

    // Traversal in recording id rejected on save and ignored safely on read/delete
    for (const badId of ["../secret", "..", ".hidden", "a/b", "a\\b", "id.with.dot", "id\u00001"]) {
      assert.throws(() =>
        spool.saveRecording("srv-safe", {
          id: badId,
          title: "Bad ID",
          mimeType: "audio/webm",
          audioBase64: sampleB64,
        }),
      );
      assert.equal(spool.readRecordingBytes("srv-safe", badId), null);
      assert.equal(spool.deleteRecording("srv-safe", badId), false);
    }

    // Symlink escape inside serverDir is refused
    const entry = spool.saveRecording("srv-safe", {
      id: "rec-legit",
      title: "Legit",
      mimeType: "audio/webm",
      audioBase64: sampleB64,
    });
    const outsideSecret = path.join(tmpDir, "outside-secret.txt");
    fs.writeFileSync(outsideSecret, "TOP_SECRET");
    const serverDir = path.join(tmpDir, "srv-safe");
    const audioFile = path.join(serverDir, entry.filename);
    fs.unlinkSync(audioFile);
    fs.symlinkSync(outsideSecret, audioFile);

    assert.equal(spool.readRecordingBytes("srv-safe", "rec-legit"), null);
    assert.deepEqual(spool.listRecordings("srv-safe"), []);

    // Extension mapping sanity
    assert.equal(extensionForAudioMime("audio/wav"), ".wav");
    assert.equal(extensionForAudioMime("audio/webm;codecs=opus"), ".webm");
    assert.equal(extensionForAudioMime("audio/mp4"), ".m4a");
    assert.equal(extensionForAudioMime("application/octet-stream"), ".webm");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
