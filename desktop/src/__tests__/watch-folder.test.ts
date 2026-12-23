import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  DEFAULT_MAX_WATCH_FILE_BYTES,
  DEFAULT_WATCH_DEBOUNCE_MS,
  detectWatchFileMimeType,
  normalizeRemotePrefix,
  shouldIgnoreWatchPath,
  uploadFileToSpaceVFS,
  WatchFolderManager,
  type WatchFolderConfig,
} from "../watch-folder.js";

interface RecordedUpload {
  serverId: string;
  spaceSlug: string;
  relPath: string;
  filename: string;
  content: string;
  size: number;
  mimeType: string;
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 3_000,
  intervalMs = 20,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Condition not met within ${timeoutMs}ms`);
}

test("shouldIgnoreWatchPath and helpers enforce security, noise, and prefix rules", () => {
  // Sensitive & noisy paths MUST be ignored
  assert.equal(shouldIgnoreWatchPath(".git/config"), true);
  assert.equal(shouldIgnoreWatchPath("sub/.git/HEAD"), true);
  assert.equal(shouldIgnoreWatchPath("node_modules/pkg/index.js"), true);
  assert.equal(shouldIgnoreWatchPath("docs/node_modules/a.txt"), true);
  assert.equal(shouldIgnoreWatchPath(".DS_Store"), true);
  assert.equal(shouldIgnoreWatchPath("nested/.DS_Store"), true);
  assert.equal(shouldIgnoreWatchPath("Thumbs.db"), true);
  assert.equal(shouldIgnoreWatchPath("report.tmp"), true);
  assert.equal(shouldIgnoreWatchPath("notes.md.swp"), true);
  assert.equal(shouldIgnoreWatchPath("~$Quarterly.docx"), true);
  assert.equal(shouldIgnoreWatchPath(".env"), true);
  assert.equal(shouldIgnoreWatchPath(".env.local"), true);
  assert.equal(shouldIgnoreWatchPath(".env.production"), true);
  assert.equal(shouldIgnoreWatchPath("certs/tls.pem"), true);
  assert.equal(shouldIgnoreWatchPath("certs/private.key"), true);
  assert.equal(shouldIgnoreWatchPath("keys/id_rsa"), true);
  assert.equal(shouldIgnoreWatchPath("keys/id_rsa.pub"), true);
  assert.equal(shouldIgnoreWatchPath("keys/id_ed25519"), true);
  assert.equal(shouldIgnoreWatchPath("keys/id_ed25519.pub"), true);
  assert.equal(shouldIgnoreWatchPath(".hidden-dir/doc.md"), true);
  assert.equal(shouldIgnoreWatchPath("a/.vscode/settings.json"), true);
  assert.equal(shouldIgnoreWatchPath("credentials.json"), true);
  assert.equal(shouldIgnoreWatchPath("../escape.md"), true);

  // Legitimate business documents MUST NOT be ignored
  assert.equal(shouldIgnoreWatchPath("README.md"), false);
  assert.equal(shouldIgnoreWatchPath("finance/Q4 财务报告.pdf"), false);
  assert.equal(shouldIgnoreWatchPath("guides/env-setup.md"), false);
  assert.equal(shouldIgnoreWatchPath("notes/key-decisions.docx"), false);
  assert.equal(shouldIgnoreWatchPath("sheets/budget.xlsx"), false);

  // Prefix & MIME helpers
  assert.equal(normalizeRemotePrefix(" /synced/docs/ "), "synced/docs");
  assert.equal(normalizeRemotePrefix("nested\\team"), "nested/team");
  assert.equal(normalizeRemotePrefix("   "), "");
  assert.throws(() => normalizeRemotePrefix("../escape"));
  assert.equal(detectWatchFileMimeType("doc.pdf"), "application/pdf");
  assert.equal(detectWatchFileMimeType("notes.md"), "text/markdown; charset=utf-8");
  assert.equal(detectWatchFileMimeType("archive.unknownext"), "application/octet-stream");
  assert.equal(DEFAULT_WATCH_DEBOUNCE_MS, 800);
  assert.equal(DEFAULT_MAX_WATCH_FILE_BYTES, 50 * 1024 * 1024);
});

test("WatchFolderManager persists config atomically (0600) and supports CRUD + server filtering", () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-watch-crud-"));
  const dirA = path.join(tmpBase, "folder-a");
  const dirB = path.join(tmpBase, "folder-b");
  fs.mkdirSync(dirA);
  fs.mkdirSync(dirB);
  const configPath = path.join(tmpBase, "userData", "watch-folders.json");

  const statusEvents: WatchFolderConfig[][] = [];
  const noopUploader = async () => {};

  const mgr = new WatchFolderManager({
    configPath,
    uploader: noopUploader,
    onStatusChange: (configs) => {
      statusEvents.push([...configs]);
    },
  });

  try {
    const addedA = mgr.add({
      serverId: "srv-1",
      localDir: dirA,
      spaceSlug: "org-all",
      remotePrefix: "/hot-sync/team-a/",
    });
    const addedB = mgr.add({
      serverId: "srv-2",
      localDir: dirB,
      spaceSlug: "finance",
    });

    assert.equal(addedA.serverId, "srv-1");
    assert.equal(addedA.localDir, fs.realpathSync(dirA));
    assert.equal(addedA.spaceSlug, "org-all");
    assert.equal(addedA.remotePrefix, "hot-sync/team-a");
    assert.equal(addedA.enabled, true);
    assert.equal(addedA.syncedCount, 0);
    assert.equal(addedA.watching, false);

    assert.equal(mgr.list().length, 2);
    assert.equal(mgr.list("srv-1").length, 1);
    assert.equal(mgr.list("srv-2").length, 1);

    // Duplicate registration rejected
    assert.throws(() =>
      mgr.add({
        serverId: "srv-1",
        localDir: dirA,
        spaceSlug: "org-all",
        remotePrefix: "hot-sync/team-a",
      }),
    );

    // Invalid / root / nonexistent directories rejected
    assert.throws(() =>
      mgr.add({
        serverId: "srv-1",
        localDir: path.join(tmpBase, "does-not-exist"),
        spaceSlug: "org-all",
      }),
    );
    assert.throws(() =>
      mgr.add({
        serverId: "srv-1",
        localDir: path.parse(tmpBase).root,
        spaceSlug: "org-all",
      }),
    );

    // Verify 0600 permissions on POSIX
    if (process.platform !== "win32") {
      const mode = fs.statSync(configPath).mode & 0o777;
      assert.equal(mode, 0o600);
    }

    // Reload from disk in a fresh manager instance
    const mgrReloaded = new WatchFolderManager({
      configPath,
      uploader: noopUploader,
    });
    assert.equal(mgrReloaded.list().length, 2);
    assert.equal(mgrReloaded.get(addedA.id)?.remotePrefix, "hot-sync/team-a");

    // Toggle enabled + remove
    const disabled = mgr.setEnabled(addedB.id, false);
    assert.equal(disabled?.enabled, false);
    assert.equal(mgr.remove(addedB.id), true);
    assert.equal(mgr.remove("missing-id"), false);
    assert.equal(mgr.list().length, 1);
    assert.ok(statusEvents.length >= 4);
  } finally {
    mgr.stopAll();
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("WatchFolderManager syncNow enforces ignore list, 50MiB/max cap, symlink escape jail, SHA-256 dedup, and error recovery", async () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-watch-scan-"));
  const watchDir = path.join(tmpBase, "watched");
  const outsideDir = path.join(tmpBase, "outside-secret");
  fs.mkdirSync(watchDir);
  fs.mkdirSync(outsideDir);
  const configPath = path.join(tmpBase, "watch-folders.json");

  // Legitimate files
  fs.writeFileSync(path.join(watchDir, "welcome.md"), "# Welcome\n", "utf8");
  fs.mkdirSync(path.join(watchDir, "nested"));
  fs.writeFileSync(path.join(watchDir, "nested", "spec.txt"), "v1 spec", "utf8");

  // Ignored noisy & sensitive files/dirs
  fs.mkdirSync(path.join(watchDir, ".git"));
  fs.writeFileSync(path.join(watchDir, ".git", "config"), "[core]\n", "utf8");
  fs.mkdirSync(path.join(watchDir, "node_modules", "leftpad"), { recursive: true });
  fs.writeFileSync(path.join(watchDir, "node_modules", "leftpad", "index.js"), "module.exports = 1;", "utf8");
  fs.mkdirSync(path.join(watchDir, ".hidden"));
  fs.writeFileSync(path.join(watchDir, ".hidden", "secret.txt"), "hidden dir file", "utf8");
  fs.writeFileSync(path.join(watchDir, ".env"), "API_KEY=supersecret", "utf8");
  fs.writeFileSync(path.join(watchDir, ".env.local"), "TOKEN=abc", "utf8");
  fs.writeFileSync(path.join(watchDir, "private.key"), "PRIVATE KEY", "utf8");
  fs.writeFileSync(path.join(watchDir, "cert.pem"), "CERT", "utf8");
  fs.writeFileSync(path.join(watchDir, "id_rsa"), "SSH KEY", "utf8");
  fs.writeFileSync(path.join(watchDir, "id_ed25519"), "ED25519 KEY", "utf8");
  fs.writeFileSync(path.join(watchDir, ".DS_Store"), "mac junk", "utf8");
  fs.writeFileSync(path.join(watchDir, "Thumbs.db"), "win junk", "utf8");
  fs.writeFileSync(path.join(watchDir, "draft.tmp"), "temp", "utf8");
  fs.writeFileSync(path.join(watchDir, "notes.swp"), "swap", "utf8");
  fs.writeFileSync(path.join(watchDir, "~$Report.docx"), "lock", "utf8");

  // Oversized file (test with custom 1 KiB ceiling so test stays fast)
  fs.writeFileSync(path.join(watchDir, "huge.bin"), Buffer.alloc(2048, 0x58));

  // Symlink escape pointing OUTSIDE watchDir -> MUST be hard-blocked!
  const outsideFile = path.join(outsideDir, "secret.txt");
  fs.writeFileSync(outsideFile, "TOP SECRET OUTSIDE", "utf8");
  fs.symlinkSync(outsideFile, path.join(watchDir, "escaped-link.txt"));

  // Symlink to outside directory -> MUST be hard-blocked!
  fs.symlinkSync(outsideDir, path.join(watchDir, "escaped-dir"));

  // Internal symlink pointing to sensitive .env inside watchDir -> MUST be hard-blocked!
  fs.symlinkSync(path.join(watchDir, ".env"), path.join(watchDir, "innocent-alias.txt"));

  const uploads: RecordedUpload[] = [];
  let failNextSpec = false;

  const mgr = new WatchFolderManager({
    configPath,
    maxFileBytes: 1024, // 1 KiB limit for fast oversized-file testing
    uploader: async (serverId, spaceSlug, relPath, filename, buffer, mimeType) => {
      if (failNextSpec && filename === "spec.txt") {
        failNextSpec = false;
        throw new Error("Simulated network timeout");
      }
      uploads.push({
        serverId,
        spaceSlug,
        relPath,
        filename,
        content: buffer.toString("utf8"),
        size: buffer.length,
        mimeType,
      });
    },
  });

  try {
    const folder = mgr.add({
      serverId: "srv-alpha",
      localDir: watchDir,
      spaceSlug: "engineering",
      remotePrefix: "inbox",
    });

    // 1) Initial incremental scan uploads ONLY the 2 safe files
    const res1 = await mgr.syncNow(folder.id);
    assert.equal(res1.ok, true);
    assert.equal(res1.uploaded, 2);
    assert.equal(res1.failed, 0);
    assert.equal(res1.errors.length, 0);
    assert.deepEqual(
      uploads.map((u) => u.relPath).sort(),
      ["inbox/nested/spec.txt", "inbox/welcome.md"],
    );
    assert.equal(mgr.get(folder.id)?.syncedCount, 2);
    assert.ok(mgr.get(folder.id)?.lastSyncedAt);

    // 2) Second scan with zero content changes (even after mtime touch) -> 0 uploads (SHA-256 dedup!)
    const now = new Date();
    fs.utimesSync(path.join(watchDir, "welcome.md"), now, new Date(now.getTime() + 5000));
    const res2 = await mgr.syncNow(folder.id);
    assert.equal(res2.ok, true);
    assert.equal(res2.uploaded, 0);
    assert.equal(uploads.length, 2);

    // 3) Modify spec.txt and fail upload once -> hash NOT cached, lastError recorded, retry succeeds!
    fs.writeFileSync(path.join(watchDir, "nested", "spec.txt"), "v2 spec updated", "utf8");
    failNextSpec = true;
    const res3 = await mgr.syncNow(folder.id);
    assert.equal(res3.ok, false);
    assert.equal(res3.uploaded, 0);
    assert.equal(res3.failed, 1);
    assert.ok(res3.errors[0]?.includes("Simulated network timeout"));
    assert.ok(mgr.get(folder.id)?.lastError?.includes("Simulated network timeout"));

    // 4) Retry syncNow -> uploads v2 cleanly and clears lastError
    const res4 = await mgr.syncNow(folder.id);
    assert.equal(res4.ok, true);
    assert.equal(res4.uploaded, 1);
    assert.equal(res4.failed, 0);
    assert.equal(mgr.get(folder.id)?.lastError, undefined);
    assert.equal(mgr.get(folder.id)?.syncedCount, 3);
    assert.equal(uploads[uploads.length - 1]?.content, "v2 spec updated");

    // 5) Missing folder id returns clean error result without throwing
    const missing = await mgr.syncNow("non-existent-id");
    assert.equal(missing.ok, false);
    assert.equal(missing.failed, 1);
  } finally {
    mgr.stopAll();
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("WatchFolderManager debounces live writes, deduplicates identical rewrites, and tears down cleanly", async () => {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-watch-live-"));
  const dir1 = path.join(tmpBase, "live-1");
  const dir2 = path.join(tmpBase, "live-2");
  fs.mkdirSync(dir1);
  fs.mkdirSync(dir2);
  const configPath = path.join(tmpBase, "watch-folders.json");

  const uploads: RecordedUpload[] = [];
  const mgr = new WatchFolderManager({
    configPath,
    debounceMs: 80,
    uploader: async (serverId, spaceSlug, relPath, filename, buffer, mimeType) => {
      uploads.push({
        serverId,
        spaceSlug,
        relPath,
        filename,
        content: buffer.toString("utf8"),
        size: buffer.length,
        mimeType,
      });
    },
  });

  try {
    const f1 = mgr.add({ serverId: "srv-1", localDir: dir1, spaceSlug: "all" });
    const f2 = mgr.add({ serverId: "srv-2", localDir: dir2, spaceSlug: "ops" });

    mgr.startAll();
    assert.equal(mgr.get(f1.id)?.watching, true);
    assert.equal(mgr.get(f2.id)?.watching, true);

    // Allow macOS FSEvents stream to finish asynchronous kernel registration before first write.
    await new Promise((r) => setTimeout(r, 120));

    // Burst of rapid writes to the same file -> debounced into a single upload of final content
    const notePath = path.join(dir1, "meeting-notes.md");
    fs.writeFileSync(notePath, "draft 1", "utf8");
    fs.writeFileSync(notePath, "draft 2", "utf8");
    fs.writeFileSync(notePath, "final note content", "utf8");

    // Also drop an ignored file -> MUST NOT trigger any upload
    fs.writeFileSync(path.join(dir1, ".env"), "SECRET=1", "utf8");
    fs.writeFileSync(path.join(dir1, "scratch.tmp"), "ignore me", "utf8");

    await waitForCondition(() => uploads.length >= 1, 3_000);
    // Give any stray events a moment to settle
    await new Promise((r) => setTimeout(r, 180));

    assert.equal(uploads.length, 1);
    assert.equal(uploads[0]?.relPath, "meeting-notes.md");
    assert.equal(uploads[0]?.content, "final note content");

    // Identical second write -> SHA-256 dedup skips redundant upload!
    fs.writeFileSync(notePath, "final note content", "utf8");
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(uploads.length, 1, "identical content rewrite must be deduplicated");

    // Modified write -> triggers exactly 1 new upload
    fs.writeFileSync(notePath, "updated note content v2", "utf8");
    await waitForCondition(() => uploads.length >= 2, 3_000);
    assert.equal(uploads.length, 2);
    assert.equal(uploads[1]?.content, "updated note content v2");

    // Per-server offboarding kill switch stops ONLY srv-1 watchers
    const stoppedCount = mgr.stopForServer("srv-1");
    assert.equal(stoppedCount, 1);
    assert.equal(mgr.get(f1.id)?.watching, false);
    assert.equal(mgr.get(f2.id)?.watching, true);

    // Writes to stopped srv-1 folder no longer trigger uploads
    fs.writeFileSync(path.join(dir1, "after-stop.md"), "should not upload", "utf8");
    await new Promise((r) => setTimeout(r, 180));
    assert.equal(uploads.length, 2);

    // stopAll cleans up remaining watcher & timers with zero hanging handles
    mgr.stopAll();
    assert.equal(mgr.get(f2.id)?.watching, false);
  } finally {
    mgr.stopAll();
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});

test("uploadFileToSpaceVFS executes 3-step chunked upload and handles 503 text fallback", async () => {
  const calls: { method: string; url: string; bodyLen: number }[] = [];
  const payload = Buffer.from("0123456789abcdefghij", "utf8"); // 20 bytes

  await uploadFileToSpaceVFS({
    serverOrigin: "https://box.fdbase.com/ignored-path",
    spaceSlug: "org-all",
    relPath: "synced/demo.txt",
    buffer: payload,
    mimeType: "text/plain; charset=utf-8",
    fetchImpl: async (url, init) => {
      const method = init?.method ?? "GET";
      const bodyLen =
        typeof init?.body === "string"
          ? Buffer.byteLength(init.body)
          : init?.body
            ? init.body.byteLength
            : 0;
      calls.push({ method, url, bodyLen });

      if (url.endsWith("/uploads/init")) {
        return {
          ok: true,
          status: 201,
          text: async () => "",
          json: async () => ({
            upload_id: "upl-123",
            part_size_bytes: 8,
            total_parts: 3,
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () => "",
        json: async () => ({}),
      };
    },
  });

  assert.equal(calls.length, 5);
  assert.equal(calls[0]?.method, "POST");
  assert.equal(calls[0]?.url, "https://box.fdbase.com/api/v1/spaces/org-all/uploads/init");
  assert.equal(calls[1]?.method, "PUT");
  assert.equal(calls[1]?.url, "https://box.fdbase.com/api/v1/spaces/org-all/uploads/upl-123/parts/0");
  assert.equal(calls[1]?.bodyLen, 8);
  assert.equal(calls[2]?.url, "https://box.fdbase.com/api/v1/spaces/org-all/uploads/upl-123/parts/1");
  assert.equal(calls[2]?.bodyLen, 8);
  assert.equal(calls[3]?.url, "https://box.fdbase.com/api/v1/spaces/org-all/uploads/upl-123/parts/2");
  assert.equal(calls[3]?.bodyLen, 4);
  assert.equal(calls[4]?.method, "POST");
  assert.equal(calls[4]?.url, "https://box.fdbase.com/api/v1/spaces/org-all/uploads/upl-123/complete");

  // 503 fallback to PUT /api/v1/spaces/{slug}/file for text files
  const fallbackCalls: string[] = [];
  await uploadFileToSpaceVFS({
    serverOrigin: "https://box.fdbase.com",
    spaceSlug: "org-all",
    relPath: "notes/hello.md",
    buffer: Buffer.from("# Hello", "utf8"),
    mimeType: "text/markdown; charset=utf-8",
    fetchImpl: async (url, init) => {
      fallbackCalls.push(`${init?.method} ${url}`);
      if (url.endsWith("/uploads/init")) {
        return { ok: false, status: 503, text: async () => "kb vfs service unavailable", json: async () => ({}) };
      }
      return { ok: true, status: 200, text: async () => "", json: async () => ({}) };
    },
  });
  assert.deepEqual(fallbackCalls, [
    "POST https://box.fdbase.com/api/v1/spaces/org-all/uploads/init",
    "PUT https://box.fdbase.com/api/v1/spaces/org-all/file",
  ]);
});
