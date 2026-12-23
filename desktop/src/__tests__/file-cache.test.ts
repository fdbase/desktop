import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  buildCacheKey,
  LocalFileCache,
  resolveSameOriginDownloadUrl,
  sanitizeCacheFilename,
} from "../file-cache.js";

test("LocalFileCache sanitizes dangerous filenames while preserving native app extensions", () => {
  assert.equal(sanitizeCacheFilename("../../etc/passwd"), "passwd");
  assert.equal(sanitizeCacheFilename("Q4:报表/财务*2026?.xlsx"), "财务_2026_.xlsx");
  assert.equal(sanitizeCacheFilename(".hidden.pdf"), "hidden.pdf");
  assert.equal(sanitizeCacheFilename(""), "document.bin");
  const longName = `${"a".repeat(200)}.docx`;
  const cleanLong = sanitizeCacheFilename(longName);
  assert.ok(cleanLong.length <= 120);
  assert.ok(cleanLong.endsWith(".docx"));
});

test("resolveSameOriginDownloadUrl enforces strict same-origin and blocks SSRF/credentials", () => {
  assert.equal(
    resolveSameOriginDownloadUrl("/api/v1/spaces/all/file?path=a.pdf", "https://box.fdbase.com"),
    "https://box.fdbase.com/api/v1/spaces/all/file?path=a.pdf",
  );
  assert.equal(
    resolveSameOriginDownloadUrl("https://box.fdbase.com/api/v1/x", "https://box.fdbase.com/"),
    "https://box.fdbase.com/api/v1/x",
  );
  assert.throws(() =>
    resolveSameOriginDownloadUrl("https://evil.example/steal.pdf", "https://box.fdbase.com"),
  );
  assert.throws(() =>
    resolveSameOriginDownloadUrl("file:///etc/passwd", "https://box.fdbase.com"),
  );
  assert.throws(() =>
    resolveSameOriginDownloadUrl("https://user:pass@box.fdbase.com/a", "https://box.fdbase.com"),
  );
});

test("LocalFileCache downloads, serves cache hits, enforces LRU budget, and clears cleanly", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-filecache-"));
  try {
    const cache = new LocalFileCache({
      baseDir: tmpDir,
      maxBytesPerServer: 1024 * 1024, // 1 MiB
      maxSingleFileBytes: 600 * 1024,
    });
    let downloadCount = 0;
    const payloadA = Buffer.alloc(450 * 1024, 0x41);
    const payloadB = Buffer.alloc(450 * 1024, 0x42);
    const payloadC = Buffer.alloc(450 * 1024, 0x43);

    const r1 = await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=a.pdf", filename: "a.pdf", sha256: "a".repeat(32) },
      async () => {
        downloadCount += 1;
        return { ok: true, status: 200, buffer: payloadA };
      },
    );
    assert.equal(r1.fromCache, false);
    assert.equal(downloadCount, 1);
    assert.ok(fs.existsSync(r1.localPath));
    assert.ok(r1.localPath.endsWith("a.pdf"));

    // Second open hits local disk cache without network request
    const r1Hit = await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=a.pdf", filename: "a.pdf", sha256: "a".repeat(32) },
      async () => {
        downloadCount += 1;
        return { ok: true, status: 200, buffer: payloadA };
      },
    );
    assert.equal(r1Hit.fromCache, true);
    assert.equal(downloadCount, 1);

    // Add B (900 KiB total <= 1 MiB) then C (1350 KiB > 1 MiB -> evicts oldest)
    await new Promise((r) => setTimeout(r, 5));
    await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=b.xlsx", filename: "b.xlsx", sha256: "b".repeat(32) },
      async () => ({ ok: true, status: 200, buffer: payloadB }),
    );
    await new Promise((r) => setTimeout(r, 5));
    await cache.ensureCached(
      "srv-1",
      "https://box.fdbase.com",
      { url: "/api/v1/spaces/all/file?path=c.docx", filename: "c.docx", sha256: "c".repeat(32) },
      async () => ({ ok: true, status: 200, buffer: payloadC }),
    );

    const stats = cache.getStats("srv-1");
    assert.equal(stats.fileCount, 2);
    assert.ok(stats.totalBytes <= 1024 * 1024);
    assert.equal(fs.existsSync(r1.localPath), false, "oldest entry A should be LRU evicted");

    // Clear resets stats to 0
    const cleared = cache.clear("srv-1");
    assert.equal(cleared.ok, true);
    assert.equal(cleared.clearedFiles, 2);
    assert.equal(cache.getStats("srv-1").fileCount, 0);
    assert.ok(buildCacheKey("https://box.fdbase.com/x").startsWith("url-"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
