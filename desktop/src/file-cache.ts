import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import type {
  CacheAndOpenFileInput,
  CacheAndOpenFileResult,
  ClearFileCacheResultIPC,
  FileCacheStatsIPC,
} from "./ipc-types.js";

export const DEFAULT_FILE_CACHE_MAX_BYTES = 512 * 1024 * 1024; // 512 MiB per server
export const DEFAULT_FILE_CACHE_MAX_SINGLE_FILE_BYTES = 256 * 1024 * 1024; // 256 MiB per file

const INDEX_FILENAME = ".index.json";
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/g;
const INVALID_FILENAME_CHAR_RE = /[<>:"/\\|?*]/g;

export interface CachedFileIndexEntry {
  readonly key: string;
  readonly filename: string;
  readonly relPath: string;
  readonly sizeBytes: number;
  readonly sha256: string;
  readonly sourceUrl: string;
  readonly lastAccessedAt: number;
}

interface CacheIndexSchema {
  version: 1;
  entries: Record<string, CachedFileIndexEntry>;
}

export interface FileCacheDownloadResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly buffer: Buffer;
}

export type FileCacheDownloader = (url: string) => Promise<FileCacheDownloadResponse>;

export interface LocalFileCacheOptions {
  readonly baseDir: string;
  readonly maxBytesPerServer?: number;
  readonly maxSingleFileBytes?: number;
}

/**
 * Sanitizes an untrusted filename so it is safe on macOS/Windows/Linux filesystems,
 * preserves the file extension for native OS app association (Preview/Excel/Word/etc.),
 * and blocks path traversal or hidden dotfile creation.
 */
export function sanitizeCacheFilename(rawName: string): string {
  const base = path.basename((rawName || "").trim()).replace(CONTROL_CHAR_RE, "");
  const cleaned = base.replace(INVALID_FILENAME_CHAR_RE, "_").replace(/^\.+/, "").trim();
  if (!cleaned || cleaned === "." || cleaned === "..") {
    return "document.bin";
  }
  if (cleaned.length <= 120) {
    return cleaned;
  }
  const ext = path.extname(cleaned).slice(0, 16);
  const stem = cleaned.slice(0, Math.max(1, 120 - ext.length));
  return `${stem}${ext}`;
}

export function sanitizeServerCacheDirName(serverId: string): string {
  const clean = (serverId || "default").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  return clean || "default";
}

export function buildCacheKey(url: string, sha256?: string): string {
  const cleanSha = (sha256 || "").trim().toLowerCase();
  if (/^[a-f0-9]{16,64}$/.test(cleanSha)) {
    return `sha-${cleanSha.slice(0, 32)}`;
  }
  const digest = crypto.createHash("sha256").update(url).digest("hex").slice(0, 24);
  return `url-${digest}`;
}

/**
 * Validates that a download URL belongs strictly to the owning FDBase server origin
 * (prevents SSRF and cross-server cookie/token leakage).
 */
export function resolveSameOriginDownloadUrl(rawUrl: string, serverOrigin: string): string {
  const trimmed = (rawUrl || "").trim();
  if (!trimmed) {
    throw new Error("Download URL must not be empty");
  }
  const expected = new URL(serverOrigin);
  let resolved: URL;
  if (trimmed.startsWith("/")) {
    resolved = new URL(trimmed, expected.origin);
  } else {
    resolved = new URL(trimmed);
  }
  if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
    throw new Error("Only http/https download URLs are permitted");
  }
  if (resolved.username || resolved.password) {
    throw new Error("Embedded credentials in URL are not allowed");
  }
  if (resolved.origin !== expected.origin) {
    throw new Error(`Cross-origin file cache rejected: ${resolved.origin} !== ${expected.origin}`);
  }
  return resolved.toString();
}

/**
 * Content-addressed per-server LRU disk cache for FDBase Desktop.
 * Enables instant reopen of previously viewed Knowledge Base files and native OS app opening
 * (macOS Preview, Excel, Word, Keynote, VS Code, Finder reveal) with strict same-origin isolation.
 */
export class LocalFileCache {
  readonly baseDir: string;
  readonly maxBytesPerServer: number;
  readonly maxSingleFileBytes: number;

  constructor(options: LocalFileCacheOptions) {
    this.baseDir = path.resolve(options.baseDir);
    this.maxBytesPerServer = Math.max(
      1024 * 1024,
      options.maxBytesPerServer ?? DEFAULT_FILE_CACHE_MAX_BYTES,
    );
    this.maxSingleFileBytes = Math.max(
      64 * 1024,
      options.maxSingleFileBytes ?? DEFAULT_FILE_CACHE_MAX_SINGLE_FILE_BYTES,
    );
  }

  private getServerDir(serverId: string): string {
    return path.join(this.baseDir, sanitizeServerCacheDirName(serverId));
  }

  private getIndexPath(serverId: string): string {
    return path.join(this.getServerDir(serverId), INDEX_FILENAME);
  }

  private loadIndex(serverId: string): CacheIndexSchema {
    const idxPath = this.getIndexPath(serverId);
    try {
      if (!fs.existsSync(idxPath)) {
        return { version: 1, entries: {} };
      }
      const parsed = JSON.parse(fs.readFileSync(idxPath, "utf8")) as Partial<CacheIndexSchema>;
      if (parsed && parsed.entries && typeof parsed.entries === "object") {
        return { version: 1, entries: { ...parsed.entries } };
      }
    } catch {
      // Corrupt index resets cleanly.
    }
    return { version: 1, entries: {} };
  }

  private saveIndex(serverId: string, index: CacheIndexSchema): void {
    const dir = this.getServerDir(serverId);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const idxPath = this.getIndexPath(serverId);
    const tmpPath = `${idxPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(index, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, idxPath);
  }

  private evictIfNeeded(serverId: string, index: CacheIndexSchema): void {
    const serverDir = this.getServerDir(serverId);
    const entries = Object.values(index.entries).sort(
      (a, b) => a.lastAccessedAt - b.lastAccessedAt,
    );
    let totalBytes = entries.reduce((sum, item) => sum + item.sizeBytes, 0);
    for (const item of entries) {
      if (totalBytes <= this.maxBytesPerServer) {
        break;
      }
      const absPath = path.resolve(serverDir, item.relPath);
      if (absPath.startsWith(`${serverDir}${path.sep}`)) {
        try {
          fs.rmSync(path.dirname(absPath), { recursive: true, force: true });
        } catch {
          // Ignore individual cleanup failure.
        }
      }
      delete index.entries[item.key];
      totalBytes -= item.sizeBytes;
    }
  }

  async ensureCached(
    serverId: string,
    serverOrigin: string,
    input: CacheAndOpenFileInput,
    downloader: FileCacheDownloader,
  ): Promise<{ localPath: string; fromCache: boolean; sizeBytes: number; sha256: string }> {
    const safeUrl = resolveSameOriginDownloadUrl(input.url, serverOrigin);
    const safeName = sanitizeCacheFilename(input.filename);
    const key = buildCacheKey(safeUrl, input.sha256);
    const serverDir = this.getServerDir(serverId);
    const index = this.loadIndex(serverId);

    const existing = index.entries[key];
    if (existing) {
      const existingAbs = path.resolve(serverDir, existing.relPath);
      if (existingAbs.startsWith(`${serverDir}${path.sep}`) && fs.existsSync(existingAbs)) {
        const stat = fs.statSync(existingAbs);
        if (stat.isFile()) {
          index.entries[key] = { ...existing, lastAccessedAt: Date.now() };
          this.saveIndex(serverId, index);
          return {
            localPath: existingAbs,
            fromCache: true,
            sizeBytes: stat.size,
            sha256: existing.sha256,
          };
        }
      }
      delete index.entries[key];
    }

    const res = await downloader(safeUrl);
    if (!res.ok) {
      throw new Error(`Failed to fetch file (HTTP ${res.status})`);
    }
    if (res.buffer.length > this.maxSingleFileBytes) {
      throw new Error(
        `File exceeds desktop cache single-file limit (${Math.round(this.maxSingleFileBytes / (1024 * 1024))} MiB)`,
      );
    }

    const computedSha = crypto.createHash("sha256").update(res.buffer).digest("hex");
    const entryDir = path.join(serverDir, key);
    fs.mkdirSync(entryDir, { recursive: true, mode: 0o700 });
    const targetPath = path.join(entryDir, safeName);
    const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, res.buffer, { mode: 0o600 });
    fs.renameSync(tmpPath, targetPath);

    index.entries[key] = {
      key,
      filename: safeName,
      relPath: path.join(key, safeName),
      sizeBytes: res.buffer.length,
      sha256: computedSha,
      sourceUrl: safeUrl,
      lastAccessedAt: Date.now(),
    };
    this.evictIfNeeded(serverId, index);
    this.saveIndex(serverId, index);

    return {
      localPath: targetPath,
      fromCache: false,
      sizeBytes: res.buffer.length,
      sha256: computedSha,
    };
  }

  getStats(serverId?: string): FileCacheStatsIPC {
    if (serverId) {
      const serverDir = this.getServerDir(serverId);
      const index = this.loadIndex(serverId);
      let fileCount = 0;
      let totalBytes = 0;
      for (const item of Object.values(index.entries)) {
        const abs = path.resolve(serverDir, item.relPath);
        if (abs.startsWith(`${serverDir}${path.sep}`) && fs.existsSync(abs)) {
          fileCount += 1;
          totalBytes += item.sizeBytes;
        }
      }
      return {
        fileCount,
        totalBytes,
        maxBytes: this.maxBytesPerServer,
        cacheDir: serverDir,
      };
    }

    let fileCount = 0;
    let totalBytes = 0;
    if (fs.existsSync(this.baseDir)) {
      for (const entry of fs.readdirSync(this.baseDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const sub = this.getStats(entry.name);
        fileCount += sub.fileCount;
        totalBytes += sub.totalBytes;
      }
    }
    return {
      fileCount,
      totalBytes,
      maxBytes: this.maxBytesPerServer,
      cacheDir: this.baseDir,
    };
  }

  clear(serverId?: string): ClearFileCacheResultIPC {
    const before = this.getStats(serverId);
    const target = serverId ? this.getServerDir(serverId) : this.baseDir;
    try {
      if (fs.existsSync(target)) {
        fs.rmSync(target, { recursive: true, force: true });
      }
    } catch {
      // Best-effort cleanup.
    }
    return {
      ok: true,
      clearedFiles: before.fileCount,
      freedBytes: before.totalBytes,
    };
  }
}

export type CacheAndOpenResult = CacheAndOpenFileResult;
