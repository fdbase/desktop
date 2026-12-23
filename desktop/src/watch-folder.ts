import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { assertNoTraversalOrControlChars, isPathWithinRoot, isSensitivePathSegment } from "./task-executor.js";

export const DEFAULT_WATCH_DEBOUNCE_MS = 800;
export const DEFAULT_MAX_WATCH_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB
export const WATCH_FOLDERS_FILENAME = "watch-folders.json";

const DEFAULT_MAX_SCAN_DEPTH = 32;
const DEFAULT_UPLOAD_PART_BYTES = 5 * 1024 * 1024; // 5 MiB
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const SPACE_SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

const IGNORED_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".azure",
  ".gcloud",
  ".git-credentials",
  ".fdbase",
  "__pycache__",
  ".svn",
  ".hg",
]);

const IGNORED_EXACT_FILENAMES = new Set([
  ".ds_store",
  "thumbs.db",
  "desktop.ini",
  ".env",
  ".envrc",
  ".master.key",
  "master.key",
  "secret.key",
  "auth.json",
  "tokens.json",
  "oauth_creds.json",
  "authorized_keys",
  "known_hosts",
  "credentials.json",
  "application_default_credentials.json",
  ".netrc",
  ".npmrc",
  ".pypirc",
  ".git-credentials",
  "kubeconfig",
  "shadow",
  "passwd",
  "htpasswd",
  ".htpasswd",
]);

const IGNORED_FILE_PREFIXES = [".env", "~$", ".#", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"];

const IGNORED_FILE_SUFFIXES = [
  ".tmp",
  ".swp",
  ".swo",
  ".swn",
  ".part",
  ".crdownload",
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".kdbx",
  ".keystore",
  ".jks",
];

const MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".md": "text/markdown; charset=utf-8",
  ".markdown": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".csv": "text/csv; charset=utf-8",
  ".tsv": "text/tab-separated-values; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".yaml": "application/yaml; charset=utf-8",
  ".yml": "application/yaml; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".ts": "text/typescript; charset=utf-8",
  ".tsx": "text/typescript; charset=utf-8",
  ".py": "text/x-python; charset=utf-8",
  ".go": "text/x-go; charset=utf-8",
  ".sql": "application/sql; charset=utf-8",
  ".pdf": "application/pdf",
  ".doc": "application/msword",
  ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  ".xls": "application/vnd.ms-excel",
  ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ".ppt": "application/vnd.ms-powerpoint",
  ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".m4a": "audio/mp4",
  ".webm": "video/webm",
  ".mp4": "video/mp4",
  ".zip": "application/zip",
};

export interface WatchFolderConfig {
  readonly id: string;
  readonly serverId: string;
  readonly localDir: string;
  readonly spaceSlug: string;
  readonly remotePrefix: string;
  readonly enabled: boolean;
  readonly createdAt: string;
  readonly lastSyncedAt?: string;
  readonly syncedCount: number;
  readonly lastError?: string;
  readonly watching?: boolean;
}

export interface AddWatchFolderInput {
  readonly serverId: string;
  readonly localDir: string;
  readonly spaceSlug: string;
  readonly remotePrefix?: string;
  readonly enabled?: boolean;
}

export interface WatchFolderSyncResult {
  readonly ok: boolean;
  readonly uploaded: number;
  readonly skipped: number;
  readonly failed: number;
  readonly errors: readonly string[];
}

export type WatchFolderUploader = (
  serverId: string,
  spaceSlug: string,
  relPath: string,
  filename: string,
  buffer: Buffer,
  mimeType: string,
) => Promise<void>;

export interface WatchFolderManagerOptions {
  /** Absolute path to the persisted config JSON file (e.g. `<userData>/watch-folders.json`). */
  readonly configPath: string;
  /** Injected upload handler; keeps this engine decoupled from Electron/session APIs. */
  readonly uploader: WatchFolderUploader;
  /** Optional listener notified whenever configs, watching flags, or sync status change. */
  readonly onStatusChange?: (configs: readonly WatchFolderConfig[]) => void;
  /** Per-file debounce interval in ms (default 800ms). */
  readonly debounceMs?: number;
  /** Maximum individual file size in bytes (default 50 MiB). */
  readonly maxFileBytes?: number;
  /** Optional logger for non-fatal watcher diagnostics. */
  readonly logger?: (level: "info" | "warn" | "error", message: string) => void;
}

export interface SpaceUploadFetchResponseLike {
  readonly ok: boolean;
  readonly status: number;
  text(): Promise<string>;
  json(): Promise<unknown>;
}

export type SpaceUploadFetchLike = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array | Buffer;
  },
) => Promise<SpaceUploadFetchResponseLike>;

interface PersistedWatchFolderConfig {
  id: string;
  serverId: string;
  localDir: string;
  spaceSlug: string;
  remotePrefix: string;
  enabled: boolean;
  createdAt: string;
  lastSyncedAt?: string;
  syncedCount: number;
  lastError?: string;
}

interface WatchFoldersFileSchema {
  version: 1;
  folders: PersistedWatchFolderConfig[];
}

interface ActiveFolderWatcher {
  readonly realRoot: string;
  readonly watchers: Map<string, fs.FSWatcher>;
  readonly timers: Map<string, ReturnType<typeof setTimeout>>;
  readonly inFlight: Set<string>;
  readonly pendingRerun: Set<string>;
  readonly isFallback: boolean;
}

type SingleFileSyncOutcome =
  | { readonly status: "uploaded" }
  | { readonly status: "skipped" }
  | { readonly status: "directory"; readonly realPath: string }
  | { readonly status: "failed"; readonly error: string };

/**
 * Infers an appropriate MIME type for a watched file based on its extension.
 */
export function detectWatchFileMimeType(filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  return MIME_BY_EXT[ext] ?? "application/octet-stream";
}

/**
 * Sanitizes and normalizes an optional remote path prefix (POSIX forward slashes,
 * no leading/trailing slashes, no traversal or control characters).
 */
export function normalizeRemotePrefix(rawPrefix?: string): string {
  const trimmed = (rawPrefix ?? "").trim();
  if (!trimmed) {
    return "";
  }
  if (CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error("Remote prefix contains disallowed control characters");
  }
  const normalized = trimmed.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!normalized) {
    return "";
  }
  const segments = normalized.split("/").filter((s) => s.length > 0);
  for (const seg of segments) {
    if (seg === "." || seg === "..") {
      throw new Error(`Remote prefix contains disallowed path segment "${seg}"`);
    }
  }
  return segments.join("/");
}

/**
 * Validates a FDBase space slug.
 */
export function normalizeSpaceSlug(rawSlug: string): string {
  const slug = (rawSlug ?? "").trim();
  if (!slug || !SPACE_SLUG_RE.test(slug)) {
    throw new Error(`Invalid space slug "${rawSlug}"`);
  }
  return slug;
}

/**
 * Returns true if a directory segment must be hard-ignored during watch or scan.
 */
export function isIgnoredWatchDirectorySegment(segment: string): boolean {
  if (!segment || CONTROL_CHAR_RE.test(segment) || segment === "." || segment === "..") {
    return true;
  }
  const lower = segment.toLowerCase();
  // Hard-ignore all hidden dot-directories (including .git, .ssh, .aws, .fdbase, etc.)
  if (segment.startsWith(".")) {
    return true;
  }
  if (IGNORED_DIR_NAMES.has(lower) || isSensitivePathSegment(segment)) {
    return true;
  }
  return false;
}

/**
 * Returns true if a file basename must be hard-ignored (temporary, OS junk, or sensitive secret).
 */
export function isIgnoredWatchFileName(filename: string): boolean {
  if (!filename || CONTROL_CHAR_RE.test(filename) || filename === "." || filename === "..") {
    return true;
  }
  const lower = filename.toLowerCase();
  if (IGNORED_EXACT_FILENAMES.has(lower) || isSensitivePathSegment(filename)) {
    return true;
  }
  if (filename.endsWith("~")) {
    return true;
  }
  for (const prefix of IGNORED_FILE_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return true;
    }
  }
  for (const suffix of IGNORED_FILE_SUFFIXES) {
    if (lower.endsWith(suffix)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether a relative path (POSIX or platform-native) inside a watch folder
 * should be hard-ignored by security or noise rules.
 */
export function shouldIgnoreWatchPath(relPath: string): boolean {
  if (typeof relPath !== "string" || !relPath.trim() || CONTROL_CHAR_RE.test(relPath)) {
    return true;
  }
  const normalized = relPath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!normalized) {
    return true;
  }
  const segments = normalized.split("/");
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] ?? "";
    if (!seg || seg === "." || seg === "..") {
      return true;
    }
    if (i < segments.length - 1) {
      if (isIgnoredWatchDirectorySegment(seg)) {
        return true;
      }
    } else if (isIgnoredWatchFileName(seg)) {
      return true;
    }
  }
  return false;
}

function toPosixRelativePath(rootDir: string, absPath: string): string | null {
  const rel = path.relative(rootDir, absPath);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    return null;
  }
  return rel.split(path.sep).join("/");
}

function validateWatchLocalDir(rawDir: string): string {
  assertNoTraversalOrControlChars(rawDir);
  const resolved = path.resolve(rawDir.trim());
  if (resolved === path.parse(resolved).root) {
    throw new Error(`Refusing to watch filesystem root directory "${resolved}"`);
  }
  for (const seg of resolved.split(/[\\/]+/).filter(Boolean)) {
    if (isSensitivePathSegment(seg) || seg.toLowerCase() === ".git" || seg.toLowerCase() === "node_modules") {
      throw new Error(`Refusing to watch sensitive or noisy directory segment "${seg}"`);
    }
  }

  let stat: fs.Stats;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    throw new Error(`Watch directory does not exist or cannot be accessed: ${String(err)}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Watch path is not a directory: ${rawDir}`);
  }

  const canonical = fs.realpathSync(resolved);
  if (canonical === path.parse(canonical).root) {
    throw new Error(`Refusing to watch filesystem root directory "${canonical}"`);
  }
  for (const seg of canonical.split(/[\\/]+/).filter(Boolean)) {
    if (isSensitivePathSegment(seg) || seg.toLowerCase() === ".git" || seg.toLowerCase() === "node_modules") {
      throw new Error(`Refusing to watch sensitive or noisy directory segment "${seg}"`);
    }
  }
  return canonical;
}

function unrefTimer(timer: ReturnType<typeof setTimeout>): void {
  if (typeof timer === "object" && timer !== null && "unref" in timer && typeof timer.unref === "function") {
    timer.unref();
  }
}

function isRecursiveWatchUnsupportedError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const code = (err as { code?: unknown }).code;
  return code === "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM" || code === "ENOSYS" || code === "EINVAL";
}

function isTextMimeType(mimeType: string): boolean {
  const lower = mimeType.toLowerCase();
  return (
    lower.startsWith("text/") ||
    lower.includes("json") ||
    lower.includes("yaml") ||
    lower.includes("xml") ||
    lower.includes("sql")
  );
}

/**
 * Reusable FDBase server VFS uploader implementing the exact 3-step resumable chunked
 * upload contract in `server/internal/server/routes_spaces_kb.go`:
 *   1. `POST /api/v1/spaces/{slug}/uploads/init`
 *   2. `PUT  /api/v1/spaces/{slug}/uploads/{upload_id}/parts/{part}` (0-based parts)
 *   3. `POST /api/v1/spaces/{slug}/uploads/{upload_id}/complete`
 *
 * Falls back to `PUT /api/v1/spaces/{slug}/file` for text files if a non-PG server
 * returns 503 (`kb vfs service unavailable`) on `/uploads/init`.
 */
export async function uploadFileToSpaceVFS(params: {
  readonly serverOrigin: string;
  readonly spaceSlug: string;
  readonly relPath: string;
  readonly buffer: Buffer;
  readonly mimeType: string;
  readonly fetchImpl: SpaceUploadFetchLike;
}): Promise<void> {
  const origin = new URL(params.serverOrigin).origin;
  const slugEnc = encodeURIComponent(params.spaceSlug);
  const initUrl = `${origin}/api/v1/spaces/${slugEnc}/uploads/init`;

  const initRes = await params.fetchImpl(initUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      path: params.relPath,
      size_bytes: params.buffer.length,
      mime_type: params.mimeType,
    }),
  });

  if (initRes.status === 503 && isTextMimeType(params.mimeType)) {
    const putUrl = `${origin}/api/v1/spaces/${slugEnc}/file`;
    const putRes = await params.fetchImpl(putUrl, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: params.relPath,
        content: params.buffer.toString("utf8"),
      }),
    });
    if (!putRes.ok) {
      const detail = await putRes.text().catch(() => "");
      throw new Error(`Upload fallback failed (HTTP ${putRes.status})${detail ? `: ${detail.slice(0, 200)}` : ""}`);
    }
    return;
  }

  if (!initRes.ok) {
    const detail = await initRes.text().catch(() => "");
    throw new Error(`Upload init failed (HTTP ${initRes.status})${detail ? `: ${detail.slice(0, 200)}` : ""}`);
  }

  const initData = (await initRes.json()) as {
    upload_id?: string;
    part_size_bytes?: number;
    part_size?: number;
    total_parts?: number;
  };
  const uploadId = typeof initData.upload_id === "string" ? initData.upload_id.trim() : "";
  if (!uploadId) {
    throw new Error("Upload init response missing upload_id");
  }

  const partSize =
    typeof initData.part_size_bytes === "number" && initData.part_size_bytes > 0
      ? initData.part_size_bytes
      : typeof initData.part_size === "number" && initData.part_size > 0
        ? initData.part_size
        : DEFAULT_UPLOAD_PART_BYTES;

  const computedTotalParts =
    params.buffer.length === 0 ? 1 : Math.ceil(params.buffer.length / partSize);
  const totalParts =
    typeof initData.total_parts === "number" && initData.total_parts > 0
      ? initData.total_parts
      : computedTotalParts;

  const uploadIdEnc = encodeURIComponent(uploadId);
  for (let partIndex = 0; partIndex < totalParts; partIndex += 1) {
    const start = partIndex * partSize;
    const end = Math.min(start + partSize, params.buffer.length);
    const chunk = params.buffer.subarray(start, end);
    const partUrl = `${origin}/api/v1/spaces/${slugEnc}/uploads/${uploadIdEnc}/parts/${partIndex}`;
    const partRes = await params.fetchImpl(partUrl, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream" },
      body: chunk,
    });
    if (!partRes.ok) {
      const detail = await partRes.text().catch(() => "");
      throw new Error(
        `Upload part ${partIndex}/${totalParts} failed (HTTP ${partRes.status})${detail ? `: ${detail.slice(0, 200)}` : ""}`,
      );
    }
  }

  const completeUrl = `${origin}/api/v1/spaces/${slugEnc}/uploads/${uploadIdEnc}/complete`;
  const completeRes = await params.fetchImpl(completeUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
  });
  if (!completeRes.ok) {
    const detail = await completeRes.text().catch(() => "");
    throw new Error(
      `Upload complete failed (HTTP ${completeRes.status})${detail ? `: ${detail.slice(0, 200)}` : ""}`,
    );
  }
}

/**
 * Hot Folder Incremental Sync Engine for FDBase Desktop.
 *
 * Watches local directories and incrementally uploads new or modified files into
 * target FDBase Knowledge Base spaces with strict security guardrails:
 * - Atomic `0600` config persistence (`watch-folders.json`)
 * - Hard-blocked symlink escapes outside `localDir` (`fs.realpathSync`)
 * - Hard-ignored sensitive/noisy files and hidden dot-directories
 * - Hard 50 MiB per-file ceiling
 * - Per-file debounce (`800ms` default) + SHA-256 content-hash deduplication
 * - Clean per-server and global teardown (`stopForServer`, `stopAll`)
 */
export class WatchFolderManager {
  readonly configPath: string;
  readonly debounceMs: number;
  readonly maxFileBytes: number;

  private readonly uploader: WatchFolderUploader;
  private readonly onStatusChange?: (configs: readonly WatchFolderConfig[]) => void;
  private readonly logger?: (level: "info" | "warn" | "error", message: string) => void;

  private configs: PersistedWatchFolderConfig[] = [];
  private readonly activeWatchers = new Map<string, ActiveFolderWatcher>();
  private readonly hashCaches = new Map<string, Map<string, string>>();
  private started = false;

  constructor(options: WatchFolderManagerOptions) {
    this.configPath = path.resolve(options.configPath);
    this.uploader = options.uploader;
    this.onStatusChange = options.onStatusChange;
    this.logger = options.logger;
    this.debounceMs = Math.max(10, Math.floor(options.debounceMs ?? DEFAULT_WATCH_DEBOUNCE_MS));
    this.maxFileBytes = Math.max(1, Math.floor(options.maxFileBytes ?? DEFAULT_MAX_WATCH_FILE_BYTES));

    this.configs = this.loadConfigs();
  }

  private loadConfigs(): PersistedWatchFolderConfig[] {
    try {
      if (!fs.existsSync(this.configPath)) {
        return [];
      }
      const raw = fs.readFileSync(this.configPath, "utf8");
      const parsed = JSON.parse(raw) as Partial<WatchFoldersFileSchema>;
      if (!parsed || !Array.isArray(parsed.folders)) {
        return [];
      }
      const valid: PersistedWatchFolderConfig[] = [];
      for (const item of parsed.folders) {
        if (
          !item ||
          typeof item !== "object" ||
          typeof item.id !== "string" ||
          !item.id.trim() ||
          typeof item.serverId !== "string" ||
          !item.serverId.trim() ||
          typeof item.localDir !== "string" ||
          !item.localDir.trim() ||
          typeof item.spaceSlug !== "string" ||
          !item.spaceSlug.trim()
        ) {
          continue;
        }
        valid.push({
          id: item.id.trim(),
          serverId: item.serverId.trim(),
          localDir: item.localDir,
          spaceSlug: item.spaceSlug.trim(),
          remotePrefix: typeof item.remotePrefix === "string" ? item.remotePrefix : "",
          enabled: item.enabled !== false,
          createdAt: typeof item.createdAt === "string" ? item.createdAt : new Date().toISOString(),
          ...(typeof item.lastSyncedAt === "string" ? { lastSyncedAt: item.lastSyncedAt } : {}),
          syncedCount:
            typeof item.syncedCount === "number" && Number.isFinite(item.syncedCount) && item.syncedCount >= 0
              ? Math.floor(item.syncedCount)
              : 0,
          ...(typeof item.lastError === "string" && item.lastError ? { lastError: item.lastError } : {}),
        });
      }
      return valid;
    } catch (err) {
      this.log("warn", `Failed to load watch folders config (${this.configPath}); starting empty: ${String(err)}`);
      return [];
    }
  }

  private saveConfigs(): void {
    const dir = path.dirname(this.configPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const payload: WatchFoldersFileSchema = {
      version: 1,
      folders: this.configs,
    };
    const tmpPath = `${this.configPath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, this.configPath);
    try {
      fs.chmodSync(this.configPath, 0o600);
    } catch {
      // Best-effort permission tightening (e.g. non-POSIX platforms).
    }
  }

  private log(level: "info" | "warn" | "error", message: string): void {
    if (this.logger) {
      this.logger(level, message);
    }
  }

  private toPublicConfig(cfg: PersistedWatchFolderConfig): WatchFolderConfig {
    return {
      id: cfg.id,
      serverId: cfg.serverId,
      localDir: cfg.localDir,
      spaceSlug: cfg.spaceSlug,
      remotePrefix: cfg.remotePrefix,
      enabled: cfg.enabled,
      createdAt: cfg.createdAt,
      ...(cfg.lastSyncedAt !== undefined ? { lastSyncedAt: cfg.lastSyncedAt } : {}),
      syncedCount: cfg.syncedCount,
      ...(cfg.lastError !== undefined ? { lastError: cfg.lastError } : {}),
      watching: this.activeWatchers.has(cfg.id),
    };
  }

  private emitStatusChange(): void {
    if (!this.onStatusChange) {
      return;
    }
    try {
      this.onStatusChange(this.list());
    } catch (err) {
      this.log("warn", `WatchFolderManager onStatusChange listener threw: ${String(err)}`);
    }
  }

  private getFolderHashCache(folderId: string): Map<string, string> {
    let cache = this.hashCaches.get(folderId);
    if (!cache) {
      cache = new Map<string, string>();
      this.hashCaches.set(folderId, cache);
    }
    return cache;
  }

  list(serverId?: string): WatchFolderConfig[] {
    const filtered = serverId
      ? this.configs.filter((cfg) => cfg.serverId === serverId)
      : this.configs;
    return filtered.map((cfg) => this.toPublicConfig(cfg));
  }

  get(id: string): WatchFolderConfig | null {
    const cfg = this.configs.find((c) => c.id === id);
    return cfg ? this.toPublicConfig(cfg) : null;
  }

  add(input: AddWatchFolderInput): WatchFolderConfig {
    const serverId = (input.serverId ?? "").trim();
    if (!serverId) {
      throw new Error("serverId is required");
    }
    const spaceSlug = normalizeSpaceSlug(input.spaceSlug);
    const localDir = validateWatchLocalDir(input.localDir);
    const remotePrefix = normalizeRemotePrefix(input.remotePrefix);

    const duplicate = this.configs.find(
      (c) =>
        c.serverId === serverId &&
        c.localDir === localDir &&
        c.spaceSlug === spaceSlug &&
        c.remotePrefix === remotePrefix,
    );
    if (duplicate) {
      throw new Error(`Watch folder already configured for "${localDir}" -> "${spaceSlug}"`);
    }

    const config: PersistedWatchFolderConfig = {
      id: crypto.randomUUID(),
      serverId,
      localDir,
      spaceSlug,
      remotePrefix,
      enabled: input.enabled ?? true,
      createdAt: new Date().toISOString(),
      syncedCount: 0,
    };

    this.configs.push(config);
    this.saveConfigs();

    if (this.started && config.enabled) {
      this.startWatcherForConfig(config);
    }
    this.emitStatusChange();
    return this.toPublicConfig(config);
  }

  remove(id: string): boolean {
    const idx = this.configs.findIndex((c) => c.id === id);
    if (idx === -1) {
      return false;
    }
    this.stopFolderInternal(id);
    this.hashCaches.delete(id);
    this.configs.splice(idx, 1);
    this.saveConfigs();
    this.emitStatusChange();
    return true;
  }

  setEnabled(id: string, enabled: boolean): WatchFolderConfig | null {
    const cfg = this.configs.find((c) => c.id === id);
    if (!cfg) {
      return null;
    }
    const nextEnabled = Boolean(enabled);
    if (cfg.enabled === nextEnabled) {
      if (this.started && nextEnabled && !this.activeWatchers.has(cfg.id)) {
        this.startWatcherForConfig(cfg);
        this.emitStatusChange();
      } else if (!nextEnabled && this.activeWatchers.has(cfg.id)) {
        this.stopFolderInternal(cfg.id);
        this.emitStatusChange();
      }
      return this.toPublicConfig(cfg);
    }

    cfg.enabled = nextEnabled;
    if (!nextEnabled) {
      this.stopFolderInternal(cfg.id);
    } else {
      delete cfg.lastError;
      if (this.started) {
        this.startWatcherForConfig(cfg);
      }
    }
    this.saveConfigs();
    this.emitStatusChange();
    return this.toPublicConfig(cfg);
  }

  startAll(): void {
    this.started = true;
    let changed = false;
    for (const cfg of this.configs) {
      if (cfg.enabled && !this.activeWatchers.has(cfg.id)) {
        this.startWatcherForConfig(cfg);
        changed = true;
      }
    }
    if (changed) {
      this.emitStatusChange();
    }
  }

  stopAll(): void {
    this.started = false;
    const hadWatchers = this.activeWatchers.size > 0;
    for (const folderId of Array.from(this.activeWatchers.keys())) {
      this.stopFolderInternal(folderId);
    }
    if (hadWatchers) {
      this.emitStatusChange();
    }
  }

  stopForServer(serverId: string): number {
    let stopped = 0;
    for (const cfg of this.configs) {
      if (cfg.serverId === serverId && this.activeWatchers.has(cfg.id)) {
        this.stopFolderInternal(cfg.id);
        stopped += 1;
      }
    }
    if (stopped > 0) {
      this.emitStatusChange();
    }
    return stopped;
  }

  private stopFolderInternal(folderId: string): void {
    const active = this.activeWatchers.get(folderId);
    if (!active) {
      return;
    }
    this.activeWatchers.delete(folderId);

    for (const timer of active.timers.values()) {
      clearTimeout(timer);
    }
    active.timers.clear();
    active.pendingRerun.clear();

    for (const watcher of active.watchers.values()) {
      try {
        watcher.close();
      } catch {
        // Ignore close errors during teardown.
      }
    }
    active.watchers.clear();
  }

  private startWatcherForConfig(cfg: PersistedWatchFolderConfig): boolean {
    if (this.activeWatchers.has(cfg.id)) {
      return true;
    }

    let realRoot: string;
    try {
      realRoot = validateWatchLocalDir(cfg.localDir);
    } catch (err) {
      cfg.lastError = err instanceof Error ? err.message : String(err);
      this.saveConfigs();
      this.log("warn", `Cannot watch folder ${cfg.id} (${cfg.localDir}): ${cfg.lastError}`);
      return false;
    }

    const entry: ActiveFolderWatcher = {
      realRoot,
      watchers: new Map(),
      timers: new Map(),
      inFlight: new Set(),
      pendingRerun: new Set(),
      isFallback: false,
    };

    try {
      const watcher = fs.watch(realRoot, { recursive: true }, (_eventType, rawFilename) => {
        if (!rawFilename) {
          return;
        }
        const relRaw = typeof rawFilename === "string" ? rawFilename : Buffer.from(rawFilename).toString("utf8");
        this.handleWatchEvent(cfg.id, relRaw);
      });
      watcher.on("error", (err) => {
        this.handleWatcherError(cfg.id, err);
      });
      entry.watchers.set(realRoot, watcher);
      this.activeWatchers.set(cfg.id, entry);
      if (cfg.lastError) {
        delete cfg.lastError;
        this.saveConfigs();
      }
      return true;
    } catch (err) {
      if (!isRecursiveWatchUnsupportedError(err)) {
        cfg.lastError = err instanceof Error ? err.message : String(err);
        this.saveConfigs();
        this.log("error", `fs.watch failed for ${cfg.localDir}: ${cfg.lastError}`);
        return false;
      }
      // Fallback for platforms where recursive fs.watch is unavailable (e.g. older Linux kernels).
      return this.startFallbackRecursiveWatch(cfg, realRoot);
    }
  }

  private startFallbackRecursiveWatch(cfg: PersistedWatchFolderConfig, realRoot: string): boolean {
    const entry: ActiveFolderWatcher = {
      realRoot,
      watchers: new Map(),
      timers: new Map(),
      inFlight: new Set(),
      pendingRerun: new Set(),
      isFallback: true,
    };

    const visited = new Set<string>();
    const attachDir = (dirPath: string, depth: number): void => {
      if (depth > DEFAULT_MAX_SCAN_DEPTH || visited.has(dirPath)) {
        return;
      }
      visited.add(dirPath);

      const watcher = fs.watch(dirPath, { recursive: false }, (_eventType, rawFilename) => {
        if (!rawFilename) {
          return;
        }
        const name = typeof rawFilename === "string" ? rawFilename : Buffer.from(rawFilename).toString("utf8");
        const full = path.join(dirPath, name);
        const relPosix = toPosixRelativePath(realRoot, full);
        if (relPosix) {
          this.handleWatchEvent(cfg.id, relPosix);
        }
      });
      watcher.on("error", (err) => {
        this.handleWatcherError(cfg.id, err);
      });
      entry.watchers.set(dirPath, watcher);

      let dirEntries: fs.Dirent[];
      try {
        dirEntries = fs.readdirSync(dirPath, { withFileTypes: true });
      } catch {
        return;
      }
      for (const dirent of dirEntries) {
        if (isIgnoredWatchDirectorySegment(dirent.name)) {
          continue;
        }
        const childAbs = path.join(dirPath, dirent.name);
        try {
          const childReal = fs.realpathSync(childAbs);
          if (!isPathWithinRoot(childReal, realRoot)) {
            continue;
          }
          if (fs.statSync(childReal).isDirectory()) {
            attachDir(childReal, depth + 1);
          }
        } catch {
          // Ignore inaccessible or transient subdirectories.
        }
      }
    };

    try {
      attachDir(realRoot, 0);
      this.activeWatchers.set(cfg.id, entry);
      if (cfg.lastError) {
        delete cfg.lastError;
        this.saveConfigs();
      }
      return true;
    } catch (err) {
      for (const watcher of entry.watchers.values()) {
        try {
          watcher.close();
        } catch {
          // Ignore close error.
        }
      }
      cfg.lastError = err instanceof Error ? err.message : String(err);
      this.saveConfigs();
      this.log("error", `Fallback fs.watch failed for ${cfg.localDir}: ${cfg.lastError}`);
      return false;
    }
  }

  private handleWatcherError(folderId: string, err: unknown): void {
    const cfg = this.configs.find((c) => c.id === folderId);
    const msg = err instanceof Error ? err.message : String(err);
    this.log("error", `Watcher error for folder ${folderId}: ${msg}`);
    if (cfg) {
      cfg.lastError = msg;
      this.saveConfigs();
    }
    this.stopFolderInternal(folderId);
    this.emitStatusChange();
  }

  private handleWatchEvent(folderId: string, rawRelPath: string): void {
    const active = this.activeWatchers.get(folderId);
    if (!active) {
      return;
    }

    const relPosix = rawRelPath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (!relPosix) {
      return;
    }

    // Fast path: skip ignored directories/files before scheduling any debounce timer.
    if (shouldIgnoreWatchPath(relPosix)) {
      return;
    }

    const existingTimer = active.timers.get(relPosix);
    if (existingTimer) {
      clearTimeout(existingTimer);
    }

    const timer = setTimeout(() => {
      active.timers.delete(relPosix);
      void this.processDebouncedEvent(folderId, relPosix);
    }, this.debounceMs);
    unrefTimer(timer);
    active.timers.set(relPosix, timer);
  }

  private async processDebouncedEvent(folderId: string, relPosix: string): Promise<void> {
    const active = this.activeWatchers.get(folderId);
    const cfg = this.configs.find((c) => c.id === folderId);
    if (!active || !cfg || !cfg.enabled) {
      return;
    }

    if (active.inFlight.has(relPosix)) {
      active.pendingRerun.add(relPosix);
      return;
    }

    active.inFlight.add(relPosix);
    try {
      const outcome = await this.syncSingleFile(cfg, active.realRoot, relPosix);
      if (outcome.status === "directory") {
        // A subdirectory appeared (or was moved into the watch folder); scan files inside it.
        if (active.isFallback && !active.watchers.has(outcome.realPath)) {
          this.attachFallbackSubdirectory(folderId, active, outcome.realPath);
        }
        await this.scanDirectoryFiles(cfg, active.realRoot, outcome.realPath, new Set([active.realRoot, outcome.realPath]), 1);
      }
    } catch (err) {
      this.log("warn", `Unexpected error syncing "${relPosix}" in folder ${folderId}: ${String(err)}`);
    } finally {
      active.inFlight.delete(relPosix);
      if (active.pendingRerun.delete(relPosix) && this.activeWatchers.get(folderId) === active && cfg.enabled) {
        void this.processDebouncedEvent(folderId, relPosix);
      }
    }
  }

  private attachFallbackSubdirectory(folderId: string, active: ActiveFolderWatcher, dirRealPath: string): void {
    if (active.watchers.has(dirRealPath)) {
      return;
    }
    try {
      const watcher = fs.watch(dirRealPath, { recursive: false }, (_eventType, rawFilename) => {
        if (!rawFilename) {
          return;
        }
        const name = typeof rawFilename === "string" ? rawFilename : Buffer.from(rawFilename).toString("utf8");
        const relPosix = toPosixRelativePath(active.realRoot, path.join(dirRealPath, name));
        if (relPosix) {
          this.handleWatchEvent(folderId, relPosix);
        }
      });
      watcher.on("error", (err) => {
        this.handleWatcherError(folderId, err);
      });
      active.watchers.set(dirRealPath, watcher);
    } catch {
      // Ignore transient subdirectory attach failure.
    }
  }

  private async syncSingleFile(
    cfg: PersistedWatchFolderConfig,
    realRoot: string,
    relPosix: string,
  ): Promise<SingleFileSyncOutcome> {
    if (shouldIgnoreWatchPath(relPosix)) {
      return { status: "skipped" };
    }

    const absPath = path.join(realRoot, ...relPosix.split("/"));
    const hashes = this.getFolderHashCache(cfg.id);

    try {
      fs.lstatSync(absPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        hashes.delete(relPosix);
        return { status: "skipped" };
      }
      return { status: "skipped" };
    }

    let realPath: string;
    try {
      realPath = fs.realpathSync(absPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        hashes.delete(relPosix);
      }
      return { status: "skipped" };
    }

    // Hard-block any symlink escaping localDir.
    if (!isPathWithinRoot(realPath, realRoot)) {
      this.log("warn", `Blocked symlink escape outside watch folder "${realRoot}": ${relPosix} -> ${realPath}`);
      return { status: "skipped" };
    }

    // Also enforce ignore rules on the canonical target path (blocks internal symlinks to .env/.git/etc.).
    const canonicalRel = toPosixRelativePath(realRoot, realPath);
    if (!canonicalRel || shouldIgnoreWatchPath(canonicalRel)) {
      return { status: "skipped" };
    }

    let stat: fs.Stats;
    try {
      stat = fs.statSync(realPath);
    } catch {
      hashes.delete(relPosix);
      return { status: "skipped" };
    }

    if (stat.isDirectory()) {
      return { status: "directory", realPath };
    }
    if (!stat.isFile()) {
      return { status: "skipped" };
    }
    if (stat.size > this.maxFileBytes) {
      this.log(
        "warn",
        `Skipped oversized file (${stat.size} bytes > ${this.maxFileBytes} bytes): ${relPosix}`,
      );
      return { status: "skipped" };
    }

    let buffer: Buffer;
    try {
      buffer = await fs.promises.readFile(realPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        hashes.delete(relPosix);
        return { status: "skipped" };
      }
      const errMsg = `Failed to read "${relPosix}": ${err instanceof Error ? err.message : String(err)}`;
      cfg.lastError = errMsg;
      this.saveConfigs();
      this.emitStatusChange();
      return { status: "failed", error: errMsg };
    }

    // TOCTOU size guard after read.
    if (buffer.length > this.maxFileBytes) {
      return { status: "skipped" };
    }

    const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
    if (hashes.get(relPosix) === sha256) {
      return { status: "skipped" };
    }

    const remoteRelPath = cfg.remotePrefix ? `${cfg.remotePrefix}/${relPosix}` : relPosix;
    const filename = path.posix.basename(relPosix);
    const mimeType = detectWatchFileMimeType(filename);

    try {
      await this.uploader(cfg.serverId, cfg.spaceSlug, remoteRelPath, filename, buffer, mimeType);
    } catch (err) {
      const errMsg = `${relPosix}: ${err instanceof Error ? err.message : String(err)}`;
      if (this.configs.includes(cfg)) {
        cfg.lastError = errMsg;
        this.saveConfigs();
        this.emitStatusChange();
      }
      return { status: "failed", error: errMsg };
    }

    // Only commit hash and counters if the folder was not removed while uploading.
    if (this.configs.includes(cfg)) {
      hashes.set(relPosix, sha256);
      cfg.syncedCount += 1;
      cfg.lastSyncedAt = new Date().toISOString();
      delete cfg.lastError;
      this.saveConfigs();
      this.emitStatusChange();
    }

    return { status: "uploaded" };
  }

  private async scanDirectoryFiles(
    cfg: PersistedWatchFolderConfig,
    realRoot: string,
    currentDir: string,
    visitedDirs: Set<string>,
    depth: number,
  ): Promise<{ uploaded: number; skipped: number; failed: number; errors: string[] }> {
    const result = { uploaded: 0, skipped: 0, failed: 0, errors: [] as string[] };
    if (depth > DEFAULT_MAX_SCAN_DEPTH) {
      return result;
    }

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch (err) {
      result.failed += 1;
      result.errors.push(
        `Failed to list "${currentDir}": ${err instanceof Error ? err.message : String(err)}`,
      );
      return result;
    }

    // Deterministic lexical order for predictable syncs and tests.
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const absChild = path.join(currentDir, entry.name);
      const relPosix = toPosixRelativePath(realRoot, absChild);
      if (!relPosix) {
        result.skipped += 1;
        continue;
      }

      if (entry.isDirectory()) {
        if (isIgnoredWatchDirectorySegment(entry.name)) {
          result.skipped += 1;
          continue;
        }
        let realChildDir: string;
        try {
          realChildDir = fs.realpathSync(absChild);
        } catch {
          result.skipped += 1;
          continue;
        }
        if (!isPathWithinRoot(realChildDir, realRoot) || visitedDirs.has(realChildDir)) {
          result.skipped += 1;
          continue;
        }
        visitedDirs.add(realChildDir);
        const sub = await this.scanDirectoryFiles(cfg, realRoot, realChildDir, visitedDirs, depth + 1);
        result.uploaded += sub.uploaded;
        result.skipped += sub.skipped;
        result.failed += sub.failed;
        result.errors.push(...sub.errors);
        continue;
      }

      if (entry.isSymbolicLink()) {
        let realTarget: string;
        try {
          realTarget = fs.realpathSync(absChild);
        } catch {
          result.skipped += 1;
          continue;
        }
        // Hard-block symlinks escaping localDir.
        if (!isPathWithinRoot(realTarget, realRoot)) {
          this.log("warn", `Blocked symlink escape during scan: ${relPosix} -> ${realTarget}`);
          result.skipped += 1;
          continue;
        }
        let targetStat: fs.Stats;
        try {
          targetStat = fs.statSync(realTarget);
        } catch {
          result.skipped += 1;
          continue;
        }
        if (targetStat.isDirectory()) {
          const canonicalDirRel = toPosixRelativePath(realRoot, realTarget);
          const hasIgnoredCanonicalSeg =
            !canonicalDirRel ||
            canonicalDirRel.split("/").some((seg) => isIgnoredWatchDirectorySegment(seg));
          if (isIgnoredWatchDirectorySegment(entry.name) || hasIgnoredCanonicalSeg || visitedDirs.has(realTarget)) {
            result.skipped += 1;
            continue;
          }
          visitedDirs.add(realTarget);
          const sub = await this.scanDirectoryFiles(cfg, realRoot, realTarget, visitedDirs, depth + 1);
          result.uploaded += sub.uploaded;
          result.skipped += sub.skipped;
          result.failed += sub.failed;
          result.errors.push(...sub.errors);
          continue;
        }
      }

      const outcome = await this.syncSingleFile(cfg, realRoot, relPosix);
      if (outcome.status === "uploaded") {
        result.uploaded += 1;
      } else if (outcome.status === "failed") {
        result.failed += 1;
        result.errors.push(outcome.error);
      } else {
        result.skipped += 1;
      }
    }

    return result;
  }

  /**
   * Performs an incremental scan of the watch folder's `localDir`, uploading only
   * new or content-changed files (respecting all ignore, symlink-jail, and size rules).
   */
  async syncNow(id: string): Promise<WatchFolderSyncResult> {
    const cfg = this.configs.find((c) => c.id === id);
    if (!cfg) {
      return {
        ok: false,
        uploaded: 0,
        skipped: 0,
        failed: 1,
        errors: [`Watch folder not found: ${id}`],
      };
    }

    let realRoot: string;
    try {
      realRoot = validateWatchLocalDir(cfg.localDir);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      cfg.lastError = errMsg;
      this.saveConfigs();
      this.emitStatusChange();
      return {
        ok: false,
        uploaded: 0,
        skipped: 0,
        failed: 1,
        errors: [errMsg],
      };
    }

    const visitedDirs = new Set<string>([realRoot]);
    const scanResult = await this.scanDirectoryFiles(cfg, realRoot, realRoot, visitedDirs, 0);

    if (this.configs.includes(cfg)) {
      if (scanResult.failed === 0) {
        delete cfg.lastError;
      } else if (scanResult.errors.length > 0) {
        cfg.lastError = scanResult.errors[scanResult.errors.length - 1];
      }
      this.saveConfigs();
      this.emitStatusChange();
    }

    return {
      ok: scanResult.failed === 0,
      uploaded: scanResult.uploaded,
      skipped: scanResult.skipped,
      failed: scanResult.failed,
      errors: scanResult.errors,
    };
  }
}
