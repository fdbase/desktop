import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const DEFAULT_AUDIO_SPOOL_MAX_BYTES = 150 * 1024 * 1024; // 150 MiB

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const RECORDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;
const BASE64_BODY_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const KNOWN_AUDIO_EXTENSIONS = [".webm", ".wav", ".m4a", ".ogg", ".mp3"] as const;

export type AudioCaptureMode = "mic" | "system_and_mic";

export interface MeetingAudioSpoolOptions {
  readonly baseDir: string;
  readonly maxRecordingBytes?: number;
}

export interface SaveSpooledAudioInput {
  readonly id?: string;
  readonly title: string;
  readonly spaceSlug?: string;
  readonly mimeType: string;
  readonly audioBase64: string;
  readonly durationMs?: number;
  readonly captureMode?: AudioCaptureMode;
}

export interface SpooledAudioEntry {
  readonly id: string;
  readonly serverId: string;
  readonly title: string;
  readonly spaceSlug?: string;
  readonly mimeType: string;
  readonly filename: string;
  readonly sizeBytes: number;
  readonly durationMs?: number;
  readonly captureMode: AudioCaptureMode;
  readonly createdAt: string;
}

export interface SpooledAudioBytesResult {
  readonly entry: SpooledAudioEntry;
  readonly buffer: Buffer;
}

export interface RetrySpooledAudioResult {
  readonly ok: boolean;
  readonly id: string;
  readonly meeting?: unknown;
  readonly error?: string;
}

/**
 * Validates and normalizes `serverId` into a single safe directory name under `baseDir`.
 * Rejects empty strings, control chars, path separators, leading dots, and `..` traversal.
 */
export function sanitizeSpoolServerId(rawServerId: string): string {
  if (typeof rawServerId !== "string") {
    throw new Error("serverId must be a non-empty string");
  }
  const trimmed = rawServerId.trim();
  if (!trimmed) {
    throw new Error("serverId must be a non-empty string");
  }
  if (
    CONTROL_CHAR_RE.test(trimmed) ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.startsWith(".")
  ) {
    throw new Error("Invalid serverId: path traversal or unsupported characters");
  }
  const cleaned = trimmed.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  if (!cleaned || cleaned === "." || cleaned === ".." || cleaned.startsWith(".")) {
    throw new Error("Invalid serverId: path traversal or unsupported characters");
  }
  return cleaned;
}

/**
 * Validates a caller-supplied recording id against strict alphanumeric/dash/underscore syntax.
 */
export function isValidSpooledRecordingId(rawId: unknown): rawId is string {
  return typeof rawId === "string" && RECORDING_ID_RE.test(rawId);
}

/**
 * Maps an audio MIME type to a safe allowlisted audio file extension.
 */
export function extensionForAudioMime(mimeType: string): string {
  const base = (mimeType || "").split(";")[0]?.trim().toLowerCase() ?? "";
  if (base === "audio/wav" || base === "audio/wave" || base === "audio/x-wav") {
    return ".wav";
  }
  if (base === "audio/mp4" || base === "audio/m4a" || base === "audio/x-m4a") {
    return ".m4a";
  }
  if (base === "audio/ogg") {
    return ".ogg";
  }
  if (base === "audio/mpeg" || base === "audio/mp3") {
    return ".mp3";
  }
  return ".webm";
}

function stripControlChars(value: string, maxLen: number): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").trim().slice(0, maxLen);
}

function decodeBase64Audio(rawBase64: string, maxBytes: number): Buffer {
  if (typeof rawBase64 !== "string") {
    throw new Error("audioBase64 must be a base64 string");
  }
  const trimmed = rawBase64.trim();
  const dataPrefixIdx = trimmed.startsWith("data:") ? trimmed.indexOf(";base64,") : -1;
  const body = (dataPrefixIdx >= 0 ? trimmed.slice(dataPrefixIdx + 8) : trimmed).replace(
    /\s+/g,
    "",
  );
  if (!body) {
    throw new Error("Audio payload must not be empty");
  }
  if (!BASE64_BODY_RE.test(body)) {
    throw new Error("Invalid base64 audio payload");
  }

  const padding = body.endsWith("==") ? 2 : body.endsWith("=") ? 1 : 0;
  const estimatedBytes = Math.floor((body.length * 3) / 4) - padding;
  if (estimatedBytes > maxBytes) {
    throw new Error(
      `Audio recording exceeds maximum spool size (${Math.round(maxBytes / (1024 * 1024))} MiB)`,
    );
  }

  const buffer = Buffer.from(body, "base64");
  if (buffer.length === 0) {
    throw new Error("Audio payload must not be empty");
  }
  if (buffer.length > maxBytes) {
    throw new Error(
      `Audio recording exceeds maximum spool size (${Math.round(maxBytes / (1024 * 1024))} MiB)`,
    );
  }
  return buffer;
}

function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // Best-effort on platforms where POSIX chmod is not applicable.
  }
}

function atomicWriteFile(targetPath: string, data: Buffer | string, isText = false): void {
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    if (isText && typeof data === "string") {
      fs.writeFileSync(tmpPath, data, { encoding: "utf8", mode: 0o600 });
    } else {
      fs.writeFileSync(tmpPath, data, { mode: 0o600 });
    }
    try {
      fs.chmodSync(tmpPath, 0o600);
    } catch {
      // Best-effort on non-POSIX filesystems.
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error.
    }
    throw err;
  }
}

async function atomicWriteFileAsync(
  targetPath: string,
  data: Buffer | string,
  isText = false,
): Promise<void> {
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    if (isText && typeof data === "string") {
      await fs.promises.writeFile(tmpPath, data, { encoding: "utf8", mode: 0o600 });
    } else {
      await fs.promises.writeFile(tmpPath, data, { mode: 0o600 });
    }
    try {
      await fs.promises.chmod(tmpPath, 0o600);
    } catch {
      // Best-effort on non-POSIX filesystems.
    }
    await fs.promises.rename(tmpPath, targetPath);
  } catch (err) {
    try {
      await fs.promises.unlink(tmpPath);
    } catch {
      // Ignore cleanup error.
    }
    throw err;
  }
}

function isRegularNonSymlinkFile(filePath: string): boolean {
  try {
    const stat = fs.lstatSync(filePath);
    return stat.isFile() && !stat.isSymbolicLink();
  } catch {
    return false;
  }
}

/**
 * Crash-safe local disk spool for meeting audio recordings on FDBase Desktop.
 * Persists audio payloads + JSON metadata atomically under `<baseDir>/<safeServerId>/`
 * with `0700`/`0600` permissions so offline or failed uploads are never lost.
 */
export class MeetingAudioSpool {
  readonly baseDir: string;
  readonly maxRecordingBytes: number;
  private lastTimestampMs = 0;

  constructor(options: MeetingAudioSpoolOptions | string) {
    const resolvedOpts = typeof options === "string" ? { baseDir: options } : options;
    this.baseDir = path.resolve(resolvedOpts.baseDir);
    const requestedMax = resolvedOpts.maxRecordingBytes ?? DEFAULT_AUDIO_SPOOL_MAX_BYTES;
    if (!Number.isFinite(requestedMax) || requestedMax <= 0) {
      throw new Error("maxRecordingBytes must be a positive number");
    }
    this.maxRecordingBytes = Math.floor(requestedMax);
  }

  private getServerDir(serverId: string): { safeServerId: string; dir: string } {
    const safeServerId = sanitizeSpoolServerId(serverId);
    const dir = path.resolve(this.baseDir, safeServerId);
    if (!dir.startsWith(`${this.baseDir}${path.sep}`)) {
      throw new Error("Resolved spool server directory escapes baseDir");
    }
    return { safeServerId, dir };
  }

  private resolveSafeChild(serverDir: string, filename: string): string {
    if (
      !filename ||
      filename.includes("/") ||
      filename.includes("\\") ||
      filename.includes("..") ||
      CONTROL_CHAR_RE.test(filename)
    ) {
      throw new Error("Invalid spool filename");
    }
    const target = path.resolve(serverDir, filename);
    if (!target.startsWith(`${serverDir}${path.sep}`)) {
      throw new Error("Resolved spool file escapes server directory");
    }
    return target;
  }

  private nextIsoTimestamp(): string {
    const now = Date.now();
    this.lastTimestampMs = now > this.lastTimestampMs ? now : this.lastTimestampMs + 1;
    return new Date(this.lastTimestampMs).toISOString();
  }

  private parseMetadataFile(serverDir: string, metaPath: string): SpooledAudioEntry | null {
    if (!isRegularNonSymlinkFile(metaPath)) {
      return null;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Partial<SpooledAudioEntry>;
      if (
        !parsed ||
        !isValidSpooledRecordingId(parsed.id) ||
        typeof parsed.serverId !== "string" ||
        typeof parsed.title !== "string" ||
        typeof parsed.mimeType !== "string" ||
        typeof parsed.filename !== "string" ||
        typeof parsed.sizeBytes !== "number" ||
        typeof parsed.createdAt !== "string"
      ) {
        return null;
      }
      const expectedPrefix = `${parsed.id}.`;
      if (!parsed.filename.startsWith(expectedPrefix)) {
        return null;
      }
      const ext = parsed.filename.slice(parsed.id.length);
      if (!(KNOWN_AUDIO_EXTENSIONS as readonly string[]).includes(ext)) {
        return null;
      }
      const audioPath = this.resolveSafeChild(serverDir, parsed.filename);
      if (!isRegularNonSymlinkFile(audioPath)) {
        return null;
      }
      const captureMode: AudioCaptureMode =
        parsed.captureMode === "system_and_mic" ? "system_and_mic" : "mic";
      return {
        id: parsed.id,
        serverId: parsed.serverId,
        title: parsed.title,
        ...(typeof parsed.spaceSlug === "string" && parsed.spaceSlug.trim()
          ? { spaceSlug: parsed.spaceSlug.trim() }
          : {}),
        mimeType: parsed.mimeType,
        filename: parsed.filename,
        sizeBytes: parsed.sizeBytes,
        ...(typeof parsed.durationMs === "number" &&
        Number.isFinite(parsed.durationMs) &&
        parsed.durationMs >= 0
          ? { durationMs: Math.round(parsed.durationMs) }
          : {}),
        captureMode,
        createdAt: parsed.createdAt,
      };
    } catch {
      return null;
    }
  }

  saveRecording(serverId: string, input: SaveSpooledAudioInput): SpooledAudioEntry {
    if (!input || typeof input !== "object") {
      throw new Error("Recording input must be an object");
    }
    const { safeServerId, dir } = this.getServerDir(serverId);

    let id: string;
    if (input.id !== undefined) {
      if (!isValidSpooledRecordingId(input.id)) {
        throw new Error("Invalid recording id: path traversal or unsupported characters");
      }
      id = input.id;
    } else {
      id = `rec-${Date.now().toString(36)}-${crypto.randomBytes(6).toString("hex")}`;
    }

    const buffer = decodeBase64Audio(input.audioBase64, this.maxRecordingBytes);
    const mimeType = stripControlChars(input.mimeType || "audio/webm", 96) || "audio/webm";
    const ext = extensionForAudioMime(mimeType);
    const filename = `${id}${ext}`;
    const title = stripControlChars(input.title || "Untitled Recording", 200) || "Untitled Recording";
    const spaceSlug =
      typeof input.spaceSlug === "string" && input.spaceSlug.trim()
        ? stripControlChars(input.spaceSlug, 128)
        : undefined;
    const durationMs =
      typeof input.durationMs === "number" &&
      Number.isFinite(input.durationMs) &&
      input.durationMs >= 0
        ? Math.round(input.durationMs)
        : undefined;
    const captureMode: AudioCaptureMode =
      input.captureMode === "system_and_mic" ? "system_and_mic" : "mic";

    ensurePrivateDir(this.baseDir);
    ensurePrivateDir(dir);

    const audioPath = this.resolveSafeChild(dir, filename);
    const metaPath = this.resolveSafeChild(dir, `${id}.json`);

    const entry: SpooledAudioEntry = {
      id,
      serverId: safeServerId,
      title,
      ...(spaceSlug ? { spaceSlug } : {}),
      mimeType,
      filename,
      sizeBytes: buffer.length,
      ...(durationMs !== undefined ? { durationMs } : {}),
      captureMode,
      createdAt: this.nextIsoTimestamp(),
    };

    atomicWriteFile(audioPath, buffer, false);
    try {
      atomicWriteFile(metaPath, `${JSON.stringify(entry, null, 2)}\n`, true);
    } catch (err) {
      try {
        if (fs.existsSync(audioPath)) fs.unlinkSync(audioPath);
      } catch {
        // Ignore rollback cleanup failure.
      }
      throw err;
    }

    return entry;
  }

  /**
   * Non-blocking async variant of `saveRecording` so writing large (up to 150 MiB)
   * meeting audio files never stalls Electron's main-process UI event loop.
   */
  async saveRecordingAsync(
    serverId: string,
    input: SaveSpooledAudioInput,
  ): Promise<SpooledAudioEntry> {
    if (!input || typeof input !== "object") {
      throw new Error("Recording input must be an object");
    }
    const { safeServerId, dir } = this.getServerDir(serverId);
    let id: string;
    if (input.id !== undefined) {
      if (!isValidSpooledRecordingId(input.id)) {
        throw new Error("Invalid recording id: path traversal or unsupported characters");
      }
      id = input.id;
    } else {
      id = `rec-${Date.now().toString(36)}-${crypto.randomBytes(6).toString("hex")}`;
    }

    const buffer = decodeBase64Audio(input.audioBase64, this.maxRecordingBytes);
    const mimeType = stripControlChars(input.mimeType || "audio/webm", 96) || "audio/webm";
    const ext = extensionForAudioMime(mimeType);
    const filename = `${id}${ext}`;
    const title = stripControlChars(input.title || "Untitled Recording", 200) || "Untitled Recording";
    const spaceSlug =
      typeof input.spaceSlug === "string" && input.spaceSlug.trim()
        ? stripControlChars(input.spaceSlug, 128)
        : undefined;
    const durationMs =
      typeof input.durationMs === "number" &&
      Number.isFinite(input.durationMs) &&
      input.durationMs >= 0
        ? Math.round(input.durationMs)
        : undefined;
    const captureMode: AudioCaptureMode =
      input.captureMode === "system_and_mic" ? "system_and_mic" : "mic";

    await fs.promises.mkdir(this.baseDir, { recursive: true, mode: 0o700 });
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });

    const audioPath = this.resolveSafeChild(dir, filename);
    const metaPath = this.resolveSafeChild(dir, `${id}.json`);

    const entry: SpooledAudioEntry = {
      id,
      serverId: safeServerId,
      title,
      ...(spaceSlug ? { spaceSlug } : {}),
      mimeType,
      filename,
      sizeBytes: buffer.length,
      ...(durationMs !== undefined ? { durationMs } : {}),
      captureMode,
      createdAt: this.nextIsoTimestamp(),
    };

    await atomicWriteFileAsync(audioPath, buffer, false);
    try {
      await atomicWriteFileAsync(metaPath, `${JSON.stringify(entry, null, 2)}\n`, true);
    } catch (err) {
      try {
        await fs.promises.unlink(audioPath);
      } catch {
        // Ignore rollback cleanup failure.
      }
      throw err;
    }

    return entry;
  }

  async readRecordingBytesAsync(
    serverId: string,
    id: string,
  ): Promise<SpooledAudioBytesResult | null> {
    const { dir } = this.getServerDir(serverId);
    if (!isValidSpooledRecordingId(id)) {
      return null;
    }
    const metaPath = this.resolveSafeChild(dir, `${id}.json`);
    const entry = this.parseMetadataFile(dir, metaPath);
    if (!entry) {
      return null;
    }
    const audioPath = this.resolveSafeChild(dir, entry.filename);
    try {
      const stat = await fs.promises.lstat(audioPath);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        return null;
      }
      if (stat.size > this.maxRecordingBytes) {
        throw new Error(
          `Spooled audio exceeds maximum spool size (${Math.round(this.maxRecordingBytes / (1024 * 1024))} MiB)`,
        );
      }
      const buffer = await fs.promises.readFile(audioPath);
      return { entry, buffer };
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        return null;
      }
      throw err;
    }
  }

  listRecordings(serverId: string): SpooledAudioEntry[] {
    const { dir } = this.getServerDir(serverId);
    if (!fs.existsSync(dir)) {
      return [];
    }
    const entries: SpooledAudioEntry[] = [];
    for (const dirent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!dirent.isFile() || !dirent.name.endsWith(".json")) {
        continue;
      }
      const metaPath = path.join(dir, dirent.name);
      const parsed = this.parseMetadataFile(dir, metaPath);
      if (parsed) {
        entries.push(parsed);
      }
    }
    entries.sort((a, b) => {
      const timeDiff = Date.parse(b.createdAt) - Date.parse(a.createdAt);
      if (timeDiff !== 0 && Number.isFinite(timeDiff)) {
        return timeDiff;
      }
      return b.id.localeCompare(a.id);
    });
    return entries;
  }

  readRecordingBytes(serverId: string, id: string): SpooledAudioBytesResult | null {
    const { dir } = this.getServerDir(serverId);
    if (!isValidSpooledRecordingId(id)) {
      return null;
    }
    const metaPath = this.resolveSafeChild(dir, `${id}.json`);
    const entry = this.parseMetadataFile(dir, metaPath);
    if (!entry) {
      return null;
    }
    const audioPath = this.resolveSafeChild(dir, entry.filename);
    if (!isRegularNonSymlinkFile(audioPath)) {
      return null;
    }
    const stat = fs.lstatSync(audioPath);
    if (stat.size > this.maxRecordingBytes) {
      throw new Error(
        `Spooled audio exceeds maximum spool size (${Math.round(this.maxRecordingBytes / (1024 * 1024))} MiB)`,
      );
    }
    const buffer = fs.readFileSync(audioPath);
    return { entry, buffer };
  }

  deleteRecording(serverId: string, id: string): boolean {
    const { dir } = this.getServerDir(serverId);
    if (!isValidSpooledRecordingId(id) || !fs.existsSync(dir)) {
      return false;
    }

    const targets = new Set<string>();
    const metaPath = this.resolveSafeChild(dir, `${id}.json`);
    const entry = this.parseMetadataFile(dir, metaPath);
    if (entry) {
      targets.add(this.resolveSafeChild(dir, entry.filename));
    }
    for (const ext of KNOWN_AUDIO_EXTENSIONS) {
      targets.add(this.resolveSafeChild(dir, `${id}${ext}`));
    }
    targets.add(metaPath);

    let removedAny = false;
    for (const filePath of targets) {
      try {
        if (isRegularNonSymlinkFile(filePath)) {
          fs.unlinkSync(filePath);
          removedAny = true;
        }
      } catch {
        // Ignore individual unlink failures.
      }
    }
    return removedAny;
  }

  clearServer(serverId: string): number {
    const { dir } = this.getServerDir(serverId);
    if (!fs.existsSync(dir)) {
      return 0;
    }
    const count = this.listRecordings(serverId).length;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup.
    }
    return count;
  }
}
