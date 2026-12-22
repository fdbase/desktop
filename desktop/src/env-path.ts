import { execFile as nodeExecFile } from "node:child_process";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";

export const DEFAULT_LOGIN_SHELL_TIMEOUT_MS = 5_000;
const MAX_SHELL_ENV_BUFFER_BYTES = 2 * 1024 * 1024; // 2 MiB cap

/**
 * Sensitive environment variables that MUST NEVER be exposed to child harnesses
 * or captured into resolved shell environments.
 */
export const SCRUBBED_ENV_KEYS: ReadonlySet<string> = new Set([
  "DATABASE_URL",
  "FDBASE_DATABASE_URL",
  "FDBASE_DATABASE_DIRECT_URL",
  "FDBASE_MASTER_KEY",
  "CLAUDE_CODE_OAUTH_TOKEN",
]);

/**
 * Fallback binary directories appended (deduplicated) to PATH on macOS/Linux
 * when GUI-launched apps miss user-installed toolchains.
 */
export const DEFAULT_FALLBACK_PATH_ENTRIES: readonly string[] = Object.freeze([
  "/opt/homebrew/bin",
  "/usr/local/bin",
  "~/.local/bin",
  "~/.cargo/bin",
  "~/.volta/bin",
  "~/.bun/bin",
]);

export interface ShellExecResult {
  readonly stdout: string;
  readonly stderr: string;
}

export type ShellEnvExecutor = (
  shellPath: string,
  args: readonly string[],
  options: {
    readonly timeout: number;
    readonly maxBuffer: number;
    readonly env: NodeJS.ProcessEnv;
    readonly shell: false;
  },
) => Promise<ShellExecResult>;

export interface ResolveLoginShellEnvOptions {
  /** Override platform (for deterministic testing). Defaults to `process.platform`. */
  readonly platform?: NodeJS.Platform;
  /** Override base environment (for deterministic testing). Defaults to `process.env`. */
  readonly baseEnv?: NodeJS.ProcessEnv;
  /** Override home directory (for deterministic testing). Defaults to `os.homedir()`. */
  readonly homeDir?: string;
  /** Override login shell path. Defaults to `baseEnv.SHELL` or platform default. */
  readonly shellPath?: string;
  /** Shell resolution timeout in ms (default 5000ms). */
  readonly timeoutMs?: number;
  /** Force bypass of cached result. */
  readonly forceRefresh?: boolean;
  /** Inject custom executor for unit testing. */
  readonly execShellImpl?: ShellEnvExecutor;
  /** Optional custom UUID generator for sentinel markers (unit tests). */
  readonly sentinelUuid?: string;
}

let cachedDefaultEnv: Readonly<NodeJS.ProcessEnv> | null = null;
let inflightDefaultPromise: Promise<NodeJS.ProcessEnv> | null = null;

/**
 * Clears the module-level login shell environment cache.
 */
export function clearLoginShellEnvCache(): void {
  cachedDefaultEnv = null;
  inflightDefaultPromise = null;
}

/**
 * Strips all sensitive FDBase / OAuth environment variables (case-insensitive)
 * and returns a fresh mutable `NodeJS.ProcessEnv` copy.
 */
export function sanitizeProcessEnv(
  env: NodeJS.ProcessEnv,
  extraScrubKeys: readonly string[] = [],
): NodeJS.ProcessEnv {
  const extraSet =
    extraScrubKeys.length > 0
      ? new Set(extraScrubKeys.map((k) => k.toUpperCase()))
      : null;
  const clean: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) {
      continue;
    }
    const upper = key.toUpperCase();
    if (SCRUBBED_ENV_KEYS.has(upper) || (extraSet !== null && extraSet.has(upper))) {
      continue;
    }
    clean[key] = value;
  }
  return clean;
}

/**
 * Expands leading `~/` against `homeDir`.
 */
function expandHomeDir(entry: string, homeDir: string): string {
  if (entry === "~") {
    return homeDir;
  }
  if (entry.startsWith("~/")) {
    return path.join(homeDir, entry.slice(2));
  }
  return entry;
}

/**
 * Merges primary PATH entries with fallback directories while preserving order
 * and removing duplicates and empty segments.
 */
export function mergePathEntries(
  primaryPath: string | undefined,
  secondaryPath: string | undefined,
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
  fallbackEntries: readonly string[] = DEFAULT_FALLBACK_PATH_ENTRIES,
): string {
  const delimiter = platform === "win32" ? ";" : ":";
  const seen = new Set<string>();
  const result: string[] = [];

  const pushDir = (raw: string): void => {
    const trimmed = raw.trim();
    if (!trimmed) {
      return;
    }
    const normalized = platform === "win32" ? trimmed : expandHomeDir(trimmed, homeDir);
    const dedupeKey = platform === "win32" ? normalized.toLowerCase() : normalized;
    if (seen.has(dedupeKey)) {
      return;
    }
    seen.add(dedupeKey);
    result.push(normalized);
  };

  if (primaryPath) {
    for (const part of primaryPath.split(delimiter)) {
      pushDir(part);
    }
  }
  if (secondaryPath) {
    for (const part of secondaryPath.split(delimiter)) {
      pushDir(part);
    }
  }
  if (platform !== "win32") {
    for (const fallback of fallbackEntries) {
      pushDir(fallback);
    }
  }

  return result.join(delimiter);
}

/**
 * Parses environment payload delimited by start/end sentinel strings.
 * Supports NUL-delimited (`env -0`) and newline-delimited (`env`) output.
 */
export function parseSentinelEnvOutput(
  stdout: string,
  startSentinel: string,
  endSentinel: string,
): NodeJS.ProcessEnv | null {
  const startIdx = stdout.indexOf(startSentinel);
  if (startIdx === -1) {
    return null;
  }
  const payloadStart = startIdx + startSentinel.length;
  const endIdx = stdout.indexOf(endSentinel, payloadStart);
  if (endIdx === -1) {
    return null;
  }

  let payload = stdout.slice(payloadStart, endIdx);
  if (!payload) {
    return {};
  }

  const parsed: NodeJS.ProcessEnv = {};
  const entries = payload.includes("\0")
    ? payload.split("\0")
    : payload.replace(/\r\n/g, "\n").split("\n");

  for (const entry of entries) {
    if (!entry) {
      continue;
    }
    const eqIdx = entry.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = entry.slice(0, eqIdx).trim();
    if (!key || /[\s\0]/.test(key)) {
      continue;
    }
    const value = entry.slice(eqIdx + 1);
    parsed[key] = value;
  }

  return parsed;
}

const defaultShellExecutor: ShellEnvExecutor = (shellPath, args, options) =>
  new Promise<ShellExecResult>((resolve, reject) => {
    nodeExecFile(
      shellPath,
      [...args],
      {
        shell: false,
        timeout: options.timeout,
        maxBuffer: options.maxBuffer,
        env: options.env,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        if (err) {
          reject(err);
          return;
        }
        resolve({
          stdout: typeof stdout === "string" ? stdout : String(stdout ?? ""),
          stderr: typeof stderr === "string" ? stderr : String(stderr ?? ""),
        });
      },
    );
  });

function resolveDefaultUnixShell(
  platform: NodeJS.Platform,
  baseEnv: NodeJS.ProcessEnv,
  explicitShell?: string,
): string {
  const candidate = (explicitShell ?? baseEnv["SHELL"] ?? "").trim();
  if (candidate && path.isAbsolute(candidate)) {
    return candidate;
  }
  return platform === "darwin" ? "/bin/zsh" : "/bin/sh";
}

function buildLoginShellArgs(
  shellPath: string,
  startSentinel: string,
  endSentinel: string,
): string[] {
  const baseName = path.basename(shellPath).toLowerCase();
  // POSIX/fish/zsh/bash compatible command using env -0 with printf sentinels.
  const command =
    baseName === "fish"
      ? `printf '%s' '${startSentinel}'; env -0; printf '%s' '${endSentinel}'`
      : `printf '%s' '${startSentinel}'; env -0 2>/dev/null || env; printf '%s' '${endSentinel}'`;

  if (baseName === "csh" || baseName === "tcsh") {
    return ["-l", "-c", `printf '%s' '${startSentinel}'; env; printf '%s' '${endSentinel}'`];
  }
  if (baseName === "fish") {
    return ["-l", "-i", "-c", command];
  }
  // Standard interactive login shell (-i -l -c) mirrors VS Code resolveUnixShellEnv
  // so macOS/Linux user rc profiles (~/.zshrc, ~/.zprofile, ~/.bash_profile) are sourced.
  return ["-i", "-l", "-c", command];
}

function isDefaultCacheableCall(options: ResolveLoginShellEnvOptions): boolean {
  return (
    options.platform === undefined &&
    options.baseEnv === undefined &&
    options.homeDir === undefined &&
    options.shellPath === undefined &&
    options.execShellImpl === undefined &&
    options.sentinelUuid === undefined
  );
}

/**
 * Resolves the user's real login shell environment (especially `PATH`) on macOS/Linux
 * using the VS Code `resolveUnixShellEnv` UUID sentinel pattern with a 5s timeout,
 * merges fallback toolchain paths, and scrubs sensitive FDBase/OAuth environment keys.
 */
export async function resolveLoginShellEnv(
  options: ResolveLoginShellEnvOptions = {},
): Promise<NodeJS.ProcessEnv> {
  const cacheable = isDefaultCacheableCall(options);
  if (cacheable && !options.forceRefresh) {
    if (cachedDefaultEnv) {
      return { ...cachedDefaultEnv };
    }
    if (inflightDefaultPromise) {
      return { ...(await inflightDefaultPromise) };
    }
  }

  const run = async (): Promise<NodeJS.ProcessEnv> => {
    const platform = options.platform ?? process.platform;
    const baseEnv = options.baseEnv ?? process.env;
    const homeDir = options.homeDir ?? baseEnv["HOME"] ?? os.homedir();
    const timeoutMs = Math.max(
      100,
      Math.min(15_000, Math.floor(options.timeoutMs ?? DEFAULT_LOGIN_SHELL_TIMEOUT_MS)),
    );
    const sanitizedBase = sanitizeProcessEnv(baseEnv);

    if (platform === "win32") {
      return sanitizedBase;
    }

    const shellPath = resolveDefaultUnixShell(platform, sanitizedBase, options.shellPath);
    const uuid = options.sentinelUuid ?? crypto.randomUUID();
    const startSentinel = `__FDBASE_SHELL_ENV_START_${uuid}__`;
    const endSentinel = `__FDBASE_SHELL_ENV_END_${uuid}__`;
    const args = buildLoginShellArgs(shellPath, startSentinel, endSentinel);
    const executor = options.execShellImpl ?? defaultShellExecutor;

    let shellEnv: NodeJS.ProcessEnv | null = null;
    try {
      const result = await executor(shellPath, args, {
        timeout: timeoutMs,
        maxBuffer: MAX_SHELL_ENV_BUFFER_BYTES,
        env: {
          ...sanitizedBase,
          // Prevent interactive shells from blocking on prompts or telemetry.
          FDBASE_RESOLVING_SHELL_ENV: "1",
          DISABLE_AUTO_UPDATE: "true",
        },
        shell: false,
      });
      shellEnv = parseSentinelEnvOutput(result.stdout, startSentinel, endSentinel);
    } catch {
      // Timed out or shell unavailable; fall back cleanly to sanitized baseEnv + fallback PATHs.
      shellEnv = null;
    }

    const mergedRaw: NodeJS.ProcessEnv = {
      ...sanitizedBase,
      ...(shellEnv ?? {}),
    };
    delete mergedRaw["FDBASE_RESOLVING_SHELL_ENV"];

    const merged = sanitizeProcessEnv(mergedRaw);
    merged["PATH"] = mergePathEntries(
      shellEnv?.["PATH"],
      sanitizedBase["PATH"],
      homeDir,
      platform,
    );

    return merged;
  };

  if (!cacheable) {
    return run();
  }

  inflightDefaultPromise = run();
  try {
    const resolved = await inflightDefaultPromise;
    cachedDefaultEnv = Object.freeze({ ...resolved });
    return { ...resolved };
  } finally {
    inflightDefaultPromise = null;
  }
}
