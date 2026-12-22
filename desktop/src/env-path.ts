import { execFile as nodeExecFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const DEFAULT_LOGIN_SHELL_TIMEOUT_MS = 5_000;
export const DEFAULT_NON_INTERACTIVE_SHELL_TIMEOUT_MS = 2_000;
export const DEGRADED_ENV_CACHE_TTL_MS = 30_000;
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
  "/opt/homebrew/sbin",
  "/usr/local/bin",
  "/usr/local/sbin",
  "~/.local/bin",
  "~/.cargo/bin",
  "~/.volta/bin",
  "~/.bun/bin",
  "~/Library/pnpm",
  "~/.local/share/pnpm",
  "~/.local/share/mise/shims",
  "~/.asdf/shims",
  "~/.pyenv/shims",
  "~/.pyenv/bin",
  "~/go/bin",
  "/usr/local/go/bin",
  "~/.npm-global/bin",
  "~/.yarn/bin",
  "~/.local/share/fnm/aliases/default/bin",
  "~/Library/Application Support/fnm/aliases/default/bin",
  "/Applications/Ollama.app/Contents/Resources",
]);

export type LoginShellEnvSource =
  | "interactive_login_shell"
  | "login_shell"
  | "fallback"
  | "win32_base";

export interface LoginShellEnvDiagnostics {
  readonly resolvedFrom: LoginShellEnvSource;
  readonly resolvedAt: string;
  readonly pathEntryCount: number;
  readonly degraded: boolean;
  readonly shellPath?: string;
}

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
let cachedDefaultEnvExpiresAt: number | null = null;
let cachedDefaultDiagnostics: LoginShellEnvDiagnostics | null = null;
let inflightDefaultPromise: Promise<NodeJS.ProcessEnv> | null = null;

/**
 * Clears the module-level login shell environment cache.
 */
export function clearLoginShellEnvCache(): void {
  cachedDefaultEnv = null;
  cachedDefaultEnvExpiresAt = null;
  cachedDefaultDiagnostics = null;
  inflightDefaultPromise = null;
}

/**
 * Returns read-only, secret-free diagnostics from the latest cached login shell resolution.
 */
export function getLoginShellEnvDiagnostics(): LoginShellEnvDiagnostics | null {
  return cachedDefaultDiagnostics ? { ...cachedDefaultDiagnostics } : null;
}

function compareSemverDirNames(a: string, b: string): number {
  const pa = a.replace(/^v/i, "").split(".").map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.replace(/^v/i, "").split(".").map((n) => Number.parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pb[i] ?? 0) - (pa[i] ?? 0);
    if (diff !== 0) {
      return diff;
    }
  }
  return b.localeCompare(a);
}

/**
 * Zero-subprocess filesystem scan for version-managed toolchain bin directories
 * (e.g. `~/.nvm/versions/node/<latest>/bin`) when interactive shell init timed out.
 */
export function discoverDynamicToolchainPathEntries(
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
): string[] {
  if (!homeDir || platform === "win32") {
    return [];
  }
  const extra: string[] = [];
  const nvmVersionsDir = path.join(homeDir, ".nvm", "versions", "node");
  try {
    const entries = fs.readdirSync(nvmVersionsDir, { withFileTypes: true });
    const versionDirs = entries
      .filter((d) => d.isDirectory() && /^v?\d+/.test(d.name))
      .map((d) => d.name)
      .sort(compareSemverDirNames);
    if (versionDirs.length > 0) {
      const latestBin = path.join(nvmVersionsDir, versionDirs[0]!, "bin");
      if (fs.existsSync(latestBin)) {
        extra.push(latestBin);
      }
    }
  } catch {
    // `~/.nvm/versions/node` not present or unreadable.
  }

  const fnmNodeDirs = [
    path.join(homeDir, "Library", "Application Support", "fnm", "node-versions"),
    path.join(homeDir, ".local", "share", "fnm", "node-versions"),
  ];
  for (const fnmDir of fnmNodeDirs) {
    try {
      const entries = fs.readdirSync(fnmDir, { withFileTypes: true });
      const versionDirs = entries
        .filter((d) => d.isDirectory() && /^v?\d+/.test(d.name))
        .map((d) => d.name)
        .sort(compareSemverDirNames);
      if (versionDirs.length > 0) {
        const latestBin = path.join(fnmDir, versionDirs[0]!, "installation", "bin");
        if (fs.existsSync(latestBin)) {
          extra.push(latestBin);
          break;
        }
      }
    } catch {
      // Ignore missing fnm dir.
    }
  }

  return extra;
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
  interactive = true,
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
    return interactive ? ["-l", "-i", "-c", command] : ["-l", "-c", command];
  }
  if (!interactive) {
    return ["-l", "-c", command];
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
    if (
      cachedDefaultEnv &&
      (cachedDefaultEnvExpiresAt === null || Date.now() < cachedDefaultEnvExpiresAt)
    ) {
      return { ...cachedDefaultEnv };
    }
    if (inflightDefaultPromise) {
      return { ...(await inflightDefaultPromise) };
    }
  }

  const run = async (): Promise<{ env: NodeJS.ProcessEnv; diag: LoginShellEnvDiagnostics }> => {
    const platform = options.platform ?? process.platform;
    const baseEnv = options.baseEnv ?? process.env;
    const homeDir = options.homeDir ?? baseEnv["HOME"] ?? os.homedir();
    const timeoutMs = Math.max(
      100,
      Math.min(15_000, Math.floor(options.timeoutMs ?? DEFAULT_LOGIN_SHELL_TIMEOUT_MS)),
    );
    const sanitizedBase = sanitizeProcessEnv(baseEnv);

    if (platform === "win32") {
      const pathEntries = (sanitizedBase["PATH"] ?? sanitizedBase["Path"] ?? "")
        .split(";")
        .filter((p) => p.trim().length > 0).length;
      return {
        env: sanitizedBase,
        diag: {
          resolvedFrom: "win32_base",
          resolvedAt: new Date().toISOString(),
          pathEntryCount: pathEntries,
          degraded: false,
        },
      };
    }

    const shellPath = resolveDefaultUnixShell(platform, sanitizedBase, options.shellPath);
    const uuid = options.sentinelUuid ?? crypto.randomUUID();
    const startSentinel = `__FDBASE_SHELL_ENV_START_${uuid}__`;
    const endSentinel = `__FDBASE_SHELL_ENV_END_${uuid}__`;
    const executor = options.execShellImpl ?? defaultShellExecutor;
    const execEnv: NodeJS.ProcessEnv = {
      ...sanitizedBase,
      // Prevent interactive shells from blocking on prompts or telemetry.
      FDBASE_RESOLVING_SHELL_ENV: "1",
      DISABLE_AUTO_UPDATE: "true",
    };

    let shellEnv: NodeJS.ProcessEnv | null = null;
    let resolvedFrom: LoginShellEnvSource = "fallback";

    // 1. Try interactive login shell (`-i -l -c`) so ~/.zshrc / ~/.bashrc / ~/.zprofile all load.
    try {
      const interactiveArgs = buildLoginShellArgs(shellPath, startSentinel, endSentinel, true);
      const result = await executor(shellPath, interactiveArgs, {
        timeout: timeoutMs,
        maxBuffer: MAX_SHELL_ENV_BUFFER_BYTES,
        env: execEnv,
        shell: false,
      });
      shellEnv = parseSentinelEnvOutput(result.stdout, startSentinel, endSentinel);
      if (shellEnv) {
        resolvedFrom = "interactive_login_shell";
      }
    } catch {
      shellEnv = null;
    }

    // 2. Fast fallback to non-interactive login shell (`-l -c`) when interactive rc profiles hang/fail
    // (still captures Homebrew `brew shellenv` in `~/.zprofile` and `/etc/paths`).
    if (!shellEnv) {
      const baseName = path.basename(shellPath).toLowerCase();
      if (baseName !== "csh" && baseName !== "tcsh") {
        try {
          const nonInteractiveArgs = buildLoginShellArgs(shellPath, startSentinel, endSentinel, false);
          const result = await executor(shellPath, nonInteractiveArgs, {
            timeout: Math.min(timeoutMs, DEFAULT_NON_INTERACTIVE_SHELL_TIMEOUT_MS),
            maxBuffer: MAX_SHELL_ENV_BUFFER_BYTES,
            env: execEnv,
            shell: false,
          });
          shellEnv = parseSentinelEnvOutput(result.stdout, startSentinel, endSentinel);
          if (shellEnv) {
            resolvedFrom = "login_shell";
          }
        } catch {
          shellEnv = null;
        }
      }
    }

    const mergedRaw: NodeJS.ProcessEnv = {
      ...sanitizedBase,
      ...(shellEnv ?? {}),
    };
    delete mergedRaw["FDBASE_RESOLVING_SHELL_ENV"];

    const merged = sanitizeProcessEnv(mergedRaw);
    const dynamicEntries = discoverDynamicToolchainPathEntries(homeDir, platform);
    const fallbackWithDynamic =
      dynamicEntries.length > 0
        ? [...DEFAULT_FALLBACK_PATH_ENTRIES, ...dynamicEntries]
        : DEFAULT_FALLBACK_PATH_ENTRIES;
    merged["PATH"] = mergePathEntries(
      shellEnv?.["PATH"],
      sanitizedBase["PATH"],
      homeDir,
      platform,
      fallbackWithDynamic,
    );

    const pathEntryCount = merged["PATH"]
      .split(":")
      .filter((entry) => entry.trim().length > 0).length;

    return {
      env: merged,
      diag: {
        resolvedFrom,
        resolvedAt: new Date().toISOString(),
        pathEntryCount,
        degraded: resolvedFrom === "fallback",
        shellPath,
      },
    };
  };

  if (!cacheable) {
    return (await run()).env;
  }

  const pending = run();
  inflightDefaultPromise = pending.then((res) => res.env);
  try {
    const { env: resolved, diag } = await pending;
    cachedDefaultEnv = Object.freeze({ ...resolved });
    cachedDefaultDiagnostics = diag;
    // Degraded fallback results use a short 30s TTL so cold-start timeouts recover automatically.
    cachedDefaultEnvExpiresAt = diag.degraded ? Date.now() + DEGRADED_ENV_CACHE_TTL_MS : null;
    return { ...resolved };
  } finally {
    inflightDefaultPromise = null;
  }
}
