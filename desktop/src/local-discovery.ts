import { execFile as nodeExecFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { clearLoginShellEnvCache } from "./env-path.js";
import type { FetchLike } from "./servers.js";

export const DEFAULT_CLI_PROBE_TIMEOUT_MS = 3_000;
export const DEFAULT_LOCAL_MODEL_PROBE_TIMEOUT_MS = 1_500;
export const DEFAULT_DISCOVERY_CACHE_TTL_MS = 15_000;
export const MAX_LOCAL_MODEL_PROBE_BYTES = 1024 * 1024; // 1 MiB cap
const MAX_CLI_PROBE_BUFFER_BYTES = 64 * 1024; // 64 KiB cap

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const ANSI_ESCAPE_RE = /\u001b\[[0-9;]*[A-Za-z]/g;
const SEMVER_LIKE_RE = /(?:^|[\s/vV])(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\b/;
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

/**
 * Environment variables that MUST NEVER be inherited by probed CLI binaries
 * or inspected for cross-boundary OAuth credential forwarding.
 */
const SCRUBBED_PROBE_ENV_KEYS = new Set([
  "DATABASE_URL",
  "FDBASE_DATABASE_URL",
  "FDBASE_DATABASE_DIRECT_URL",
  "FDBASE_MASTER_KEY",
  "CLAUDE_CODE_OAUTH_TOKEN",
]);

export type LocalCliAgentId =
  | "pi"
  | "codex"
  | "claude"
  | "opencode"
  | "dsh"
  | "goose"
  | "gemini"
  | "qwen"
  | "agy";

export type LocalCliAgentProtocol = "pi-rpc" | "acp-stdio" | "codex-app-server" | "cli";

export interface LocalCliAgentSpec {
  readonly id: LocalCliAgentId;
  readonly displayName: string;
  readonly binary: string;
  readonly protocol: LocalCliAgentProtocol;
  readonly versionArgs: readonly string[];
  /**
   * Optional status probe command (e.g. `agy login --status`) whose exit code 0
   * authoritatively determines `auth_ready` without reading any secret files.
   */
  readonly authStatusArgs?: readonly string[];
  /**
   * Non-secret filesystem paths (relative to user home) checked ONLY via existence/stat.
   * File contents are NEVER read or uploaded.
   */
  readonly authMarkerRelativePaths: readonly string[];
  /**
   * Environment variable names checked ONLY as boolean presence (`length > 0`).
   * Values are NEVER read out, logged, or uploaded.
   */
  readonly authEnvPresenceVars: readonly string[];
  readonly capabilities: readonly string[];
  /**
   * Compliance flag: true when only explicit BYOK API key env presence may mark
   * `auth_ready` (e.g., Anthropic Claude CLI must never proxy `claude.ai` OAuth).
   */
  readonly byokOnlyCompliance?: boolean;
}

/**
 * Strict static allowlist of compliant local CLI agents discoverable on host PATH.
 * Updated for 2026 vendor subscription policies (ADR-08):
 * - `agy`: prefers `agy login --status` exit code (0 = logged in)
 * - `gemini`: personal OAuth retired 2026-06-18; probes enterprise settings / API key only
 * - `qwen`: free OAuth retired 2026-04-15; probes paid settings / API key only
 * - `claude`: strictly `byokOnlyCompliance: true` (never touches `~/.claude/*` or OAuth)
 */
export const LOCAL_CLI_AGENT_SPECS: readonly LocalCliAgentSpec[] = Object.freeze([
  Object.freeze({
    id: "pi",
    displayName: "Pi Coding Agent",
    binary: "pi",
    protocol: "pi-rpc",
    versionArgs: ["--version"],
    authMarkerRelativePaths: [".pi/agent/auth.json", ".pi/settings.json"],
    authEnvPresenceVars: ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY"],
    capabilities: ["streaming", "steer", "fork", "byok"],
  }),
  Object.freeze({
    id: "codex",
    displayName: "OpenAI Codex CLI",
    binary: "codex",
    protocol: "codex-app-server",
    versionArgs: ["--version"],
    authMarkerRelativePaths: [".codex/auth.json"],
    authEnvPresenceVars: ["OPENAI_API_KEY", "CODEX_API_KEY"],
    capabilities: ["streaming", "app_server", "mcp", "byos_local"],
  }),
  Object.freeze({
    id: "claude",
    displayName: "Claude Code CLI",
    binary: "claude",
    protocol: "cli",
    versionArgs: ["--version"],
    // Compliance redline: NEVER inspect claude.ai subscription OAuth files or CLAUDE_CODE_OAUTH_TOKEN.
    authMarkerRelativePaths: [],
    authEnvPresenceVars: ["ANTHROPIC_API_KEY"],
    capabilities: ["streaming", "mcp", "byok_api_key_only"],
    byokOnlyCompliance: true,
  }),
  Object.freeze({
    id: "opencode",
    displayName: "OpenCode",
    binary: "opencode",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    authMarkerRelativePaths: [".local/share/opencode/auth.json", ".config/opencode/opencode.json"],
    authEnvPresenceVars: ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byok"],
  }),
  Object.freeze({
    id: "dsh",
    displayName: "DeepSeek Harness",
    binary: "dsh",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    authMarkerRelativePaths: [".dsh/settings.json", ".config/dsh/settings.json"],
    authEnvPresenceVars: ["DEEPSEEK_API_KEY", "OPENAI_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byok"],
  }),
  Object.freeze({
    id: "goose",
    displayName: "Goose",
    binary: "goose",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    authMarkerRelativePaths: [".config/goose/config.yaml", ".config/goose/profiles.yaml"],
    authEnvPresenceVars: ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byok"],
  }),
  Object.freeze({
    id: "gemini",
    displayName: "Gemini CLI",
    binary: "gemini",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    // 2026-06-18: consumer OAuth retired; keep enterprise settings & API keys only.
    authMarkerRelativePaths: [".gemini/settings.json"],
    authEnvPresenceVars: ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byok"],
  }),
  Object.freeze({
    id: "qwen",
    displayName: "Qwen Code",
    binary: "qwen",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    // 2026-04-15: free consumer OAuth retired; keep paid settings & API keys only.
    authMarkerRelativePaths: [".qwen/settings.json"],
    authEnvPresenceVars: ["DASHSCOPE_API_KEY", "OPENAI_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byok"],
  }),
  Object.freeze({
    id: "agy",
    displayName: "Google Antigravity CLI",
    binary: "agy",
    protocol: "acp-stdio",
    versionArgs: ["--version"],
    authStatusArgs: ["login", "--status"],
    authMarkerRelativePaths: [".gemini/antigravity-cli"],
    authEnvPresenceVars: ["GEMINI_API_KEY"],
    capabilities: ["streaming", "acp", "mcp", "byos_local"],
  }),
]);

export const ALLOWED_LOCAL_CLI_AGENT_IDS: ReadonlySet<LocalCliAgentId> = new Set(
  LOCAL_CLI_AGENT_SPECS.map((spec) => spec.id),
);

export function getLocalCliAgentSpec(id: string): LocalCliAgentSpec | undefined {
  return LOCAL_CLI_AGENT_SPECS.find((spec) => spec.id === id);
}

export type LocalModelEngineId = "ollama" | "lmstudio" | "vllm" | "mlx";

export interface LocalModelServerSpec {
  readonly engine: LocalModelEngineId;
  readonly displayName: string;
  readonly baseUrl: string;
  readonly probePath: string;
  readonly protocol: "ollama" | "openai";
}

/**
 * Common loopback-only (`127.0.0.1`) local inference engine endpoints.
 */
export const LOCAL_MODEL_SERVER_SPECS: readonly LocalModelServerSpec[] = Object.freeze([
  Object.freeze({
    engine: "ollama",
    displayName: "Ollama",
    baseUrl: "http://127.0.0.1:11434",
    probePath: "/api/tags",
    protocol: "ollama",
  }),
  Object.freeze({
    engine: "lmstudio",
    displayName: "LM Studio",
    baseUrl: "http://127.0.0.1:1234",
    probePath: "/v1/models",
    protocol: "openai",
  }),
  Object.freeze({
    engine: "vllm",
    displayName: "vLLM",
    baseUrl: "http://127.0.0.1:8000",
    probePath: "/v1/models",
    protocol: "openai",
  }),
  Object.freeze({
    engine: "mlx",
    displayName: "MLX LM",
    baseUrl: "http://127.0.0.1:8080",
    probePath: "/v1/models",
    protocol: "openai",
  }),
]);

export const ALLOWED_LOCAL_MODEL_ENGINES: ReadonlySet<LocalModelEngineId> = new Set(
  LOCAL_MODEL_SERVER_SPECS.map((spec) => spec.engine),
);

export function getLocalModelServerSpec(engine: string): LocalModelServerSpec | undefined {
  return LOCAL_MODEL_SERVER_SPECS.find((spec) => spec.engine === engine);
}

/**
 * Read-only CLI agent discovery entry reported to the desktop UI and (only when
 * `localCapabilities.localCliAgents === true`) to `fdbased` compute-node heartbeat.
 * Contains ZERO OAuth tokens, API keys, or credential material.
 */
export interface DiscoveredCliAgent {
  readonly id: LocalCliAgentId;
  readonly display_name: string;
  readonly binary: string;
  readonly resolved_path?: string;
  readonly available: boolean;
  readonly version?: string;
  readonly protocol: LocalCliAgentProtocol;
  readonly auth_ready: boolean;
  readonly capabilities: readonly string[];
}

export interface DiscoveredLocalModelDetail {
  readonly name: string;
  readonly size_bytes?: number;
  readonly parameter_size?: string;
  readonly quantization?: string;
  readonly family?: string;
  readonly modified_at?: string;
}

/**
 * Read-only loopback inference discovery entry reported to the desktop UI and
 * (only when `localCapabilities.localModelBridge === true`) to `fdbased`.
 */
export interface DiscoveredLocalModelServer {
  readonly engine: LocalModelEngineId;
  readonly base_url: string;
  readonly probe_url: string;
  readonly protocol: "ollama" | "openai";
  readonly status: "online" | "unreachable";
  readonly latency_ms?: number;
  readonly models: readonly string[];
  readonly model_details?: readonly DiscoveredLocalModelDetail[];
}

export interface LocalIntelligenceDiscoveryResult {
  readonly discovered_at: string;
  /** Installed CLI agents (`available === true`). */
  readonly installed_agents: readonly DiscoveredCliAgent[];
  /** Full probe matrix across all allowlisted CLI agents (`available: true | false`). */
  readonly cli_agents: readonly DiscoveredCliAgent[];
  /** Probe results across loopback local inference ports. */
  readonly local_models: readonly DiscoveredLocalModelServer[];
}

export interface ExecFileProbeResult {
  readonly stdout: string;
  readonly stderr: string;
}

export type ExecFileProbeImpl = (
  file: string,
  args: readonly string[],
  options: { timeout: number; maxBuffer: number; env: NodeJS.ProcessEnv; shell: false },
) => Promise<ExecFileProbeResult>;

export type BinaryResolverImpl = (
  binaryName: string,
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
) => Promise<string | null>;

export type PathExistsImpl = (filePath: string) => Promise<boolean>;

export interface LocalDiscoveryOptions {
  readonly cliTimeoutMs?: number;
  readonly modelTimeoutMs?: number;
  readonly cliSpecs?: readonly LocalCliAgentSpec[];
  readonly modelSpecs?: readonly LocalModelServerSpec[];
  readonly env?: NodeJS.ProcessEnv;
  readonly resolveEnvImpl?: () => Promise<NodeJS.ProcessEnv>;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly execFileImpl?: ExecFileProbeImpl;
  readonly resolveBinaryImpl?: BinaryResolverImpl;
  readonly pathExistsImpl?: PathExistsImpl;
  readonly fetchImpl?: FetchLike;
  /** Bypass short-TTL discovery cache and refresh login-shell env when true. */
  readonly force?: boolean;
  /** Override discovery cache TTL in ms (default 15000ms). */
  readonly cacheTtlMs?: number;
}

/**
 * Validates that a probe URL strictly targets loopback (`127.0.0.1` / `localhost` / `::1`)
 * over `http:` or `https:` with no embedded credentials, query, or fragment.
 */
export function assertLoopbackProbeUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || !rawUrl || rawUrl !== rawUrl.trim() || CONTROL_CHAR_RE.test(rawUrl)) {
    throw new Error("SSRF_BLOCKED: local model probe URL must be a clean loopback URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`SSRF_BLOCKED: invalid probe URL "${rawUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`SSRF_BLOCKED: disallowed probe protocol "${parsed.protocol}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("SSRF_BLOCKED: probe URL must not contain embedded credentials");
  }
  if (!LOOPBACK_HOSTNAMES.has(parsed.hostname.toLowerCase())) {
    throw new Error(`SSRF_BLOCKED: non-loopback probe host "${parsed.hostname}" is forbidden`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error("SSRF_BLOCKED: probe URL must not include query string or fragment");
  }
  return parsed.toString();
}

/**
 * Extracts a clean, bounded version string from CLI `--version` output.
 * Strips ANSI escape sequences, control characters, and refuses overly long noise.
 */
export function parseCliVersionOutput(stdout: string, stderr = ""): string | undefined {
  const combined = `${stdout}\n${stderr}`
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/\r/g, "");
  const lines = combined
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) {
    return undefined;
  }

  for (const line of lines.slice(0, 4)) {
    const match = SEMVER_LIKE_RE.exec(line);
    if (match?.[1]) {
      return match[1].slice(0, 64);
    }
  }

  const firstLine = lines[0]!.replace(CONTROL_CHAR_RE, "").trim();
  if (!firstLine) {
    return undefined;
  }
  return firstLine.slice(0, 64);
}

/**
 * Parses Ollama `GET /api/tags` JSON body into detailed model metadata (size, parameter size,
 * quantization, family, modified_at). Returns `null` if payload is not a valid Ollama tags response.
 */
export function parseOllamaTagsDetails(payload: unknown): DiscoveredLocalModelDetail[] | null {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return null;
  }
  const modelsField = (payload as { models?: unknown }).models;
  if (!Array.isArray(modelsField)) {
    return null;
  }
  const seen = new Set<string>();
  const details: DiscoveredLocalModelDetail[] = [];
  for (const item of modelsField) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const obj = item as {
      name?: unknown;
      model?: unknown;
      size?: unknown;
      modified_at?: unknown;
      details?: unknown;
    };
    const rawName =
      typeof obj.name === "string"
        ? obj.name
        : typeof obj.model === "string"
          ? obj.model
          : "";
    const clean = rawName.trim();
    if (!clean || CONTROL_CHAR_RE.test(clean) || seen.has(clean)) {
      continue;
    }
    seen.add(clean);
    const subDetails =
      obj.details && typeof obj.details === "object" && !Array.isArray(obj.details)
        ? (obj.details as {
            parameter_size?: unknown;
            quantization_level?: unknown;
            family?: unknown;
          })
        : null;
    const paramSize =
      typeof subDetails?.parameter_size === "string" &&
      subDetails.parameter_size.trim() &&
      !CONTROL_CHAR_RE.test(subDetails.parameter_size)
        ? subDetails.parameter_size.trim().slice(0, 32)
        : undefined;
    const quant =
      typeof subDetails?.quantization_level === "string" &&
      subDetails.quantization_level.trim() &&
      !CONTROL_CHAR_RE.test(subDetails.quantization_level)
        ? subDetails.quantization_level.trim().slice(0, 32)
        : undefined;
    const family =
      typeof subDetails?.family === "string" &&
      subDetails.family.trim() &&
      !CONTROL_CHAR_RE.test(subDetails.family)
        ? subDetails.family.trim().slice(0, 48)
        : undefined;
    const modifiedAt =
      typeof obj.modified_at === "string" &&
      obj.modified_at.trim() &&
      !CONTROL_CHAR_RE.test(obj.modified_at)
        ? obj.modified_at.trim().slice(0, 64)
        : undefined;

    details.push({
      name: clean,
      ...(typeof obj.size === "number" && Number.isFinite(obj.size) && obj.size >= 0
        ? { size_bytes: Math.floor(obj.size) }
        : {}),
      ...(paramSize ? { parameter_size: paramSize } : {}),
      ...(quant ? { quantization: quant } : {}),
      ...(family ? { family } : {}),
      ...(modifiedAt ? { modified_at: modifiedAt } : {}),
    });
  }
  return details;
}

/**
 * Parses Ollama `GET /api/tags` JSON body into a deduplicated model name list.
 */
export function parseOllamaTagsModels(payload: unknown): string[] | null {
  const details = parseOllamaTagsDetails(payload);
  return details ? details.map((d) => d.name) : null;
}

/**
 * Parses OpenAI-compatible `GET /v1/models` JSON body (`{ data: [{ id }] }` or `{ models: [...] }`)
 * into a deduplicated model ID list. Returns `null` if the payload is not a valid model-list response
 * (e.g. an unrelated service listening on `:8080`).
 */
export function parseOpenAIModelsList(payload: unknown): string[] | null {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return null;
  }
  const obj = payload as { data?: unknown; models?: unknown; object?: unknown };
  const list = Array.isArray(obj.data) ? obj.data : Array.isArray(obj.models) ? obj.models : null;
  if (!list) {
    return null;
  }
  const seen = new Set<string>();
  const names: string[] = [];
  for (const item of list) {
    if (typeof item === "string") {
      const clean = item.trim();
      if (clean && !CONTROL_CHAR_RE.test(clean) && !seen.has(clean)) {
        seen.add(clean);
        names.push(clean);
      }
      continue;
    }
    if (!item || typeof item !== "object") {
      continue;
    }
    const rawId =
      typeof (item as { id?: unknown }).id === "string"
        ? (item as { id: string }).id
        : typeof (item as { name?: unknown }).name === "string"
          ? (item as { name: string }).name
          : "";
    const clean = rawId.trim();
    if (!clean || CONTROL_CHAR_RE.test(clean) || seen.has(clean)) {
      continue;
    }
    seen.add(clean);
    names.push(clean);
  }
  return names;
}

/**
 * Resolves a single allowlisted binary name directly on `PATH` using filesystem checks only
 * (zero shell execution). Rejects any binary name containing path separators or traversal.
 */
export async function resolveBinaryInPath(
  binaryName: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): Promise<string | null> {
  if (
    !binaryName ||
    binaryName.includes("/") ||
    binaryName.includes("\\") ||
    binaryName.includes("..") ||
    CONTROL_CHAR_RE.test(binaryName)
  ) {
    return null;
  }

  const rawPath = env["PATH"] ?? env["Path"] ?? "";
  if (!rawPath) {
    return null;
  }

  const dirs = rawPath
    .split(path.delimiter)
    .map((dir) => dir.trim())
    .filter((dir) => dir.length > 0);

  const extensions =
    platform === "win32"
      ? (env["PATHEXT"] ?? ".EXE;.CMD;.BAT")
          .split(";")
          .map((ext) => ext.trim())
          .filter((ext) => ext.length > 0)
      : [""];

  const accessMode = platform === "win32" ? fs.constants.F_OK : fs.constants.X_OK;

  for (const dir of dirs) {
    for (const ext of extensions) {
      const candidate = path.join(dir, `${binaryName}${ext}`);
      try {
        const stat = await fs.promises.stat(candidate);
        if (!stat.isFile()) {
          continue;
        }
        await fs.promises.access(candidate, accessMode);
        return candidate;
      } catch {
        // Not present or not executable; try next PATH entry.
      }
    }
  }
  return null;
}

function buildSanitizedProbeEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) {
      continue;
    }
    if (SCRUBBED_PROBE_ENV_KEYS.has(key.toUpperCase())) {
      continue;
    }
    clean[key] = value;
  }
  return clean;
}

const defaultExecFileProbe: ExecFileProbeImpl = (file, args, options) =>
  new Promise<ExecFileProbeResult>((resolve, reject) => {
    nodeExecFile(
      file,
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

const defaultPathExists: PathExistsImpl = async (filePath) => {
  try {
    const stat = await fs.promises.stat(filePath);
    if (stat.isDirectory()) {
      return true;
    }
    return stat.isFile() && stat.size > 0;
  } catch {
    return false;
  }
};

async function detectAuthReadyWithoutReadingSecrets(
  spec: LocalCliAgentSpec,
  env: NodeJS.ProcessEnv,
  homeDir: string,
  pathExists: PathExistsImpl,
  options?: {
    readonly resolvedBinary?: string;
    readonly versionProbeSucceeded?: boolean;
    readonly execFileImpl?: ExecFileProbeImpl;
    readonly sanitizedEnv?: NodeJS.ProcessEnv;
    readonly timeoutMs?: number;
  },
): Promise<boolean> {
  // Check boolean presence of allowed API key environment variables only (NEVER read/store value).
  for (const envKey of spec.authEnvPresenceVars) {
    const val = env[envKey];
    if (typeof val === "string" && val.trim().length > 0) {
      return true;
    }
  }

  // Compliance guard: BYOK-only specs (e.g. claude) never probe subscription auth markers.
  if (spec.byokOnlyCompliance) {
    return false;
  }

  // Prefer CLI native status command (e.g. `agy login --status` -> exit 0/1) when binary responded to `--version`.
  if (
    spec.authStatusArgs &&
    spec.authStatusArgs.length > 0 &&
    options?.resolvedBinary &&
    options.versionProbeSucceeded &&
    options.execFileImpl &&
    options.sanitizedEnv
  ) {
    try {
      await options.execFileImpl(options.resolvedBinary, spec.authStatusArgs, {
        shell: false,
        timeout: options.timeoutMs ?? DEFAULT_CLI_PROBE_TIMEOUT_MS,
        maxBuffer: MAX_CLI_PROBE_BUFFER_BYTES,
        env: options.sanitizedEnv,
      });
      return true;
    } catch {
      return false;
    }
  }

  if (!homeDir) {
    return false;
  }

  // Check existence/non-emptiness of known auth state markers only (NEVER read file contents).
  for (const relPath of spec.authMarkerRelativePaths) {
    const fullPath = path.join(homeDir, relPath);
    if (await pathExists(fullPath)) {
      return true;
    }
  }

  return false;
}

/**
 * Safely probes all allowlisted local CLI agents on PATH.
 * - Strictly uses `execFile(..., { shell: false })` with short timeout.
 * - Accepts pre-resolved login-shell `env` (or `resolveEnvImpl`) for macOS `.app` GUI PATH parity.
 * - Never reads or returns any OAuth/API key plaintext.
 */
export async function probeLocalCliAgents(
  options: LocalDiscoveryOptions = {},
): Promise<DiscoveredCliAgent[]> {
  const specs = options.cliSpecs ?? LOCAL_CLI_AGENT_SPECS;
  const timeoutMs = Math.max(
    100,
    Math.min(10_000, Math.floor(options.cliTimeoutMs ?? DEFAULT_CLI_PROBE_TIMEOUT_MS)),
  );
  const env = options.env ?? (options.resolveEnvImpl ? await options.resolveEnvImpl() : process.env);
  const homeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const resolveBinary = options.resolveBinaryImpl ?? resolveBinaryInPath;
  const execFileImpl = options.execFileImpl ?? defaultExecFileProbe;
  const pathExists = options.pathExistsImpl ?? defaultPathExists;
  const sanitizedEnv = buildSanitizedProbeEnv(env);

  const results = await Promise.all(
    specs.map(async (spec): Promise<DiscoveredCliAgent> => {
      const resolvedBinary = await resolveBinary(spec.binary, env, platform);
      if (!resolvedBinary) {
        return {
          id: spec.id,
          display_name: spec.displayName,
          binary: spec.binary,
          available: false,
          protocol: spec.protocol,
          auth_ready: false,
          capabilities: [...spec.capabilities],
        };
      }

      let version: string | undefined;
      let versionProbeSucceeded = false;
      try {
        const out = await execFileImpl(resolvedBinary, spec.versionArgs, {
          shell: false,
          timeout: timeoutMs,
          maxBuffer: MAX_CLI_PROBE_BUFFER_BYTES,
          env: sanitizedEnv,
        });
        version = parseCliVersionOutput(out.stdout, out.stderr);
        versionProbeSucceeded = true;
      } catch {
        // Binary exists on PATH even if `--version` timed out or returned non-zero.
      }

      const authReady = await detectAuthReadyWithoutReadingSecrets(spec, env, homeDir, pathExists, {
        resolvedBinary,
        versionProbeSucceeded,
        execFileImpl,
        sanitizedEnv,
        timeoutMs,
      });

      return {
        id: spec.id,
        display_name: spec.displayName,
        binary: spec.binary,
        resolved_path: resolvedBinary,
        available: true,
        ...(version ? { version } : {}),
        protocol: spec.protocol,
        auth_ready: authReady,
        capabilities: [...spec.capabilities],
      };
    }),
  );

  return results;
}

export async function readResponseTextCapped(resp: Response, maxBytes: number): Promise<string | null> {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const text = await resp.text();
    return Buffer.byteLength(text, "utf8") <= maxBytes ? text : null;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

async function isFDBaseControlPlaneOnOrigin(
  baseOrigin: string,
  fetchImpl: FetchLike,
  signal: AbortSignal,
): Promise<boolean> {
  const healthUrl = assertLoopbackProbeUrl(`${baseOrigin}/api/v1/healthz`);
  try {
    const resp = await fetchImpl(healthUrl, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": "FDBase-Desktop-Discovery/0.2.0",
      },
      redirect: "error",
      signal,
    });
    if (resp.redirected || !resp.ok) {
      return false;
    }
    const text = await readResponseTextCapped(resp, 16 * 1024);
    if (!text) {
      return false;
    }
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return false;
    }
    return (
      parsed["service"] === "fdbase" ||
      typeof parsed["ready"] === "boolean" ||
      Array.isArray(parsed["checks"]) ||
      parsed["status"] === "ok"
    );
  } catch {
    return false;
  }
}

function resolveLoopbackOllamaOverride(env?: NodeJS.ProcessEnv): string | null {
  const raw = (env?.["OLLAMA_HOST"] ?? "").trim();
  if (!raw || CONTROL_CHAR_RE.test(raw)) {
    return null;
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `http://${raw}`;
  try {
    const validated = assertLoopbackProbeUrl(withScheme);
    const parsed = new URL(validated);
    return parsed.origin;
  } catch {
    // Non-loopback or malformed OLLAMA_HOST is silently ignored (strict SSRF defense).
    return null;
  }
}

/**
 * Safely probes common loopback (`127.0.0.1`) local inference servers
 * (Ollama :11434 or loopback OLLAMA_HOST, LM Studio :1234, vLLM :8000, MLX :8080) with a strict timeout.
 * Skips `:8080` MLX probe if an FDBase control plane responds to `/api/v1/healthz`.
 * Reports ONLY model name lists/details and online/unreachable status.
 */
export async function probeLocalModelServers(
  options: LocalDiscoveryOptions = {},
): Promise<DiscoveredLocalModelServer[]> {
  const customOllamaOrigin =
    !options.modelSpecs ? resolveLoopbackOllamaOverride(options.env ?? process.env) : null;
  const specs = options.modelSpecs
    ? options.modelSpecs
    : customOllamaOrigin
      ? LOCAL_MODEL_SERVER_SPECS.map((spec) =>
          spec.engine === "ollama" ? { ...spec, baseUrl: customOllamaOrigin } : spec,
        )
      : LOCAL_MODEL_SERVER_SPECS;
  const timeoutMs = Math.max(
    50,
    Math.min(5_000, Math.floor(options.modelTimeoutMs ?? DEFAULT_LOCAL_MODEL_PROBE_TIMEOUT_MS)),
  );
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  const results = await Promise.all(
    specs.map(async (spec): Promise<DiscoveredLocalModelServer> => {
      const baseOrigin = new URL(assertLoopbackProbeUrl(spec.baseUrl)).origin;
      const probeUrl = assertLoopbackProbeUrl(`${baseOrigin}${spec.probePath}`);
      const startedAt = Date.now();

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        // ADR-08: MLX defaults to :8080 which collides with local `fdbased`.
        // Skip immediately if `/api/v1/healthz` identifies an FDBase service.
        if (spec.engine === "mlx" && new URL(baseOrigin).port === "8080") {
          const isFdbase = await isFDBaseControlPlaneOnOrigin(baseOrigin, fetchImpl, controller.signal);
          if (isFdbase) {
            return {
              engine: spec.engine,
              base_url: baseOrigin,
              probe_url: probeUrl,
              protocol: spec.protocol,
              status: "unreachable",
              models: [],
            };
          }
        }

        const resp = await fetchImpl(probeUrl, {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": "FDBase-Desktop-Discovery/0.2.0",
          },
          redirect: "error",
          signal: controller.signal,
        });

        if (resp.redirected || !resp.ok) {
          return {
            engine: spec.engine,
            base_url: baseOrigin,
            probe_url: probeUrl,
            protocol: spec.protocol,
            status: "unreachable",
            models: [],
          };
        }

        const rawText = await readResponseTextCapped(resp, MAX_LOCAL_MODEL_PROBE_BYTES);
        if (rawText === null) {
          return {
            engine: spec.engine,
            base_url: baseOrigin,
            probe_url: probeUrl,
            protocol: spec.protocol,
            status: "unreachable",
            models: [],
          };
        }

        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(rawText);
        } catch {
          return {
            engine: spec.engine,
            base_url: baseOrigin,
            probe_url: probeUrl,
            protocol: spec.protocol,
            status: "unreachable",
            models: [],
          };
        }

        let models: string[] | null;
        let modelDetails: DiscoveredLocalModelDetail[] | undefined;
        if (spec.protocol === "ollama") {
          const parsedDetails = parseOllamaTagsDetails(parsedJson);
          models = parsedDetails ? parsedDetails.map((d) => d.name) : null;
          modelDetails = parsedDetails ?? undefined;
        } else {
          models = parseOpenAIModelsList(parsedJson);
        }

        if (models === null) {
          return {
            engine: spec.engine,
            base_url: baseOrigin,
            probe_url: probeUrl,
            protocol: spec.protocol,
            status: "unreachable",
            models: [],
          };
        }

        return {
          engine: spec.engine,
          base_url: baseOrigin,
          probe_url: probeUrl,
          protocol: spec.protocol,
          status: "online",
          latency_ms: Math.max(0, Date.now() - startedAt),
          models,
          ...(modelDetails && modelDetails.length > 0 ? { model_details: modelDetails } : {}),
        };
      } catch {
        return {
          engine: spec.engine,
          base_url: baseOrigin,
          probe_url: probeUrl,
          protocol: spec.protocol,
          status: "unreachable",
          models: [],
        };
      } finally {
        clearTimeout(timer);
      }
    }),
  );

  return results;
}

let cachedDiscoveryResult: LocalIntelligenceDiscoveryResult | null = null;
let cachedDiscoveryAtMs = 0;
let inflightDiscoveryPromise: Promise<LocalIntelligenceDiscoveryResult> | null = null;

export function clearLocalDiscoveryCache(): void {
  cachedDiscoveryResult = null;
  cachedDiscoveryAtMs = 0;
  inflightDiscoveryPromise = null;
}

function isCacheableDiscoveryCall(options: LocalDiscoveryOptions): boolean {
  return (
    options.cliSpecs === undefined &&
    options.modelSpecs === undefined &&
    options.env === undefined &&
    options.homeDir === undefined &&
    options.platform === undefined &&
    options.execFileImpl === undefined &&
    options.resolveBinaryImpl === undefined &&
    options.pathExistsImpl === undefined &&
    options.fetchImpl === undefined
  );
}

/**
 * Runs read-only local CLI agent & loopback inference discovery in parallel,
 * with in-flight deduplication and short-TTL caching for default runtime calls.
 */
export async function discoverLocalIntelligence(
  options: LocalDiscoveryOptions = {},
): Promise<LocalIntelligenceDiscoveryResult> {
  const cacheable = isCacheableDiscoveryCall(options);
  const ttlMs = Math.max(0, Math.floor(options.cacheTtlMs ?? DEFAULT_DISCOVERY_CACHE_TTL_MS));

  if (cacheable && options.force) {
    clearLoginShellEnvCache();
    cachedDiscoveryResult = null;
    cachedDiscoveryAtMs = 0;
  }

  if (cacheable && !options.force) {
    if (cachedDiscoveryResult && Date.now() - cachedDiscoveryAtMs < ttlMs) {
      return cachedDiscoveryResult;
    }
    if (inflightDiscoveryPromise) {
      return inflightDiscoveryPromise;
    }
  }

  const run = async (): Promise<LocalIntelligenceDiscoveryResult> => {
    const resolvedEnv =
      options.env ?? (options.resolveEnvImpl ? await options.resolveEnvImpl() : process.env);
    const sharedOpts: LocalDiscoveryOptions = { ...options, env: resolvedEnv };
    const [cliAgents, localModels] = await Promise.all([
      probeLocalCliAgents(sharedOpts),
      probeLocalModelServers(sharedOpts),
    ]);

    return {
      discovered_at: new Date().toISOString(),
      installed_agents: cliAgents.filter((agent) => agent.available),
      cli_agents: cliAgents,
      local_models: localModels,
    };
  };

  if (!cacheable) {
    return run();
  }

  const pending = run();
  inflightDiscoveryPromise = pending;
  try {
    const result = await pending;
    cachedDiscoveryResult = result;
    cachedDiscoveryAtMs = Date.now();
    return result;
  } finally {
    if (inflightDiscoveryPromise === pending) {
      inflightDiscoveryPromise = null;
    }
  }
}
