import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveLoginShellEnv } from "../env-path.js";
import { resolveBinaryInPath } from "../local-discovery.js";

export type CompanionTargetId = "claude" | "codex" | "agy" | "pi" | "opencode" | "dsh";

export const ALL_COMPANION_TARGET_IDS: readonly CompanionTargetId[] = Object.freeze([
  "claude",
  "codex",
  "agy",
  "pi",
  "opencode",
  "dsh",
]);

export interface ActiveDesktopServerInfo {
  readonly server_url: string;
  readonly server_name: string;
  readonly mcp_url: string;
  readonly updated_at: string;
}

export interface WriteActiveServerInput {
  readonly serverUrl: string;
  readonly serverName?: string;
  readonly mcpUrl?: string;
}

export interface CompanionTargetSpec {
  readonly id: CompanionTargetId;
  readonly displayName: string;
  readonly configRelativePath: string;
  readonly detectRelativePaths: readonly string[];
  readonly format: "json-mcp-servers" | "json-opencode-mcp" | "toml-codex";
}

export const COMPANION_TARGET_SPECS: readonly CompanionTargetSpec[] = Object.freeze([
  Object.freeze({
    id: "claude",
    displayName: "Claude Code",
    configRelativePath: ".claude.json",
    detectRelativePaths: [".claude.json", ".claude"],
    format: "json-mcp-servers",
  }),
  Object.freeze({
    id: "codex",
    displayName: "OpenAI Codex CLI",
    configRelativePath: path.join(".codex", "config.toml"),
    detectRelativePaths: [path.join(".codex", "config.toml"), path.join(".codex", "auth.json"), ".codex"],
    format: "toml-codex",
  }),
  Object.freeze({
    id: "agy",
    displayName: "Google Antigravity CLI",
    configRelativePath: path.join(".gemini", "antigravity", "mcp_config.json"),
    detectRelativePaths: [
      path.join(".gemini", "antigravity", "mcp_config.json"),
      path.join(".gemini", "antigravity"),
      path.join(".gemini", "antigravity-cli"),
    ],
    format: "json-mcp-servers",
  }),
  Object.freeze({
    id: "pi",
    displayName: "Pi Coding Agent",
    configRelativePath: path.join(".pi", "agent", "mcp.json"),
    detectRelativePaths: [path.join(".pi", "agent"), ".pi"],
    format: "json-mcp-servers",
  }),
  Object.freeze({
    id: "opencode",
    displayName: "OpenCode",
    configRelativePath: path.join(".config", "opencode", "opencode.json"),
    detectRelativePaths: [
      path.join(".config", "opencode", "opencode.json"),
      path.join(".config", "opencode"),
      path.join(".local", "share", "opencode"),
    ],
    format: "json-opencode-mcp",
  }),
  Object.freeze({
    id: "dsh",
    displayName: "DeepSeek Harness",
    configRelativePath: path.join(".dsh", "settings.json"),
    detectRelativePaths: [path.join(".dsh", "settings.json"), ".dsh"],
    format: "json-mcp-servers",
  }),
]);

export interface CompanionTargetStatus {
  readonly id: CompanionTargetId;
  readonly displayName: string;
  readonly configPath: string;
  readonly backupPath: string;
  readonly detected: boolean;
  readonly synced: boolean;
  readonly hasBackup: boolean;
  readonly configuredServerUrl?: string;
}

export interface CompanionStatusSnapshot {
  readonly activeFilePath: string;
  readonly skillFilePath: string;
  readonly activeServer: ActiveDesktopServerInfo | null;
  readonly fdbaseBinaryFound?: boolean;
  readonly fdbaseBinaryPath?: string;
  readonly targets: readonly CompanionTargetStatus[];
}

export interface CompanionSyncRequest {
  readonly serverUrl: string;
  readonly serverName?: string;
  readonly mcpUrl?: string;
  /** Target IDs to sync; defaults to all detected targets (or explicitly forced targets). */
  readonly targets?: readonly CompanionTargetId[];
  /** When true, also creates config files for targets even if not yet detected. */
  readonly includeUndetected?: boolean;
  /** Whether to write the lightweight `<1500` token `~/.fdbase/SKILL.md` companion guide (default true). */
  readonly writeSkillFile?: boolean;
}

export interface CompanionTargetActionResult {
  readonly id: CompanionTargetId;
  readonly status: "synced" | "unsynced" | "restored" | "skipped" | "error";
  readonly configPath: string;
  readonly backupPath?: string;
  readonly backupCreated?: boolean;
  readonly error?: string;
}

export interface CompanionSyncResult {
  readonly activeServer: ActiveDesktopServerInfo;
  readonly results: readonly CompanionTargetActionResult[];
}

export interface CompanionUnsyncOptions {
  readonly targets?: readonly CompanionTargetId[];
  /**
   * When true and `<configPath>.fdbase.bak` exists, restores the backup file ONLY if
   * the user has not made post-sync edits outside the managed `fdbase` entry (otherwise
   * performs safe surgical removal to avoid clobbering newly added MCP servers).
   */
  readonly restoreBackup?: boolean;
  /** Force restoring `<configPath>.fdbase.bak` verbatim even if post-sync user edits exist. */
  readonly forceRestoreBackup?: boolean;
  /** If true, also deletes `~/.fdbase/desktop-active.json`. */
  readonly clearActiveServer?: boolean;
}

export interface CompanionUnsyncResult {
  readonly clearedActiveServer: boolean;
  readonly results: readonly CompanionTargetActionResult[];
}

export interface CompanionSyncManagerOptions {
  /** Override user home directory (required for isolated unit tests). */
  readonly homeDir?: string;
  /** Command binary name/path for `fdbase mcp` bridge (default `"fdbase"`, auto-resolved on login PATH). */
  readonly fdbaseBinary?: string;
  /** Optional login shell env provider for resolving `fdbase` absolute path on macOS GUI apps. */
  readonly envProvider?: () => Promise<NodeJS.ProcessEnv>;
  /** Optional binary resolver override for deterministic tests. */
  readonly resolveBinaryImpl?: (binaryName: string, env: NodeJS.ProcessEnv) => Promise<string | null>;
  /** Clock provider for deterministic timestamps in tests. */
  readonly now?: () => Date;
}

const TOML_BLOCK_START = "# >>> fdbase-companion-start (managed by FDBase Desktop; do not edit)";
const TOML_BLOCK_END = "# <<< fdbase-companion-end";
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

function assertCleanHttpUrl(rawUrl: string, fieldName: string): string {
  const trimmed = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error(`Invalid ${fieldName}: must be a clean HTTP(S) URL`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${fieldName}: "${rawUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid ${fieldName}: protocol "${parsed.protocol}" is not permitted`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`Invalid ${fieldName}: embedded credentials are strictly forbidden`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`Invalid ${fieldName}: query strings and fragments are not permitted`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

function deriveMcpUrl(serverUrl: string, explicitMcpUrl?: string): string {
  if (explicitMcpUrl && explicitMcpUrl.trim().length > 0) {
    return assertCleanHttpUrl(explicitMcpUrl, "mcpUrl");
  }
  return `${serverUrl}/api/v1/mcp`;
}

async function pathExists(filePath: string): Promise<boolean> {
  try {
    await fs.promises.stat(filePath);
    return true;
  } catch {
    return false;
  }
}

async function atomicWriteFile(
  filePath: string,
  content: string,
  defaultMode = 0o600,
): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
  let mode = defaultMode;
  try {
    const existingStat = await fs.promises.stat(filePath);
    mode = existingStat.mode & 0o777;
  } catch {
    // New file -> use defaultMode (0o600).
  }
  const tmpPath = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  try {
    await fs.promises.writeFile(tmpPath, content, { encoding: "utf8", mode });
    await fs.promises.rename(tmpPath, filePath);
  } catch (err) {
    await fs.promises.unlink(tmpPath).catch(() => {});
    throw err;
  }
}

/**
 * Parses standard JSON or JSONC (line/block comments + trailing commas, as used by OpenCode)
 * without external dependencies.
 */
export function parseJsonOrJsonc(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    // Fall through to comment/trailing-comma stripping for JSONC configs.
  }
  let stripped = "";
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i]!;
    const next = raw[i + 1];
    if (inString) {
      stripped += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      stripped += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < raw.length && raw[i] !== "\n") {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) {
        i += 1;
      }
      i += 2;
      continue;
    }
    stripped += ch;
    i += 1;
  }
  // Remove trailing commas before `}` or `]` outside strings.
  const withoutTrailingCommas = stripped.replace(/,\s*([}\]])/g, "$1");
  return JSON.parse(withoutTrailingCommas);
}

function stableCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableCanonicalJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableCanonicalJson(obj[k])}`).join(",")}}`;
}

async function ensureAtomicBackup(configPath: string, backupPath: string): Promise<boolean> {
  if (!(await pathExists(configPath))) {
    return false;
  }
  if (await pathExists(backupPath)) {
    // Preserve the original pre-FDBase backup so rollback always returns to clean state.
    return false;
  }
  const original = await fs.promises.readFile(configPath, "utf8");
  await atomicWriteFile(backupPath, original, 0o600);
  return true;
}

function asPlainObject(value: unknown): Record<string, unknown> {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return { ...(value as Record<string, unknown>) };
  }
  return {};
}

function escapeTomlString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildCodexTomlBlock(fdbaseBinary: string): string {
  return [
    TOML_BLOCK_START,
    "[mcp_servers.fdbase]",
    `command = "${escapeTomlString(fdbaseBinary)}"`,
    'args = ["mcp"]',
    TOML_BLOCK_END,
  ].join("\n");
}

function stripCodexTomlBlock(content: string): { updated: string; removed: boolean } {
  const startIdx = content.indexOf(TOML_BLOCK_START);
  if (startIdx === -1) {
    return { updated: content, removed: false };
  }
  const endIdx = content.indexOf(TOML_BLOCK_END, startIdx);
  if (endIdx === -1) {
    return { updated: content, removed: false };
  }
  const before = content.slice(0, startIdx).replace(/\n+$/, "");
  const after = content.slice(endIdx + TOML_BLOCK_END.length).replace(/^\n+/, "");
  const combined =
    before && after ? `${before}\n\n${after}\n` : before ? `${before}\n` : after ? `${after}\n` : "";
  return { updated: combined, removed: true };
}

function extractCodexConfiguredUrl(content: string): string | undefined {
  const startIdx = content.indexOf(TOML_BLOCK_START);
  if (startIdx === -1) {
    return undefined;
  }
  const endIdx = content.indexOf(TOML_BLOCK_END, startIdx);
  const block = endIdx === -1 ? content.slice(startIdx) : content.slice(startIdx, endIdx);
  const match = /FDBASE_GATEWAY_URL\s*=\s*"([^"]+)"/.exec(block);
  return match?.[1];
}

function buildCompanionSkillMarkdown(active: ActiveDesktopServerInfo): string {
  return [
    "---",
    "name: fdbase-companion",
    "description: Connect local AI harnesses to your active FDBase workspace via MCP and CLI.",
    "---",
    "",
    "# FDBase Companion",
    "",
    `Active server: \`${active.server_name}\` (\`${active.server_url}\`)`,
    `MCP endpoint: \`${active.mcp_url}\``,
    "",
    "## Usage",
    "- Prefer the registered `fdbase` MCP server tools for reading authorized spaces, records, and triggering approval-gated actions.",
    "- Run `fdbase` CLI commands directly; the CLI automatically reads `~/.fdbase/desktop-active.json` when `--gateway` is omitted.",
    "- Never write or echo plaintext tokens into config files or prompts.",
    "",
  ].join("\n");
}

/**
 * M2.5 One-Click Companion Sync manager:
 * - Maintains `~/.fdbase/desktop-active.json` (strictly non-secret server pointer; ZERO plaintext tokens)
 * - Scans and injects/updates/removes managed `fdbase` MCP entries across external local harnesses
 *   (`claude`, `codex`, `agy`, `pi`, `opencode`, `dsh`) with atomic `*.fdbase.bak` backups and clean rollback.
 */
export class CompanionSyncManager {
  readonly homeDir: string;
  readonly fdbaseDir: string;
  readonly activeFilePath: string;
  readonly skillFilePath: string;
  private readonly fdbaseBinary: string;
  private readonly explicitBinaryProvided: boolean;
  private readonly envProvider: () => Promise<NodeJS.ProcessEnv>;
  private readonly resolveBinaryImpl: (
    binaryName: string,
    env: NodeJS.ProcessEnv,
  ) => Promise<string | null>;
  private readonly now: () => Date;

  constructor(options: CompanionSyncManagerOptions = {}) {
    this.homeDir = path.resolve(options.homeDir ?? os.homedir());
    this.fdbaseDir = path.join(this.homeDir, ".fdbase");
    this.activeFilePath = path.join(this.fdbaseDir, "desktop-active.json");
    this.skillFilePath = path.join(this.fdbaseDir, "SKILL.md");
    const explicit = options.fdbaseBinary?.trim();
    this.explicitBinaryProvided = Boolean(explicit);
    this.fdbaseBinary = explicit || "fdbase";
    this.envProvider = options.envProvider ?? (() => resolveLoginShellEnv());
    this.resolveBinaryImpl =
      options.resolveBinaryImpl ?? ((bin, env) => resolveBinaryInPath(bin, env, process.platform));
    this.now = options.now ?? (() => new Date());
  }

  private async resolveEffectiveFdbaseBinary(): Promise<{
    readonly binary: string;
    readonly found: boolean;
    readonly resolvedPath?: string;
  }> {
    if (this.explicitBinaryProvided) {
      if (path.isAbsolute(this.fdbaseBinary)) {
        const exists = await pathExists(this.fdbaseBinary);
        return {
          binary: this.fdbaseBinary,
          found: exists,
          resolvedPath: this.fdbaseBinary,
        };
      }
      try {
        const env = await this.envProvider();
        const foundPath = await this.resolveBinaryImpl(this.fdbaseBinary, env);
        return foundPath
          ? { binary: foundPath, found: true, resolvedPath: foundPath }
          : { binary: this.fdbaseBinary, found: false };
      } catch {
        return { binary: this.fdbaseBinary, found: false };
      }
    }
    try {
      const env = await this.envProvider();
      const foundPath = await this.resolveBinaryImpl("fdbase", env);
      if (foundPath) {
        return { binary: foundPath, found: true, resolvedPath: foundPath };
      }
    } catch {
      // Fall back to bare binary name.
    }
    return { binary: "fdbase", found: false };
  }

  getTargetSpec(id: CompanionTargetId): CompanionTargetSpec {
    const spec = COMPANION_TARGET_SPECS.find((s) => s.id === id);
    if (!spec) {
      throw new Error(`Unsupported companion target "${id}"`);
    }
    return spec;
  }

  getConfigPath(id: CompanionTargetId): string {
    return path.join(this.homeDir, this.getTargetSpec(id).configRelativePath);
  }

  getBackupPath(id: CompanionTargetId): string {
    return `${this.getConfigPath(id)}.fdbase.bak`;
  }

  /**
   * Atomically writes `~/.fdbase/desktop-active.json` containing ONLY non-secret
   * server metadata (`server_url`, `server_name`, `mcp_url`, `updated_at`).
   */
  async writeActiveServer(input: WriteActiveServerInput): Promise<ActiveDesktopServerInfo> {
    const serverUrl = assertCleanHttpUrl(input.serverUrl, "serverUrl");
    const mcpUrl = deriveMcpUrl(serverUrl, input.mcpUrl);
    const rawName = (input.serverName ?? "").replace(CONTROL_CHAR_RE, "").trim();
    const serverName = rawName || new URL(serverUrl).host;

    // Strict allowlisted object — never accepts or persists tokens/secrets.
    const payload: ActiveDesktopServerInfo = {
      server_url: serverUrl,
      server_name: serverName,
      mcp_url: mcpUrl,
      updated_at: this.now().toISOString(),
    };

    await atomicWriteFile(this.activeFilePath, `${JSON.stringify(payload, null, 2)}\n`, 0o600);
    return payload;
  }

  async readActiveServer(): Promise<ActiveDesktopServerInfo | null> {
    try {
      const raw = await fs.promises.readFile(this.activeFilePath, "utf8");
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (
        typeof parsed["server_url"] !== "string" ||
        typeof parsed["server_name"] !== "string" ||
        typeof parsed["mcp_url"] !== "string" ||
        typeof parsed["updated_at"] !== "string"
      ) {
        return null;
      }
      return {
        server_url: parsed["server_url"],
        server_name: parsed["server_name"],
        mcp_url: parsed["mcp_url"],
        updated_at: parsed["updated_at"],
      };
    } catch {
      return null;
    }
  }

  async clearActiveServer(): Promise<boolean> {
    try {
      await fs.promises.unlink(this.activeFilePath);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return false;
      }
      throw err;
    }
  }

  private async inspectTarget(
    spec: CompanionTargetSpec,
    activeServer: ActiveDesktopServerInfo | null,
  ): Promise<CompanionTargetStatus> {
    const configPath = path.join(this.homeDir, spec.configRelativePath);
    const backupPath = `${configPath}.fdbase.bak`;

    let detected = false;
    for (const rel of spec.detectRelativePaths) {
      if (await pathExists(path.join(this.homeDir, rel))) {
        detected = true;
        break;
      }
    }

    const hasBackup = await pathExists(backupPath);
    let synced = false;
    let configuredServerUrl: string | undefined;

    if (await pathExists(configPath)) {
      try {
        const raw = await fs.promises.readFile(configPath, "utf8");
        if (spec.format === "toml-codex") {
          synced =
            raw.includes(TOML_BLOCK_START) &&
            raw.includes(TOML_BLOCK_END) &&
            raw.includes("[mcp_servers.fdbase]");
          configuredServerUrl =
            extractCodexConfiguredUrl(raw) ?? (synced ? activeServer?.server_url : undefined);
        } else if (spec.format === "json-opencode-mcp") {
          const parsed = asPlainObject(parseJsonOrJsonc(raw));
          const mcp = asPlainObject(parsed["mcp"]);
          const entry = mcp["fdbase"];
          if (entry && typeof entry === "object" && !Array.isArray(entry)) {
            synced = true;
            const envObj = asPlainObject((entry as Record<string, unknown>)["environment"]);
            if (typeof envObj["FDBASE_GATEWAY_URL"] === "string") {
              configuredServerUrl = envObj["FDBASE_GATEWAY_URL"];
            } else if (activeServer?.server_url) {
              configuredServerUrl = activeServer.server_url;
            }
          }
        } else {
          const parsed = asPlainObject(parseJsonOrJsonc(raw));
          const servers = asPlainObject(parsed["mcpServers"]);
          const entry = servers["fdbase"];
          if (entry && typeof entry === "object" && !Array.isArray(entry)) {
            synced = true;
            const envObj = asPlainObject((entry as Record<string, unknown>)["env"]);
            if (typeof envObj["FDBASE_GATEWAY_URL"] === "string") {
              configuredServerUrl = envObj["FDBASE_GATEWAY_URL"];
            } else if (activeServer?.server_url) {
              configuredServerUrl = activeServer.server_url;
            }
          }
        }
      } catch {
        // Malformed user config; report not synced without throwing on status scan.
      }
    }

    return {
      id: spec.id,
      displayName: spec.displayName,
      configPath,
      backupPath,
      detected,
      synced,
      hasBackup,
      ...(configuredServerUrl ? { configuredServerUrl } : {}),
    };
  }

  async getStatus(): Promise<CompanionStatusSnapshot> {
    const [activeServer, binInfo] = await Promise.all([
      this.readActiveServer(),
      this.resolveEffectiveFdbaseBinary(),
    ]);
    const targets = await Promise.all(
      COMPANION_TARGET_SPECS.map((spec) => this.inspectTarget(spec, activeServer)),
    );
    return {
      activeFilePath: this.activeFilePath,
      skillFilePath: this.skillFilePath,
      activeServer,
      fdbaseBinaryFound: binInfo.found,
      ...(binInfo.resolvedPath ? { fdbaseBinaryPath: binInfo.resolvedPath } : {}),
      targets,
    };
  }

  private async syncSingleTarget(
    spec: CompanionTargetSpec,
    _active: ActiveDesktopServerInfo,
    fdbaseBinary: string,
  ): Promise<CompanionTargetActionResult> {
    const configPath = path.join(this.homeDir, spec.configRelativePath);
    const backupPath = `${configPath}.fdbase.bak`;

    try {
      const backupCreated = await ensureAtomicBackup(configPath, backupPath);

      if (spec.format === "toml-codex") {
        let existing = "";
        if (await pathExists(configPath)) {
          existing = await fs.promises.readFile(configPath, "utf8");
        }
        const stripped = stripCodexTomlBlock(existing).updated;
        const block = buildCodexTomlBlock(fdbaseBinary);
        const nextContent = stripped.trim().length > 0
          ? `${stripped.trimEnd()}\n\n${block}\n`
          : `${block}\n`;
        await atomicWriteFile(configPath, nextContent, 0o600);
      } else if (spec.format === "json-opencode-mcp") {
        let root: Record<string, unknown> = {};
        if (await pathExists(configPath)) {
          const raw = await fs.promises.readFile(configPath, "utf8");
          if (raw.trim().length > 0) {
            root = asPlainObject(parseJsonOrJsonc(raw));
          }
        }
        const mcp = asPlainObject(root["mcp"]);
        mcp["fdbase"] = {
          type: "local",
          command: [fdbaseBinary, "mcp"],
          enabled: true,
        };
        root["mcp"] = mcp;
        await atomicWriteFile(configPath, `${JSON.stringify(root, null, 2)}\n`, 0o600);
      } else {
        let root: Record<string, unknown> = {};
        if (await pathExists(configPath)) {
          const raw = await fs.promises.readFile(configPath, "utf8");
          if (raw.trim().length > 0) {
            root = asPlainObject(parseJsonOrJsonc(raw));
          }
        }
        const mcpServers = asPlainObject(root["mcpServers"]);
        mcpServers["fdbase"] = {
          command: fdbaseBinary,
          args: ["mcp"],
        };
        root["mcpServers"] = mcpServers;
        await atomicWriteFile(configPath, `${JSON.stringify(root, null, 2)}\n`, 0o600);
      }

      return {
        id: spec.id,
        status: "synced",
        configPath,
        backupPath,
        backupCreated,
      };
    } catch (err) {
      return {
        id: spec.id,
        status: "error",
        configPath,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async sync(request: CompanionSyncRequest): Promise<CompanionSyncResult> {
    const activeServer = await this.writeActiveServer({
      serverUrl: request.serverUrl,
      ...(request.serverName !== undefined ? { serverName: request.serverName } : {}),
      ...(request.mcpUrl !== undefined ? { mcpUrl: request.mcpUrl } : {}),
    });

    if (request.writeSkillFile !== false) {
      await atomicWriteFile(this.skillFilePath, buildCompanionSkillMarkdown(activeServer), 0o600);
    }

    const binInfo = await this.resolveEffectiveFdbaseBinary();
    const requestedIds = request.targets ? [...request.targets] : ALL_COMPANION_TARGET_IDS;
    const statusMap = new Map<CompanionTargetId, CompanionTargetStatus>();
    for (const st of await Promise.all(
      COMPANION_TARGET_SPECS.map((s) => this.inspectTarget(s, activeServer)),
    )) {
      statusMap.set(st.id, st);
    }

    const results: CompanionTargetActionResult[] = [];
    for (const id of requestedIds) {
      const spec = this.getTargetSpec(id);
      const current = statusMap.get(id);
      const explicitlyChosen = request.targets !== undefined;
      const shouldSync = explicitlyChosen || Boolean(request.includeUndetected) || Boolean(current?.detected);
      if (!shouldSync) {
        results.push({
          id,
          status: "skipped",
          configPath: this.getConfigPath(id),
        });
        continue;
      }
      results.push(await this.syncSingleTarget(spec, activeServer, binInfo.binary));
    }

    return { activeServer, results };
  }

  private async unsyncSingleTarget(
    spec: CompanionTargetSpec,
    restoreBackup: boolean,
    forceRestoreBackup: boolean,
  ): Promise<CompanionTargetActionResult> {
    const configPath = path.join(this.homeDir, spec.configRelativePath);
    const backupPath = `${configPath}.fdbase.bak`;

    try {
      const hasConfig = await pathExists(configPath);
      const hasBackup = await pathExists(backupPath);

      const restoreFromBackup = async (): Promise<CompanionTargetActionResult> => {
        const backupContent = await fs.promises.readFile(backupPath, "utf8");
        await atomicWriteFile(configPath, backupContent, 0o600);
        await fs.promises.unlink(backupPath);
        return {
          id: spec.id,
          status: "restored",
          configPath,
          backupPath,
        };
      };

      if (hasBackup && (forceRestoreBackup || (restoreBackup && !hasConfig))) {
        return restoreFromBackup();
      }

      if (!hasConfig) {
        return { id: spec.id, status: "skipped", configPath };
      }

      const raw = await fs.promises.readFile(configPath, "utf8");
      if (spec.format === "toml-codex") {
        const { updated, removed } = stripCodexTomlBlock(raw);
        if (restoreBackup && hasBackup) {
          const backupContent = await fs.promises.readFile(backupPath, "utf8");
          if (updated.trimEnd() === backupContent.trimEnd()) {
            return restoreFromBackup();
          }
        }
        if (!removed) {
          return { id: spec.id, status: "skipped", configPath };
        }
        await atomicWriteFile(configPath, updated, 0o600);
        return { id: spec.id, status: "unsynced", configPath };
      }

      let root: Record<string, unknown>;
      try {
        root = asPlainObject(parseJsonOrJsonc(raw));
      } catch (parseErr) {
        // Current config is corrupted JSON; safely restore pre-FDBase backup if present.
        if (hasBackup) {
          return restoreFromBackup();
        }
        throw parseErr;
      }

      if (spec.format === "json-opencode-mcp") {
        const mcp = asPlainObject(root["mcp"]);
        const hadFdbase = "fdbase" in mcp;
        if (hadFdbase) {
          delete mcp["fdbase"];
          root["mcp"] = mcp;
        }
        if (restoreBackup && hasBackup) {
          const backupRaw = await fs.promises.readFile(backupPath, "utf8");
          try {
            const backupObj = asPlainObject(parseJsonOrJsonc(backupRaw));
            if (stableCanonicalJson(root) === stableCanonicalJson(backupObj)) {
              return restoreFromBackup();
            }
          } catch {
            // Backup unparseable; keep safe surgical removal.
          }
        }
        if (!hadFdbase) {
          return { id: spec.id, status: "skipped", configPath };
        }
        await atomicWriteFile(configPath, `${JSON.stringify(root, null, 2)}\n`, 0o600);
        return { id: spec.id, status: "unsynced", configPath };
      }

      const servers = asPlainObject(root["mcpServers"]);
      const hadFdbase = "fdbase" in servers;
      if (hadFdbase) {
        delete servers["fdbase"];
        root["mcpServers"] = servers;
      }
      if (restoreBackup && hasBackup) {
        const backupRaw = await fs.promises.readFile(backupPath, "utf8");
        try {
          const backupObj = asPlainObject(parseJsonOrJsonc(backupRaw));
          if (stableCanonicalJson(root) === stableCanonicalJson(backupObj)) {
            return restoreFromBackup();
          }
        } catch {
          // Keep safe surgical removal.
        }
      }
      if (!hadFdbase) {
        return { id: spec.id, status: "skipped", configPath };
      }
      await atomicWriteFile(configPath, `${JSON.stringify(root, null, 2)}\n`, 0o600);
      return { id: spec.id, status: "unsynced", configPath };
    } catch (err) {
      return {
        id: spec.id,
        status: "error",
        configPath,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async unsync(options: CompanionUnsyncOptions = {}): Promise<CompanionUnsyncResult> {
    const targetIds = options.targets ? [...options.targets] : ALL_COMPANION_TARGET_IDS;
    const restoreBackup = Boolean(options.restoreBackup);
    const forceRestoreBackup = Boolean(options.forceRestoreBackup);
    const results: CompanionTargetActionResult[] = [];

    for (const id of targetIds) {
      const spec = this.getTargetSpec(id);
      results.push(await this.unsyncSingleTarget(spec, restoreBackup, forceRestoreBackup));
    }

    let clearedActiveServer = false;
    if (options.clearActiveServer) {
      clearedActiveServer = await this.clearActiveServer();
    }

    return { clearedActiveServer, results };
  }
}
