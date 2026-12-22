import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { normalizeServerOrigin } from "../security.js";

export const SHARED_KEYCHAIN_SERVICE = "io.fdbase.fdbase";

export interface SharedCredentialStoreOptions {
  /** Override home directory (used for `~/.fdbase/credentials.json` fallback & tests). */
  readonly homeDir?: string;
  /** Whether to prefer macOS OS Keychain via `security` CLI (defaults to `process.platform === "darwin"`). */
  readonly useMacKeychain?: boolean;
  /** When true (e.g. unsigned/ad-hoc macOS dev builds), skip `security` CLI Keychain prompts and use 0600 file fallback. */
  readonly preferFileFallback?: boolean;
  /** Optional custom command runner for deterministic tests without touching real OS Keychain. */
  readonly runSecurityCli?: (
    args: readonly string[],
  ) => { readonly status: number | null; readonly stdout?: string };
}

export interface StoredCredentialEntry {
  token: string;
  token_id?: string;
  updated_at?: string;
}

export interface CredentialsFilePayload {
  default_url?: string;
  entries: Record<string, StoredCredentialEntry>;
}

function defaultRunSecurityCli(
  args: readonly string[],
): { readonly status: number | null; readonly stdout?: string } {
  const res = spawnSync("security", [...args], {
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: 3_000,
  });
  return {
    status: res.status,
    stdout: typeof res.stdout === "string" ? res.stdout : "",
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Cross-process credential store shared between FDBase Desktop (Electron) and the
 * `fdbase` / `fdbase mcp` Go CLI (`server/cmd/fdbase/auth.go`):
 * - macOS: OS Keychain (`security add-generic-password -U -s io.fdbase.fdbase -a <canonical_origin> -w <token>`)
 * - Linux/Windows/headless fallback: strictly `0600` `~/.fdbase/credentials.json` matching Go CLI schema:
 *   `{ "default_url"?: "<origin>", "entries": { "<origin>": { "token": "<pat>", "token_id"?: "...", "updated_at"?: "..." } } }`
 *
 * External harness configs (`.claude.json`, `.codex/config.toml`, etc.) NEVER receive tokens;
 * `fdbase mcp` resolves the active origin from `~/.fdbase/desktop-active.json` and pulls the
 * matching scoped PAT from this shared store.
 */
export class SharedCredentialStore {
  readonly homeDir: string;
  readonly credentialsFilePath: string;
  private readonly useMacKeychain: boolean;
  private readonly runSecurityCli: (
    args: readonly string[],
  ) => { readonly status: number | null; readonly stdout?: string };

  constructor(options: SharedCredentialStoreOptions = {}) {
    this.homeDir = path.resolve(options.homeDir ?? os.homedir());
    this.credentialsFilePath = path.join(this.homeDir, ".fdbase", "credentials.json");
    this.useMacKeychain = options.preferFileFallback
      ? false
      : (options.useMacKeychain ?? process.platform === "darwin");
    this.runSecurityCli = options.runSecurityCli ?? defaultRunSecurityCli;
  }

  setToken(rawOrigin: string, rawToken: string, tokenId?: string): "keychain" | "file" {
    const origin = normalizeServerOrigin(rawOrigin);
    const token = rawToken.trim();
    if (!token) {
      throw new Error("Token must be a non-empty string");
    }

    if (this.useMacKeychain) {
      try {
        const res = this.runSecurityCli([
          "add-generic-password",
          "-U",
          "-s",
          SHARED_KEYCHAIN_SERVICE,
          "-a",
          origin,
          "-w",
          token,
        ]);
        if (res.status === 0) {
          // Remove any stale plaintext fallback entry for this origin while preserving sibling entries & default_url.
          if (fs.existsSync(this.credentialsFilePath)) {
            const file = this.readCredentialsFile();
            if (origin in file.entries) {
              delete file.entries[origin];
              this.writeCredentialsFile(file);
            }
          }
          return "keychain";
        }
      } catch {
        // Fall back to 0600 credentials.json.
      }
    }

    const file = this.readCredentialsFile();
    const cleanTokenId = tokenId?.trim();
    const entry: StoredCredentialEntry = {
      token,
      ...(cleanTokenId ? { token_id: cleanTokenId } : {}),
      updated_at: new Date().toISOString(),
    };
    file.entries[origin] = entry;
    if (!file.default_url) {
      file.default_url = origin;
    }
    this.writeCredentialsFile(file);
    return "file";
  }

  getToken(rawOrigin: string): string | null {
    const origin = normalizeServerOrigin(rawOrigin);
    if (this.useMacKeychain) {
      try {
        const res = this.runSecurityCli([
          "find-generic-password",
          "-s",
          SHARED_KEYCHAIN_SERVICE,
          "-a",
          origin,
          "-w",
        ]);
        if (res.status === 0 && typeof res.stdout === "string") {
          const val = res.stdout.trim();
          if (val) {
            return val;
          }
        }
      } catch {
        // Fall through to credentials.json fallback.
      }
    }
    const file = this.readCredentialsFile();
    const tok = file.entries[origin]?.token;
    return typeof tok === "string" && tok.trim() ? tok.trim() : null;
  }

  deleteToken(rawOrigin: string): void {
    let origin: string;
    try {
      origin = normalizeServerOrigin(rawOrigin);
    } catch {
      return;
    }

    if (this.useMacKeychain) {
      try {
        this.runSecurityCli([
          "delete-generic-password",
          "-s",
          SHARED_KEYCHAIN_SERVICE,
          "-a",
          origin,
        ]);
      } catch {
        // Best-effort delete.
      }
    }

    if (!fs.existsSync(this.credentialsFilePath)) {
      return;
    }
    const file = this.readCredentialsFile();
    let changed = false;
    if (origin in file.entries) {
      delete file.entries[origin];
      changed = true;
    }
    if (file.default_url) {
      try {
        if (normalizeServerOrigin(file.default_url) === origin) {
          delete file.default_url;
          changed = true;
        }
      } catch {
        // Keep unknown default_url untouched.
      }
    }
    if (changed) {
      this.writeCredentialsFile(file);
    }
  }

  private readCredentialsFile(): CredentialsFilePayload {
    const out: CredentialsFilePayload = { entries: {} };
    try {
      const raw = fs.readFileSync(this.credentialsFilePath, "utf8");
      if (!raw.trim()) {
        return out;
      }
      const parsed = JSON.parse(raw) as unknown;
      if (!isPlainRecord(parsed)) {
        return out;
      }

      if (typeof parsed["default_url"] === "string" && parsed["default_url"].trim()) {
        out.default_url = parsed["default_url"].trim();
      }

      // 1. Canonical Go CLI schema: `{ default_url?, entries: { <origin>: { token, token_id?, updated_at? } } }`.
      if (isPlainRecord(parsed["entries"])) {
        for (const [key, val] of Object.entries(parsed["entries"])) {
          if (!isPlainRecord(val) || typeof val["token"] !== "string" || !val["token"].trim()) {
            continue;
          }
          const canonicalKey = safeNormalizeOrigin(key);
          out.entries[canonicalKey] = {
            token: val["token"].trim(),
            ...(typeof val["token_id"] === "string" && val["token_id"].trim()
              ? { token_id: val["token_id"].trim() }
              : {}),
            ...(typeof val["updated_at"] === "string" && val["updated_at"].trim()
              ? { updated_at: val["updated_at"].trim() }
              : {}),
          };
        }
        return out;
      }

      // 2. Tolerate legacy `{ tokens: { <origin>: "<pat>" } }` on read.
      if (isPlainRecord(parsed["tokens"])) {
        for (const [key, val] of Object.entries(parsed["tokens"])) {
          if (typeof val === "string" && val.trim()) {
            out.entries[safeNormalizeOrigin(key)] = { token: val.trim() };
          }
        }
        return out;
      }

      // 3. Tolerate flat `{ <origin>: { token: "<pat>", ... } }` on read (matching Go CLI).
      for (const [key, val] of Object.entries(parsed)) {
        if (isPlainRecord(val) && typeof val["token"] === "string" && val["token"].trim()) {
          out.entries[safeNormalizeOrigin(key)] = {
            token: val["token"].trim(),
            ...(typeof val["token_id"] === "string" && val["token_id"].trim()
              ? { token_id: val["token_id"].trim() }
              : {}),
            ...(typeof val["updated_at"] === "string" && val["updated_at"].trim()
              ? { updated_at: val["updated_at"].trim() }
              : {}),
          };
        }
      }
    } catch {
      // Missing or unreadable -> start fresh.
    }
    return out;
  }

  private writeCredentialsFile(data: CredentialsFilePayload): void {
    const dir = path.dirname(this.credentialsFilePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const serialized: Record<string, unknown> = {
      ...(data.default_url ? { default_url: data.default_url } : {}),
      entries: data.entries,
    };
    const tmpPath = `${this.credentialsFilePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, `${JSON.stringify(serialized, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, this.credentialsFilePath);
  }
}

function safeNormalizeOrigin(raw: string): string {
  try {
    return normalizeServerOrigin(raw);
  } catch {
    return raw.trim().replace(/\/+$/, "");
  }
}
