import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, beforeEach } from "node:test";
import {
  clearLoginShellEnvCache,
  DEFAULT_FALLBACK_PATH_ENTRIES,
  DEFAULT_LOGIN_SHELL_TIMEOUT_MS,
  discoverDynamicToolchainPathEntries,
  getLoginShellEnvDiagnostics,
  mergePathEntries,
  parseSentinelEnvOutput,
  resolveLoginShellEnv,
  sanitizeProcessEnv,
  type ShellEnvExecutor,
} from "../env-path.js";

describe("env-path: resolveLoginShellEnv", () => {
  beforeEach(() => {
    clearLoginShellEnvCache();
  });

  it("extracts PATH and env vars from noisy login shell stdout using UUID sentinels", async () => {
    let capturedShell = "";
    let capturedArgs: readonly string[] = [];
    let capturedTimeout = 0;
    let capturedEnv: NodeJS.ProcessEnv = {};

    const mockExec: ShellEnvExecutor = async (shellPath, args, opts) => {
      capturedShell = shellPath;
      capturedArgs = args;
      capturedTimeout = opts.timeout;
      capturedEnv = opts.env;
      const start = "__FDBASE_SHELL_ENV_START_test-uuid-1__";
      const end = "__FDBASE_SHELL_ENV_END_test-uuid-1__";
      const payload = [
        "PATH=/Users/dev/.nvm/versions/node/v22/bin:/usr/bin:/bin",
        "LANG=en_US.UTF-8",
        "DATABASE_URL=postgres://leaked:secret@localhost:5432/db",
        "FDBASE_DATABASE_URL=postgres://leaked2@localhost/db",
        "FDBASE_MASTER_KEY=super-secret-master",
        "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-forbidden",
        "OPENAI_API_KEY=sk-user-key",
      ].join("\0");
      return {
        stdout: `Welcome to zsh!\nOh My Zsh banner\n${start}${payload}${end}\nbye\n`,
        stderr: "",
      };
    };

    const resolved = await resolveLoginShellEnv({
      platform: "darwin",
      homeDir: "/Users/dev",
      baseEnv: {
        SHELL: "/bin/zsh",
        PATH: "/usr/bin:/bin",
        DATABASE_URL: "postgres://base-secret",
        FDBASE_DATABASE_URL: "postgres://base-fdbase",
        FDBASE_MASTER_KEY: "base-master",
        CLAUDE_CODE_OAUTH_TOKEN: "base-oauth",
        USER: "dev",
      },
      sentinelUuid: "test-uuid-1",
      execShellImpl: mockExec,
    });

    assert.equal(capturedShell, "/bin/zsh");
    assert.equal(capturedArgs[0], "-i");
    assert.equal(capturedArgs[1], "-l");
    assert.equal(capturedArgs[2], "-c");
    assert.equal(capturedTimeout, DEFAULT_LOGIN_SHELL_TIMEOUT_MS);

    // Ensure sensitive keys were scrubbed even before spawning the login shell.
    assert.equal(capturedEnv["DATABASE_URL"], undefined);
    assert.equal(capturedEnv["FDBASE_DATABASE_URL"], undefined);
    assert.equal(capturedEnv["FDBASE_MASTER_KEY"], undefined);
    assert.equal(capturedEnv["CLAUDE_CODE_OAUTH_TOKEN"], undefined);

    // Ensure sensitive keys emitted by the shell are also scrubbed.
    assert.equal(resolved["DATABASE_URL"], undefined);
    assert.equal(resolved["FDBASE_DATABASE_URL"], undefined);
    assert.equal(resolved["FDBASE_MASTER_KEY"], undefined);
    assert.equal(resolved["CLAUDE_CODE_OAUTH_TOKEN"], undefined);

    // Non-sensitive vars preserved.
    assert.equal(resolved["LANG"], "en_US.UTF-8");
    assert.equal(resolved["OPENAI_API_KEY"], "sk-user-key");
    assert.equal(resolved["USER"], "dev");

    // PATH includes login shell PATH + fallback toolchain dirs, deduplicated.
    const parts = (resolved["PATH"] ?? "").split(":");
    assert.equal(parts[0], "/Users/dev/.nvm/versions/node/v22/bin");
    assert.ok(parts.includes("/opt/homebrew/bin"));
    assert.ok(parts.includes("/usr/local/bin"));
    assert.ok(parts.includes("/Users/dev/.local/bin"));
    assert.ok(parts.includes("/Users/dev/.cargo/bin"));
    assert.ok(parts.includes("/Users/dev/.volta/bin"));
    assert.ok(parts.includes("/Users/dev/.bun/bin"));
    // No duplicate entries.
    assert.equal(parts.length, new Set(parts).size);
  });

  it("falls back gracefully with fallback PATH dirs when shell execution times out or fails", async () => {
    const failingExec: ShellEnvExecutor = async () => {
      throw new Error("ETIMEDOUT: shell took > 5s");
    };

    const resolved = await resolveLoginShellEnv({
      platform: "linux",
      homeDir: "/home/alice",
      baseEnv: {
        PATH: "/usr/bin:/bin",
        HOME: "/home/alice",
        FDBASE_MASTER_KEY: "must-strip",
      },
      timeoutMs: 500,
      execShellImpl: failingExec,
    });

    assert.equal(resolved["FDBASE_MASTER_KEY"], undefined);
    const parts = (resolved["PATH"] ?? "").split(":");
    assert.ok(parts.includes("/usr/bin"));
    assert.ok(parts.includes("/opt/homebrew/bin"));
    assert.ok(parts.includes("/usr/local/bin"));
    assert.ok(parts.includes("/home/alice/.local/bin"));
    assert.ok(parts.includes("/home/alice/.cargo/bin"));
    assert.ok(parts.includes("/home/alice/.volta/bin"));
    assert.ok(parts.includes("/home/alice/.bun/bin"));
  });

  it("supports newline-delimited env fallback and multiline sentinel parsing", () => {
    const start = "__S__";
    const end = "__E__";
    const parsed = parseSentinelEnvOutput(
      `noise\n${start}FOO=bar=baz\nPATH=/custom/bin\n${end}trailing`,
      start,
      end,
    );
    assert.deepEqual(parsed, {
      FOO: "bar=baz",
      PATH: "/custom/bin",
    });
    assert.equal(parseSentinelEnvOutput("missing sentinels", start, end), null);
  });

  it("skips Unix shell execution on win32 while scrubbing sensitive variables", async () => {
    let called = false;
    const resolved = await resolveLoginShellEnv({
      platform: "win32",
      baseEnv: {
        Path: "C:\\Windows\\System32",
        DATABASE_URL: "postgres://bad",
        CLAUDE_CODE_OAUTH_TOKEN: "bad-oauth",
        USERNAME: "winuser",
      },
      execShellImpl: async () => {
        called = true;
        return { stdout: "", stderr: "" };
      },
    });
    assert.equal(called, false);
    assert.equal(resolved["DATABASE_URL"], undefined);
    assert.equal(resolved["CLAUDE_CODE_OAUTH_TOKEN"], undefined);
    assert.equal(resolved["USERNAME"], "winuser");
  });

  it("caches default resolution and returns isolated copies", async () => {
    const first = await resolveLoginShellEnv();
    first["MUTATED_BY_CALLER"] = "1";
    const second = await resolveLoginShellEnv();
    assert.equal(second["MUTATED_BY_CALLER"], undefined);
    assert.ok((second["PATH"] ?? "").length > 0);
  });

  it("sanitizeProcessEnv scrubs case-insensitively and supports extra keys", () => {
    const clean = sanitizeProcessEnv(
      {
        database_url: "secret1",
        FDBASE_DATABASE_URL: "secret2",
        FDBASE_MASTER_KEY: "secret3",
        CLAUDE_CODE_OAUTH_TOKEN: "secret4",
        OPENAI_API_KEY: "sk-123",
        SAFE_VAR: "ok",
      },
      ["OPENAI_API_KEY"],
    );
    assert.deepEqual(clean, { SAFE_VAR: "ok" });
  });

  it("mergePathEntries preserves primary precedence and deduplicates", () => {
    const merged = mergePathEntries(
      "/opt/homebrew/bin:/custom/a",
      "/custom/a:/usr/bin",
      "/Users/test",
      "darwin",
    );
    const parts = merged.split(":");
    assert.equal(parts[0], "/opt/homebrew/bin");
    assert.equal(parts[1], "/custom/a");
    assert.equal(parts[2], "/usr/bin");
    assert.equal(parts.filter((p) => p === "/opt/homebrew/bin").length, 1);
  });

  it("falls back to non-interactive login shell (-l -c) when interactive shell (-i -l -c) times out", async () => {
    const calls: Array<readonly string[]> = [];
    const fallbackExec: ShellEnvExecutor = async (_shell, args) => {
      calls.push(args);
      if (args.includes("-i")) {
        throw new Error("ETIMEDOUT: interactive zsh hung on oh-my-zsh");
      }
      const start = "__FDBASE_SHELL_ENV_START_test-uuid-2__";
      const end = "__FDBASE_SHELL_ENV_END_test-uuid-2__";
      return {
        stdout: `${start}PATH=/opt/homebrew/bin:/Users/dev/custom-zprofile/bin:/usr/bin${end}`,
        stderr: "",
      };
    };

    const resolved = await resolveLoginShellEnv({
      platform: "darwin",
      homeDir: "/Users/dev",
      baseEnv: { SHELL: "/bin/zsh", PATH: "/usr/bin:/bin" },
      sentinelUuid: "test-uuid-2",
      execShellImpl: fallbackExec,
    });

    assert.equal(calls.length, 2);
    assert.deepEqual(calls[0]!.slice(0, 3), ["-i", "-l", "-c"]);
    assert.deepEqual(calls[1]!.slice(0, 2), ["-l", "-c"]);
    const parts = (resolved["PATH"] ?? "").split(":");
    assert.ok(parts.includes("/Users/dev/custom-zprofile/bin"));
    assert.ok(parts.includes("/Users/dev/Library/pnpm"));
    assert.ok(parts.includes("/Users/dev/go/bin"));
    assert.ok(parts.includes("/Applications/Ollama.app/Contents/Resources"));
    assert.ok(DEFAULT_FALLBACK_PATH_ENTRIES.includes("~/Library/pnpm"));
    assert.ok(DEFAULT_FALLBACK_PATH_ENTRIES.includes("~/.local/share/mise/shims"));
  });

  it("discovers latest nvm node bin directory without spawning a shell and records diagnostics", async () => {
    const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-env-nvm-"));
    try {
      fs.mkdirSync(path.join(fakeHome, ".nvm", "versions", "node", "v20.11.0", "bin"), {
        recursive: true,
      });
      fs.mkdirSync(path.join(fakeHome, ".nvm", "versions", "node", "v22.14.0", "bin"), {
        recursive: true,
      });
      const dynamic = discoverDynamicToolchainPathEntries(fakeHome, "darwin");
      assert.equal(dynamic[0], path.join(fakeHome, ".nvm", "versions", "node", "v22.14.0", "bin"));

      await resolveLoginShellEnv();
      const diag = getLoginShellEnvDiagnostics();
      assert.ok(diag);
      assert.ok(diag.pathEntryCount > 0);
      assert.ok(diag.resolvedAt.length > 0);
    } finally {
      fs.rmSync(fakeHome, { recursive: true, force: true });
    }
  });
});
