import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { SharedCredentialStore } from "../companion/credentials.js";
import { CompanionSyncManager, parseJsonOrJsonc } from "../companion/sync.js";

describe("companion: CompanionSyncManager", () => {
  let homeDir = "";
  let manager: CompanionSyncManager;

  beforeEach(() => {
    homeDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-companion-test-"));
    manager = new CompanionSyncManager({
      homeDir,
      fdbaseBinary: "/opt/homebrew/bin/fdbase",
      now: () => new Date("2026-12-21T10:00:00.000Z"),
    });
  });

  afterEach(() => {
    fs.rmSync(homeDir, { recursive: true, force: true });
  });

  it("writes non-secret ~/.fdbase/desktop-active.json and rejects URLs with embedded credentials", async () => {
    const active = await manager.writeActiveServer({
      serverUrl: "https://fdbase.example.com/",
      serverName: "Acme FDBase",
    });

    assert.deepEqual(active, {
      server_url: "https://fdbase.example.com",
      server_name: "Acme FDBase",
      mcp_url: "https://fdbase.example.com/api/v1/mcp",
      updated_at: "2026-12-21T10:00:00.000Z",
    });

    const rawText = fs.readFileSync(path.join(homeDir, ".fdbase", "desktop-active.json"), "utf8");
    const parsed = JSON.parse(rawText) as Record<string, unknown>;
    assert.deepEqual(Object.keys(parsed).sort(), [
      "mcp_url",
      "server_name",
      "server_url",
      "updated_at",
    ]);
    assert.equal(rawText.includes("token"), false);
    assert.equal(rawText.includes("fdb_"), false);

    // Reject URLs containing credentials or query parameters.
    await assert.rejects(() =>
      manager.writeActiveServer({ serverUrl: "https://user:secret@fdbase.example.com" }),
    );
    await assert.rejects(() =>
      manager.writeActiveServer({ serverUrl: "https://fdbase.example.com?token=abc" }),
    );
  });

  it("syncs detected harnesses (claude, codex, agy, pi, opencode, dsh) with atomic *.fdbase.bak backups without clobbering user configs", async () => {
    // Seed pre-existing user configs for all 6 harnesses.
    const claudePath = path.join(homeDir, ".claude.json");
    fs.writeFileSync(
      claudePath,
      JSON.stringify(
        {
          theme: "dark",
          mcpServers: {
            existing_tool: { command: "npx", args: ["-y", "other-mcp"] },
          },
        },
        null,
        2,
      ),
      "utf8",
    );

    const codexDir = path.join(homeDir, ".codex");
    fs.mkdirSync(codexDir, { recursive: true });
    const codexPath = path.join(codexDir, "config.toml");
    const originalCodexToml = 'model = "gpt-5"\n\n[mcp_servers.custom]\ncommand = "custom-mcp"\n';
    fs.writeFileSync(codexPath, originalCodexToml, "utf8");

    const agyDir = path.join(homeDir, ".gemini", "antigravity");
    fs.mkdirSync(agyDir, { recursive: true });
    fs.writeFileSync(
      path.join(agyDir, "mcp_config.json"),
      JSON.stringify({ mcpServers: { keep_me: { command: "keep" } } }),
      "utf8",
    );

    const piDir = path.join(homeDir, ".pi", "agent");
    fs.mkdirSync(piDir, { recursive: true });

    const opencodeDir = path.join(homeDir, ".config", "opencode");
    fs.mkdirSync(opencodeDir, { recursive: true });
    fs.writeFileSync(
      path.join(opencodeDir, "opencode.json"),
      JSON.stringify({ model: "openai/gpt-5", mcp: { user_mcp: { type: "local", command: ["u"] } } }),
      "utf8",
    );

    const dshDir = path.join(homeDir, ".dsh");
    fs.mkdirSync(dshDir, { recursive: true });
    fs.writeFileSync(
      path.join(dshDir, "settings.json"),
      JSON.stringify({ profile: "default", mcpServers: { ds_local: { command: "ds" } } }),
      "utf8",
    );

    // Initial sync
    const syncRes = await manager.sync({
      serverUrl: "https://hq.fdbase.dev",
      serverName: "HQ",
    });

    assert.equal(syncRes.results.length, 6);
    for (const r of syncRes.results) {
      assert.equal(r.status, "synced", `Target ${r.id} failed: ${r.error ?? ""}`);
    }

    // Verify atomic .fdbase.bak backups were created for pre-existing files.
    assert.equal(fs.existsSync(`${claudePath}.fdbase.bak`), true);
    assert.equal(fs.existsSync(`${codexPath}.fdbase.bak`), true);
    assert.equal(fs.readFileSync(`${codexPath}.fdbase.bak`, "utf8"), originalCodexToml);

    // Verify Claude config preserved user theme and existing_tool, and added fdbase with ZERO hardcoded URL or token.
    const claudeAfter = JSON.parse(fs.readFileSync(claudePath, "utf8")) as {
      theme: string;
      mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }>;
    };
    assert.equal(claudeAfter.theme, "dark");
    assert.ok(claudeAfter.mcpServers["existing_tool"]);
    assert.deepEqual(claudeAfter.mcpServers["fdbase"], {
      command: "/opt/homebrew/bin/fdbase",
      args: ["mcp"],
    });
    assert.equal(fs.readFileSync(claudePath, "utf8").includes("FDBASE_GATEWAY_URL"), false);

    // Verify Codex TOML preserved existing sections and added managed block without hardcoded URL or token.
    const codexAfter = fs.readFileSync(codexPath, "utf8");
    assert.ok(codexAfter.includes('model = "gpt-5"'));
    assert.ok(codexAfter.includes("[mcp_servers.custom]"));
    assert.ok(codexAfter.includes("[mcp_servers.fdbase]"));
    assert.ok(codexAfter.includes('args = ["mcp"]'));
    assert.equal(codexAfter.includes("FDBASE_GATEWAY_URL"), false);

    // Verify OpenCode schema preserved user_mcp and added local fdbase MCP without hardcoded URL or token.
    const opencodeAfter = JSON.parse(
      fs.readFileSync(path.join(opencodeDir, "opencode.json"), "utf8"),
    ) as {
      model: string;
      mcp: Record<string, unknown>;
    };
    assert.equal(opencodeAfter.model, "openai/gpt-5");
    assert.ok(opencodeAfter.mcp["user_mcp"]);
    assert.deepEqual(opencodeAfter.mcp["fdbase"], {
      type: "local",
      command: ["/opt/homebrew/bin/fdbase", "mcp"],
      enabled: true,
    });

    // Verify status reflects all 6 synced targets & active server.
    const status = await manager.getStatus();
    assert.equal(status.activeServer?.server_url, "https://hq.fdbase.dev");
    assert.equal(status.targets.filter((t) => t.synced).length, 6);
    assert.equal(fs.existsSync(status.skillFilePath), true);

    // Server switch: re-sync updates desktop-active.json cleanly without duplicating TOML blocks or overwriting .fdbase.bak!
    await manager.sync({ serverUrl: "https://eu.fdbase.dev", serverName: "EU" });
    const codexSwitched = fs.readFileSync(codexPath, "utf8");
    assert.equal(codexSwitched.split("[mcp_servers.fdbase]").length - 1, 1);
    assert.equal((await manager.readActiveServer())?.server_url, "https://eu.fdbase.dev");
    assert.equal(fs.readFileSync(`${codexPath}.fdbase.bak`, "utf8"), originalCodexToml);

    // Clean surgical unsync (without destroying user settings)
    const unsyncRes = await manager.unsync({ targets: ["claude", "opencode", "dsh"] });
    assert.deepEqual(
      unsyncRes.results.map((r) => r.status),
      ["unsynced", "unsynced", "unsynced"],
    );
    const claudeUnsynced = JSON.parse(fs.readFileSync(claudePath, "utf8")) as {
      theme: string;
      mcpServers: Record<string, unknown>;
    };
    assert.equal(claudeUnsynced.theme, "dark");
    assert.ok(claudeUnsynced.mcpServers["existing_tool"]);
    assert.equal(claudeUnsynced.mcpServers["fdbase"], undefined);

    // Exact backup rollback for codex + clear active server
    const rollbackRes = await manager.unsync({
      targets: ["codex"],
      restoreBackup: true,
      clearActiveServer: true,
    });
    assert.equal(rollbackRes.results[0]?.status, "restored");
    assert.equal(rollbackRes.clearedActiveServer, true);
    assert.equal(fs.readFileSync(codexPath, "utf8"), originalCodexToml);
    assert.equal(fs.existsSync(`${codexPath}.fdbase.bak`), false);
    assert.equal(await manager.readActiveServer(), null);
  });

  it("skips undetected harnesses by default during auto-sync", async () => {
    const res = await manager.sync({ serverUrl: "https://solo.fdbase.dev" });
    assert.equal(res.results.every((r) => r.status === "skipped"), true);
    assert.equal((await manager.readActiveServer())?.server_url, "https://solo.fdbase.dev");
  });

  it("preserves post-sync user MCP edits on unsync({ restoreBackup: true }) and parses OpenCode JSONC", async () => {
    const claudePath = path.join(homeDir, ".claude.json");
    fs.writeFileSync(
      claudePath,
      JSON.stringify({ mcpServers: { original_mcp: { command: "orig" } } }, null, 2),
      "utf8",
    );

    const opencodeDir = path.join(homeDir, ".config", "opencode");
    fs.mkdirSync(opencodeDir, { recursive: true });
    const opencodePath = path.join(opencodeDir, "opencode.json");
    fs.writeFileSync(
      opencodePath,
      `// OpenCode JSONC config with comments & trailing comma\n{\n  /* block comment */\n  "model": "openai/gpt-5",\n  "mcp": {\n    "user_tool": { "type": "local", "command": ["u"], },\n  },\n}\n`,
      "utf8",
    );

    const parsedJsonc = parseJsonOrJsonc(fs.readFileSync(opencodePath, "utf8")) as Record<string, unknown>;
    assert.equal(parsedJsonc["model"], "openai/gpt-5");

    const syncRes = await manager.sync({
      serverUrl: "https://hq.fdbase.dev",
      targets: ["claude", "opencode"],
    });
    assert.deepEqual(
      syncRes.results.map((r) => r.status),
      ["synced", "synced"],
    );

    // User adds a NEW MCP server to .claude.json AFTER FDBase sync.
    const claudeWithNewTool = JSON.parse(fs.readFileSync(claudePath, "utf8")) as {
      mcpServers: Record<string, unknown>;
    };
    claudeWithNewTool.mcpServers["added_after_sync"] = { command: "my-new-mcp" };
    fs.writeFileSync(claudePath, JSON.stringify(claudeWithNewTool, null, 2), "utf8");

    // Calling unsync({ restoreBackup: true }) MUST NOT wipe `added_after_sync`!
    const unsyncRes = await manager.unsync({
      targets: ["claude"],
      restoreBackup: true,
    });
    assert.equal(unsyncRes.results[0]?.status, "unsynced");
    const claudeAfterUnsync = JSON.parse(fs.readFileSync(claudePath, "utf8")) as {
      mcpServers: Record<string, unknown>;
    };
    assert.ok(claudeAfterUnsync.mcpServers["original_mcp"]);
    assert.ok(claudeAfterUnsync.mcpServers["added_after_sync"], "post-sync user MCP must be preserved");
    assert.equal(claudeAfterUnsync.mcpServers["fdbase"], undefined);

    // SharedCredentialStore with preferFileFallback: true skips `security` CLI completely.
    let securityCliCalls = 0;
    const credStore = new SharedCredentialStore({
      homeDir,
      preferFileFallback: true,
      runSecurityCli: () => {
        securityCliCalls += 1;
        return { status: 0, stdout: "" };
      },
    });
    const backend = credStore.setToken("https://hq.fdbase.dev", "pat_secret_123", "tok-1");
    assert.equal(backend, "file");
    assert.equal(securityCliCalls, 0);
    assert.equal(credStore.getToken("https://hq.fdbase.dev"), "pat_secret_123");
  });
});
