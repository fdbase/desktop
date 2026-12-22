import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { after, before, describe, it } from "node:test";
import {
  ACP_ENGINE_SPECS,
  attachLineReader,
  DeltaCoalescer,
  LocalHarnessError,
  LocalHarnessManager,
  RunRaceStateMachine,
  TransientRunSpool,
  type LocalHarnessEvent,
} from "../harness/index.js";
import { LocalRunSyncReplayer } from "../harness/sync-replayer.js";

function writeExecutableScript(dir: string, filename: string, jsBody: string): string {
  const filePath = path.join(dir, filename);
  const content = `#!${process.execPath}\n${jsBody}\n`;
  fs.writeFileSync(filePath, content, { encoding: "utf8", mode: 0o755 });
  return filePath;
}

async function waitForEvent(
  events: readonly LocalHarnessEvent[],
  predicate: (ev: LocalHarnessEvent) => boolean,
  timeoutMs = 5_000,
): Promise<LocalHarnessEvent> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const found = events.find(predicate);
    if (found) {
      return found;
    }
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for expected harness event`);
}

describe("harness adapters & LocalHarnessManager (real Node fake-CLI integration)", () => {
  let tmpRoot = "";
  let binDir = "";
  let workspaceDir = "";
  let outsideDir = "";
  let fakeHomeDir = "";
  let spoolDir = "";

  let fakePiPath = "";
  let fakeCodexPath = "";
  let fakeAcpPath = "";
  let fakeClaudePath = "";
  let fakeStubbornPath = "";

  before(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-harness-test-"));
    binDir = path.join(tmpRoot, "bin");
    workspaceDir = path.join(tmpRoot, "workspace");
    outsideDir = path.join(tmpRoot, "outside");
    fakeHomeDir = path.join(tmpRoot, "home");
    spoolDir = path.join(tmpRoot, "spool");

    fs.mkdirSync(binDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.mkdirSync(path.join(fakeHomeDir, ".codex"), { recursive: true });
    fs.writeFileSync(
      path.join(fakeHomeDir, ".codex", "auth.json"),
      JSON.stringify({ tokens: "non-empty-marker" }),
      "utf8",
    );

    // 1. Fake Pi RPC CLI (`pi --mode rpc`)
    fakePiPath = writeExecutableScript(
      binDir,
      "fake-pi",
      `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\\n");

let steeredMessages = [];
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.type === "prompt") {
    send({ type: "message_update", assistantMessageEvent: { type: "thinking_delta", delta: "plan:" } });
    send({ type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "hello " } });
    send({ type: "tool_execution_start", toolCallId: "tc-1", toolName: "bash", args: { cmd: "ls" } });
    send({ type: "extension_ui_request", id: "ui-perm-1", method: "confirm", title: "Run ls?", options: ["allow", "deny"] });
  } else if (msg.type === "extension_ui_response") {
    send({ type: "tool_execution_end", toolCallId: "tc-1", toolName: "bash", result: { approved: msg.confirmed }, isError: !msg.confirmed });
    send({ type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "after-approval " } });
  } else if (msg.type === "steer" || msg.type === "follow_up") {
    steeredMessages.push(msg.type + ":" + msg.message);
    send({ type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "[" + msg.type + ":" + msg.message + "]" } });
    send({ type: "agent_end", stopReason: "end_turn", sessionId: "pi-sess-42" });
    setTimeout(() => process.exit(0), 20);
  } else if (msg.type === "abort") {
    process.exit(0);
  }
});
`,
    );

    // 2. Fake Codex app-server (`codex app-server --listen stdio://`)
    fakeCodexPath = writeExecutableScript(
      binDir,
      "fake-codex",
      `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\\n");

const hasOpenAiKey = typeof process.env.OPENAI_API_KEY === "string" && process.env.OPENAI_API_KEY.length > 0;
const hasDbUrl = typeof process.env.DATABASE_URL === "string" && process.env.DATABASE_URL.length > 0;

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    send({ jsonrpc: "2.0", id: msg.id, result: { userAgent: "fake-codex/1.0" } });
  } else if (msg.method === "thread/start") {
    send({ jsonrpc: "2.0", id: msg.id, result: { thread: { id: "thr-99" } } });
  } else if (msg.method === "turn/start") {
    send({ jsonrpc: "2.0", id: msg.id, result: { turn: { id: "turn-1" } } });
    send({ jsonrpc: "2.0", method: "item/reasoning/textDelta", params: { delta: "checking env" } });
    send({ jsonrpc: "2.0", method: "item/agentMessage/delta", params: { delta: "env:openai=" + hasOpenAiKey + ",db=" + hasDbUrl + ";" } });
    send({ jsonrpc: "2.0", method: "item/started", params: { item: { id: "cmd-1", type: "commandExecution", command: ["echo", "hi"] } } });
    send({ jsonrpc: "2.0", id: "appr-1", method: "item/commandExecution/requestApproval", params: { command: ["echo", "hi"], reason: "Run echo" } });
  } else if (msg.id === "appr-1" && msg.result) {
    send({ jsonrpc: "2.0", method: "item/completed", params: { item: { id: "cmd-1", type: "commandExecution", status: "completed", exitCode: 0, aggregatedOutput: "decision=" + msg.result.decision } } });
  } else if (msg.method === "turn/steer") {
    send({ jsonrpc: "2.0", id: msg.id, result: { turnId: "turn-1" } });
    const steerText = msg.params.input[0].text;
    send({ jsonrpc: "2.0", method: "item/agentMessage/delta", params: { delta: "steered:" + steerText } });
    send({ jsonrpc: "2.0", method: "turn/completed", params: { turn: { id: "turn-1", status: "completed" } } });
    setTimeout(() => process.exit(0), 20);
  } else if (msg.method === "turn/interrupt") {
    send({ jsonrpc: "2.0", id: msg.id, result: {} });
    process.exit(0);
  }
});
`,
    );

    // 3. Fake ACP stdio server (`agy acp`, `dsh --profile acp`, etc.)
    fakeAcpPath = writeExecutableScript(
      binDir,
      "fake-acp",
      `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\\n");

let pendingPromptId = null;
let mcpNames = [];
let turnCount = 0;

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: 1, agentCapabilities: {} } });
  } else if (msg.method === "session/new") {
    mcpNames = (msg.params.mcpServers || []).map((s) => s.name);
    send({ jsonrpc: "2.0", id: msg.id, result: { sessionId: "acp-sess-7" } });
  } else if (msg.method === "session/prompt") {
    turnCount += 1;
    const text = msg.params.prompt[0].text;
    if (turnCount === 1) {
      pendingPromptId = msg.id;
      send({ jsonrpc: "2.0", method: "session/update", params: { update: { sessionUpdate: "agent_thought_chunk", content: { type: "text", text: "args=" + process.argv.slice(2).join(",") } } } });
      send({ jsonrpc: "2.0", method: "session/update", params: { update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "mcp=" + mcpNames.join(",") + ";prompt=" + text } } } });
      send({ jsonrpc: "2.0", method: "session/update", params: { update: { sessionUpdate: "tool_call", toolCallId: "acp-tc-1", title: "write_file", rawInput: { path: "a.txt" } } } });
      send({
        jsonrpc: "2.0",
        id: "acp-perm-1",
        method: "session/request_permission",
        params: {
          sessionId: "acp-sess-7",
          toolCall: { toolCallId: "acp-tc-1", title: "write_file" },
          options: [
            { optionId: "allow_once", name: "Allow once", kind: "allow_once" },
            { optionId: "reject_once", name: "Reject", kind: "reject_once" }
          ]
        }
      });
    } else {
      send({ jsonrpc: "2.0", method: "session/update", params: { update: { sessionUpdate: "agent_message_chunk", content: { type: "text", text: "|followup=" + text } } } });
      send({ jsonrpc: "2.0", id: msg.id, result: { stopReason: "end_turn" } });
      setTimeout(() => process.exit(0), 20);
    }
  } else if (msg.id === "acp-perm-1" && msg.result) {
    send({ jsonrpc: "2.0", method: "session/update", params: { update: { sessionUpdate: "tool_call_update", toolCallId: "acp-tc-1", status: "completed", rawOutput: msg.result.outcome } } });
    send({ jsonrpc: "2.0", id: pendingPromptId, result: { stopReason: "end_turn" } });
  } else if (msg.method === "session/cancel") {
    process.exit(0);
  }
});
`,
    );

    // 4. Fake Claude BYOK CLI (`claude -p --input-format stream-json --output-format stream-json --verbose --permission-prompt-tool stdio`)
    fakeClaudePath = writeExecutableScript(
      binDir,
      "fake-claude",
      `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\\n");

const hasOAuth = typeof process.env.CLAUDE_CODE_OAUTH_TOKEN === "string" && process.env.CLAUDE_CODE_OAUTH_TOKEN.length > 0;
const hasApiKey = typeof process.env.ANTHROPIC_API_KEY === "string" && process.env.ANTHROPIC_API_KEY.length > 0;

rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.type === "user") {
    send({ type: "system", subtype: "init", session_id: "claude-sess-1" });
    send({ type: "stream_event", event: { type: "content_block_delta", delta: { type: "text_delta", text: "oauth=" + hasOAuth + ",apikey=" + hasApiKey + ";" } } });
    send({ type: "assistant", message: { content: [{ type: "tool_use", id: "tu-1", name: "Bash", input: { command: "pwd" } }] } });
    send({ type: "control_request", request_id: "cl-perm-1", request: { subtype: "can_use_tool", tool_name: "Bash", input: { command: "pwd" } } });
  } else if (msg.type === "control_response") {
    const decision = msg.response.response.behavior;
    send({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: "tu-1", content: "decision=" + decision, is_error: decision !== "allow" }] } });
    send({ type: "result", subtype: "success", is_error: false, session_id: "claude-sess-1", result: "done" });
    setTimeout(() => process.exit(0), 20);
  }
});
`,
    );

    // 5. Stubborn fake CLI that ignores SIGTERM and spawns a grandchild to test <= 1s process-group Kill Switch
    fakeStubbornPath = writeExecutableScript(
      binDir,
      "fake-stubborn",
      `
const { spawn } = require("node:child_process");
process.on("SIGTERM", () => { /* intentionally ignore SIGTERM to test SIGKILL escalation */ });
spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
process.stdout.write(JSON.stringify({ type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "running-forever" } }) + "\\n");
setInterval(() => {}, 1000);
`,
    );
  });

  after(() => {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("PiRpcAdapter streams deltas, handles bidirectional extension_ui approval (CAS), and steers mid-run", async () => {
    const events: LocalHarnessEvent[] = [];
    const manager = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      spoolDir,
      envProvider: async () => ({ PATH: process.env["PATH"] ?? "" }),
      binaryOverrides: { pi: fakePiPath },
    });

    const run = await manager.startRun(
      {
        runId: "pi-run-1",
        serverId: "srv-alpha",
        engine: "pi",
        prompt: "inspect workspace",
        cwd: workspaceDir,
      },
      { onEvent: (ev) => events.push(ev) },
    );

    const permEv = await waitForEvent(events, (e) => e.type === "permission_request");
    assert.equal(permEv.type, "permission_request");
    assert.equal(permEv.requestId, "ui-perm-1");

    // Queue a steer while awaiting approval: state machine holds it until permission resolves.
    await manager.steerRun("pi-run-1", "focus on tests", "steer");

    // CAS approval: first wins, duplicate returns false.
    const firstApproved = await manager.respondPermission("pi-run-1", {
      requestId: "ui-perm-1",
      behavior: "allow",
    });
    const duplicateApproved = await manager.respondPermission("pi-run-1", {
      requestId: "ui-perm-1",
      behavior: "deny",
    });
    assert.equal(firstApproved, true);
    assert.equal(duplicateApproved, false);

    await run.waitForExit();

    const text = events
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    assert.ok(text.includes("hello "));
    assert.ok(text.includes("after-approval "));
    assert.ok(text.includes("[steer:focus on tests]"));
    assert.ok(events.some((e) => e.type === "thinking_delta" && e.text === "plan:"));
    assert.ok(events.some((e) => e.type === "tool_call" && e.toolName === "bash"));
    assert.ok(events.some((e) => e.type === "tool_result" && e.isError === false));
    assert.ok(events.some((e) => e.type === "done" && e.externalSessionId === "pi-sess-42"));
    assert.deepEqual(manager.getActiveRunIds(), []);

    // Transient spool recorded events and is immediately unlinked on ACK.
    const spool = manager.getSpool()!;
    const spooled = await spool.readAll("srv-alpha", "pi-run-1");
    assert.ok(spooled.length > 0);
    const acked = await manager.acknowledgeSpool("srv-alpha", "pi-run-1");
    assert.equal(acked, true);
    assert.equal(fs.existsSync(spool.getSpoolPath("srv-alpha", "pi-run-1")), false);
  });

  it("CodexAppServerAdapter scrubs OPENAI_API_KEY when ~/.codex/auth.json exists, handles approval & turn/steer", async () => {
    const events: LocalHarnessEvent[] = [];
    const manager = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      envProvider: async () => ({
        PATH: process.env["PATH"] ?? "",
        OPENAI_API_KEY: "sk-should-be-scrubbed-for-subscription",
        DATABASE_URL: "postgres://should-never-leak",
      }),
      binaryOverrides: { codex: fakeCodexPath },
    });

    const run = await manager.startRun(
      {
        runId: "codex-run-1",
        engine: "codex",
        prompt: "run echo",
        cwd: workspaceDir,
      },
      { onEvent: (ev) => events.push(ev) },
    );

    const permEv = await waitForEvent(events, (e) => e.type === "permission_request");
    assert.equal(permEv.type, "permission_request");
    assert.equal(permEv.requestId, "appr-1");

    await manager.respondPermission("codex-run-1", {
      requestId: "appr-1",
      behavior: "allow",
      scope: "session",
    });

    await waitForEvent(events, (e) => e.type === "tool_result");
    await manager.steerRun("codex-run-1", "ship it");

    await run.waitForExit();

    const text = events
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    // Crucial compliance assertion: OPENAI_API_KEY and DATABASE_URL were scrubbed!
    assert.ok(text.includes("env:openai=false,db=false;"), `Unexpected codex text: ${text}`);
    assert.ok(text.includes("steered:ship it"));

    const toolRes = events.find((e) => e.type === "tool_result");
    assert.equal(toolRes?.type, "tool_result");
    assert.equal(toolRes.output, "decision=acceptForSession");

    const doneEv = events.find((e) => e.type === "done");
    assert.equal(doneEv?.type, "done");
    assert.equal(doneEv.billingMode, "byos_local");
    assert.equal(doneEv.externalSessionId, "thr-99");
  });

  it("CodexAppServerAdapter preserves OPENAI_API_KEY when billingMode is explicitly byok_api", async () => {
    const events: LocalHarnessEvent[] = [];
    const manager = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      envProvider: async () => ({
        PATH: process.env["PATH"] ?? "",
        OPENAI_API_KEY: "sk-explicit-api-billing",
      }),
      binaryOverrides: { codex: fakeCodexPath },
    });

    const run = await manager.startRun(
      {
        runId: "codex-byok-1",
        engine: "codex",
        prompt: "use api key",
        cwd: workspaceDir,
        billingMode: "byok_api",
      },
      { onEvent: (ev) => events.push(ev) },
    );

    await waitForEvent(events, (e) => e.type === "permission_request");
    await manager.respondPermission("codex-byok-1", { requestId: "appr-1", behavior: "allow" });
    await waitForEvent(events, (e) => e.type === "tool_result");
    await manager.steerRun("codex-byok-1", "done");
    await run.waitForExit();

    const text = events
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    assert.ok(text.includes("env:openai=true,db=false;"), `Unexpected text: ${text}`);
    const doneEv = events.find((e) => e.type === "done");
    assert.equal(doneEv?.type, "done");
    assert.equal(doneEv.billingMode, "byok_api");
  });

  it("AcpStdioAdapter supports all 10 engines, forwards mcpServers, handles permissions and queued steer", async () => {
    // Verify all 10 required ACP engine mappings exist with exact CLI flags.
    assert.deepEqual(ACP_ENGINE_SPECS["agy"]?.args, ["acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["omp"]?.args, ["acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["opencode"]?.args, ["acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["goose"]?.args, ["acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["dsh"]?.args, ["--profile", "acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["cline"]?.args, ["--acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["gemini"]?.args, ["--acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["qwen"]?.args, ["--acp"]);
    assert.deepEqual(ACP_ENGINE_SPECS["codex-acp"]?.args, []);
    assert.deepEqual(ACP_ENGINE_SPECS["claude-agent-acp"]?.args, []);

    const events: LocalHarnessEvent[] = [];
    const manager = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      envProvider: async () => ({ PATH: process.env["PATH"] ?? "" }),
      binaryOverrides: { dsh: fakeAcpPath },
    });

    const run = await manager.startRun(
      {
        runId: "acp-run-1",
        engine: "dsh",
        prompt: "create file",
        cwd: workspaceDir,
        mcpServers: [{ name: "fdbase", command: "fdbase", args: ["mcp"] }],
      },
      { onEvent: (ev) => events.push(ev) },
    );

    const permEv = await waitForEvent(events, (e) => e.type === "permission_request");
    assert.equal(permEv.type, "permission_request");
    assert.equal(permEv.requestId, "acp-perm-1");

    // Queue a steer before approving -> ACP falls back to a follow-up session/prompt turn!
    await manager.steerRun("acp-run-1", "also format it");
    await manager.respondPermission("acp-run-1", {
      requestId: "acp-perm-1",
      behavior: "allow",
    });

    await run.waitForExit();

    const thought = events.find((e) => e.type === "thinking_delta");
    assert.equal(thought?.type, "thinking_delta");
    assert.equal(thought.text, "args=--profile,acp");

    const text = events
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    assert.equal(text, "mcp=fdbase;prompt=create file|followup=also format it");
    assert.ok(events.some((e) => e.type === "done" && e.externalSessionId === "acp-sess-7"));
  });

  it("ClaudeByokAdapter enforces BYOK compliance, always strips CLAUDE_CODE_OAUTH_TOKEN, and supports opt-in", async () => {
    const managerNoKey = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      envProvider: async () => ({
        PATH: process.env["PATH"] ?? "",
        CLAUDE_CODE_OAUTH_TOKEN: "sk-ant-oat01-must-never-pass",
      }),
      binaryOverrides: { claude: fakeClaudePath },
    });

    // Without ANTHROPIC_API_KEY and without allowPersonalCliOptIn -> hard rejected.
    await assert.rejects(
      () =>
        managerNoKey.startRun({
          runId: "claude-blocked",
          engine: "claude",
          prompt: "hi",
          cwd: workspaceDir,
        }),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "CLAUDE_BYOK_REQUIRED",
    );

    // With explicit allowPersonalCliOptIn: true -> permitted, OAuth token STILL stripped!
    const optInEvents: LocalHarnessEvent[] = [];
    const optInRun = await managerNoKey.startRun(
      {
        runId: "claude-optin",
        engine: "claude",
        prompt: "hello",
        cwd: workspaceDir,
        allowPersonalCliOptIn: true,
      },
      { onEvent: (ev) => optInEvents.push(ev) },
    );
    await waitForEvent(optInEvents, (e) => e.type === "permission_request");
    await managerNoKey.respondPermission("claude-optin", {
      requestId: "cl-perm-1",
      behavior: "allow",
    });
    await optInRun.waitForExit();

    const optInText = optInEvents
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    assert.equal(optInText, "oauth=false,apikey=false;");

    // With ANTHROPIC_API_KEY -> standard BYOK succeeds, OAuth token STILL stripped!
    const byokEvents: LocalHarnessEvent[] = [];
    const byokRun = await managerNoKey.startRun(
      {
        runId: "claude-byok",
        engine: "claude",
        prompt: "hello",
        cwd: workspaceDir,
        env: { ANTHROPIC_API_KEY: "sk-ant-api03-test" },
      },
      { onEvent: (ev) => byokEvents.push(ev) },
    );
    await waitForEvent(byokEvents, (e) => e.type === "permission_request");
    await managerNoKey.respondPermission("claude-byok", {
      requestId: "cl-perm-1",
      behavior: "deny",
      reason: "no bash",
    });
    await byokRun.waitForExit();

    const byokText = byokEvents
      .filter((e): e is Extract<LocalHarnessEvent, { type: "text_delta" }> => e.type === "text_delta")
      .map((e) => e.text)
      .join("");
    assert.equal(byokText, "oauth=false,apikey=true;");
    assert.ok(byokEvents.some((e) => e.type === "tool_result" && e.isError === true));
    assert.ok(byokEvents.some((e) => e.type === "done" && e.billingMode === "byok_api"));
  });

  it("enforces <= 1s Kill Switch via detached process-group SIGTERM -> SIGKILL escalation", async () => {
    const events: LocalHarnessEvent[] = [];
    const manager = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      homeDir: fakeHomeDir,
      killGraceMs: 200,
      envProvider: async () => ({ PATH: process.env["PATH"] ?? "" }),
      binaryOverrides: { pi: fakeStubbornPath },
    });

    const run = await manager.startRun(
      {
        runId: "stubborn-run",
        engine: "pi",
        prompt: "hang forever",
        cwd: workspaceDir,
      },
      { onEvent: (ev) => events.push(ev) },
    );

    await waitForEvent(events, (e) => e.type === "text_delta");

    const startedAt = Date.now();
    const cancelled = await manager.cancelRun("stubborn-run", "user pressed stop");
    const elapsedMs = Date.now() - startedAt;

    assert.equal(cancelled, true);
    assert.ok(elapsedMs < 1_000, `Kill Switch took ${elapsedMs}ms, expected < 1000ms`);
    await run.waitForExit();
    assert.deepEqual(manager.getActiveRunIds(), []);
  });

  it("enforces allowedRoots fail-closed realpath sandbox against outside paths, symlinks, and .ssh", async () => {
    const emptyMgr = new LocalHarnessManager({
      allowedRoots: [],
      binaryOverrides: { pi: fakePiPath },
    });
    await assert.rejects(
      () =>
        emptyMgr.startRun({
          runId: "fail-empty",
          engine: "pi",
          prompt: "hi",
          cwd: workspaceDir,
        }),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "ALLOWED_ROOTS_EMPTY",
    );

    const mgr = new LocalHarnessManager({
      allowedRoots: [workspaceDir],
      binaryOverrides: { pi: fakePiPath },
    });

    // Outside allowedRoots
    await assert.rejects(
      () =>
        mgr.startRun({
          runId: "fail-outside",
          engine: "pi",
          prompt: "hi",
          cwd: outsideDir,
        }),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "OUTSIDE_ALLOWED_ROOTS",
    );

    // Symlink escape inside workspace pointing outside
    const escapeLink = path.join(workspaceDir, "escape-link");
    fs.symlinkSync(outsideDir, escapeLink);
    await assert.rejects(
      () =>
        mgr.startRun({
          runId: "fail-symlink",
          engine: "pi",
          prompt: "hi",
          cwd: escapeLink,
        }),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "SYMLINK_ESCAPE",
    );

    // Sensitive directory segment (.ssh)
    const sshDir = path.join(workspaceDir, ".ssh");
    fs.mkdirSync(sshDir, { recursive: true });
    await assert.rejects(
      () =>
        mgr.startRun({
          runId: "fail-ssh",
          engine: "pi",
          prompt: "hi",
          cwd: sshDir,
        }),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "SENSITIVE_PATH",
    );
  });

  it("DeltaCoalescer merges deltas by 300ms/8KiB and flushes structural events at 0ms", () => {
    const batches: (readonly LocalHarnessEvent[])[] = [];
    const coalescer = new DeltaCoalescer({
      flushIntervalMs: 300,
      maxBufferBytes: 128,
      onFlush: (ev) => {
        batches.push(ev);
      },
    });

    const ts = new Date().toISOString();
    coalescer.push({ runId: "r1", seq: 1, timestamp: ts, type: "text_delta", text: "Hello " });
    coalescer.push({ runId: "r1", seq: 2, timestamp: ts, type: "text_delta", text: "world" });
    assert.equal(batches.length, 0); // Still buffered (< 128 bytes, < 300ms)

    // Tool call triggers immediate 0ms flush preserving causal order (merged delta then tool_call).
    coalescer.push({
      runId: "r1",
      seq: 3,
      timestamp: ts,
      type: "tool_call",
      toolCallId: "t1",
      toolName: "read",
    });
    assert.equal(batches.length, 1);
    assert.equal(batches[0]?.length, 2);
    assert.equal(batches[0]?.[0]?.type, "text_delta");
    if (batches[0]?.[0]?.type === "text_delta") {
      assert.equal(batches[0][0].text, "Hello world");
    }
    assert.equal(batches[0]?.[1]?.type, "tool_call");

    // Exceeding maxBufferBytes flushes immediately.
    coalescer.push({
      runId: "r1",
      seq: 4,
      timestamp: ts,
      type: "text_delta",
      text: "x".repeat(130),
    });
    assert.equal(batches.length, 2);
    coalescer.close();
  });

  it("TransientRunSpool enforces size cap and unlinks immediately upon acknowledge", async () => {
    const spool = new TransientRunSpool({
      spoolDir: path.join(tmpRoot, "spool-cap-test"),
      maxBytes: 1024,
    });
    const ev: LocalHarnessEvent = {
      runId: "run-cap",
      seq: 1,
      timestamp: new Date().toISOString(),
      type: "text_delta",
      text: "a".repeat(600),
    };
    await spool.append("srv-1", "run-cap", ev);
    await assert.rejects(
      () => spool.append("srv-1", "run-cap", ev),
      (err: unknown) => err instanceof LocalHarnessError && err.code === "SPOOL_LIMIT_EXCEEDED",
    );

    const pending = await spool.listPending("srv-1");
    assert.equal(pending.length, 1);
    assert.equal(pending[0]?.runId, "run-cap");

    await spool.acknowledge("srv-1", "run-cap");
    assert.equal((await spool.listPending("srv-1")).length, 0);
  });

  it("RunRaceStateMachine prevents double-approval and auto-denies pending permissions on cancel", async () => {
    const sm = new RunRaceStateMachine();
    sm.markStarting();
    sm.markRunning();

    const decisions: string[] = [];
    sm.registerPermission({
      requestId: "p1",
      toolName: "bash",
      respond: (d) => {
        decisions.push(`${d.requestId}:${d.behavior}`);
      },
    });
    assert.equal(sm.getState(), "awaiting_permission");
    assert.equal(sm.prepareSteer("later"), "queued");

    sm.beginCancel("aborted");
    assert.equal(sm.getState(), "cancelling");
    assert.deepEqual(decisions, ["p1:deny"]);
    assert.deepEqual(sm.drainQueuedSteers(), []);

    const lateRes = await sm.resolvePermission({ requestId: "p1", behavior: "allow" });
    assert.equal(lateRes.accepted, false);
    assert.equal(lateRes.reason, "run_terminated");
  });

  it("TransientRunSpool preserves leaseEpoch/externalMessageId header, blocks post-ACK recreate race, and SyncReplayer pauses on 401", async () => {
    const spool = new TransientRunSpool({
      spoolDir: path.join(tmpRoot, "spool-meta-race-test"),
    });

    await spool.writeHeader("srv-meta", "run-meta-1", {
      conversationId: "conv-77",
      leaseEpoch: 5,
      externalMessageId: "ext-msg-999",
      billingMode: "byok_api",
    });
    await spool.append("srv-meta", "run-meta-1", {
      runId: "run-meta-1",
      serverId: "srv-meta",
      conversationId: "conv-77",
      seq: 1,
      timestamp: new Date().toISOString(),
      type: "text_delta",
      text: "hello recovered",
    });
    await spool.append("srv-meta", "run-meta-1", {
      runId: "run-meta-1",
      serverId: "srv-meta",
      conversationId: "conv-77",
      seq: 2,
      timestamp: new Date().toISOString(),
      type: "done",
      content: "hello recovered",
    });

    const { events, meta } = await spool.readAllWithMeta("srv-meta", "run-meta-1");
    assert.equal(events.length, 2);
    assert.equal(meta.leaseEpoch, 5);
    assert.equal(meta.externalMessageId, "ext-msg-999");
    assert.equal(meta.billingMode, "byok_api");

    // Replay against a server returning 401 first (must pause, keep spool), then 200 (must sync with lease_epoch=5 and unlink).
    let nextStatus = 401;
    const syncedPayloads: Array<Record<string, unknown>> = [];
    const replayer = new LocalRunSyncReplayer({
      spool,
      getServerOrigin: () => "https://srv.example.com",
      fetchForServer: async (_sid, _url, init) => {
        syncedPayloads.push(JSON.parse(init.body) as Record<string, unknown>);
        return { ok: nextStatus === 200, status: nextStatus };
      },
      initialBackoffMs: 20,
      maxBackoffMs: 40,
    });

    try {
      const count401 = await replayer.replayPending("srv-meta");
      assert.equal(count401, 0);
      const diagPaused = await replayer.getDiagnostics();
      assert.equal(diagPaused.pendingSpools, 1);
      assert.equal(diagPaused.authPausedRuns, 1);

      // Re-authenticated -> replay succeeds with exact preserved leaseEpoch & externalMessageId.
      nextStatus = 200;
      const count200 = await replayer.replayPending("srv-meta");
      assert.equal(count200, 1);
      assert.equal(syncedPayloads[1]?.["lease_epoch"], 5);
      assert.equal(syncedPayloads[1]?.["external_message_id"], "ext-msg-999");
      assert.equal(syncedPayloads[1]?.["billing_mode"], "byok_api");
      assert.equal((await spool.listPending("srv-meta")).length, 0);

      // Delayed appendBatch AFTER acknowledge MUST NOT recreate the deleted spool file.
      await spool.appendBatch("srv-meta", "run-meta-1", [
        {
          runId: "run-meta-1",
          serverId: "srv-meta",
          seq: 3,
          timestamp: new Date().toISOString(),
          type: "text_delta",
          text: "late ghost chunk",
        },
      ]);
      assert.equal((await spool.listPending("srv-meta")).length, 0);
    } finally {
      replayer.dispose();
    }
  });

  it("attachLineReader drops oversized lines above maxLineBytes without crashing and keeps reading valid lines", () => {
    const stream = new PassThrough();
    const lines: string[] = [];
    attachLineReader(stream, (line) => lines.push(line), { maxLineBytes: 1024 });

    stream.write('{"ok":1}\n');
    stream.write("x".repeat(2048) + "\n");
    stream.write('{"ok":2}\n');
    stream.end();

    assert.deepEqual(lines, ['{"ok":1}', '{"ok":2}']);
  });
});
