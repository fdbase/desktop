import assert from "node:assert/strict";
import test from "node:test";
import {
  assertLoopbackProbeUrl,
  clearLocalDiscoveryCache,
  discoverLocalIntelligence,
  LOCAL_CLI_AGENT_SPECS,
  LOCAL_MODEL_SERVER_SPECS,
  parseCliVersionOutput,
  parseOllamaTagsDetails,
  parseOllamaTagsModels,
  parseOpenAIModelsList,
  probeLocalCliAgents,
  probeLocalModelServers,
  type ExecFileProbeImpl,
} from "../local-discovery.js";
import type { FetchLike } from "../servers.js";

test("parseCliVersionOutput extracts clean semver and strips ANSI/noise", () => {
  assert.equal(parseCliVersionOutput("\u001b[32mcodex-cli v0.42.1\u001b[0m\n"), "0.42.1");
  assert.equal(parseCliVersionOutput("pi 1.10.2-beta.1 (node v22)\n"), "1.10.2-beta.1");
  assert.equal(parseCliVersionOutput("", "opencode 0.8.0\n"), "0.8.0");
  assert.equal(parseCliVersionOutput("custom-build-2026\n"), "custom-build-2026");
  assert.equal(parseCliVersionOutput("   \n\t  "), undefined);
});

test("parseOllamaTagsModels and parseOpenAIModelsList parse model names safely and reject non-model payloads", () => {
  assert.deepEqual(
    parseOllamaTagsModels({
      models: [
        { name: "qwen2.5:14b", size: 9000 },
        { name: "qwen2.5:14b" },
        { model: "llama3.2:3b" },
        { name: "bad\u0000model" },
      ],
    }),
    ["qwen2.5:14b", "llama3.2:3b"],
  );
  assert.equal(parseOllamaTagsModels({ ok: true }), null);

  assert.deepEqual(
    parseOpenAIModelsList({
      object: "list",
      data: [
        { id: "mlx-community/Qwen2.5-Coder-14B-Instruct-4bit" },
        { id: "mlx-community/Qwen2.5-Coder-14B-Instruct-4bit" },
        { id: "deepseek-r1-distill-qwen-14b" },
      ],
    }),
    ["mlx-community/Qwen2.5-Coder-14B-Instruct-4bit", "deepseek-r1-distill-qwen-14b"],
  );
  assert.equal(parseOpenAIModelsList({ status: "ok", service: "fdbase" }), null);
});

test("assertLoopbackProbeUrl permits only clean loopback HTTP(S) URLs and blocks SSRF", () => {
  assert.equal(assertLoopbackProbeUrl("http://127.0.0.1:11434/api/tags"), "http://127.0.0.1:11434/api/tags");
  assert.equal(assertLoopbackProbeUrl("http://localhost:1234/v1/models"), "http://localhost:1234/v1/models");
  assert.equal(assertLoopbackProbeUrl("http://[::1]:8000/v1/models"), "http://[::1]:8000/v1/models");

  const blocked = [
    "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.1:11434/api/tags",
    "https://api.openai.com/v1/models",
    "http://user:pass@127.0.0.1:11434/api/tags",
    "http://127.0.0.1:11434/api/tags?foo=bar",
    "file:///etc/passwd",
    "http://127.0.0.1:11434/api/tags\r\n",
  ];
  for (const url of blocked) {
    assert.throws(() => assertLoopbackProbeUrl(url), /SSRF_BLOCKED/);
  }
});

test("probeLocalCliAgents probes all 9 compliant agents with shell:false, scrubbed env, zero secret leakage, and Claude BYOK compliance", async () => {
  const expectedIds = ["pi", "codex", "claude", "opencode", "dsh", "goose", "gemini", "qwen", "agy"];
  assert.deepEqual(
    LOCAL_CLI_AGENT_SPECS.map((s) => s.id),
    expectedIds,
  );

  const execCalls: Array<{
    file: string;
    args: readonly string[];
    shell: boolean;
    env: NodeJS.ProcessEnv;
  }> = [];

  const installedBinaries = new Map<string, string>([
    ["pi", "/usr/local/bin/pi"],
    ["codex", "/opt/homebrew/bin/codex"],
    ["claude", "/opt/homebrew/bin/claude"],
    ["opencode", "/usr/local/bin/opencode"],
    ["dsh", "/usr/local/bin/dsh"],
    ["agy", "/usr/local/bin/agy"],
  ]);

  const versionOutputs = new Map<string, string>([
    ["/usr/local/bin/pi", "pi 1.10.3\n"],
    ["/opt/homebrew/bin/codex", "codex-cli 0.44.0\n"],
    ["/opt/homebrew/bin/claude", "claude 1.2.0\n"],
    ["/usr/local/bin/opencode", "opencode 0.9.4\n"],
    ["/usr/local/bin/dsh", "dsh 0.5.1\n"],
  ]);

  const mockExecFile: ExecFileProbeImpl = async (file, args, options) => {
    execCalls.push({ file, args, shell: options.shell, env: options.env });
    if (file === "/usr/local/bin/agy") {
      throw new Error("ETIMEDOUT");
    }
    return { stdout: versionOutputs.get(file) ?? "", stderr: "" };
  };

  const existingMarkers = new Set<string>([
    "/Users/demo/.codex/auth.json",
    "/Users/demo/.gemini/antigravity-cli",
    "/Users/demo/.claude/credentials.json", // MUST NEVER be checked for claude!
  ]);

  const secretEnv: NodeJS.ProcessEnv = {
    PATH: "/usr/local/bin:/opt/homebrew/bin",
    OPENAI_API_KEY: "sk-proj-DO-NOT-LEAK-THIS-VALUE",
    CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth-FORBIDDEN-TOKEN",
    DATABASE_URL: "secret-db-dsn",
    FDBASE_MASTER_KEY: "secret-master-key",
  };

  const agents = await probeLocalCliAgents({
    env: secretEnv,
    homeDir: "/Users/demo",
    resolveBinaryImpl: async (bin) => installedBinaries.get(bin) ?? null,
    execFileImpl: mockExecFile,
    pathExistsImpl: async (p) => existingMarkers.has(p),
  });

  // Every execFile invocation MUST enforce shell:false and strip sensitive host env vars.
  assert.equal(execCalls.length, installedBinaries.size);
  for (const call of execCalls) {
    assert.equal(call.shell, false);
    assert.equal(call.env["CLAUDE_CODE_OAUTH_TOKEN"], undefined);
    assert.equal(call.env["DATABASE_URL"], undefined);
    assert.equal(call.env["FDBASE_MASTER_KEY"], undefined);
  }

  // Serialized result MUST NEVER contain any secret token plaintext.
  const serialized = JSON.stringify(agents);
  assert.equal(serialized.includes("DO-NOT-LEAK"), false);
  assert.equal(serialized.includes("FORBIDDEN-TOKEN"), false);
  assert.equal(serialized.includes("secret-master-key"), false);

  const byId = new Map(agents.map((a) => [a.id, a]));
  assert.equal(byId.get("pi")?.available, true);
  assert.equal(byId.get("pi")?.protocol, "pi-rpc");
  assert.equal(byId.get("pi")?.version, "1.10.3");
  assert.equal(byId.get("pi")?.auth_ready, true);

  assert.equal(byId.get("codex")?.available, true);
  assert.equal(byId.get("codex")?.protocol, "codex-app-server");
  assert.equal(byId.get("codex")?.version, "0.44.0");
  assert.equal(byId.get("codex")?.auth_ready, true);

  // Anthropic compliance: CLAUDE_CODE_OAUTH_TOKEN and ~/.claude/* MUST NOT mark claude auth_ready!
  assert.equal(byId.get("claude")?.available, true);
  assert.equal(byId.get("claude")?.protocol, "cli");
  assert.equal(byId.get("claude")?.auth_ready, false);

  // Version timeout for agy degrades cleanly while still reporting installed + auth marker presence.
  assert.equal(byId.get("agy")?.available, true);
  assert.equal(byId.get("agy")?.protocol, "acp-stdio");
  assert.equal(byId.get("agy")?.version, undefined);
  assert.equal(byId.get("agy")?.auth_ready, true);

  // Uninstalled binaries report available: false, auth_ready: false.
  assert.equal(byId.get("goose")?.available, false);
  assert.equal(byId.get("goose")?.auth_ready, false);
  assert.equal(byId.get("gemini")?.available, false);
  assert.equal(byId.get("qwen")?.available, false);

  // When explicit Console BYOK ANTHROPIC_API_KEY is present, claude becomes auth_ready: true (still zero plaintext leak).
  const byokAgents = await probeLocalCliAgents({
    env: { ...secretEnv, ANTHROPIC_API_KEY: "sk-ant-api03-BYOK-SECRET" },
    homeDir: "/Users/demo",
    resolveBinaryImpl: async (bin) => (bin === "claude" ? "/opt/homebrew/bin/claude" : null),
    execFileImpl: mockExecFile,
    pathExistsImpl: async () => false,
  });
  const claudeByok = byokAgents.find((a) => a.id === "claude");
  assert.equal(claudeByok?.auth_ready, true);
  assert.equal(JSON.stringify(claudeByok).includes("BYOK-SECRET"), false);
});

test("probeLocalModelServers discovers loopback Ollama/LM Studio/vLLM/MLX and degrades cleanly on timeout, 404, redirect, and non-JSON", async () => {
  assert.deepEqual(
    LOCAL_MODEL_SERVER_SPECS.map((s) => `${s.engine}:${new URL(s.baseUrl).port}${s.probePath}`),
    [
      "ollama:11434/api/tags",
      "lmstudio:1234/v1/models",
      "vllm:8000/v1/models",
      "mlx:8080/v1/models",
    ],
  );

  const mockFetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    assert.equal(init?.redirect, "error", "model probe must forbid HTTP redirects");

    if (url === "http://127.0.0.1:11434/api/tags") {
      return new Response(
        JSON.stringify({ models: [{ name: "qwen2.5:14b" }, { name: "nomic-embed-text:latest" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "http://127.0.0.1:1234/v1/models") {
      return new Response(
        JSON.stringify({ object: "list", data: [{ id: "deepseek-r1-distill-qwen-14b" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url === "http://127.0.0.1:8000/v1/models") {
      // Simulate hanging vLLM port exceeding timeout -> must abort cleanly.
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      });
    }
    if (url === "http://127.0.0.1:8080/v1/models") {
      // Simulate non-MLX service (e.g. FDBase HTML/404) on :8080 -> must degrade to unreachable.
      return new Response("<html>Not a model server</html>", {
        status: 200,
        headers: { "Content-Type": "text/html" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  const result = await discoverLocalIntelligence({
    modelTimeoutMs: 80,
    resolveBinaryImpl: async () => null,
    fetchImpl: mockFetch,
  });

  assert.equal(result.installed_agents.length, 0);
  const byEngine = new Map(result.local_models.map((m) => [m.engine, m]));

  assert.equal(byEngine.get("ollama")?.status, "online");
  assert.deepEqual(byEngine.get("ollama")?.models, ["qwen2.5:14b", "nomic-embed-text:latest"]);

  assert.equal(byEngine.get("lmstudio")?.status, "online");
  assert.deepEqual(byEngine.get("lmstudio")?.models, ["deepseek-r1-distill-qwen-14b"]);

  assert.equal(byEngine.get("vllm")?.status, "unreachable");
  assert.deepEqual(byEngine.get("vllm")?.models, []);

  assert.equal(byEngine.get("mlx")?.status, "unreachable");
  assert.deepEqual(byEngine.get("mlx")?.models, []);

  // Custom non-loopback model spec must be hard-blocked by SSRF guard.
  await assert.rejects(
    () =>
      probeLocalModelServers({
        modelSpecs: [
          {
            engine: "ollama",
            displayName: "Evil",
            baseUrl: "http://169.254.169.254:11434",
            probePath: "/api/tags",
            protocol: "ollama",
          },
        ],
        fetchImpl: mockFetch,
      }),
    /SSRF_BLOCKED/,
  );
});

test("2026 discovery updates: agy uses login --status, gemini/qwen omit retired OAuth markers, MLX skips FDBase :8080", async () => {
  const geminiSpec = LOCAL_CLI_AGENT_SPECS.find((s) => s.id === "gemini");
  const qwenSpec = LOCAL_CLI_AGENT_SPECS.find((s) => s.id === "qwen");
  const agySpec = LOCAL_CLI_AGENT_SPECS.find((s) => s.id === "agy");

  assert.equal(geminiSpec?.authMarkerRelativePaths.includes(".gemini/oauth_creds.json"), false);
  assert.equal(qwenSpec?.authMarkerRelativePaths.includes(".qwen/oauth_creds.json"), false);
  assert.deepEqual(agySpec?.authStatusArgs, ["login", "--status"]);

  let agyLoggedIn = true;
  const mockExec: ExecFileProbeImpl = async (_file, args) => {
    if (args[0] === "--version") {
      return { stdout: "agy 1.4.0\n", stderr: "" };
    }
    if (args[0] === "login" && args[1] === "--status") {
      if (agyLoggedIn) {
        return { stdout: "Signed in\n", stderr: "" };
      }
      throw new Error("not signed in");
    }
    return { stdout: "", stderr: "" };
  };

  const signedInAgents = await probeLocalCliAgents({
    cliSpecs: agySpec ? [agySpec] : [],
    env: { PATH: "/opt/homebrew/bin" },
    resolveBinaryImpl: async () => "/opt/homebrew/bin/agy",
    execFileImpl: mockExec,
    pathExistsImpl: async () => false,
  });
  assert.equal(signedInAgents[0]?.auth_ready, true);
  assert.equal(signedInAgents[0]?.version, "1.4.0");

  agyLoggedIn = false;
  const signedOutAgents = await probeLocalCliAgents({
    cliSpecs: agySpec ? [agySpec] : [],
    env: { PATH: "/opt/homebrew/bin" },
    resolveBinaryImpl: async () => "/opt/homebrew/bin/agy",
    execFileImpl: mockExec,
    pathExistsImpl: async () => true,
  });
  assert.equal(signedOutAgents[0]?.auth_ready, false);

  // MLX :8080 probe MUST skip immediately when `/api/v1/healthz` identifies an FDBase server.
  let v1ModelsCalled = false;
  const fdbaseCollisionFetch: FetchLike = async (input) => {
    const url = typeof input === "string" ? input : String(input);
    if (url === "http://127.0.0.1:8080/api/v1/healthz") {
      return new Response(JSON.stringify({ status: "ok", ready: true, service: "fdbase" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url === "http://127.0.0.1:8080/v1/models") {
      v1ModelsCalled = true;
      return new Response(JSON.stringify({ data: [{ id: "should-not-be-probed" }] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("not found", { status: 404 });
  };

  const mlxSpec = LOCAL_MODEL_SERVER_SPECS.find((s) => s.engine === "mlx");
  const models = await probeLocalModelServers({
    modelSpecs: mlxSpec ? [mlxSpec] : [],
    fetchImpl: fdbaseCollisionFetch,
  });
  assert.equal(v1ModelsCalled, false);
  assert.equal(models[0]?.status, "unreachable");
});

test("discovery returns resolved_path, Ollama model_details, respects loopback OLLAMA_HOST, and ignores non-loopback OLLAMA_HOST", async () => {
  clearLocalDiscoveryCache();

  const details = parseOllamaTagsDetails({
    models: [
      {
        name: "qwen2.5-coder:14b",
        size: 9_123_456_789,
        modified_at: "2026-12-20T00:00:00Z",
        details: {
          parameter_size: "14.8B",
          quantization_level: "Q4_K_M",
          family: "qwen2",
        },
      },
    ],
  });
  assert.deepEqual(details, [
    {
      name: "qwen2.5-coder:14b",
      size_bytes: 9_123_456_789,
      parameter_size: "14.8B",
      quantization: "Q4_K_M",
      family: "qwen2",
      modified_at: "2026-12-20T00:00:00Z",
    },
  ]);

  const probedUrls: string[] = [];
  const customFetch: FetchLike = async (input) => {
    const url = String(input);
    probedUrls.push(url);
    if (url === "http://127.0.0.1:11435/api/tags") {
      return new Response(
        JSON.stringify({
          models: [
            {
              name: "llama3.3:70b",
              size: 40_000_000_000,
              details: { parameter_size: "70B", quantization_level: "Q4_0" },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response("not found", { status: 404 });
  };

  const res = await discoverLocalIntelligence({
    env: { PATH: "/opt/homebrew/bin", OLLAMA_HOST: "127.0.0.1:11435" },
    resolveBinaryImpl: async (bin) => (bin === "codex" ? "/opt/homebrew/bin/codex" : null),
    execFileImpl: async () => ({ stdout: "codex 0.50.0\n", stderr: "" }),
    pathExistsImpl: async () => false,
    fetchImpl: customFetch,
  });

  const codex = res.installed_agents.find((a) => a.id === "codex");
  assert.equal(codex?.resolved_path, "/opt/homebrew/bin/codex");

  const ollama = res.local_models.find((m) => m.engine === "ollama");
  assert.equal(ollama?.status, "online");
  assert.equal(ollama?.base_url, "http://127.0.0.1:11435");
  assert.equal(ollama?.model_details?.[0]?.parameter_size, "70B");

  // Non-loopback OLLAMA_HOST MUST be ignored (falls back to default 127.0.0.1:11434).
  probedUrls.length = 0;
  await probeLocalModelServers({
    env: { OLLAMA_HOST: "http://169.254.169.254:11434" },
    fetchImpl: customFetch,
  });
  assert.equal(probedUrls.some((u) => u.includes("169.254.169.254")), false);
  assert.equal(probedUrls.some((u) => u === "http://127.0.0.1:11434/api/tags"), true);
});
