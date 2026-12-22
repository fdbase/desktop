import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { IpcRendererEventLike } from "../ipc-types.js";
import { ComputeNodeDaemon } from "../compute-node.js";
import { createPreloadBridge, IPC_CHANNELS } from "../preload.js";
import {
  assertLoopbackOllamaBaseUrl,
  assertLoopbackOllamaChatUrl,
  DEFAULT_MAX_FILE_BYTES,
  LocalTaskExecutor,
  TaskExecutorError,
} from "../task-executor.js";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function expectTaskError(code: string) {
  return (err: unknown): boolean => err instanceof TaskExecutorError && err.code === code;
}

test("local_file_read enforces fail-closed allowedRoots and supports whitelist add/remove", async () => {
  const allowedDir = makeTempDir("fdbase-exec-allowed-");
  try {
    const notePath = path.join(allowedDir, "notes.txt");
    const content = "FDBase local sandboxed read test — 安全沙盒读取\n";
    fs.writeFileSync(notePath, content, "utf8");

    // Empty allowedRoots MUST fail-closed on both absolute and relative paths.
    const executor = new LocalTaskExecutor();
    assert.equal(executor.getAllowedRootsSnapshot().failClosed, true);
    assert.equal(executor.getAllowedRootsSnapshot().count, 0);

    await assert.rejects(
      () => executor.readLocalFile({ path: notePath }),
      expectTaskError("ALLOWED_ROOTS_EMPTY"),
    );
    await assert.rejects(
      () => executor.readLocalFile({ path: "notes.txt" }),
      expectTaskError("ALLOWED_ROOTS_EMPTY"),
    );

    // Refuses whitelisting filesystem root or sensitive directories.
    assert.throws(() => executor.addAllowedRoot(path.parse(allowedDir).root), expectTaskError("INVALID_PATH"));
    const fakeSshDir = path.join(allowedDir, ".ssh");
    fs.mkdirSync(fakeSshDir);
    assert.throws(() => executor.addAllowedRoot(fakeSshDir), expectTaskError("SENSITIVE_PATH"));

    // Adding allowedDir unlocks reading regular files inside it.
    const added = executor.addAllowedRoot(allowedDir);
    assert.equal(added.failClosed, false);
    assert.equal(added.count, 1);

    const resUtf8 = await executor.readLocalFile({ path: "notes.txt" });
    assert.equal(resUtf8.ok, true);
    assert.equal(resUtf8.kind, "local_file_read");
    assert.equal(resUtf8.output.content, content);
    assert.equal(resUtf8.output.sizeBytes, Buffer.byteLength(content, "utf8"));
    assert.equal(
      resUtf8.output.sha256,
      crypto.createHash("sha256").update(content, "utf8").digest("hex"),
    );

    const resBase64 = await executor.readLocalFile({ path: notePath, encoding: "base64" });
    assert.equal(resBase64.output.encoding, "base64");
    assert.equal(Buffer.from(resBase64.output.content, "base64").toString("utf8"), content);

    // Removing allowedDir returns to fail-closed mode.
    const removed = executor.removeAllowedRoot(allowedDir);
    assert.equal(removed.failClosed, true);
    assert.equal(removed.count, 0);
    await assert.rejects(
      () => executor.readLocalFile({ path: notePath }),
      expectTaskError("ALLOWED_ROOTS_EMPTY"),
    );
  } finally {
    fs.rmSync(allowedDir, { recursive: true, force: true });
  }
});

test("local_file_read blocks symlink escapes, .. path traversal, and out-of-root paths", async () => {
  const baseDir = makeTempDir("fdbase-exec-jail-");
  const allowedDir = path.join(baseDir, "allowed");
  const outsideDir = path.join(baseDir, "outside");
  fs.mkdirSync(path.join(allowedDir, "sub"), { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  try {
    const outsideSecret = path.join(outsideDir, "secret.txt");
    fs.writeFileSync(outsideSecret, "TOP_SECRET_OUTSIDE", "utf8");

    // Symlink inside allowedDir pointing outside allowedDir.
    const escapeFileLink = path.join(allowedDir, "escape-file.txt");
    fs.symlinkSync(outsideSecret, escapeFileLink);

    // Directory symlink inside allowedDir pointing to outsideDir.
    const escapeDirLink = path.join(allowedDir, "escape-dir");
    fs.symlinkSync(outsideDir, escapeDirLink);

    // Symlink inside allowedDir pointing to a sensitive .env inside allowedDir.
    const envInside = path.join(allowedDir, ".env");
    fs.writeFileSync(envInside, "API_KEY=do_not_leak", "utf8");
    const innocentToEnv = path.join(allowedDir, "innocent.txt");
    fs.symlinkSync(envInside, innocentToEnv);

    const executor = new LocalTaskExecutor({ allowedRoots: [allowedDir] });

    // Symlink escape via file link & directory link must be blocked after fs.realpath.
    await assert.rejects(
      () => executor.readLocalFile({ path: escapeFileLink }),
      expectTaskError("SYMLINK_ESCAPE"),
    );
    await assert.rejects(
      () => executor.readLocalFile({ path: "escape-file.txt" }),
      expectTaskError("SYMLINK_ESCAPE"),
    );
    await assert.rejects(
      () => executor.readLocalFile({ path: path.join(escapeDirLink, "secret.txt") }),
      expectTaskError("SYMLINK_ESCAPE"),
    );

    // Symlink to sensitive file inside allowedDir must be blocked after fs.realpath.
    await assert.rejects(
      () => executor.readLocalFile({ path: innocentToEnv }),
      expectTaskError("SENSITIVE_PATH"),
    );

    // Hard block `..` traversal in POSIX, Windows, and absolute forms.
    const traversalInputs = [
      "../outside/secret.txt",
      "sub/../../outside/secret.txt",
      "sub\\..\\..\\outside\\secret.txt",
      `${allowedDir}/../outside/secret.txt`,
    ];
    for (const badPath of traversalInputs) {
      await assert.rejects(
        () => executor.readLocalFile({ path: badPath }),
        expectTaskError("PATH_TRAVERSAL"),
        `Expected PATH_TRAVERSAL for ${badPath}`,
      );
    }

    // NUL byte / control char injection blocked.
    await assert.rejects(
      () => executor.readLocalFile({ path: "notes.txt\u0000.png" }),
      expectTaskError("INVALID_PATH"),
    );

    // Direct absolute path outside allowedRoots blocked.
    await assert.rejects(
      () => executor.readLocalFile({ path: outsideSecret }),
      expectTaskError("OUTSIDE_ALLOWED_ROOTS"),
    );
  } finally {
    fs.rmSync(baseDir, { recursive: true, force: true });
  }
});

test("local_file_read hard-blocks sensitive directories and credential files inside allowedRoots", async () => {
  const allowedDir = makeTempDir("fdbase-exec-sensitive-");
  try {
    const sensitiveRelativePaths = [
      ".ssh/id_rsa",
      ".ssh/authorized_keys",
      ".aws/credentials",
      ".gnupg/secring.gpg",
      ".env",
      ".env.local",
      ".env.production",
      ".master.key",
      "keys/id_rsa",
      "config/credentials.json",
      "tls/server.pem",
      ".netrc",
      ".fdbase/credentials.json",
      "agent/auth.json",
      "oauth/tokens.json",
      "cli/oauth_creds.json",
    ];

    for (const rel of sensitiveRelativePaths) {
      const full = path.join(allowedDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, "SENSITIVE_MATERIAL", "utf8");
    }

    const executor = new LocalTaskExecutor({ allowedRoots: [allowedDir] });
    for (const rel of sensitiveRelativePaths) {
      await assert.rejects(
        () => executor.readLocalFile({ path: rel }),
        expectTaskError("SENSITIVE_PATH"),
        `Expected SENSITIVE_PATH for relative path ${rel}`,
      );
      await assert.rejects(
        () => executor.readLocalFile({ path: path.join(allowedDir, rel) }),
        expectTaskError("SENSITIVE_PATH"),
        `Expected SENSITIVE_PATH for absolute path ${rel}`,
      );
    }
  } finally {
    fs.rmSync(allowedDir, { recursive: true, force: true });
  }
});

test("local_file_read enforces default 2 MiB file size limit and rejects directories", async () => {
  const allowedDir = makeTempDir("fdbase-exec-size-");
  try {
    const exactLimitPath = path.join(allowedDir, "exact-2mb.bin");
    const overLimitPath = path.join(allowedDir, "over-2mb.bin");
    const subDir = path.join(allowedDir, "subdir");

    fs.writeFileSync(exactLimitPath, Buffer.alloc(DEFAULT_MAX_FILE_BYTES, 0x41));
    fs.writeFileSync(overLimitPath, Buffer.alloc(DEFAULT_MAX_FILE_BYTES + 1, 0x42));
    fs.mkdirSync(subDir);

    const executor = new LocalTaskExecutor({ allowedRoots: [allowedDir] });

    // Exactly 2 MiB succeeds.
    const okRes = await executor.readLocalFile({ path: exactLimitPath, encoding: "base64" });
    assert.equal(okRes.output.sizeBytes, DEFAULT_MAX_FILE_BYTES);

    // 2 MiB + 1 byte is rejected.
    await assert.rejects(
      () => executor.readLocalFile({ path: overLimitPath }),
      expectTaskError("FILE_TOO_LARGE"),
    );

    // Per-call maxBytes cap is also respected.
    await assert.rejects(
      () => executor.readLocalFile({ path: exactLimitPath, maxBytes: 1024 }),
      expectTaskError("FILE_TOO_LARGE"),
    );

    // Reading a directory instead of a regular file is rejected.
    await assert.rejects(
      () => executor.readLocalFile({ path: subDir }),
      expectTaskError("NOT_A_REGULAR_FILE"),
    );
  } finally {
    fs.rmSync(allowedDir, { recursive: true, force: true });
  }
});

test("local_ollama_chat and system_probe work end-to-end against loopback mock Ollama server with graceful degrade", async () => {
  const receivedChats: Array<Record<string, unknown>> = [];
  let delayTagsMs = 0;

  const mockOllama = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/chat") {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
        receivedChats.push(body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            model: body["model"],
            message: { role: "assistant", content: "Hello from local loopback Ollama!" },
            done: true,
            done_reason: "stop",
            total_duration: 12345678,
            prompt_eval_count: 14,
            eval_count: 9,
          }),
        );
      });
      return;
    }

    if (req.method === "GET" && req.url === "/api/tags") {
      const respond = () => {
        if (res.writableEnded || res.destroyed) {
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            models: [
              { name: "qwen2.5:7b", model: "qwen2.5:7b", size: 4683087332, digest: "sha256:abc" },
              { name: "llama3.2:3b", model: "llama3.2:3b", size: 2019393189, digest: "sha256:def" },
            ],
          }),
        );
      };
      if (delayTagsMs > 0) {
        const timer = setTimeout(respond, delayTagsMs);
        req.on("close", () => clearTimeout(timer));
      } else {
        respond();
      }
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => mockOllama.listen(0, "127.0.0.1", resolve));
  const addr = mockOllama.address() as AddressInfo;
  const ollamaBaseUrl = `http://127.0.0.1:${addr.port}`;
  const allowedDir = makeTempDir("fdbase-exec-probe-");

  try {
    const executor = new LocalTaskExecutor({
      allowedRoots: [allowedDir],
      ollamaBaseUrl,
      ollamaProbeTimeoutMs: 120,
    });

    const chatRes = await executor.chatLocalOllama({
      model: "qwen2.5:7b",
      messages: [
        { role: "system", content: "You are concise." },
        { role: "user", content: "Say hello." },
      ],
      options: { temperature: 0.2 },
    });

    assert.equal(chatRes.ok, true);
    assert.equal(chatRes.kind, "local_ollama_chat");
    assert.equal(chatRes.output.model, "qwen2.5:7b");
    assert.equal(chatRes.output.endpointUrl, `${ollamaBaseUrl}/api/chat`);
    assert.equal(chatRes.output.message.role, "assistant");
    assert.equal(chatRes.output.message.content, "Hello from local loopback Ollama!");
    assert.equal(chatRes.output.done, true);
    assert.equal(chatRes.output.promptEvalCount, 14);
    assert.equal(chatRes.output.evalCount, 9);
    assert.equal(receivedChats.length, 1);
    assert.equal(receivedChats[0]?.["stream"], false);

    // system_probe reports hardware, allowedRootCount, and discovered Ollama models.
    const probeRes = await executor.probeSystem();
    assert.equal(probeRes.ok, true);
    assert.equal(probeRes.output.hardware.cpuCount >= 1, true);
    assert.equal(probeRes.output.hardware.totalMemBytes > 0, true);
    assert.equal(probeRes.output.allowedRootCount, 1);
    assert.equal(probeRes.output.ollamaReachable, true);
    assert.deepEqual(
      probeRes.output.ollamaModels.map((m) => m.name),
      ["qwen2.5:7b", "llama3.2:3b"],
    );

    // Slow /api/tags beyond timeout degrades gracefully to empty list without throwing.
    delayTagsMs = 500;
    const degradedRes = await executor.probeSystem({ ollamaTimeoutMs: 60 });
    assert.equal(degradedRes.ok, true);
    assert.equal(degradedRes.output.ollamaReachable, false);
    assert.deepEqual(degradedRes.output.ollamaModels, []);
  } finally {
    mockOllama.closeAllConnections?.();
    await new Promise<void>((resolve) => mockOllama.close(() => resolve()));
    fs.rmSync(allowedDir, { recursive: true, force: true });
  }
});

test("local_ollama_chat hard-blocks non-loopback SSRF endpoints, disallowed paths, and HTTP redirects", async () => {
  const ssrfUrls = [
    "http://example.com:11434/api/chat",
    "https://evil.example.org/api/chat",
    "http://169.254.169.254/latest/meta-data",
    "http://169.254.169.254:11434/api/chat",
    "http://10.0.0.5:11434/api/chat",
    "http://192.168.1.50:11434/api/chat",
    "http://0.0.0.0:11434/api/chat",
    "http://127.0.0.1.evil.com:11434/api/chat",
    "http://localhost.attacker.io:11434/api/chat",
    "http://user:pass@127.0.0.1:11434/api/chat",
    "file:///etc/passwd",
    "gopher://127.0.0.1:11434/api/chat",
    "http://127.0.0.1:11434/admin",
    "http://127.0.0.1:11434/api/chat?redirect=http://evil.com",
    " http://127.0.0.1:11434/api/chat",
  ];

  // Direct URL validator checks + constructor SSRF check.
  for (const url of ssrfUrls) {
    assert.throws(
      () => assertLoopbackOllamaChatUrl(url),
      expectTaskError("SSRF_BLOCKED"),
      `Expected SSRF_BLOCKED for ${url}`,
    );
  }
  assert.throws(
    () => new LocalTaskExecutor({ ollamaBaseUrl: "http://169.254.169.254:11434" }),
    expectTaskError("SSRF_BLOCKED"),
  );
  assert.equal(assertLoopbackOllamaBaseUrl("http://127.0.0.1:11434/"), "http://127.0.0.1:11434");
  assert.equal(assertLoopbackOllamaBaseUrl("http://localhost:11434"), "http://localhost:11434");
  assert.equal(assertLoopbackOllamaBaseUrl("http://[::1]:11434"), "http://[::1]:11434");

  // Also ensure a loopback server returning a 302 redirect to metadata IP is blocked!
  const redirectServer = http.createServer((_req, res) => {
    res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data" });
    res.end();
  });
  await new Promise<void>((resolve) => redirectServer.listen(0, "127.0.0.1", resolve));
  const addr = redirectServer.address() as AddressInfo;
  const redirectEndpoint = `http://127.0.0.1:${addr.port}/api/chat`;

  try {
    const executor = new LocalTaskExecutor();
    await assert.rejects(
      () =>
        executor.chatLocalOllama({
          model: "qwen2.5:7b",
          messages: [{ role: "user", content: "hi" }],
          endpointUrl: "http://169.254.169.254/api/chat",
        }),
      expectTaskError("SSRF_BLOCKED"),
    );

    await assert.rejects(
      () =>
        executor.chatLocalOllama({
          model: "qwen2.5:7b",
          messages: [{ role: "user", content: "hi" }],
          endpointUrl: redirectEndpoint,
        }),
      expectTaskError("SSRF_BLOCKED"),
    );
  } finally {
    redirectServer.closeAllConnections?.();
    await new Promise<void>((resolve) => redirectServer.close(() => resolve()));
  }
});

test("LocalTaskExecutor enforces maxSlots concurrency, syncs ComputeNodeDaemon active_slots, and aborts on timeout", async () => {
  const pendingResolvers: Array<() => void> = [];
  let abortedRequests = 0;

  const controlledServer = http.createServer((req, res) => {
    if (req.method === "POST" && req.url === "/api/chat") {
      req.on("data", () => {});
      req.on("end", () => {
        let finished = false;
        const finish = () => {
          if (finished || res.writableEnded || res.destroyed) {
            return;
          }
          finished = true;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              model: "qwen2.5:7b",
              message: { role: "assistant", content: "completed" },
              done: true,
            }),
          );
        };
        req.on("close", () => {
          if (!finished) {
            abortedRequests += 1;
          }
        });
        pendingResolvers.push(finish);
      });
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
  });

  await new Promise<void>((resolve) => controlledServer.listen(0, "127.0.0.1", resolve));
  const addr = controlledServer.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const executor = new LocalTaskExecutor({
      maxSlots: 2,
      ollamaBaseUrl: baseUrl,
      defaultTimeoutMs: 5_000,
    });

    const daemon = new ComputeNodeDaemon({
      serverUrl: baseUrl,
      maxSlots: 2,
      taskExecutor: executor,
    });

    assert.equal(daemon.getSnapshot().activeSlots, 0);
    assert.equal(daemon.getSnapshot().taskExecutor?.maxSlots, 2);

    // Start 2 concurrent tasks -> occupy both slots and sync active_slots to ComputeNodeDaemon.
    const t1 = executor.chatLocalOllama(
      { model: "qwen2.5:7b", messages: [{ role: "user", content: "task 1" }] },
      { taskId: "slot-task-1" },
    );
    const t2 = executor.chatLocalOllama(
      { model: "qwen2.5:7b", messages: [{ role: "user", content: "task 2" }] },
      { taskId: "slot-task-2" },
    );

    // Wait until both HTTP requests have arrived at the mock server.
    for (let i = 0; i < 40 && pendingResolvers.length < 2; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }

    assert.equal(executor.currentActiveSlots, 2);
    assert.equal(daemon.getSnapshot().activeSlots, 2);
    assert.equal(daemon.buildPayload("online").active_slots, 2);
    assert.deepEqual(executor.getSnapshot().runningTaskIds, ["slot-task-1", "slot-task-2"]);

    // A 3rd concurrent task MUST be rejected immediately with SLOTS_EXHAUSTED.
    await assert.rejects(
      () => executor.probeSystem(),
      expectTaskError("SLOTS_EXHAUSTED"),
    );
    assert.equal(executor.getSnapshot().rejectedCount, 1);

    // Release both in-flight tasks and confirm active_slots returns to 0.
    while (pendingResolvers.length > 0) {
      pendingResolvers.shift()?.();
    }
    const [r1, r2] = await Promise.all([t1, t2]);
    assert.equal(r1.output.message.content, "completed");
    assert.equal(r2.output.message.content, "completed");
    assert.equal(executor.currentActiveSlots, 0);
    assert.equal(daemon.getSnapshot().activeSlots, 0);
    assert.equal(daemon.buildPayload("online").active_slots, 0);

    // Verify timeout abort via AbortController releases slot cleanly.
    await assert.rejects(
      () =>
        executor.chatLocalOllama(
          { model: "qwen2.5:7b", messages: [{ role: "user", content: "slow task" }] },
          { taskId: "timeout-task", timeoutMs: 70 },
        ),
      expectTaskError("TASK_TIMEOUT"),
    );
    assert.equal(executor.currentActiveSlots, 0);
    assert.equal(daemon.getSnapshot().activeSlots, 0);

    // Give server a tick to observe client disconnect from AbortController.
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(abortedRequests >= 1, "expected AbortController timeout to cancel in-flight HTTP request");
    pendingResolvers.length = 0;

    // Verify ComputeNodeDaemon.stop() aborts in-flight tasks via taskExecutor.abortAll().
    const hanging = daemon.executeTask({
      taskId: "shutdown-abort-task",
      kind: "local_ollama_chat",
      payload: { model: "qwen2.5:7b", messages: [{ role: "user", content: "hang" }] },
      timeoutMs: 5_000,
    });
    for (let i = 0; i < 40 && pendingResolvers.length < 1; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(daemon.getSnapshot().activeSlots, 1);
    executor.abortAll("shutdown test");
    await assert.rejects(() => hanging, expectTaskError("TASK_ABORTED"));
    assert.equal(daemon.getSnapshot().activeSlots, 0);
  } finally {
    while (pendingResolvers.length > 0) {
      pendingResolvers.shift()?.();
    }
    controlledServer.closeAllConnections?.();
    await new Promise<void>((resolve) => controlledServer.close(() => resolve()));
  }
});

test("preload bridge exposes LocalTaskExecutor status and read-only allowedRoots IPC safely", async () => {
  const invoked: Array<{ channel: string; args: unknown[] }> = [];
  const listeners = new Map<string, Set<(event: IpcRendererEventLike, ...args: unknown[]) => void>>();

  const mockIpcRenderer = {
    invoke: async (channel: string, ...args: unknown[]) => {
      invoked.push({ channel, args });
      return { allowedRoots: [], count: 0, failClosed: true };
    },
    on: (channel: string, fn: (event: IpcRendererEventLike, ...args: unknown[]) => void) => {
      if (!listeners.has(channel)) {
        listeners.set(channel, new Set());
      }
      listeners.get(channel)!.add(fn);
    },
    removeListener: (channel: string, fn: (event: IpcRendererEventLike, ...args: unknown[]) => void) => {
      listeners.get(channel)?.delete(fn);
    },
  };

  const bridge = createPreloadBridge(mockIpcRenderer);
  assert.equal("addAllowedRoot" in bridge, false, "remote bridge must NEVER expose addAllowedRoot");
  await bridge.getTaskExecutorStatus();
  await bridge.listAllowedRoots();
  await bridge.selectAllowedRoot();
  await bridge.removeAllowedRoot("/Users/demo/workspace");

  // Traversal & empty paths rejected right at preload boundary.
  await assert.rejects(() => bridge.removeAllowedRoot(""));
  await assert.rejects(() => bridge.removeAllowedRoot("/Users/demo/../.ssh"));
  await assert.rejects(() => bridge.removeAllowedRoot("bad\u0000path"));

  assert.deepEqual(invoked, [
    { channel: IPC_CHANNELS.GET_TASK_EXECUTOR_STATUS, args: [] },
    { channel: IPC_CHANNELS.LIST_ALLOWED_ROOTS, args: [] },
    { channel: IPC_CHANNELS.SELECT_ALLOWED_ROOT, args: [] },
    { channel: IPC_CHANNELS.REMOVE_ALLOWED_ROOT, args: ["/Users/demo/workspace"] },
  ]);

  let receivedActiveSlots = -1;
  const unsubscribe = bridge.onTaskExecutorState((snap) => {
    receivedActiveSlots = snap.activeSlots;
  });
  for (const fn of listeners.get(IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE) ?? []) {
    fn({ senderId: 1 }, { maxSlots: 4, activeSlots: 2 });
  }
  assert.equal(receivedActiveSlots, 2);
  unsubscribe();
  assert.equal(listeners.get(IPC_CHANNELS.EVENT_TASK_EXECUTOR_STATE)?.size, 0);
});
