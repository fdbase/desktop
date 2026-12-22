import { spawn } from "node:child_process";
import { sanitizeProcessEnv } from "../env-path.js";
import {
  attachLineReader,
  killProcessTree,
  LocalHarnessError,
  RunRaceStateMachine,
  sanitizeExtraArgs,
  writeJsonLine,
  type AdapterStartContext,
  type LocalHarnessAdapter,
  type LocalHarnessEngineId,
  type LocalHarnessMcpServerConfig,
  type LocalHarnessSession,
  type PermissionDecision,
  type PermissionOption,
} from "./types.js";

export interface AcpEngineCommandSpec {
  readonly engine: LocalHarnessEngineId;
  readonly binary: string;
  readonly args: readonly string[];
}

/**
 * Canonical ACP (Agent Client Protocol) stdio launch specs across all supported engines.
 */
export const ACP_ENGINE_SPECS: Readonly<Record<string, AcpEngineCommandSpec>> = Object.freeze({
  agy: Object.freeze({ engine: "agy", binary: "agy", args: Object.freeze(["acp"]) }),
  omp: Object.freeze({ engine: "omp", binary: "omp", args: Object.freeze(["acp"]) }),
  opencode: Object.freeze({ engine: "opencode", binary: "opencode", args: Object.freeze(["acp"]) }),
  goose: Object.freeze({ engine: "goose", binary: "goose", args: Object.freeze(["acp"]) }),
  dsh: Object.freeze({ engine: "dsh", binary: "dsh", args: Object.freeze(["--profile", "acp"]) }),
  cline: Object.freeze({ engine: "cline", binary: "cline", args: Object.freeze(["--acp"]) }),
  gemini: Object.freeze({ engine: "gemini", binary: "gemini", args: Object.freeze(["--acp"]) }),
  qwen: Object.freeze({ engine: "qwen", binary: "qwen", args: Object.freeze(["--acp"]) }),
  "codex-acp": Object.freeze({ engine: "codex-acp", binary: "codex-acp", args: Object.freeze([]) }),
  "claude-agent-acp": Object.freeze({
    engine: "claude-agent-acp",
    binary: "claude-agent-acp",
    args: Object.freeze([]),
  }),
});

export const ACP_SUPPORTED_ENGINES: readonly LocalHarnessEngineId[] = Object.freeze(
  Object.values(ACP_ENGINE_SPECS).map((s) => s.engine),
);

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function formatAcpMcpServers(
  servers?: readonly LocalHarnessMcpServerConfig[],
): Record<string, unknown>[] {
  if (!servers || servers.length === 0) {
    return [];
  }
  return servers.map((srv) => {
    if (srv.type === "http" || srv.type === "sse" || (!srv.command && srv.url)) {
      const headers = srv.headers
        ? Object.entries(srv.headers).map(([name, value]) => ({ name, value }))
        : [];
      return {
        type: srv.type === "sse" ? "sse" : "http",
        name: srv.name,
        url: srv.url ?? "",
        headers,
      };
    }
    const env = srv.env
      ? Object.entries(srv.env).map(([name, value]) => ({ name, value }))
      : [];
    return {
      name: srv.name,
      command: srv.command ?? "",
      args: [...(srv.args ?? [])],
      env,
    };
  });
}

function normalizePermissionKind(
  raw?: string,
): PermissionOption["kind"] | undefined {
  if (
    raw === "allow_once" ||
    raw === "allow_always" ||
    raw === "reject_once" ||
    raw === "reject_always"
  ) {
    return raw;
  }
  return undefined;
}

interface PendingRpcCall {
  readonly resolve: (result: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
}

/**
 * Pure-TypeScript ACP (Agent Client Protocol) JSON-RPC 2.0 over stdio adapter.
 * Implements `initialize`, `session/new` (with `mcpServers` passthrough),
 * `session/prompt`, `session/update` normalization, `session/request_permission`
 * bidirectional approval, queued follow-up steer, and `session/cancel`.
 */
export class AcpStdioAdapter implements LocalHarnessAdapter {
  readonly protocol = "acp-stdio" as const;
  readonly supportedEngines: readonly LocalHarnessEngineId[] = ACP_SUPPORTED_ENGINES;

  async start(context: AdapterStartContext): Promise<LocalHarnessSession> {
    const { request, resolvedCwd, binaryPath, killGraceMs, emit } = context;
    const spec = ACP_ENGINE_SPECS[request.engine];
    if (!spec) {
      throw new LocalHarnessError(
        "UNSUPPORTED_ENGINE",
        `Engine "${request.engine}" is not registered for ACP stdio adapter`,
      );
    }

    const stateMachine = new RunRaceStateMachine();
    stateMachine.markStarting();

    const args = [...spec.args, ...sanitizeExtraArgs(request.args)];
    const childEnv = sanitizeProcessEnv(context.env);
    const child = spawn(binaryPath, args, {
      cwd: resolvedCwd,
      env: childEnv,
      shell: false,
      detached: true,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    let rpcSeq = 0;
    const pendingRpc = new Map<string | number, PendingRpcCall>();
    let sessionId: string | undefined = request.externalSessionId;
    let stderrBuf = "";
    let accumulatedText = "";
    let promptInFlight = false;
    const queuedFollowUps: string[] = [];

    const rejectAllPendingRpc = (reason: string): void => {
      for (const [, call] of pendingRpc) {
        clearTimeout(call.timer);
        call.reject(new LocalHarnessError("PROTOCOL_ERROR", reason));
      }
      pendingRpc.clear();
    };

    const sendRequest = (
      method: string,
      params: Record<string, unknown>,
      timeoutMs = 120_000,
    ): Promise<unknown> => {
      const id = ++rpcSeq;
      return new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(() => {
          pendingRpc.delete(id);
          reject(new LocalHarnessError("PROTOCOL_ERROR", `ACP RPC "${method}" timed out`));
        }, timeoutMs);
        timer.unref();
        pendingRpc.set(id, { resolve, reject, timer });

        const ok = writeJsonLine(child.stdin, {
          jsonrpc: "2.0",
          id,
          method,
          params,
        });
        if (!ok) {
          clearTimeout(timer);
          pendingRpc.delete(id);
          reject(new LocalHarnessError("PROTOCOL_ERROR", `Failed to write ACP RPC "${method}"`));
        }
      });
    };

    const emitDoneOnce = (stopReason = "end_turn"): void => {
      if (!stateMachine.markCompleted()) {
        return;
      }
      emit({
        type: "done",
        stopReason,
        ...(sessionId ? { externalSessionId: sessionId } : {}),
        ...(accumulatedText ? { content: accumulatedText } : {}),
        billingMode: "byos_local",
      });
    };

    const emitErrorOnce = (code: string, message: string): void => {
      if (!stateMachine.markFailed()) {
        return;
      }
      emit({
        type: "error",
        code,
        message,
        recoverable: false,
      });
    };

    const handleSessionUpdate = (params: Record<string, unknown>): void => {
      const update = asRecord(params["update"]) ?? params;
      const updateType = asString(update["sessionUpdate"]) ?? asString(update["type"]);
      if (!updateType) {
        return;
      }

      switch (updateType) {
        case "agent_message_chunk": {
          const content = asRecord(update["content"]);
          const text = asString(content?.["text"]) ?? asString(update["text"]);
          if (text !== undefined) {
            accumulatedText += text;
            emit({ type: "text_delta", text });
          }
          break;
        }
        case "agent_thought_chunk": {
          const content = asRecord(update["content"]);
          const text = asString(content?.["text"]) ?? asString(update["text"]);
          if (text !== undefined) {
            emit({ type: "thinking_delta", text });
          }
          break;
        }
        case "tool_call": {
          const toolCallId = asString(update["toolCallId"]) ?? `acp-tool-${++rpcSeq}`;
          const toolName =
            asString(update["title"]) ??
            asString(update["name"]) ??
            asString(update["kind"]) ??
            "tool";
          emit({
            type: "tool_call",
            toolCallId,
            toolName,
            input: update["rawInput"] ?? update["input"],
            status: asString(update["status"]) === "pending" ? "pending" : "running",
          });
          break;
        }
        case "tool_call_update": {
          const toolCallId = asString(update["toolCallId"]) ?? "acp-tool";
          const status = asString(update["status"]);
          const toolName = asString(update["title"]) ?? asString(update["name"]);
          if (status === "completed" || status === "failed" || status === "error") {
            emit({
              type: "tool_result",
              toolCallId,
              ...(toolName ? { toolName } : {}),
              output: update["rawOutput"] ?? update["content"] ?? update["output"],
              isError: status === "failed" || status === "error",
            });
          } else {
            emit({
              type: "tool_call",
              toolCallId,
              toolName: toolName ?? "tool",
              input: update["rawInput"] ?? update["input"],
              status: "running",
            });
          }
          break;
        }
        case "artifact":
        case "resource": {
          const name = asString(update["name"]) ?? asString(update["title"]) ?? "artifact";
          emit({
            type: "artifact",
            name,
            ...(asString(update["mimeType"]) ? { mimeType: asString(update["mimeType"]) } : {}),
            ...(asString(update["path"]) ? { path: asString(update["path"]) } : {}),
            ...(asString(update["text"]) ? { content: asString(update["text"]) } : {}),
          });
          break;
        }
        default:
          break;
      }
    };

    const handlePermissionRequest = (
      rpcId: string | number,
      params: Record<string, unknown>,
    ): void => {
      const requestId = String(rpcId);
      const toolCall = asRecord(params["toolCall"]);
      const toolName =
        asString(toolCall?.["title"]) ??
        asString(toolCall?.["kind"]) ??
        asString(params["toolName"]) ??
        "tool_permission";
      const rawOptions = Array.isArray(params["options"]) ? params["options"] : [];
      const options: PermissionOption[] = rawOptions
        .map((opt): PermissionOption | null => {
          const rec = asRecord(opt);
          const optionId = asString(rec?.["optionId"]) ?? asString(rec?.["id"]);
          const label = asString(rec?.["name"]) ?? asString(rec?.["label"]) ?? optionId;
          if (!optionId || !label) {
            return null;
          }
          const kind = normalizePermissionKind(asString(rec?.["kind"]));
          return { optionId, label, ...(kind ? { kind } : {}) };
        })
        .filter((o): o is PermissionOption => o !== null);

      const registered = stateMachine.registerPermission({
        requestId,
        toolName,
        respond: (decision: PermissionDecision) => {
          if (decision.behavior === "allow") {
            const selectedOption =
              decision.optionId ??
              options.find((o) =>
                decision.scope === "session"
                  ? o.kind === "allow_always"
                  : o.kind === "allow_once",
              )?.optionId ??
              options.find((o) => o.kind?.startsWith("allow"))?.optionId ??
              options[0]?.optionId ??
              "allow_once";
            writeJsonLine(child.stdin, {
              jsonrpc: "2.0",
              id: rpcId,
              result: {
                outcome: {
                  outcome: "selected",
                  optionId: selectedOption,
                },
              },
            });
          } else {
            const rejectOpt =
              decision.optionId ??
              options.find((o) => o.kind === "reject_once" || o.kind === "reject_always")?.optionId;
            writeJsonLine(child.stdin, {
              jsonrpc: "2.0",
              id: rpcId,
              result: {
                outcome: rejectOpt
                  ? { outcome: "selected", optionId: rejectOpt }
                  : { outcome: "cancelled" },
              },
            });
          }
        },
      });

      if (registered) {
        emit({
          type: "permission_request",
          requestId,
          toolName,
          title: toolName,
          input: toolCall?.["rawInput"] ?? params["toolCall"],
          ...(options.length > 0 ? { options } : {}),
          rawKind: "session/request_permission",
        });
      }
    };

    const handleLine = (line: string): void => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        return;
      }
      const msg = asRecord(parsed);
      if (!msg) {
        return;
      }

      const method = asString(msg["method"]);
      const hasId = msg["id"] !== undefined && msg["id"] !== null;

      if (!method && hasId) {
        const rpcId = msg["id"] as string | number;
        const pending = pendingRpc.get(rpcId);
        if (!pending) {
          return;
        }
        pendingRpc.delete(rpcId);
        clearTimeout(pending.timer);
        const rpcErr = asRecord(msg["error"]);
        if (rpcErr) {
          pending.reject(
            new LocalHarnessError(
              "PROTOCOL_ERROR",
              asString(rpcErr["message"]) ?? `ACP RPC error ${String(rpcErr["code"] ?? "")}`,
            ),
          );
        } else {
          pending.resolve(msg["result"]);
        }
        return;
      }

      if (!method) {
        return;
      }

      const params = asRecord(msg["params"]) ?? {};
      if (method === "session/update") {
        handleSessionUpdate(params);
      } else if (method === "session/request_permission" && hasId) {
        handlePermissionRequest(msg["id"] as string | number, params);
      } else if (hasId) {
        writeJsonLine(child.stdin, {
          jsonrpc: "2.0",
          id: msg["id"],
          error: { code: -32601, message: `Unsupported ACP client method: ${method}` },
        });
      }
    };

    attachLineReader(child.stdout, handleLine);
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string | Buffer) => {
      if (stderrBuf.length < 16_384) {
        stderrBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      }
    });

    const exitPromise = new Promise<void>((resolve) => {
      child.once("error", (err) => {
        rejectAllPendingRpc(err.message);
        emitErrorOnce("SPAWN_ERROR", err.message);
        resolve();
      });
      child.once("close", (code, signal) => {
        rejectAllPendingRpc(`ACP process closed (${String(code ?? signal)})`);
        if (!stateMachine.isTerminal()) {
          if (stateMachine.getState() === "cancelling") {
            stateMachine.markCancelled();
            emit({
              type: "done",
              stopReason: "cancelled",
              ...(sessionId ? { externalSessionId: sessionId } : {}),
              billingMode: "byos_local",
            });
          } else if (code === 0) {
            emitDoneOnce("end_turn");
          } else {
            const detail = stderrBuf.trim();
            emitErrorOnce(
              "PROCESS_EXIT",
              `${request.engine} ACP exited with code ${String(code ?? signal)}${detail ? `: ${detail.slice(0, 400)}` : ""}`,
            );
          }
        }
        resolve();
      });
    });

    const runPromptLoop = async (initialPrompt: string): Promise<void> => {
      let currentPrompt: string | undefined = initialPrompt;
      let lastStopReason = "end_turn";

      while (currentPrompt !== undefined && !stateMachine.isCancellingOrTerminal()) {
        promptInFlight = true;
        const promptResult = asRecord(
          await sendRequest(
            "session/prompt",
            {
              sessionId,
              prompt: [{ type: "text", text: currentPrompt }],
            },
            request.timeoutMs ?? 300_000,
          ),
        );
        promptInFlight = false;
        lastStopReason = asString(promptResult?.["stopReason"]) ?? "end_turn";

        // Drain any follow-up steer queued during this prompt turn (ACP queued steer fallback).
        const smQueued = stateMachine.drainQueuedSteers();
        for (const q of smQueued) {
          queuedFollowUps.push(q.prompt);
        }
        currentPrompt = queuedFollowUps.shift();
      }

      if (!stateMachine.isCancellingOrTerminal()) {
        emitDoneOnce(lastStopReason);
        try {
          child.stdin?.end();
        } catch {
          // Ignore.
        }
      }
    };

    const workflowPromise = (async () => {
      try {
        await sendRequest(
          "initialize",
          {
            protocolVersion: 1,
            clientCapabilities: {
              fs: { readTextFile: false, writeTextFile: false },
              terminal: false,
            },
            clientInfo: { name: "fdbase-desktop", version: "0.2.0" },
          },
          15_000,
        );

        if (stateMachine.isCancellingOrTerminal()) {
          return;
        }

        const sessionResult = asRecord(
          await sendRequest(
            "session/new",
            {
              cwd: resolvedCwd,
              mcpServers: formatAcpMcpServers(request.mcpServers),
            },
            15_000,
          ),
        );
        sessionId =
          asString(sessionResult?.["sessionId"]) ??
          asString(sessionResult?.["session_id"]) ??
          sessionId ??
          `acp-${request.runId}`;

        stateMachine.markRunning();
        await runPromptLoop(request.prompt);
      } catch (err) {
        if (!stateMachine.isCancellingOrTerminal()) {
          emitErrorOnce(
            "ACP_PROTOCOL_ERROR",
            err instanceof Error ? err.message : String(err),
          );
          await killProcessTree(child, killGraceMs);
        }
      }
    })();

    return {
      runId: request.runId,
      engine: request.engine,
      protocol: this.protocol,
      ...(child.pid !== undefined ? { pid: child.pid } : {}),
      stateMachine,
      async steer(prompt: string, mode: "steer" | "follow_up" = "steer"): Promise<void> {
        const action = stateMachine.prepareSteer(prompt, mode);
        if (action === "dispatch_now") {
          // ACP lacks mid-turn steer; queue cleanly for immediate next session/prompt turn.
          if (promptInFlight) {
            queuedFollowUps.push(prompt);
          } else {
            queuedFollowUps.push(prompt);
          }
        }
      },
      async respondPermission(decision: PermissionDecision): Promise<boolean> {
        const res = await stateMachine.resolvePermission(decision);
        if (res.accepted) {
          for (const q of stateMachine.drainQueuedSteers()) {
            queuedFollowUps.push(q.prompt);
          }
        }
        return res.accepted;
      },
      async cancel(reason?: string): Promise<void> {
        const isFirst = stateMachine.beginCancel(reason ?? "Cancelled by user");
        queuedFollowUps.length = 0;
        if (isFirst && sessionId) {
          writeJsonLine(child.stdin, {
            jsonrpc: "2.0",
            method: "session/cancel",
            params: { sessionId },
          });
        }
        await killProcessTree(child, killGraceMs);
        await workflowPromise.catch(() => {});
        await exitPromise;
      },
      async waitForExit(): Promise<void> {
        await workflowPromise.catch(() => {});
        await exitPromise;
      },
    };
  }
}
