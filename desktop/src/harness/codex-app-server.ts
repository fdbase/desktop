import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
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
  type LocalHarnessSession,
  type PermissionDecision,
} from "./types.js";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/**
 * Non-secret existence check for `~/.codex/auth.json` (NEVER reads file contents).
 */
export async function hasCodexSubscriptionAuthMarker(homeDir: string): Promise<boolean> {
  if (!homeDir) {
    return false;
  }
  try {
    const stat = await fs.promises.stat(path.join(homeDir, ".codex", "auth.json"));
    return stat.isFile() && stat.size > 0;
  } catch {
    return false;
  }
}

/**
 * Builds sanitized child env for Codex CLI:
 * When `~/.codex/auth.json` exists and billing mode is not explicitly `byok_api`,
 * forcefully scrubs `OPENAI_API_KEY` (and `CODEX_API_KEY`) to protect ChatGPT
 * subscription quotas and prevent silent API pay-as-you-go charges (ADR-08).
 */
export async function buildCodexChildEnv(
  baseEnv: NodeJS.ProcessEnv,
  homeDir: string,
  billingMode: "byos_local" | "byok_api" | "auto" = "auto",
): Promise<{ env: NodeJS.ProcessEnv; effectiveBillingMode: "byos_local" | "byok_api" }> {
  const hasAuthMarker = await hasCodexSubscriptionAuthMarker(homeDir);
  const useSubscription = hasAuthMarker && billingMode !== "byok_api";

  const env = sanitizeProcessEnv(
    baseEnv,
    useSubscription ? ["OPENAI_API_KEY", "CODEX_API_KEY"] : [],
  );

  return {
    env,
    effectiveBillingMode: useSubscription ? "byos_local" : "byok_api",
  };
}

interface PendingRpcCall {
  readonly resolve: (result: unknown) => void;
  readonly reject: (err: Error) => void;
  readonly timer: NodeJS.Timeout;
}

/**
 * Adapter for OpenAI Codex CLI (`codex app-server --listen stdio://`)
 * speaking bidirectional JSON-RPC 2.0:
 * `initialize`, `thread/start`, `turn/start`, `turn/steer`, `turn/interrupt`,
 * and bidirectional `item/commandExecution/requestApproval` / `item/fileChange/requestApproval`.
 */
export class CodexAppServerAdapter implements LocalHarnessAdapter {
  readonly protocol = "codex-app-server" as const;
  readonly supportedEngines: readonly LocalHarnessEngineId[] = Object.freeze(["codex"]);

  async start(context: AdapterStartContext): Promise<LocalHarnessSession> {
    const { request, resolvedCwd, binaryPath, homeDir, killGraceMs, emit } = context;
    const stateMachine = new RunRaceStateMachine();
    stateMachine.markStarting();

    const { env: childEnv, effectiveBillingMode } = await buildCodexChildEnv(
      context.env,
      homeDir,
      request.billingMode ?? "auto",
    );

    const args: string[] = ["app-server", "--listen", "stdio://", ...sanitizeExtraArgs(request.args)];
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
    let threadId: string | undefined = request.externalSessionId;
    let turnId: string | undefined;
    let stderrBuf = "";
    let accumulatedText = "";
    let sawAgentDelta = false;

    const rejectAllPendingRpc = (reason: string): void => {
      for (const [, call] of pendingRpc) {
        clearTimeout(call.timer);
        call.reject(new LocalHarnessError("PROTOCOL_ERROR", reason));
      }
      pendingRpc.clear();
    };

    const sendRequest = (method: string, params: Record<string, unknown>, timeoutMs = 15_000): Promise<unknown> => {
      const id = ++rpcSeq;
      return new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(() => {
          pendingRpc.delete(id);
          reject(new LocalHarnessError("PROTOCOL_ERROR", `Codex RPC "${method}" timed out`));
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
          reject(new LocalHarnessError("PROTOCOL_ERROR", `Failed to write Codex RPC "${method}"`));
        }
      });
    };

    const sendNotification = (method: string, params?: Record<string, unknown>): void => {
      writeJsonLine(child.stdin, {
        jsonrpc: "2.0",
        method,
        ...(params ? { params } : {}),
      });
    };

    const emitDoneOnce = (stopReason = "completed"): void => {
      if (!stateMachine.markCompleted()) {
        return;
      }
      emit({
        type: "done",
        stopReason,
        ...(threadId ? { externalSessionId: threadId } : {}),
        ...(accumulatedText ? { content: accumulatedText } : {}),
        billingMode: effectiveBillingMode,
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

    const dispatchQueuedSteers = (): void => {
      const queued = stateMachine.drainQueuedSteers();
      for (const item of queued) {
        if (!threadId || !turnId) {
          continue;
        }
        void sendRequest("turn/steer", {
          threadId,
          turnId,
          expectedTurnId: turnId,
          input: [{ type: "text", text: item.prompt }],
        }).catch(() => {
          // Best-effort steer dispatch; failures will surface via error event if fatal.
        });
      }
    };

    const handleServerRequest = (rpcId: string | number, method: string, params: Record<string, unknown>): void => {
      if (
        method === "item/commandExecution/requestApproval" ||
        method === "item/fileChange/requestApproval" ||
        method === "execCommandApproval" ||
        method === "applyPatchApproval"
      ) {
        const requestId = String(rpcId);
        const toolName =
          method.includes("fileChange") || method.includes("Patch")
            ? "file_change"
            : "command_execution";
        const commandStr = Array.isArray(params["command"])
          ? params["command"].map(String).join(" ")
          : asString(params["command"]);
        const title = commandStr ?? asString(params["reason"]) ?? toolName;

        const registered = stateMachine.registerPermission({
          requestId,
          toolName,
          respond: (decision: PermissionDecision) => {
            const codexDecision =
              decision.behavior === "allow"
                ? decision.scope === "session"
                  ? "acceptForSession"
                  : "accept"
                : "decline";
            writeJsonLine(child.stdin, {
              jsonrpc: "2.0",
              id: rpcId,
              result: { decision: codexDecision },
            });
          },
        });

        if (registered) {
          emit({
            type: "permission_request",
            requestId,
            toolName,
            title,
            ...(asString(params["reason"]) ? { description: asString(params["reason"]) } : {}),
            input: params,
            options: [
              { optionId: "accept", label: "Allow once", kind: "allow_once" },
              { optionId: "acceptForSession", label: "Allow for session", kind: "allow_always" },
              { optionId: "decline", label: "Deny", kind: "reject_once" },
            ],
            rawKind: method,
          });
        }
        return;
      }

      // Unknown server-initiated request: return method not found cleanly so server doesn't hang.
      writeJsonLine(child.stdin, {
        jsonrpc: "2.0",
        id: rpcId,
        error: { code: -32601, message: `Unsupported client method: ${method}` },
      });
    };

    const handleNotification = (method: string, params: Record<string, unknown>): void => {
      switch (method) {
        case "item/agentMessage/delta":
        case "agentMessage/delta": {
          const delta = asString(params["delta"]) ?? asString(params["text"]);
          if (delta !== undefined) {
            sawAgentDelta = true;
            accumulatedText += delta;
            emit({
              type: "text_delta",
              text: delta,
              ...(asString(params["itemId"]) ? { messageId: asString(params["itemId"]) } : {}),
            });
          }
          break;
        }
        case "item/reasoning/textDelta":
        case "item/reasoning/summaryTextDelta":
        case "reasoning/delta": {
          const delta = asString(params["delta"]) ?? asString(params["text"]);
          if (delta !== undefined) {
            emit({ type: "thinking_delta", text: delta });
          }
          break;
        }
        case "item/started": {
          const item = asRecord(params["item"]);
          const itemType = asString(item?.["type"]);
          if (
            item &&
            itemType &&
            (itemType === "commandExecution" ||
              itemType === "fileChange" ||
              itemType === "mcpToolCall" ||
              itemType === "toolCall")
          ) {
            const toolCallId = asString(item["id"]) ?? `codex-item-${++rpcSeq}`;
            const toolName = asString(item["tool"]) ?? asString(item["name"]) ?? itemType;
            emit({
              type: "tool_call",
              toolCallId,
              toolName,
              input: item["command"] ?? item["arguments"] ?? item["changes"] ?? item,
              status: "running",
            });
          }
          break;
        }
        case "item/completed": {
          const item = asRecord(params["item"]);
          const itemType = asString(item?.["type"]);
          if (!item || !itemType) {
            break;
          }
          if (itemType === "agentMessage") {
            const text = asString(item["text"]);
            if (text && !sawAgentDelta) {
              accumulatedText += text;
              emit({ type: "text_delta", text });
            }
          } else if (
            itemType === "commandExecution" ||
            itemType === "fileChange" ||
            itemType === "mcpToolCall" ||
            itemType === "toolCall"
          ) {
            const toolCallId = asString(item["id"]) ?? "codex-item";
            const toolName = asString(item["tool"]) ?? asString(item["name"]) ?? itemType;
            const exitCode = typeof item["exitCode"] === "number" ? item["exitCode"] : 0;
            const status = asString(item["status"]);
            emit({
              type: "tool_result",
              toolCallId,
              toolName,
              output: item["aggregatedOutput"] ?? item["result"] ?? item["output"] ?? item,
              isError: status === "failed" || status === "declined" || exitCode !== 0,
            });
          }
          break;
        }
        case "turn/started": {
          const turn = asRecord(params["turn"]);
          const id = asString(turn?.["id"]) ?? asString(params["turnId"]);
          if (id) {
            turnId = id;
          }
          break;
        }
        case "turn/completed": {
          const turn = asRecord(params["turn"]);
          const status = asString(turn?.["status"]) ?? asString(params["status"]) ?? "completed";
          if (status === "failed") {
            const errRec = asRecord(turn?.["error"]) ?? asRecord(params["error"]);
            emitErrorOnce("CODEX_TURN_FAILED", asString(errRec?.["message"]) ?? "Codex turn failed");
          } else {
            emitDoneOnce(status);
          }
          try {
            child.stdin?.end();
          } catch {
            // Ignore.
          }
          break;
        }
        case "turn/failed":
        case "error": {
          const errRec = asRecord(params["error"]);
          const message =
            asString(errRec?.["message"]) ??
            asString(params["message"]) ??
            "Codex app-server error";
          emitErrorOnce("CODEX_ERROR", message);
          break;
        }
        default:
          break;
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

      // Response to one of our outgoing JSON-RPC requests.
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
              asString(rpcErr["message"]) ?? `Codex RPC error ${String(rpcErr["code"] ?? "")}`,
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
      if (hasId) {
        handleServerRequest(msg["id"] as string | number, method, params);
      } else {
        handleNotification(method, params);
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
        rejectAllPendingRpc(`codex app-server closed (${String(code ?? signal)})`);
        if (!stateMachine.isTerminal()) {
          if (stateMachine.getState() === "cancelling") {
            stateMachine.markCancelled();
            emit({
              type: "done",
              stopReason: "cancelled",
              ...(threadId ? { externalSessionId: threadId } : {}),
              billingMode: effectiveBillingMode,
            });
          } else if (code === 0) {
            emitDoneOnce("completed");
          } else {
            const detail = stderrBuf.trim();
            emitErrorOnce(
              "PROCESS_EXIT",
              `codex exited with code ${String(code ?? signal)}${detail ? `: ${detail.slice(0, 400)}` : ""}`,
            );
          }
        }
        resolve();
      });
    });

    // Perform JSON-RPC handshake asynchronously while returning session handle.
    const handshakePromise = (async () => {
      try {
        await sendRequest("initialize", {
          clientInfo: { name: "fdbase-desktop", version: "0.2.0" },
          capabilities: { experimentalApi: true },
        });
        sendNotification("initialized");

        if (stateMachine.isCancellingOrTerminal()) {
          return;
        }

        const threadMethod = threadId ? "thread/resume" : "thread/start";
        const threadParams: Record<string, unknown> = {
          cwd: resolvedCwd,
          ...(request.model ? { model: request.model } : {}),
          ...(threadId ? { threadId } : {}),
        };
        const threadResult = asRecord(await sendRequest(threadMethod, threadParams));
        const threadObj = asRecord(threadResult?.["thread"]);
        threadId =
          asString(threadObj?.["id"]) ??
          asString(threadResult?.["threadId"]) ??
          threadId ??
          `thread-${request.runId}`;

        if (stateMachine.isCancellingOrTerminal()) {
          return;
        }

        const turnResult = asRecord(
          await sendRequest("turn/start", {
            threadId,
            cwd: resolvedCwd,
            input: [{ type: "text", text: request.prompt }],
          }),
        );
        const turnObj = asRecord(turnResult?.["turn"]);
        turnId =
          asString(turnObj?.["id"]) ??
          asString(turnResult?.["turnId"]) ??
          `turn-${request.runId}`;

        stateMachine.markRunning();
        dispatchQueuedSteers();
      } catch (err) {
        if (!stateMachine.isCancellingOrTerminal()) {
          emitErrorOnce(
            "CODEX_HANDSHAKE_ERROR",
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
        if (action === "dispatch_now" && threadId && turnId) {
          await sendRequest("turn/steer", {
            threadId,
            turnId,
            expectedTurnId: turnId,
            input: [{ type: "text", text: prompt }],
          });
        }
      },
      async respondPermission(decision: PermissionDecision): Promise<boolean> {
        const res = await stateMachine.resolvePermission(decision);
        if (res.accepted) {
          dispatchQueuedSteers();
        }
        return res.accepted;
      },
      async cancel(reason?: string): Promise<void> {
        const isFirst = stateMachine.beginCancel(reason ?? "Cancelled by user");
        if (isFirst && threadId && turnId) {
          writeJsonLine(child.stdin, {
            jsonrpc: "2.0",
            id: ++rpcSeq,
            method: "turn/interrupt",
            params: { threadId, turnId },
          });
        }
        await killProcessTree(child, killGraceMs);
        await handshakePromise.catch(() => {});
        await exitPromise;
      },
      async waitForExit(): Promise<void> {
        await handshakePromise.catch(() => {});
        await exitPromise;
      },
    };
  }
}
