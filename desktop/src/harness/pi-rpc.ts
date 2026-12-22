import { spawn } from "node:child_process";
import { sanitizeProcessEnv } from "../env-path.js";
import {
  attachLineReader,
  killProcessTree,
  RunRaceStateMachine,
  sanitizeExtraArgs,
  writeJsonLine,
  type AdapterStartContext,
  type LocalHarnessAdapter,
  type LocalHarnessEngineId,
  type LocalHarnessSession,
  type PermissionDecision,
  type PermissionOption,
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
 * Adapter for Pi (`pi --mode rpc`) bidirectional NDJSON over stdio.
 * Supports streaming text/thinking deltas, tool calls/results, `steer`, `follow_up`,
 * `abort`, and bidirectional `extension_ui_request`/`extension_ui_response` approvals.
 */
export class PiRpcAdapter implements LocalHarnessAdapter {
  readonly protocol = "pi-rpc" as const;
  readonly supportedEngines: readonly LocalHarnessEngineId[] = Object.freeze(["pi"]);

  async start(context: AdapterStartContext): Promise<LocalHarnessSession> {
    const { request, resolvedCwd, binaryPath, killGraceMs, emit } = context;
    const stateMachine = new RunRaceStateMachine();
    stateMachine.markStarting();

    const args: string[] = ["--mode", "rpc"];
    if (request.model) {
      args.push("--model", request.model);
    }
    args.push(...sanitizeExtraArgs(request.args));

    const childEnv = sanitizeProcessEnv(context.env);
    const child = spawn(binaryPath, args, {
      cwd: resolvedCwd,
      env: childEnv,
      shell: false,
      detached: true,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    let reqSeq = 0;
    const nextCmdId = (prefix: string): string => `${prefix}-${++reqSeq}`;
    let stderrBuf = "";
    let accumulatedText = "";
    let externalSessionId = request.externalSessionId;

    const dispatchQueuedSteers = (): void => {
      const queued = stateMachine.drainQueuedSteers();
      for (const item of queued) {
        writeJsonLine(child.stdin, {
          id: nextCmdId(item.mode),
          type: item.mode === "follow_up" ? "follow_up" : "steer",
          message: item.prompt,
        });
      }
    };

    const emitDoneOnce = (stopReason = "end_turn"): void => {
      if (!stateMachine.markCompleted()) {
        return;
      }
      emit({
        type: "done",
        stopReason,
        ...(externalSessionId ? { externalSessionId } : {}),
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

    const handleMessage = (rawLine: string): void => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawLine);
      } catch {
        return;
      }
      const msg = asRecord(parsed);
      if (!msg) {
        return;
      }

      const msgType = asString(msg["type"]);
      if (!msgType) {
        return;
      }

      const maybeSessionId = asString(msg["sessionId"]) ?? asString(msg["session_id"]);
      if (maybeSessionId) {
        externalSessionId = maybeSessionId;
      }

      switch (msgType) {
        case "message_update": {
          const inner = asRecord(msg["assistantMessageEvent"]) ?? asRecord(msg["event"]);
          const innerType = asString(inner?.["type"]);
          if (inner && innerType === "text_delta") {
            const delta = asString(inner["delta"]) ?? asString(inner["text"]);
            if (delta !== undefined) {
              accumulatedText += delta;
              emit({ type: "text_delta", text: delta });
            }
          } else if (inner && innerType === "thinking_delta") {
            const delta = asString(inner["delta"]) ?? asString(inner["text"]);
            if (delta !== undefined) {
              emit({ type: "thinking_delta", text: delta });
            }
          } else {
            const directDelta = asString(msg["delta"]);
            if (directDelta !== undefined) {
              accumulatedText += directDelta;
              emit({ type: "text_delta", text: directDelta });
            }
          }
          break;
        }
        case "text_delta": {
          const text = asString(msg["delta"]) ?? asString(msg["text"]);
          if (text !== undefined) {
            accumulatedText += text;
            emit({ type: "text_delta", text });
          }
          break;
        }
        case "thinking_delta": {
          const text = asString(msg["delta"]) ?? asString(msg["text"]);
          if (text !== undefined) {
            emit({ type: "thinking_delta", text });
          }
          break;
        }
        case "tool_execution_start":
        case "tool_call": {
          const toolCallId =
            asString(msg["toolCallId"]) ??
            asString(msg["tool_call_id"]) ??
            asString(msg["id"]) ??
            `pi-tool-${reqSeq + 1}`;
          const toolName =
            asString(msg["toolName"]) ??
            asString(msg["tool_name"]) ??
            asString(msg["name"]) ??
            "tool";
          emit({
            type: "tool_call",
            toolCallId,
            toolName,
            input: msg["args"] ?? msg["input"],
            status: "running",
          });
          break;
        }
        case "tool_execution_end":
        case "tool_result": {
          const toolCallId =
            asString(msg["toolCallId"]) ??
            asString(msg["tool_call_id"]) ??
            asString(msg["id"]) ??
            "pi-tool";
          const toolName = asString(msg["toolName"]) ?? asString(msg["tool_name"]);
          emit({
            type: "tool_result",
            toolCallId,
            ...(toolName ? { toolName } : {}),
            output: msg["result"] ?? msg["output"],
            isError: Boolean(msg["isError"] ?? msg["is_error"]),
          });
          break;
        }
        case "extension_ui_request": {
          const requestId = asString(msg["id"]) ?? nextCmdId("ui");
          const method = asString(msg["method"]) ?? "confirm";
          const title = asString(msg["title"]) ?? method;
          const description = asString(msg["message"]) ?? asString(msg["description"]);
          const rawOptions = Array.isArray(msg["options"]) ? msg["options"] : [];
          const options: PermissionOption[] = rawOptions
            .map((opt): PermissionOption | null => {
              if (typeof opt === "string") {
                return { optionId: opt, label: opt };
              }
              const rec = asRecord(opt);
              const optId = asString(rec?.["id"]) ?? asString(rec?.["value"]);
              const label = asString(rec?.["label"]) ?? optId;
              return optId && label ? { optionId: optId, label } : null;
            })
            .filter((o): o is PermissionOption => o !== null);

          const registered = stateMachine.registerPermission({
            requestId,
            toolName: method,
            respond: (decision: PermissionDecision) => {
              const allowed = decision.behavior === "allow";
              writeJsonLine(child.stdin, {
                type: "extension_ui_response",
                id: requestId,
                confirmed: allowed,
                cancelled: !allowed,
                ...(allowed
                  ? { value: decision.optionId ?? "allow" }
                  : { value: decision.optionId ?? "deny" }),
              });
            },
          });

          if (registered) {
            emit({
              type: "permission_request",
              requestId,
              toolName: method,
              title,
              ...(description ? { description } : {}),
              input: msg["params"] ?? msg["input"],
              ...(options.length > 0 ? { options } : {}),
              rawKind: "extension_ui_request",
            });
          }
          break;
        }
        case "artifact": {
          const name = asString(msg["name"]) ?? "artifact";
          emit({
            type: "artifact",
            name,
            ...(asString(msg["mimeType"]) ? { mimeType: asString(msg["mimeType"]) } : {}),
            ...(asString(msg["path"]) ? { path: asString(msg["path"]) } : {}),
            ...(asString(msg["content"]) ? { content: asString(msg["content"]) } : {}),
          });
          break;
        }
        case "agent_end":
        case "done": {
          const stopReason = asString(msg["stopReason"]) ?? "end_turn";
          emitDoneOnce(stopReason);
          // Gracefully close stdin so RPC daemon can exit after turn completes.
          try {
            child.stdin?.end();
          } catch {
            // Ignore.
          }
          break;
        }
        case "response": {
          if (msg["success"] === false) {
            const errMsg = asString(msg["error"]) ?? "Pi RPC command failed";
            emitErrorOnce("PI_RPC_ERROR", errMsg);
          }
          break;
        }
        case "error": {
          const errMsg = asString(msg["message"]) ?? asString(msg["error"]) ?? "Pi RPC error";
          emitErrorOnce("PI_RPC_ERROR", errMsg);
          break;
        }
        default:
          break;
      }
    };

    attachLineReader(child.stdout, handleMessage);
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string | Buffer) => {
      if (stderrBuf.length < 16_384) {
        stderrBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      }
    });

    const exitPromise = new Promise<void>((resolve) => {
      child.once("error", (err) => {
        emitErrorOnce("SPAWN_ERROR", err.message);
        resolve();
      });
      child.once("close", (code, signal) => {
        if (!stateMachine.isTerminal()) {
          if (stateMachine.getState() === "cancelling") {
            stateMachine.markCancelled();
            emit({ type: "done", stopReason: "cancelled", billingMode: "byos_local" });
          } else if (code === 0) {
            emitDoneOnce("end_turn");
          } else {
            const detail = stderrBuf.trim();
            emitErrorOnce(
              "PROCESS_EXIT",
              `pi exited with code ${String(code ?? signal)}${detail ? `: ${detail.slice(0, 400)}` : ""}`,
            );
          }
        }
        resolve();
      });
    });

    stateMachine.markRunning();
    writeJsonLine(child.stdin, {
      id: nextCmdId("prompt"),
      type: "prompt",
      message: request.prompt,
    });

    return {
      runId: request.runId,
      engine: request.engine,
      protocol: this.protocol,
      ...(child.pid !== undefined ? { pid: child.pid } : {}),
      stateMachine,
      async steer(prompt: string, mode: "steer" | "follow_up" = "steer"): Promise<void> {
        const action = stateMachine.prepareSteer(prompt, mode);
        if (action === "dispatch_now") {
          writeJsonLine(child.stdin, {
            id: nextCmdId(mode),
            type: mode === "follow_up" ? "follow_up" : "steer",
            message: prompt,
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
        if (isFirst) {
          writeJsonLine(child.stdin, {
            id: nextCmdId("abort"),
            type: "abort",
          });
        }
        await killProcessTree(child, killGraceMs);
        await exitPromise;
      },
      waitForExit(): Promise<void> {
        return exitPromise;
      },
    };
  }
}
