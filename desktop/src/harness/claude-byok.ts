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
 * Validates compliance rules for Claude Code execution (ADR-08):
 * 1. ALWAYS strips `CLAUDE_CODE_OAUTH_TOKEN` (never proxy consumer OAuth tokens).
 * 2. Requires `ANTHROPIC_API_KEY` by default (`byok_api`).
 * 3. Only permits running the unmodified local official CLI without `ANTHROPIC_API_KEY`
 *    when the caller explicitly sets `allowPersonalCliOptIn: true`.
 */
export function buildClaudeByokEnv(
  baseEnv: NodeJS.ProcessEnv,
  allowPersonalCliOptIn = false,
): { env: NodeJS.ProcessEnv; effectiveBillingMode: "byok_api" | "byos_local" } {
  const env = sanitizeProcessEnv(baseEnv, [
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_OAUTH_TOKEN",
  ]);
  const apiKey = env["ANTHROPIC_API_KEY"];
  const hasApiKey = typeof apiKey === "string" && apiKey.trim().length > 0;

  if (!hasApiKey && !allowPersonalCliOptIn) {
    throw new LocalHarnessError(
      "CLAUDE_BYOK_REQUIRED",
      "Claude adapter requires ANTHROPIC_API_KEY by default (set allowPersonalCliOptIn: true for personal local official CLI opt-in; CLAUDE_CODE_OAUTH_TOKEN is always stripped).",
    );
  }

  return {
    env,
    effectiveBillingMode: hasApiKey ? "byok_api" : "byos_local",
  };
}

/**
 * Adapter for Claude Code CLI:
 * `claude -p --input-format stream-json --output-format stream-json --verbose --permission-prompt-tool stdio`
 */
export class ClaudeByokAdapter implements LocalHarnessAdapter {
  readonly protocol = "claude-byok" as const;
  readonly supportedEngines: readonly LocalHarnessEngineId[] = Object.freeze(["claude"]);

  async start(context: AdapterStartContext): Promise<LocalHarnessSession> {
    const { request, resolvedCwd, binaryPath, killGraceMs, emit } = context;

    // Enforce compliance guard BEFORE spawning any process.
    const { env: childEnv, effectiveBillingMode } = buildClaudeByokEnv(
      context.env,
      Boolean(request.allowPersonalCliOptIn),
    );

    const stateMachine = new RunRaceStateMachine();
    stateMachine.markStarting();

    const args: string[] = [
      "-p",
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
      "--verbose",
      "--permission-prompt-tool",
      "stdio",
    ];
    if (request.model) {
      args.push("--model", request.model);
    }
    if (request.externalSessionId) {
      args.push("--resume", request.externalSessionId);
    }
    args.push(...sanitizeExtraArgs(request.args));

    const child = spawn(binaryPath, args, {
      cwd: resolvedCwd,
      env: childEnv,
      shell: false,
      detached: true,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    let ctrlSeq = 0;
    let sessionId: string | undefined = request.externalSessionId;
    let stderrBuf = "";
    let accumulatedText = "";
    let sawStreamDelta = false;
    let queuedInterruptSteer = false;

    const sendUserMessage = (text: string): void => {
      writeJsonLine(child.stdin, {
        type: "user",
        message: {
          role: "user",
          content: text,
        },
      });
    };

    const sendInterruptControl = (): void => {
      writeJsonLine(child.stdin, {
        type: "control_request",
        request_id: `ctrl-${++ctrlSeq}`,
        request: { subtype: "interrupt" },
      });
    };

    const dispatchQueuedSteers = (): void => {
      const queued = stateMachine.drainQueuedSteers();
      for (const item of queued) {
        if (item.mode === "steer") {
          queuedInterruptSteer = true;
          sendInterruptControl();
        }
        sendUserMessage(item.prompt);
      }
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

      const msgType = asString(msg["type"]);
      const maybeSid = asString(msg["session_id"]);
      if (maybeSid) {
        sessionId = maybeSid;
      }

      switch (msgType) {
        case "system": {
          // Capture init session_id if present (handled above).
          break;
        }
        case "stream_event": {
          const ev = asRecord(msg["event"]);
          const evType = asString(ev?.["type"]);
          if (evType === "content_block_delta") {
            const delta = asRecord(ev?.["delta"]);
            const deltaType = asString(delta?.["type"]);
            if (deltaType === "text_delta") {
              const text = asString(delta?.["text"]);
              if (text !== undefined) {
                sawStreamDelta = true;
                accumulatedText += text;
                emit({ type: "text_delta", text });
              }
            } else if (deltaType === "thinking_delta") {
              const thinking = asString(delta?.["thinking"]) ?? asString(delta?.["text"]);
              if (thinking !== undefined) {
                emit({ type: "thinking_delta", text: thinking });
              }
            }
          }
          break;
        }
        case "assistant": {
          const message = asRecord(msg["message"]);
          const content = Array.isArray(message?.["content"]) ? message["content"] : [];
          for (const rawBlock of content) {
            const block = asRecord(rawBlock);
            const blockType = asString(block?.["type"]);
            if (!block || !blockType) {
              continue;
            }
            if (blockType === "text") {
              const text = asString(block["text"]);
              if (text && !sawStreamDelta) {
                accumulatedText += text;
                emit({ type: "text_delta", text });
              }
            } else if (blockType === "thinking") {
              const thinking = asString(block["thinking"]) ?? asString(block["text"]);
              if (thinking && !sawStreamDelta) {
                emit({ type: "thinking_delta", text: thinking });
              }
            } else if (blockType === "tool_use") {
              emit({
                type: "tool_call",
                toolCallId: asString(block["id"]) ?? `claude-tool-${++ctrlSeq}`,
                toolName: asString(block["name"]) ?? "tool",
                input: block["input"],
                status: "running",
              });
            }
          }
          break;
        }
        case "user": {
          const message = asRecord(msg["message"]);
          const content = Array.isArray(message?.["content"]) ? message["content"] : [];
          for (const rawBlock of content) {
            const block = asRecord(rawBlock);
            if (block && asString(block["type"]) === "tool_result") {
              emit({
                type: "tool_result",
                toolCallId: asString(block["tool_use_id"]) ?? "claude-tool",
                output: block["content"],
                isError: Boolean(block["is_error"]),
              });
            }
          }
          break;
        }
        case "control_request": {
          const reqObj = asRecord(msg["request"]);
          const subtype = asString(reqObj?.["subtype"]);
          const requestId = asString(msg["request_id"]) ?? `perm-${++ctrlSeq}`;
          if (subtype === "can_use_tool") {
            const toolName = asString(reqObj?.["tool_name"]) ?? "tool";
            const originalInput = asRecord(reqObj?.["input"]) ?? {};

            const registered = stateMachine.registerPermission({
              requestId,
              toolName,
              respond: (decision: PermissionDecision) => {
                const responsePayload =
                  decision.behavior === "allow"
                    ? {
                        behavior: "allow",
                        updatedInput: decision.updatedInput ?? originalInput,
                      }
                    : {
                        behavior: "deny",
                        message: decision.reason ?? "Denied by user",
                      };
                writeJsonLine(child.stdin, {
                  type: "control_response",
                  response: {
                    subtype: "success",
                    request_id: requestId,
                    response: responsePayload,
                  },
                });
              },
            });

            if (registered) {
              emit({
                type: "permission_request",
                requestId,
                toolName,
                title: toolName,
                input: originalInput,
                options: [
                  { optionId: "allow", label: "Allow", kind: "allow_once" },
                  { optionId: "deny", label: "Deny", kind: "reject_once" },
                ],
                rawKind: "can_use_tool",
              });
            }
          }
          break;
        }
        case "result": {
          if (queuedInterruptSteer) {
            // An interrupt+steer turn result arrived; wait for the steered follow-up turn.
            queuedInterruptSteer = false;
            sawStreamDelta = false;
            break;
          }
          const isError = Boolean(msg["is_error"]);
          if (isError) {
            emitErrorOnce(
              "CLAUDE_RESULT_ERROR",
              asString(msg["result"]) ?? asString(msg["error"]) ?? "Claude run returned error",
            );
          } else {
            const finalResultText = asString(msg["result"]);
            if (finalResultText && !accumulatedText) {
              accumulatedText = finalResultText;
            }
            emitDoneOnce(asString(msg["subtype"]) ?? "success");
          }
          try {
            child.stdin?.end();
          } catch {
            // Ignore.
          }
          break;
        }
        case "error": {
          emitErrorOnce(
            "CLAUDE_ERROR",
            asString(msg["message"]) ?? asString(msg["error"]) ?? "Claude CLI error",
          );
          break;
        }
        default:
          break;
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
        emitErrorOnce("SPAWN_ERROR", err.message);
        resolve();
      });
      child.once("close", (code, signal) => {
        if (!stateMachine.isTerminal()) {
          if (stateMachine.getState() === "cancelling") {
            stateMachine.markCancelled();
            emit({
              type: "done",
              stopReason: "cancelled",
              ...(sessionId ? { externalSessionId: sessionId } : {}),
              billingMode: effectiveBillingMode,
            });
          } else if (code === 0) {
            emitDoneOnce("end_turn");
          } else {
            const detail = stderrBuf.trim();
            emitErrorOnce(
              "PROCESS_EXIT",
              `claude exited with code ${String(code ?? signal)}${detail ? `: ${detail.slice(0, 400)}` : ""}`,
            );
          }
        }
        resolve();
      });
    });

    stateMachine.markRunning();
    sendUserMessage(request.prompt);

    return {
      runId: request.runId,
      engine: request.engine,
      protocol: this.protocol,
      ...(child.pid !== undefined ? { pid: child.pid } : {}),
      stateMachine,
      async steer(prompt: string, mode: "steer" | "follow_up" = "steer"): Promise<void> {
        const action = stateMachine.prepareSteer(prompt, mode);
        if (action === "dispatch_now") {
          if (mode === "steer") {
            queuedInterruptSteer = true;
            sendInterruptControl();
          }
          sendUserMessage(prompt);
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
          sendInterruptControl();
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
