/**
 * Sandboxed preload script exclusively attached to the floating Quick Capture
 * spotlight window (`fdb-app://shell/quick-capture.html`).
 */
import type {
  ContextBridgeLike, IpcRendererLike, QuickCaptureClipboardIPC, QuickCaptureContextIPC,
  QuickCaptureMode, QuickCaptureSubmitInput, QuickCaptureSubmitResult,
} from "./ipc-types.js";

export interface FDBaseQuickCaptureBridge {
  readonly getContext: () => Promise<QuickCaptureContextIPC>;
  readonly readClipboard: () => Promise<QuickCaptureClipboardIPC>;
  readonly submit: (input: QuickCaptureSubmitInput) => Promise<QuickCaptureSubmitResult>;
  readonly hide: () => Promise<boolean>;
  readonly onOpen: (listener: (ctx: QuickCaptureContextIPC) => void) => () => void;
}

export const QUICK_CAPTURE_IPC_CHANNELS = Object.freeze({
  GET_CONTEXT: "fdbase:quick-capture:context",
  READ_CLIPBOARD: "fdbase:quick-capture:clipboard",
  SUBMIT: "fdbase:quick-capture:submit",
  HIDE: "fdbase:quick-capture:hide",
  EVENT_OPEN: "fdbase:event:quick-capture-open",
} as const);

const VALID_MODES = new Set<string>(["note", "agent", "task"]);

function sanitizeSubmitInput(raw: unknown): QuickCaptureSubmitInput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("[INVALID_INPUT] input");
  const obj = raw as Record<string, unknown>;
  const mode = obj["mode"];
  if (typeof mode !== "string" || !VALID_MODES.has(mode)) throw new Error("[INVALID_INPUT] mode");
  const text = obj["text"];
  if (typeof text !== "string") throw new Error("[INVALID_INPUT] text");
  const includeImage = Boolean(obj["includeImage"]);
  if (!text.trim() && !includeImage) throw new Error("[INVALID_INPUT] empty");

  return {
    mode: mode as QuickCaptureMode,
    text,
    ...(typeof obj["title"] === "string" && obj["title"].trim() ? { title: obj["title"].trim() } : {}),
    ...(typeof obj["spaceSlug"] === "string" && obj["spaceSlug"].trim() ? { spaceSlug: obj["spaceSlug"].trim() } : {}),
    ...(includeImage ? { includeImage: true } : {}),
  };
}

export function createQuickCapturePreloadBridge(ipc: IpcRendererLike): FDBaseQuickCaptureBridge {
  const C = QUICK_CAPTURE_IPC_CHANNELS;
  return Object.freeze({
    getContext: () => ipc.invoke(C.GET_CONTEXT) as Promise<QuickCaptureContextIPC>,
    readClipboard: () => ipc.invoke(C.READ_CLIPBOARD) as Promise<QuickCaptureClipboardIPC>,
    submit: (input: QuickCaptureSubmitInput) => {
      try { return ipc.invoke(C.SUBMIT, sanitizeSubmitInput(input)) as Promise<QuickCaptureSubmitResult>; }
      catch (err) { return Promise.reject(err); }
    },
    hide: () => ipc.invoke(C.HIDE) as Promise<boolean>,
    onOpen: (listener: (ctx: QuickCaptureContextIPC) => void) => {
      if (typeof listener !== "function") return () => {};
      const wrapped = (_e: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "serverName" in payload) listener(payload as QuickCaptureContextIPC);
      };
      ipc.on(C.EVENT_OPEN, wrapped);
      return () => ipc.removeListener(C.EVENT_OPEN, wrapped);
    },
  });
}

export function exposeQuickCaptureBridge(cb: ContextBridgeLike, ipc: IpcRendererLike): FDBaseQuickCaptureBridge {
  const bridge = createQuickCapturePreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseQuickCapture", bridge);
  return bridge;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const electron = require("electron") as { contextBridge: ContextBridgeLike; ipcRenderer: IpcRendererLike };
  exposeQuickCaptureBridge(electron.contextBridge, electron.ipcRenderer);
}
