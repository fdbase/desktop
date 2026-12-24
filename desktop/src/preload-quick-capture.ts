/**
 * Sandboxed preload script exclusively attached to the floating Quick Capture
 * spotlight window (`fdb-app://shell/quick-capture.html`).
 */
import type * as T from "./ipc-types.js";

export const QUICK_CAPTURE_IPC_CHANNELS = Object.freeze({
  GET_CONTEXT: "fdbase:quick-capture:context",
  READ_CLIPBOARD: "fdbase:quick-capture:clipboard",
  SUBMIT: "fdbase:quick-capture:submit",
  HIDE: "fdbase:quick-capture:hide",
  EVENT_OPEN: "fdbase:event:quick-capture-open",
} as const);

const VALID_MODES = new Set<string>(["note", "agent", "task"]);

function sanitizeSubmitInput(raw: unknown): T.QuickCaptureSubmitInput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("[INVALID_INPUT] input");
  const obj = raw as Record<string, unknown>;
  const mode = obj["mode"];
  if (typeof mode !== "string" || !VALID_MODES.has(mode)) throw new Error("[INVALID_INPUT] mode");
  const text = obj["text"];
  if (typeof text !== "string") throw new Error("[INVALID_INPUT] text");
  const includeImage = Boolean(obj["includeImage"]);
  if (!text.trim() && !includeImage) throw new Error("[INVALID_INPUT] empty");
  return {
    mode: mode as T.QuickCaptureMode,
    text,
    ...(typeof obj["title"] === "string" && obj["title"].trim() ? { title: obj["title"].trim() } : {}),
    ...(typeof obj["spaceSlug"] === "string" && obj["spaceSlug"].trim() ? { spaceSlug: obj["spaceSlug"].trim() } : {}),
    ...(includeImage ? { includeImage: true } : {}),
  };
}

export function createQuickCapturePreloadBridge(ipc: T.IpcRendererLike) {
  const C = QUICK_CAPTURE_IPC_CHANNELS;
  return Object.freeze({
    getContext: () => ipc.invoke(C.GET_CONTEXT) as Promise<T.QuickCaptureContextIPC>,
    readClipboard: () => ipc.invoke(C.READ_CLIPBOARD) as Promise<T.QuickCaptureClipboardIPC>,
    submit: (input: T.QuickCaptureSubmitInput) => {
      try { return ipc.invoke(C.SUBMIT, sanitizeSubmitInput(input)) as Promise<T.QuickCaptureSubmitResult>; }
      catch (err) { return Promise.reject(err); }
    },
    hide: () => ipc.invoke(C.HIDE) as Promise<boolean>,
    onOpen: (listener: (ctx: T.QuickCaptureContextIPC) => void) => {
      if (typeof listener !== "function") return () => {};
      const wrapped = (_e: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && Object.hasOwn(payload, "serverName")) listener(payload as T.QuickCaptureContextIPC);
      };
      ipc.on(C.EVENT_OPEN, wrapped);
      return () => ipc.removeListener(C.EVENT_OPEN, wrapped);
    },
  });
}

export type FDBaseQuickCaptureBridge = ReturnType<typeof createQuickCapturePreloadBridge>;

export function exposeQuickCaptureBridge(cb: T.ContextBridgeLike, ipc: T.IpcRendererLike): FDBaseQuickCaptureBridge {
  const bridge = createQuickCapturePreloadBridge(ipc);
  cb.exposeInMainWorld("fdbaseQuickCapture", bridge);
  return bridge;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const electron = require("electron") as { contextBridge: T.ContextBridgeLike; ipcRenderer: T.IpcRendererLike };
  exposeQuickCaptureBridge(electron.contextBridge, electron.ipcRenderer);
}
