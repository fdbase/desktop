/**
 * Sandboxed preload script exclusively attached to the floating Quick Capture
 * spotlight window (`fdb-app://shell/quick-capture.html`).
 */
import type {
  ContextBridgeLike,
  IpcRendererLike,
  QuickCaptureClipboardIPC,
  QuickCaptureContextIPC,
  QuickCaptureMode,
  QuickCaptureSubmitInput,
  QuickCaptureSubmitResult,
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
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("submit requires an input object");
  }
  const obj = raw as Record<string, unknown>;
  const mode = obj["mode"];
  if (typeof mode !== "string" || !VALID_MODES.has(mode)) {
    throw new Error('mode must be "note", "agent", or "task"');
  }
  const text = obj["text"];
  if (typeof text !== "string") throw new Error("text must be a string");
  const includeImage = Boolean(obj["includeImage"]);
  if (!text.trim() && !includeImage) throw new Error("text or clipboard image is required");

  return {
    mode: mode as QuickCaptureMode,
    text,
    ...(typeof obj["title"] === "string" && obj["title"].trim() ? { title: obj["title"].trim() } : {}),
    ...(typeof obj["spaceSlug"] === "string" && obj["spaceSlug"].trim() ? { spaceSlug: obj["spaceSlug"].trim() } : {}),
    ...(includeImage ? { includeImage: true } : {}),
  };
}

export function createQuickCapturePreloadBridge(ipcRenderer: IpcRendererLike): FDBaseQuickCaptureBridge {
  return Object.freeze({
    getContext: () => ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT) as Promise<QuickCaptureContextIPC>,
    readClipboard: () => ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD) as Promise<QuickCaptureClipboardIPC>,
    submit: (input: QuickCaptureSubmitInput) => {
      try {
        return ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.SUBMIT, sanitizeSubmitInput(input)) as Promise<QuickCaptureSubmitResult>;
      } catch (err) {
        return Promise.reject(err);
      }
    },
    hide: () => ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.HIDE) as Promise<boolean>,
    onOpen: (listener: (ctx: QuickCaptureContextIPC) => void) => {
      if (typeof listener !== "function") return () => {};
      const wrapped = (_e: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "serverName" in payload) {
          listener(payload as QuickCaptureContextIPC);
        }
      };
      ipcRenderer.on(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, wrapped);
      return () => ipcRenderer.removeListener(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, wrapped);
    },
  });
}

export function exposeQuickCaptureBridge(
  contextBridge: ContextBridgeLike,
  ipcRenderer: IpcRendererLike,
): FDBaseQuickCaptureBridge {
  const bridge = createQuickCapturePreloadBridge(ipcRenderer);
  contextBridge.exposeInMainWorld("fdbaseQuickCapture", bridge);
  return bridge;
}

if (typeof process !== "undefined" && Boolean(process.versions && "electron" in process.versions) && typeof require === "function") {
  const electron = require("electron") as { contextBridge: ContextBridgeLike; ipcRenderer: IpcRendererLike };
  exposeQuickCaptureBridge(electron.contextBridge, electron.ipcRenderer);
}
