/**
 * Sandboxed preload script exclusively attached to the floating Quick Capture
 * spotlight window (`fdb-app://shell/quick-capture.html`). Compiled as standalone
 * CommonJS (`dist/preload-quick-capture.cjs`) with ZERO local runtime `require()`
 * calls so Electron `sandbox: true` loads it synchronously without ESM failures.
 */
import type { ContextBridgeLike, IpcRendererLike } from "./ipc-types.js";

export type QuickCaptureMode = "note" | "agent" | "task";
export type QuickCaptureThemeSource = "system" | "light" | "dark";

export interface QuickCaptureContext {
  readonly serverName: string;
  readonly serverOrigin: string;
  readonly themeSource: QuickCaptureThemeSource;
  readonly shouldUseDarkColors: boolean;
  readonly locale: string;
  readonly hasClipboardText: boolean;
  readonly hasClipboardImage: boolean;
}

export interface QuickCaptureClipboard {
  readonly text?: string;
  readonly imageDataUrl?: string;
}

export interface QuickCaptureSubmitInput {
  readonly mode: QuickCaptureMode;
  readonly text: string;
  readonly title?: string;
  readonly spaceSlug?: string;
  readonly includeImage?: boolean;
}

export interface QuickCaptureSubmitResult {
  readonly ok: boolean;
  readonly message?: string;
  readonly error?: string;
}

export interface FDBaseQuickCaptureBridge {
  readonly getContext: () => Promise<QuickCaptureContext>;
  readonly readClipboard: () => Promise<QuickCaptureClipboard>;
  readonly submit: (input: QuickCaptureSubmitInput) => Promise<QuickCaptureSubmitResult>;
  readonly hide: () => Promise<boolean>;
  readonly onOpen: (listener: (ctx: QuickCaptureContext) => void) => () => void;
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
  if (typeof text !== "string") {
    throw new Error("text must be a string");
  }
  const includeImage = Boolean(obj["includeImage"]);
  if (!text.trim() && !includeImage) {
    throw new Error("text or clipboard image is required");
  }
  const title = typeof obj["title"] === "string" && obj["title"].trim() ? obj["title"].trim() : undefined;
  const spaceSlug =
    typeof obj["spaceSlug"] === "string" && obj["spaceSlug"].trim() ? obj["spaceSlug"].trim() : undefined;

  return {
    mode: mode as QuickCaptureMode,
    text,
    ...(title ? { title } : {}),
    ...(spaceSlug ? { spaceSlug } : {}),
    ...(includeImage ? { includeImage: true } : {}),
  };
}

export function createQuickCapturePreloadBridge(
  ipcRenderer: IpcRendererLike,
): FDBaseQuickCaptureBridge {
  return Object.freeze({
    getContext: () =>
      ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.GET_CONTEXT) as Promise<QuickCaptureContext>,
    readClipboard: () =>
      ipcRenderer.invoke(
        QUICK_CAPTURE_IPC_CHANNELS.READ_CLIPBOARD,
      ) as Promise<QuickCaptureClipboard>,
    submit: (input: QuickCaptureSubmitInput) => {
      let clean: QuickCaptureSubmitInput;
      try {
        clean = sanitizeSubmitInput(input);
      } catch (err) {
        return Promise.reject(err);
      }
      return ipcRenderer.invoke(
        QUICK_CAPTURE_IPC_CHANNELS.SUBMIT,
        clean,
      ) as Promise<QuickCaptureSubmitResult>;
    },
    hide: () => ipcRenderer.invoke(QUICK_CAPTURE_IPC_CHANNELS.HIDE) as Promise<boolean>,
    onOpen: (listener: (ctx: QuickCaptureContext) => void) => {
      if (typeof listener !== "function") {
        return () => {};
      }
      const wrapped = (_event: unknown, payload: unknown) => {
        if (payload && typeof payload === "object" && "serverName" in payload) {
          listener(payload as QuickCaptureContext);
        }
      };
      ipcRenderer.on(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, wrapped);
      return () => {
        ipcRenderer.removeListener(QUICK_CAPTURE_IPC_CHANNELS.EVENT_OPEN, wrapped);
      };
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

function bootstrapQuickCapturePreloadIfInElectron(): void {
  if (
    typeof process !== "undefined" &&
    Boolean(process.versions && "electron" in process.versions) &&
    typeof require === "function"
  ) {
    const electron = require("electron") as {
      contextBridge: ContextBridgeLike;
      ipcRenderer: IpcRendererLike;
    };
    exposeQuickCaptureBridge(electron.contextBridge, electron.ipcRenderer);
  }
}

bootstrapQuickCapturePreloadIfInElectron();
