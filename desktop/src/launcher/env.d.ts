import type { FDBaseQuickCaptureBridge } from "../preload-quick-capture.js";
import type { FDBaseShellBridge } from "../preload-shell.js";

declare global {
  interface Window {
    fdbaseShell?: FDBaseShellBridge;
    fdbaseQuickCapture?: FDBaseQuickCaptureBridge;
    fdbaseChrome?: FDBaseShellBridge;
  }
}

export {};
