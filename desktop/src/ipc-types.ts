/** Shared IPC contract types and runtime defaults for FDBase Desktop. */
import type { LocalCapabilities } from "./ipc-types-defs.js";
export type * from "./ipc-types-defs.js";

export const DEFAULT_LOCAL_CAPABILITY_FLAGS: LocalCapabilities = Object.freeze({
  localFiles: false, browserAutomation: false, localCliAgents: false, localModelBridge: false,
});
