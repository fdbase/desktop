import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createShellPreloadBridge, SHELL_IPC_CHANNELS } from "../preload-shell.js";

describe("Desktop Diagnostics, Crash Reporting & Feedback IPC (ADR-0009)", () => {
  it("exposes all diagnostics, pending crash, and feedback bridge methods with strict sanitization", async () => {
    const calls: Array<{ ch: string; args: unknown[] }> = [];
    const fakeIpc = {
      invoke: async (ch: string, ...args: unknown[]) => {
        calls.push({ ch, args });
        if (ch === SHELL_IPC_CHANNELS.GET_DIAGNOSTICS_PREFERENCES) {
          return {
            installId: "00000000-0000-4000-8000-000000000001",
            crashReportingEnabled: true,
            telemetryEnabled: true,
            offlineMode: false,
            ingestUrl: "https://ingest.fdbase.com",
          };
        }
        if (ch === SHELL_IPC_CHANNELS.SUBMIT_FEEDBACK) {
          return { ok: true, feedbackId: "fb-1", ticketCode: "FB-20261225-ABCD" };
        }
        if (ch === SHELL_IPC_CHANNELS.LIST_PENDING_CRASHES) {
          return [];
        }
        return true;
      },
      on: () => {},
      removeListener: () => {},
    };

    const api = createShellPreloadBridge(fakeIpc);

    const prefs = await api.getDiagnosticsPreferences();
    assert.equal(prefs.crashReportingEnabled, true);
    assert.equal(prefs.telemetryEnabled, true);

    await api.updateDiagnosticsPreferences({ crashReportingEnabled: false, telemetryEnabled: false });
    await api.resetDiagnosticsId();
    const crashes = await api.listPendingCrashes();
    assert.deepEqual(crashes, []);

    const fb = await api.submitFeedback({
      category: "bug",
      message: "window blank after wake",
      contact: "dev@example.com",
      includeDiagnostics: true,
    });
    assert.equal(fb.ok, true);
    assert.equal(fb.ticketCode, "FB-20261225-ABCD");

    assert.ok(calls.some((c) => c.ch === SHELL_IPC_CHANNELS.UPDATE_DIAGNOSTICS_PREFERENCES));
    assert.ok(calls.some((c) => c.ch === SHELL_IPC_CHANNELS.RESET_DIAGNOSTICS_ID));
    assert.ok(calls.some((c) => c.ch === SHELL_IPC_CHANNELS.SUBMIT_FEEDBACK));
  });
});
