import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  bootstrapElectronMain,
  SHELL_PRIVILEGED_SCHEME,
  type AutoUpdaterLike,
  type ElectronRuntimeLike,
} from "../main.js";
import { SHELL_APP_SCHEME } from "../security.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

test("Issue #21: bootstrapElectronMain registers privileged scheme synchronously before async imports or app ready", async () => {
  // Pure-Node default must short-circuit without loading Electron or async deps.
  let unexpectedLoad = false;
  const nodeResult = await bootstrapElectronMain({
    loadElectronSync: () => {
      unexpectedLoad = true;
      throw new Error("should not load electron in pure Node");
    },
    loadAsyncDeps: async () => {
      unexpectedLoad = true;
      throw new Error("should not load async deps in pure Node");
    },
  });
  assert.equal(nodeResult, null);
  assert.equal(unexpectedLoad, false);

  // Simulate Electron main process where `app` becomes ready as soon as the event loop yields
  // (during slow dynamic imports such as `electron-updater`).
  const events: string[] = [];
  let appReady = false;
  let registeredSchemes: unknown[] | undefined;

  const mockElectron = {
    app: {
      setName(name: string) {
        events.push(`setName:${name}`);
      },
    },
    protocol: {
      registerSchemesAsPrivileged(schemes: unknown[]) {
        if (appReady) {
          throw new Error("protocol.registerSchemesAsPrivileged should be called before app is ready");
        }
        registeredSchemes = schemes;
        events.push("registerSchemesAsPrivileged");
      },
    },
  } as unknown as ElectronRuntimeLike;

  const mockUpdater: AutoUpdaterLike = {
    quitAndInstall() {},
  };

  let releaseAsyncDeps!: () => void;
  const asyncDepsGate = new Promise<void>((resolve) => {
    releaseAsyncDeps = resolve;
  });

  const bootPromise = bootstrapElectronMain({
    isElectronMain: () => true,
    loadElectronSync: () => {
      events.push("loadElectronSync");
      return mockElectron;
    },
    loadAsyncDeps: async () => {
      events.push("loadAsyncDeps:start");
      await asyncDepsGate;
      events.push("loadAsyncDeps:done");
      return {
        logger: {
          initialize() {
            events.push("logger.initialize");
          },
          info() {},
          warn() {},
          error() {},
        },
        autoUpdater: mockUpdater,
      };
    },
    createApp: (_electron, opts) => {
      events.push("createApp");
      assert.equal(opts.autoUpdater, mockUpdater);
      return {
        start() {
          events.push("app.start");
          return true;
        },
      };
    },
  });

  // BEFORE the first await completes (same synchronous tick), Electron must already be loaded
  // and `fdb-app` must already be registered as privileged!
  assert.deepEqual(events, [
    "loadElectronSync",
    "setName:FDBase",
    "registerSchemesAsPrivileged",
    "loadAsyncDeps:start",
  ]);
  assert.deepEqual(registeredSchemes, [SHELL_PRIVILEGED_SCHEME]);
  assert.equal(SHELL_PRIVILEGED_SCHEME.scheme, SHELL_APP_SCHEME);
  assert.equal(SHELL_PRIVILEGED_SCHEME.privileges.standard, true);
  assert.equal(SHELL_PRIVILEGED_SCHEME.privileges.secure, true);
  assert.equal(SHELL_PRIVILEGED_SCHEME.privileges.supportFetchAPI, true);
  assert.equal(SHELL_PRIVILEGED_SCHEME.privileges.corsEnabled, true);

  // Simulate Electron `app` reaching ready while `electron-updater` is still importing.
  appReady = true;
  events.push("app:ready");
  releaseAsyncDeps();

  const started = await bootPromise;
  assert.ok(started);
  assert.deepEqual(events, [
    "loadElectronSync",
    "setName:FDBase",
    "registerSchemesAsPrivileged",
    "loadAsyncDeps:start",
    "app:ready",
    "loadAsyncDeps:done",
    "logger.initialize",
    "createApp",
    "app.start",
  ]);
});

test("Issue #21: after-pack.mjs keeps Hardened Runtime on Developer ID releases and disables it cleanly for local ad-hoc builds", async () => {
  const afterPackUrl = pathToFileURL(path.join(desktopRoot, "scripts", "after-pack.mjs")).href;
  const mod = (await import(afterPackUrl)) as {
    default: (context: unknown) => Promise<void>;
    EDGE_HELPER_SIGN_IGNORE: string;
    appendSignIgnore: (macOpts: Record<string, unknown>, pattern: string) => void;
    hasKeychainSigningIdentity: (env?: Record<string, string | undefined>, execFn?: (...args: unknown[]) => string) => boolean;
    resolveMacSigningPlan: (
      context: unknown,
      env?: Record<string, string | undefined>,
      execFn?: (...args: unknown[]) => string,
    ) => { mode: string; identity: string };
  };

  const noCertsExec = () => "     0 valid identities found\n";
  const devIdExec = () =>
    '  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Developer ID Application: Example Corp (TEAM123456)"\n     1 valid identities found\n';

  const makeCtx = (macOpts: Record<string, unknown> = {}, forceCodeSigning = false) => ({
    electronPlatformName: "darwin",
    packager: {
      forceCodeSigning,
      platformSpecificBuildOptions: macOpts,
    },
  });

  // 1. Official signed releases MUST preserve Hardened Runtime (never routed to ad-hoc).
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }), { APPLE_SIGNING_IDENTITY: "Developer ID Application: Example Corp" }, noCertsExec),
    { mode: "developer-id-explicit", identity: "Developer ID Application: Example Corp" },
  );
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }), { CSC_LINK: "base64-p12-cert" }, noCertsExec),
    { mode: "developer-id-auto", identity: "" },
  );
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }), {}, devIdExec),
    { mode: "developer-id-auto", identity: "" },
  );

  // 2. Local / unsigned ad-hoc builds route to ad-hoc without Hardened Runtime.
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }), { CSC_IDENTITY_AUTO_DISCOVERY: "false" }, devIdExec),
    { mode: "ad-hoc", identity: "-" },
  );
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }), {}, noCertsExec),
    { mode: "ad-hoc", identity: "-" },
  );
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true, identity: "-" }), { CSC_LINK: "ignored-when-explicit-adhoc" }, devIdExec),
    { mode: "ad-hoc", identity: "-" },
  );

  // 3. Explicit null identity and forceCodeSigning fail-closed invariants.
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true, identity: null }), {}, noCertsExec),
    { mode: "disabled-null", identity: "" },
  );
  assert.deepEqual(
    mod.resolveMacSigningPlan(makeCtx({ hardenedRuntime: true }, true), {}, noCertsExec),
    { mode: "force-sign-missing", identity: "" },
  );

  // 4. appendSignIgnore preserves existing entries without duplicates.
  const optsA: Record<string, unknown> = {};
  mod.appendSignIgnore(optsA, mod.EDGE_HELPER_SIGN_IGNORE);
  mod.appendSignIgnore(optsA, mod.EDGE_HELPER_SIGN_IGNORE);
  assert.deepEqual(optsA["signIgnore"], [mod.EDGE_HELPER_SIGN_IGNORE]);

  const optsB: Record<string, unknown> = { signIgnore: "foo\\.dylib$" };
  mod.appendSignIgnore(optsB, mod.EDGE_HELPER_SIGN_IGNORE);
  assert.deepEqual(optsB["signIgnore"], ["foo\\.dylib$", mod.EDGE_HELPER_SIGN_IGNORE]);

  // 5. Verify darwin afterPack mutates macOpts ONLY for ad-hoc builds and leaves CSC_LINK untouched.
  if (process.platform === "darwin") {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-afterpack-"));
    const prevEnv = {
      CSC_LINK: process.env["CSC_LINK"],
      CSC_NAME: process.env["CSC_NAME"],
      APPLE_SIGNING_IDENTITY: process.env["APPLE_SIGNING_IDENTITY"],
      CSC_IDENTITY_AUTO_DISCOVERY: process.env["CSC_IDENTITY_AUTO_DISCOVERY"],
    };
    try {
      const macOptsSigned: Record<string, unknown> = { hardenedRuntime: true };
      process.env["CSC_LINK"] = "dummy-p12-for-test";
      delete process.env["CSC_NAME"];
      delete process.env["APPLE_SIGNING_IDENTITY"];
      delete process.env["CSC_IDENTITY_AUTO_DISCOVERY"];
      await mod.default({
        electronPlatformName: "darwin",
        appOutDir: tmpDir,
        packager: {
          projectDir: desktopRoot,
          appInfo: { productFilename: "FDBase" },
          platformSpecificBuildOptions: macOptsSigned,
        },
      });
      assert.equal(macOptsSigned["hardenedRuntime"], true);
      assert.equal(macOptsSigned["identity"], undefined);

      const macOptsAdHoc: Record<string, unknown> = { hardenedRuntime: true };
      delete process.env["CSC_LINK"];
      process.env["CSC_IDENTITY_AUTO_DISCOVERY"] = "false";
      await mod.default({
        electronPlatformName: "darwin",
        appOutDir: tmpDir,
        packager: {
          projectDir: desktopRoot,
          appInfo: { productFilename: "FDBase" },
          platformSpecificBuildOptions: macOptsAdHoc,
        },
      });
      assert.equal(macOptsAdHoc["identity"], "-");
      assert.equal(macOptsAdHoc["hardenedRuntime"], false);
      assert.equal(macOptsAdHoc["timestamp"], "none");
      assert.equal(macOptsAdHoc["notarize"], false);
    } finally {
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});
