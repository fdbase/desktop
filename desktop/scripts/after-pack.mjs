/**
 * electron-builder `afterPack` hook:
 * 1. Standard macOS Inside-Out signing for the bundled native Rust `fdbase-edge` sidecar
 *    (`Contents/Helpers/fdbase-edge`) using minimal `build/entitlements.edge.plist`
 *    (`network.client` + `audio-input` only; zero JIT / zero unsigned executable memory).
 * 2. Local / unsigned ad-hoc macOS build safety: when no Developer ID certificate or
 *    `CSC_LINK` is configured (or `identity === "-"`), disable Hardened Runtime on the
 *    ad-hoc bundle signature so macOS arm64 library validation does not reject loading
 *    `Electron Framework.framework` (`TeamIdentifier=not set`). Official signed
 *    Developer ID releases retain full Hardened Runtime, strict library validation,
 *    and notarization untouched.
 *
 * NEVER uses recursive deep signing flags and NEVER mutates Mach-O binary headers.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const EDGE_HELPER_SIGN_IGNORE = "Contents/Helpers/fdbase-edge$";

export function appendSignIgnore(macOpts, pattern) {
  if (!macOpts || typeof macOpts !== "object") return;
  const existing = macOpts.signIgnore;
  if (Array.isArray(existing)) {
    if (!existing.includes(pattern)) existing.push(pattern);
  } else if (typeof existing === "string" && existing.length > 0) {
    macOpts.signIgnore = existing === pattern ? [existing] : [existing, pattern];
  } else {
    macOpts.signIgnore = [pattern];
  }
}

export function hasKeychainSigningIdentity(env = process.env, execFn = execFileSync) {
  const autoDiscover = (env.CSC_IDENTITY_AUTO_DISCOVERY ?? "").trim().toLowerCase();
  if (autoDiscover === "false" || autoDiscover === "0") {
    return false;
  }
  try {
    const out = execFn(
      "/usr/bin/security",
      ["find-identity", "-v", "-p", "codesigning"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    return /^\s*\d+\)\s+[0-9A-Fa-f]{40}\s+"[^"]+"/m.test(String(out));
  } catch {
    return false;
  }
}

export function resolveMacSigningPlan(context, env = process.env, execFn = execFileSync) {
  const macOpts = context?.packager?.platformSpecificBuildOptions;
  const explicitNull = macOpts?.identity === null;
  const identity =
    env.APPLE_SIGNING_IDENTITY?.trim() ||
    env.CSC_NAME?.trim() ||
    (typeof macOpts?.identity === "string" ? macOpts.identity.trim() : "") ||
    "";

  if (identity && identity !== "-") {
    return { mode: "developer-id-explicit", identity };
  }

  const hasCscLink = Boolean(env.CSC_LINK?.trim());
  if (identity === "-") {
    return { mode: "ad-hoc", identity: "-" };
  }

  if (explicitNull) {
    return { mode: "disabled-null", identity: "" };
  }

  if (hasCscLink || hasKeychainSigningIdentity(env, execFn)) {
    return { mode: "developer-id-auto", identity: "" };
  }

  if (context?.packager?.forceCodeSigning) {
    return { mode: "force-sign-missing", identity: "" };
  }

  return { mode: "ad-hoc", identity: "-" };
}

export default async function afterPack(context) {
  if (context.electronPlatformName !== "darwin" || process.platform !== "darwin") {
    return;
  }

  const appName = context.packager.appInfo.productFilename;
  const appBundle = path.join(context.appOutDir, `${appName}.app`);
  const edgeHelperPath = path.join(appBundle, "Contents", "Helpers", "fdbase-edge");
  const edgeEntitlements = path.resolve(
    context.packager.projectDir,
    "build",
    "entitlements.edge.plist",
  );
  const macOpts = context.packager.platformSpecificBuildOptions;
  const plan = resolveMacSigningPlan(context);
  const hasEdgeHelper = fs.existsSync(edgeHelperPath);

  if (hasEdgeHelper) {
    fs.chmodSync(edgeHelperPath, 0o755);
  } else {
    console.warn(`afterPack: fdbase-edge helper not found at ${edgeHelperPath}; skipping helper sign`);
  }

  if (plan.mode === "developer-id-explicit") {
    // Inside-Out Step 1: Sign the leaf Rust helper binary with its minimal entitlements
    // BEFORE electron-builder / @electron/osx-sign signs the outer .app bundle.
    if (hasEdgeHelper) {
      execFileSync(
        "codesign",
        [
          "--force",
          "--sign",
          plan.identity,
          "--options",
          "runtime",
          "--timestamp",
          "--entitlements",
          edgeEntitlements,
          edgeHelperPath,
        ],
        { stdio: "inherit" },
      );
      appendSignIgnore(macOpts, EDGE_HELPER_SIGN_IGNORE);
      console.log(`afterPack: Inside-Out signed ${edgeHelperPath} with ${plan.identity}`);
    }
    return;
  }

  if (plan.mode === "developer-id-auto" || plan.mode === "force-sign-missing") {
    return;
  }

  // Unsigned / ad-hoc local build: apply ad-hoc signature to helper without hardened runtime
  // so Apple Silicon runs it cleanly, and preserve its minimal entitlements.
  if (hasEdgeHelper) {
    try {
      execFileSync(
        "codesign",
        ["--force", "--sign", "-", "--entitlements", edgeEntitlements, edgeHelperPath],
        { stdio: "pipe" },
      );
      console.log(`afterPack: ad-hoc signed ${edgeHelperPath} (no Developer ID configured)`);
    } catch (err) {
      console.warn(
        `afterPack: ad-hoc codesign warning: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  if (plan.mode === "ad-hoc" && macOpts && typeof macOpts === "object") {
    // Ad-hoc signatures have TeamIdentifier=not set; enabling Hardened Runtime without
    // disable-library-validation causes dyld to abort loading Electron Framework.framework.
    // Keep entitlements.mac.plist strict for real Developer ID releases and disable Hardened
    // Runtime exclusively for local/unsigned ad-hoc builds.
    macOpts.identity = "-";
    macOpts.hardenedRuntime = false;
    macOpts.timestamp = "none";
    macOpts.notarize = false;
    if (hasEdgeHelper) {
      appendSignIgnore(macOpts, EDGE_HELPER_SIGN_IGNORE);
    }
    console.log(
      "afterPack: configured ad-hoc macOS signing without Hardened Runtime (no Developer ID configured)",
    );
  }
}
