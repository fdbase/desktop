/**
 * electron-builder `afterPack` hook:
 * Standard macOS Inside-Out signing for the bundled native Rust `fdbase-edge` sidecar
 * (`Contents/Helpers/fdbase-edge`) using minimal `build/entitlements.edge.plist`
 * (`network.client` + `audio-input` only; zero JIT / zero unsigned executable memory).
 *
 * NEVER uses recursive deep signing flags and NEVER mutates Mach-O binary headers.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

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

  if (!fs.existsSync(edgeHelperPath)) {
    console.warn(`afterPack: fdbase-edge helper not found at ${edgeHelperPath}; skipping Inside-Out sign`);
    return;
  }

  fs.chmodSync(edgeHelperPath, 0o755);

  const identity =
    process.env.APPLE_SIGNING_IDENTITY?.trim() ||
    process.env.CSC_NAME?.trim() ||
    context.packager.platformSpecificBuildOptions?.identity ||
    "";

  if (identity && identity !== "-") {
    // Inside-Out Step 1: Sign the leaf Rust helper binary with its minimal entitlements
    // BEFORE electron-builder / @electron/osx-sign signs the outer .app bundle.
    execFileSync(
      "codesign",
      [
        "--force",
        "--sign",
        identity,
        "--options",
        "runtime",
        "--timestamp",
        "--entitlements",
        edgeEntitlements,
        edgeHelperPath,
      ],
      { stdio: "inherit" },
    );
    console.log(`afterPack: Inside-Out signed ${edgeHelperPath} with ${identity}`);
    return;
  }

  // Unsigned / ad-hoc local build: apply ad-hoc signature to helper so Apple Silicon runs it cleanly.
  if (!process.env.CSC_LINK || identity === "-") {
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
}
