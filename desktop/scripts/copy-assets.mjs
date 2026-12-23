#!/usr/bin/env node
/**
 * Post-compile build helper for FDBase Desktop:
 * 1. Promotes CommonJS preload bundles to `dist/preload-shell.cjs`, `dist/preload-remote.cjs`,
 *    and `dist/preload-quick-capture.cjs` so Electron `sandbox: true` loads them synchronously
 *    without ESM failures (ADR-03).
 * 2. Copies static `fdb-app://shell` launcher assets from `src/launcher/` to `dist/launcher/`.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptsDir = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(scriptsDir, "..");
const distDir = path.join(desktopRoot, "dist");
const preloadTmpDir = path.join(distDir, ".preload-cjs");

function copyDirRecursive(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

// 1. Promote CJS preload scripts -> .cjs
const preloadNames = ["preload-shell", "preload-remote", "preload-quick-capture"];
for (const name of preloadNames) {
  const compiledJs = path.join(preloadTmpDir, `${name}.js`);
  const targetCjs = path.join(distDir, `${name}.cjs`);
  if (!fs.existsSync(compiledJs)) {
    throw new Error(`Expected compiled preload script at ${compiledJs}`);
  }
  const content = fs.readFileSync(compiledJs, "utf8");
  fs.writeFileSync(targetCjs, content, "utf8");
}
if (fs.existsSync(preloadTmpDir)) {
  fs.rmSync(preloadTmpDir, { recursive: true, force: true });
}

// 2. Copy static launcher assets -> dist/launcher/
const launcherSrc = path.join(desktopRoot, "src", "launcher");
const launcherDest = path.join(distDir, "launcher");
if (fs.existsSync(launcherSrc)) {
  copyDirRecursive(launcherSrc, launcherDest);
}

// 3. Sync shared editorial brand hero artwork from web/public -> dist/launcher/
const webPublicDir = path.resolve(desktopRoot, "..", "web", "public");
for (const assetName of ["brand-hero-light.jpg", "brand-hero-dark.jpg"]) {
  const srcAsset = path.join(webPublicDir, assetName);
  if (fs.existsSync(srcAsset)) {
    fs.mkdirSync(launcherDest, { recursive: true });
    fs.copyFileSync(srcAsset, path.join(launcherDest, assetName));
  }
}

console.log("copy-assets: promoted preload-{shell,remote,quick-capture}.cjs and synced dist/launcher/");
