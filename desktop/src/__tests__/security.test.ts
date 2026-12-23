import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildSecureWebPreferences,
  classifyFDBDeepLink,
  extractFDBDeepLinkFromArgv,
  FDBDeepLinkError,
  isAllowedNavigation,
  isSafeExternalUrl,
  isShellAppOrigin,
  normalizeServerOrigin,
  normalizeSpkiFingerprint,
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  resolveDeepLinkUrl,
  SECURE_WEB_PREFERENCES,
} from "../security.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("SECURE_WEB_PREFERENCES is frozen and enforces strict browser isolation invariants", () => {
  assert.equal(Object.isFrozen(SECURE_WEB_PREFERENCES), true);
  assert.equal(SECURE_WEB_PREFERENCES.contextIsolation, true);
  assert.equal(SECURE_WEB_PREFERENCES.sandbox, true);
  assert.equal(SECURE_WEB_PREFERENCES.nodeIntegration, false);
  assert.equal(SECURE_WEB_PREFERENCES.webSecurity, true);
  assert.equal(SECURE_WEB_PREFERENCES.allowRunningInsecureContent, false);
  assert.equal(SECURE_WEB_PREFERENCES.webviewTag, false);

  const built = buildSecureWebPreferences("/abs/path/preload.cjs", "persist:fdbase-srv-1");
  assert.equal(built.preload, "/abs/path/preload.cjs");
  assert.equal(built.partition, "persist:fdbase-srv-1");
  assert.equal(built.contextIsolation, true);
  assert.equal(built.sandbox, true);
  assert.equal(built.nodeIntegration, false);
  assert.equal(built.webSecurity, true);
});

test("isAllowedNavigation permits same-origin routes and blocks unsafe schemes & cross-origin redirects", () => {
  const origin = "https://box.company.internal:8443";
  assert.equal(isAllowedNavigation("https://box.company.internal:8443/", origin), true);
  assert.equal(isAllowedNavigation("http://127.0.0.1:8080/setup", "http://127.0.0.1:8080"), true);

  for (const blocked of [
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,<script>alert(1)</script>",
    "about:blank",
    "https://evil.example.com/",
    "https://box.company.internal.evil.com/",
    "http://box.company.internal:8443/",
    "https://user:pass@box.company.internal:8443/",
    "https://box.company.internal:8443/\nEvil",
    " https://box.company.internal:8443/",
  ]) {
    assert.equal(isAllowedNavigation(blocked, origin), false, `should block ${blocked}`);
  }
});

test("isSafeExternalUrl, normalizeServerOrigin, and normalizeSpkiFingerprint", () => {
  assert.equal(isSafeExternalUrl("https://docs.fdbase.com/guide"), true);
  assert.equal(isSafeExternalUrl("file:///Applications/Calculator.app"), false);
  assert.equal(isSafeExternalUrl("javascript:void(0)"), false);
  assert.equal(normalizeServerOrigin("http://127.0.0.1:8080/spaces/demo"), "http://127.0.0.1:8080");
  assert.throws(() => normalizeServerOrigin("file:///tmp/fdbase"));
  assert.throws(() => normalizeServerOrigin("https://admin:secret@fdbase.example.com"));
  assert.equal(normalizeSpkiFingerprint("sha256:AA:BB:cc"), "aabbcc");
});

test("parseFDBDeepLink & parseFDBPairDeepLink validate URIs and hard-reject traversal & credentials", () => {
  const parsed = parseFDBDeepLink("fdb://eng/ext:git-kb/code/repo_1@main:src/a+b=c.ts#L10-L25");
  assert.equal(parsed.provider, "ext:git-kb");
  assert.equal(parsed.anchor, "L10-L25");

  const resolved = resolveDeepLinkUrl("https://box.example.com", "fdb://sales/vfs/file/doc-123");
  assert.equal(resolved.url, "https://box.example.com/spaces/sales/resources/vfs/file/doc-123");
  assert.equal(extractFDBDeepLinkFromArgv(["fdbase", "fdb://sales/vfs/file/abc"]), "fdb://sales/vfs/file/abc");

  for (const bad of [
    "",
    "javascript:alert(1)",
    "fdb://sales/vfs/file/../escape",
    "fdb://sales/vfs/file/%2e%2e/secret",
    "fdb://sales/vfs/file/doc-1?inject=1",
    "fdb://sales/vfs/file/doc-1#",
  ]) {
    assert.throws(() => parseFDBDeepLink(bad), (e: unknown) => e instanceof FDBDeepLinkError);
  }

  const pair = parseFDBPairDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com&code=PAIR-2026");
  assert.equal(pair.origin, "https://box.example.com");
  assert.equal(classifyFDBDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com").kind, "pair");
  assert.throws(
    () => parseFDBPairDeepLink("fdb://pair?origin=https%3A%2F%2Fbox.example.com&token=secret"),
    (e: unknown) => e instanceof FDBDeepLinkError,
  );
  assert.equal(isShellAppOrigin("fdb-app://shell/"), true);
  assert.equal(isShellAppOrigin("https://box.example.com/"), false);
});

test("Static redline audit: <3k LOC thin shell, zero embedded DB/Docker/node-gyp, hardened macOS entitlements & Inside-Out signing", () => {
  const srcDir = path.join(desktopRoot, "src");
  const tsFiles = fs
    .readdirSync(srcDir, { withFileTypes: true })
    .filter((d) => d.isFile() && d.name.endsWith(".ts"))
    .map((d) => path.join(srcDir, d.name));

  let totalLines = 0;
  for (const file of tsFiles) {
    const content = fs.readFileSync(file, "utf8");
    totalLines += content.split("\n").length;
    assert.equal(
      /\b(postgres|postgresql|pgvector|embedded-postgres|pg-embed|pg_ctl|initdb|dockerd|docker-compose|podman-machine)\b/i.test(content),
      false,
      `${path.basename(file)} violated zero embedded DB/Docker redline`,
    );
  }
  assert.ok(totalLines < 3000, `desktop/src/*.ts must be < 3,000 LOC, got ${totalLines}`);

  const pkg = JSON.parse(fs.readFileSync(path.join(desktopRoot, "package.json"), "utf8")) as {
    version: string;
    dependencies: Record<string, string>;
  };
  assert.equal(pkg.version, "0.3.0");
  assert.ok("electron-updater" in pkg.dependencies);
  assert.ok("electron-log" in pkg.dependencies);
  assert.equal("ws" in pkg.dependencies, false);
  assert.equal("pg-embed" in pkg.dependencies, false);
  assert.equal("node-gyp" in pkg.dependencies, false);

  // Entitlements redlines
  const macPlist = fs.readFileSync(path.join(desktopRoot, "build/entitlements.mac.plist"), "utf8");
  assert.equal(macPlist.includes("disable-library-validation"), false, "disable-library-validation must be removed");

  const edgePlist = fs.readFileSync(path.join(desktopRoot, "build/entitlements.edge.plist"), "utf8");
  assert.ok(edgePlist.includes("com.apple.security.network.client"));
  assert.ok(edgePlist.includes("com.apple.security.device.audio-input"));
  assert.equal(edgePlist.includes("allow-jit"), false);
  assert.equal(edgePlist.includes("allow-unsigned-executable-memory"), false);
  assert.equal(edgePlist.includes("disable-library-validation"), false);

  // electron-builder.yml redlines
  const builderYml = fs.readFileSync(path.join(desktopRoot, "electron-builder.yml"), "utf8");
  assert.ok(builderYml.includes('LSMinimumSystemVersion: "14.2"'));
  assert.ok(builderYml.includes("NSAudioCaptureUsageDescription"));
  assert.equal(builderYml.includes("NSScreenCaptureUsageDescription"), false);
  assert.ok(builderYml.includes("Helpers/fdbase-edge"));
  assert.ok(builderYml.includes("signExts"));

  // after-pack.mjs Inside-Out signing redlines (zero LC_UUID patching, zero --deep)
  const afterPack = fs.readFileSync(path.join(desktopRoot, "scripts/after-pack.mjs"), "utf8");
  assert.equal(afterPack.includes("LC_UUID"), false);
  assert.equal(afterPack.includes("MH_MAGIC_64"), false);
  assert.equal(afterPack.includes("--deep"), false);
  assert.ok(afterPack.includes("entitlements.edge.plist"));
  assert.ok(afterPack.includes("Contents") && afterPack.includes("Helpers") && afterPack.includes("fdbase-edge"));
});
