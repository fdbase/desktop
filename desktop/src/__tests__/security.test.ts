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
  parseFDBDeepLink,
  parseFDBPairDeepLink,
  resolveDeepLinkUrl,
  SECURE_WEB_PREFERENCES,
} from "../security.js";

test("SECURE_WEB_PREFERENCES is frozen and enforces all four browser isolation invariants", () => {
  assert.equal(Object.isFrozen(SECURE_WEB_PREFERENCES), true);
  assert.equal(SECURE_WEB_PREFERENCES.contextIsolation, true);
  assert.equal(SECURE_WEB_PREFERENCES.sandbox, true);
  assert.equal(SECURE_WEB_PREFERENCES.nodeIntegration, false);
  assert.equal(SECURE_WEB_PREFERENCES.webSecurity, true);
  assert.equal(SECURE_WEB_PREFERENCES.allowRunningInsecureContent, false);
  assert.equal(SECURE_WEB_PREFERENCES.webviewTag, false);

  const built = buildSecureWebPreferences("/abs/path/preload.js");
  assert.equal(built.preload, "/abs/path/preload.js");
  assert.equal(built.contextIsolation, true);
  assert.equal(built.sandbox, true);
  assert.equal(built.nodeIntegration, false);
  assert.equal(built.webSecurity, true);
  assert.equal(built.allowRunningInsecureContent, false);
});

test("isAllowedNavigation permits same-origin routes and blocks dangerous protocols and cross-origin redirects", () => {
  const origin = "https://box.company.internal:8443";

  // Allowed same-origin navigations
  assert.equal(isAllowedNavigation("https://box.company.internal:8443/", origin), true);
  assert.equal(
    isAllowedNavigation("https://box.company.internal:8443/spaces/sales/resources/vfs/file/123#p=2", origin),
    true,
  );
  assert.equal(isAllowedNavigation("http://127.0.0.1:8080/setup", "http://127.0.0.1:8080"), true);

  // Blocked schemes & injection vectors
  assert.equal(isAllowedNavigation("javascript:alert(1)", origin), false);
  assert.equal(isAllowedNavigation("JAVASCRIPT:alert(document.domain)", origin), false);
  assert.equal(isAllowedNavigation("file:///etc/passwd", origin), false);
  assert.equal(isAllowedNavigation("data:text/html,<script>alert(1)</script>", origin), false);
  assert.equal(isAllowedNavigation("blob:https://box.company.internal:8443/abc", origin), false);
  assert.equal(isAllowedNavigation("about:blank", origin), false);

  // Blocked cross-origin, subdomain spoofing, downgrade, port mismatch, embedded creds, control chars
  assert.equal(isAllowedNavigation("https://evil.example.com/", origin), false);
  assert.equal(isAllowedNavigation("https://box.company.internal.evil.com/", origin), false);
  assert.equal(isAllowedNavigation("http://box.company.internal:8443/", origin), false);
  assert.equal(isAllowedNavigation("https://box.company.internal:9443/", origin), false);
  assert.equal(isAllowedNavigation("https://user:pass@box.company.internal:8443/", origin), false);
  assert.equal(isAllowedNavigation("https://box.company.internal:8443/\nEvil", origin), false);
  assert.equal(isAllowedNavigation(" https://box.company.internal:8443/", origin), false);
});

test("isSafeExternalUrl allows clean http/https and rejects file/javascript/smb/creds", () => {
  assert.equal(isSafeExternalUrl("https://docs.fdbase.com/guide"), true);
  assert.equal(isSafeExternalUrl("http://192.168.1.20:8080/help"), true);
  assert.equal(isSafeExternalUrl("file:///Applications/Calculator.app"), false);
  assert.equal(isSafeExternalUrl("javascript:void(0)"), false);
  assert.equal(isSafeExternalUrl("smb://10.0.0.1/share"), false);
  assert.equal(isSafeExternalUrl("https://user:pass@example.com/"), false);
  assert.equal(isSafeExternalUrl("https://example.com/\r\nX-Injected: 1"), false);
});

test("normalizeServerOrigin validates http/https and strips path/trailing slash", () => {
  assert.equal(normalizeServerOrigin("http://127.0.0.1:8080/spaces/demo"), "http://127.0.0.1:8080");
  assert.equal(normalizeServerOrigin("https://fdbase.example.com/"), "https://fdbase.example.com");
  assert.throws(() => normalizeServerOrigin("file:///tmp/fdbase"));
  assert.throws(() => normalizeServerOrigin("https://admin:secret@fdbase.example.com"));
});

test("parseFDBDeepLink parses valid global URIs with anchors and escapes special characters", () => {
  const basic = parseFDBDeepLink("fdb://sales/vfs/file/doc-123");
  assert.equal(basic.space, "sales");
  assert.equal(basic.provider, "vfs");
  assert.equal(basic.kind, "file");
  assert.equal(basic.id, "doc-123");
  assert.equal(basic.anchor, undefined);
  assert.equal(basic.canonicalUri, "fdb://sales/vfs/file/doc-123");
  assert.equal(basic.routePath, "/spaces/sales/resources/vfs/file/doc-123");

  const withAnchorAndSpecial = parseFDBDeepLink(
    "fdb://eng/ext:git-kb/code/repo_1@main:src/a+b=c.ts#L10-L25",
  );
  assert.equal(withAnchorAndSpecial.provider, "ext:git-kb");
  assert.equal(withAnchorAndSpecial.id, "repo_1@main:src/a+b=c.ts");
  assert.equal(withAnchorAndSpecial.anchor, "L10-L25");
  assert.equal(
    withAnchorAndSpecial.routePath,
    "/spaces/eng/resources/ext%3Agit-kb/code/repo_1%40main%3Asrc/a%2Bb%3Dc.ts#L10-L25",
  );

  const resolved = resolveDeepLinkUrl(
    "https://box.example.com",
    "fdb://ops/base/record/tbl-1/rec-9#cell:amount+usd",
  );
  assert.equal(
    resolved.url,
    "https://box.example.com/spaces/ops/resources/base/record/tbl-1/rec-9#cell%3Aamount%2Busd",
  );
  assert.equal(isAllowedNavigation(resolved.url, "https://box.example.com"), true);

  assert.equal(
    extractFDBDeepLinkFromArgv(["/usr/bin/fdbase", "--flag", "fdb://sales/vfs/file/abc"]),
    "fdb://sales/vfs/file/abc",
  );
  assert.equal(extractFDBDeepLinkFromArgv(["/usr/bin/fdbase", "https://evil.com"]), null);
});

test("parseFDBDeepLink rejects invalid protocols, path traversal, control chars, and malformed anchors", () => {
  const invalidCases = [
    "",
    "https://box.example.com/spaces/sales",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "fdb://sales/vfs/file",
    "fdb://sales/vfs/file/",
    "fdb://sales/vfs/file/../escape",
    "fdb://sales/vfs/file/a/./b",
    "fdb://sales/vfs/file/a//b",
    "fdb://eng/ext:git-kb/code/repo@main:../secret",
    "fdb://sales/vfs/file/%2e%2e/secret",
    "fdb://sales/vfs/file/foo%2fbar",
    "fdb://sales/vfs/file/foo%5cbar",
    "fdb://sales/vfs/file/foo%00bar",
    "fdb://sales/vfs/file/doc-1\nnewline",
    "fdb://sales/vfs/file/doc-1\rreturn",
    "fdb://sales/vfs/file/doc 1",
    "fdb://sales/vfs/file/doc-1?inject=1",
    "fdb://sales/vfs/file/doc-1;rm",
    "fdb://sales/vfs/file/doc-1<script>",
    "fdb://sales/vfs/file/doc-1#",
    "fdb://sales/vfs/file/doc-1#a#b",
    "fdb://UPPER/vfs/file/doc-1",
    "fdb://sales/ext:bad--slug/file/doc-1",
    `fdb://sales/vfs/file/${"a".repeat(2050)}`,
  ];

  for (const raw of invalidCases) {
    assert.throws(
      () => parseFDBDeepLink(raw),
      (err: unknown) => err instanceof FDBDeepLinkError,
      `Expected FDBDeepLinkError for invalid deep link: ${JSON.stringify(raw)}`,
    );
  }
});

test("parseFDBPairDeepLink and classifyFDBDeepLink validate fdb://pair?... and hard-reject credentials (ADR-04)", () => {
  const pair = parseFDBPairDeepLink(
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com%3A8443&code=PAIR-2026-XYZ&fp=sha256:0123456789abcdef0123456789abcdef",
  );
  assert.equal(pair.origin, "https://box.example.com:8443");
  assert.equal(pair.code, "PAIR-2026-XYZ");
  assert.equal(pair.fingerprint, "sha256:0123456789abcdef0123456789abcdef");

  // Loopback HTTP allowed for local dev pairing.
  const localPair = parseFDBPairDeepLink("fdb://pair?origin=http%3A%2F%2F127.0.0.1%3A8080");
  assert.equal(localPair.origin, "http://127.0.0.1:8080");

  // classifyFDBDeepLink pre-routes pair vs resource without weakening parseFDBDeepLink.
  const classifiedPair = classifyFDBDeepLink("fdb://pair?origin=https%3A%2F%2Fteam.fdbase.com&code=ABCD12");
  assert.equal(classifiedPair.kind, "pair");
  assert.equal(classifiedPair.pair.origin, "https://team.fdbase.com");

  const classifiedResource = classifyFDBDeepLink("fdb://sales/vfs/file/doc-123");
  assert.equal(classifiedResource.kind, "resource");
  assert.equal(classifiedResource.resource.routePath, "/spaces/sales/resources/vfs/file/doc-123");

  // Hard-reject any credential parameters (token, secret, password, api_key), insecure remote http, unknown params.
  const forbiddenPairLinks = [
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com&token=fdb_live_secret",
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com&secret=abc",
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com&password=123",
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com&api_key=xyz",
    "fdb://pair?origin=http%3A%2F%2Fremote.example.com",
    "fdb://pair?origin=javascript%3Aalert(1)",
    "fdb://pair?origin=https%3A%2F%2Fbox.example.com&unknown=1",
    "fdb://pair?code=ONLYCODE",
  ];
  for (const bad of forbiddenPairLinks) {
    assert.throws(
      () => parseFDBPairDeepLink(bad),
      (err: unknown) => err instanceof FDBDeepLinkError,
      `Expected FDBDeepLinkError for forbidden pair link: ${bad}`,
    );
  }

  assert.equal(isShellAppOrigin("fdb-app://shell/"), true);
  assert.equal(isShellAppOrigin("fdb-app://shell/confirm-pair"), true);
  assert.equal(isShellAppOrigin("fdb-app://evil/"), false);
  assert.equal(isShellAppOrigin("https://box.example.com/"), false);
});

test("Static redline audit: desktop/ contains ZERO embedded PostgreSQL/pgvector/Docker runtime references", () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const desktopRoot = path.resolve(testDir, "../..");

  const filesToAudit: string[] = [
    path.join(desktopRoot, "package.json"),
    path.join(desktopRoot, "tsconfig.json"),
    path.join(desktopRoot, "electron-builder.yml"),
  ];

  const srcDir = path.join(desktopRoot, "src");
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith(".ts")) {
      filesToAudit.push(path.join(srcDir, entry.name));
    }
  }

  // Matches embedded DB / pgvector / Docker daemon bundling or runtime execution.
  const forbiddenPatterns: Array<{ label: string; regex: RegExp }> = [
    { label: "embedded-postgres", regex: /\b(postgres|postgresql|pgvector|embedded-postgres|pg_ctl|initdb)\b/i },
    { label: "docker-daemon-embed", regex: /\b(dockerd|docker-compose|podman-machine)\b/i },
  ];

  const violations: string[] = [];
  for (const filePath of filesToAudit) {
    const content = fs.readFileSync(filePath, "utf8");
    const rel = path.relative(desktopRoot, filePath);
    for (const { label, regex } of forbiddenPatterns) {
      if (regex.test(content)) {
        violations.push(`${rel} matched forbidden pattern ${label}`);
      }
    }
  }

  assert.deepEqual(
    violations,
    [],
    `Architecture redline violation (Iron Rule 1: no embedded PostgreSQL/pgvector/Docker in desktop/): ${violations.join("; ")}`,
  );
});
