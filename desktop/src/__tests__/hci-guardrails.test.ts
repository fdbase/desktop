import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { MenuItemConstructorOptions } from "electron";
import { renderLoopbackHtml } from "../oidc-loopback.js";
import { buildTrayMenuTemplate } from "../tray.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const launcherDir = path.join(desktopRoot, "src/launcher");

function readLauncher(name: string): string {
  return fs.readFileSync(path.join(launcherDir, name), "utf8");
}

function collectMenuLabels(items: readonly MenuItemConstructorOptions[]): string[] {
  const labels: string[] = [];
  for (const item of items) {
    if (typeof item.label === "string") labels.push(item.label);
    if (Array.isArray(item.submenu)) {
      labels.push(...collectMenuLabels(item.submenu));
    }
  }
  return labels;
}

test("HCI guardrail: launcher/*.html uses Tone UI v1.3 tokens with zero hardcoded #hex and zero FOUC", () => {
  for (const file of ["index.html", "chrome.html", "quick-capture.html"]) {
    const html = readLauncher(file);
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b/.test(html),
      false,
      `${file} must not contain hardcoded #hex color values (TONE-015)`,
    );
    assert.ok(html.includes('href="/tone-tokens.css"'), `${file} must link /tone-tokens.css`);
    assert.ok(html.includes('href="/tone-theme-override.css"'), `${file} must link /tone-theme-override.css`);
    assert.ok(html.includes('src="/theme-init.js"'), `${file} must load /theme-init.js`);
  }

  const indexHtml = readLauncher("index.html");
  assert.equal(indexHtml.includes("card-icon-badge"), false, "index.html must not use boxed card-icon-badge before titles");
  const idleMarkBlock = indexHtml.slice(indexHtml.indexOf('id="brand-fdbase-mark"'), indexHtml.indexOf("</aside>"));
  assert.equal(
    idleMarkBlock.includes("fdb-mark-core-breathe"),
    false,
    "Idle brand mark must remain completely calm at rest (Zero Idle Noise)",
  );
  assert.equal(indexHtml.includes("TLS 安全通道"), false, "index.html ritual must not expose TLS jargon");
});

test("HCI guardrail: launcher.css obeys Tone UI v1.3 surface, typography, and motion boundaries", () => {
  const css = readLauncher("launcher.css");
  assert.equal(/border-left:\s*3px\b/.test(css), false, "launcher.css must not use thick 3px left accent stripes");
  assert.equal(css.includes(".card-icon-badge"), false, "launcher.css must not define .card-icon-badge");
  assert.equal(css.includes("-apple-system"), false, "launcher.css must use --tone-font-sans/--tone-font-display");
  assert.equal(/font-family:\s*ui-monospace/.test(css), false, "launcher.css must use --tone-font-mono");
});

test("HCI guardrail: chrome.js & quick-capture.js have zero runtime style injection, zero idle pill noise, and humanized errors", () => {
  const chromeJs = readLauncher("chrome.js");
  const qcJs = readLauncher("quick-capture.js");

  assert.equal(chromeJs.includes('createElement("style")'), false, "chrome.js must not inject <style> tags at runtime");
  assert.equal(qcJs.includes('createElement("style")'), false, "quick-capture.js must not inject <style> tags at runtime");
  assert.equal(chromeJs.includes("算力已连"), false, "chrome.js must not display permanent idle compute pill");
  assert.equal(chromeJs.includes("算力待命"), false, "chrome.js must not display permanent standby compute pill");
  assert.equal(
    /serverOrigin\s*}\s*·/.test(chromeJs),
    false,
    "chrome.js tooltip must not dot-skewer raw serverOrigin",
  );
  assert.equal(
    /showToast\(\s*errMsg/.test(qcJs),
    false,
    "quick-capture.js must route errors through humanizeCaptureError instead of raw err.message",
  );
});

test("HCI guardrail: tray.ts hides raw URLs, internal English state enums, and slot fractions", () => {
  const servers = [
    {
      id: "local",
      name: "Local FDBase",
      url: "http://127.0.0.1:8080",
      hasToken: false,
      trustLevel: "standard" as const,
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    },
    {
      id: "corp",
      name: "Corp Box",
      alias: "团队工作台",
      url: "https://fdbase.corp.internal",
      hasToken: true,
      trustLevel: "standard" as const,
      createdAt: "2026-01-01T00:00:00Z",
      updatedAt: "2026-01-01T00:00:00Z",
    },
  ];
  const actions = {
    onOpenWorkbench: () => {},
    onSwitchServer: () => {},
    onToggleComputeNode: () => {},
    onQuit: () => {},
  };

  for (const locale of ["zh-CN", "en-US"]) {
    for (const computeNode of [
      { state: "connected", enabled: true, maxSlots: 4, activeSlots: 0 },
      { state: "running", enabled: true, maxSlots: 4, activeSlots: 2 },
      { state: "backoff", enabled: true, maxSlots: 4, activeSlots: 0 },
      { state: "stopped", enabled: false, maxSlots: 4, activeSlots: 0 },
    ]) {
      const menu = buildTrayMenuTemplate(
        { brandName: "FDBase", servers, activeServerId: "corp", computeNode, locale },
        actions,
      );
      const labels = collectMenuLabels(menu);
      for (const label of labels) {
        assert.equal(/https?:\/\/|127\.0\.0\.1|\b\d+\/\d+\b/.test(label), false, `Raw URL or slot ratio leaked in tray: "${label}"`);
        if (locale.startsWith("zh")) {
          assert.equal(
            /\b(connected|stopped|running|backoff|connecting|disconnected)\b/i.test(label),
            false,
            `Raw English compute state leaked in Chinese tray: "${label}"`,
          );
        }
      }
    }
  }
});

test("HCI guardrail: oidc-loopback.ts uses natural human copy without technical callback jargon", () => {
  const zhErr = renderLoopbackHtml(false, "zh-CN", "origin_mismatch");
  assert.equal(zhErr.includes("回调来源"), false, "OIDC loopback HTML must not expose 回调来源 jargon");
  const enOk = renderLoopbackHtml(true, "en-US");
  assert.ok(enOk.includes("Sign-in complete"));
});

test("HCI guardrail: launcher.js enforces L0 zero-jargon dictionary, error boundary, L2 disclosure, and valid switch", () => {
  const js = readLauncher("launcher.js");

  const dictStart = js.indexOf("const DICT = {");
  const dictEnd = js.indexOf("function tr()", dictStart);
  assert.ok(dictStart > 0 && dictEnd > dictStart, "Could not locate DICT block in launcher.js");
  const dictBlock = js.slice(dictStart, dictEnd);

  const bannedL0Terms: Array<[RegExp, string]> = [
    [/\bfdbase-edge\b/i, "fdbase-edge"],
    [/本机边车/, "本机边车"],
    [/\bsidecar\b/i, "sidecar"],
    [/\bSPKI\b/, "SPKI"],
    [/\bTLS\b/, "TLS"],
    [/\bWebSocket\b/, "WebSocket"],
    [/反向算力隧道/, "反向算力隧道"],
    [/目标空间\s*slug/, "目标空间 slug"],
    [/Watch Folder/, "Watch Folder"],
    [/\bPATH\b/, "PATH"],
    [/托管块/, "托管块"],
    [/fail-closed/i, "fail-closed"],
    [/127\.0\.0\.1:8080/, "127.0.0.1:8080"],
    [/fdb:\/\/pair/, "fdb://pair"],
    [/https:\/\/fdbase\.example\.com/, "https://fdbase.example.com"],
    [/连接本机开发服务/, "连接本机开发服务"],
  ];

  for (const [re, name] of bannedL0Terms) {
    assert.equal(re.test(dictBlock), false, `launcher.js DICT must not expose L0 jargon: ${name}`);
  }

  assert.equal(/\bHITL\b/.test(js), false, "launcher.js must not expose HITL jargon");
  assert.equal(
    /brandStageLabelEl\.textContent\s*=\s*"(PROBING|HANDSHAKE|CONNECTED|DESKTOP)"/.test(js),
    false,
    "launcher.js colophon must use localized human stage labels instead of hardcoded English states",
  );
  assert.equal(
    /showToast\(\s*err\s+instanceof\s+Error\s*\?\s*err\.message/.test(js),
    false,
    "launcher.js must route all toast errors through humanizeError()",
  );
  assert.equal(
    /\.className\s*=\s*"switch"/.test(js),
    false,
    'launcher.js must use createToneSwitch instead of broken className = "switch"',
  );
  assert.ok(js.includes("function humanizeError("), "launcher.js must define central humanizeError()");
  assert.ok(js.includes("function createL2Disclosure("), "launcher.js must define L2 disclosure helper");
  assert.equal(
    /skipped\$\{syncRes\.failed/.test(js),
    false,
    "launcher.js watch folder toast must not mix raw English 'skipped'/'failed' into Chinese UI",
  );
});
