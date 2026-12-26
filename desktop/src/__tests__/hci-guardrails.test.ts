import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import type { MenuItemConstructorOptions } from "electron";
import { FDBaseDesktopApp, type ElectronRuntimeLike } from "../main.js";
import { renderLoopbackHtml } from "../oidc-loopback.js";
import { SHELL_APP_ORIGIN, SHELL_APP_SCHEME } from "../security.js";
import { buildTrayMenuTemplate } from "../tray.js";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const launcherDir = path.join(desktopRoot, "src/launcher");
const distLauncherDir = path.join(desktopRoot, "dist/launcher");

function readLauncher(relPath: string): string {
  return fs.readFileSync(path.join(launcherDir, relPath), "utf8");
}

function listFilesWithExtRecursive(dir: string, ext: ".js" | ".ts", prefix = ""): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...listFilesWithExtRecursive(path.join(dir, entry.name), ext, rel));
    else if (entry.isFile() && entry.name.endsWith(ext) && !(ext === ".ts" && entry.name.endsWith(".d.ts"))) {
      out.push(rel);
    }
  }
  return out.sort();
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
  assert.ok(indexHtml.includes('<script type="module" src="/launcher.js"></script>'), "index.html must load native ESM launcher.js");
  assert.ok(
    indexHtml.includes("default-src 'self' fdb-app:; script-src 'self';"),
    "index.html CSP must remain strictly self-only for scripts",
  );
});

test("HCI guardrail: launcher.css obeys Tone UI v1.3 surface, typography, and motion boundaries", () => {
  const css = readLauncher("launcher.css");
  assert.equal(/border-left:\s*3px\b/.test(css), false, "launcher.css must not use thick 3px left accent stripes");
  assert.equal(css.includes(".card-icon-badge"), false, "launcher.css must not define .card-icon-badge");
  assert.equal(css.includes("-apple-system"), false, "launcher.css must use --tone-font-sans/--tone-font-display");
  assert.equal(/font-family:\s*ui-monospace/.test(css), false, "launcher.css must use --tone-font-mono");

  // Tone UI v1.3 P0-04 / P0-05 / P1-09 / P1-11 across all 3 desktop UI surfaces
  const styleSurfaces = ["launcher.css", "chrome.html", "quick-capture.html", "tone-tokens.css", "tone-theme-override.css"];
  for (const file of styleSurfaces) {
    const src = readLauncher(file);
    assert.equal(
      /#[0-9a-fA-F]{3,8}\b|%23[0-9a-fA-F]{3,6}\b/.test(src),
      false,
      `${file} must use --tone-* OKLCH tokens with zero hardcoded #hex colors`,
    );
    assert.equal(
      /transition(?:-property)?\s*:\s*all\b/.test(src),
      false,
      `${file} must never use transition: all (P1-09)`,
    );
    assert.equal(
      /backdrop-filter\s*:/.test(src),
      false,
      `${file} must keep opaque paper surfaces with zero backdrop-filter on UI panels/bars/pills (P0-04)`,
    );
  }

  for (const file of ["launcher.css", "chrome.html", "quick-capture.html"]) {
    const src = readLauncher(file);
    assert.ok(
      src.includes("@supports (corner-shape: squircle)"),
      `${file} must provide G2 @supports (corner-shape: squircle) rules (P0-04)`,
    );
    assert.ok(
      src.includes("superellipse(1.75)"),
      `${file} must use superellipse(1.75) G2 squircles on controls/cards (P0-04)`,
    );
  }

  // Standalone self-contained Tone UI v1.3 assets must be bundled into dist/launcher/
  for (const asset of [
    "tone-tokens.css",
    "tone-theme-override.css",
    "fabric-motion.css",
    "brand-hero-light.jpg",
    "brand-hero-dark.jpg",
  ]) {
    assert.equal(
      fs.existsSync(path.join(distLauncherDir, asset)),
      true,
      `dist/launcher/${asset} must be bundled in standalone desktop builds`,
    );
  }

  // CJK IME Enter guard across all 3 desktop TS surfaces (P1-11)
  for (const tsFile of ["launcher.ts", "chrome.ts", "quick-capture.ts"]) {
    const js = readLauncher(tsFile);
    assert.ok(js.includes("isComposing"), `${tsFile} must guard Enter with e.isComposing (P1-11)`);
    assert.ok(js.includes("keyCode === 229"), `${tsFile} must guard legacy CJK IME keyCode === 229 (P1-11)`);
  }
});

test("HCI guardrail: chrome.ts & quick-capture.ts have zero runtime style injection, zero idle pill noise, and humanized errors", () => {
  const chromeJs = readLauncher("chrome.ts");
  const qcJs = readLauncher("quick-capture.ts");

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

test("HCI guardrail: launcher ESM modules enforce L0 zero-jargon dictionary, error boundary, L2 disclosure, and valid switch", () => {
  const allLauncherJsFiles = listFilesWithExtRecursive(launcherDir, ".ts");
  assert.equal(listFilesWithExtRecursive(launcherDir, ".js").length, 0, "src/launcher must have zero legacy .js files");
  assert.ok(allLauncherJsFiles.includes("launcher.ts"));
  assert.ok(allLauncherJsFiles.includes("modules/i18n.ts"));
  assert.ok(allLauncherJsFiles.includes("modules/error-humanizer.ts"));
  assert.ok(allLauncherJsFiles.includes("modules/disclosure.ts"));
  assert.ok(allLauncherJsFiles.includes("modules/prefs-view.ts"));

  const i18nJs = readLauncher("modules/i18n.ts");
  const dictStart = i18nJs.indexOf("export const DICT = {");
  const dictEnd = i18nJs.indexOf("export function tr()", dictStart);
  assert.ok(dictStart > 0 && dictEnd > dictStart, "Could not locate DICT block in modules/i18n.js");
  const dictBlock = i18nJs.slice(dictStart, dictEnd);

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
    assert.equal(re.test(dictBlock), false, `modules/i18n.js DICT must not expose L0 jargon: ${name}`);
  }

  for (const rel of allLauncherJsFiles) {
    const content = readLauncher(rel);
    assert.equal(/\bHITL\b/.test(content), false, `${rel} must not expose HITL jargon`);
    assert.equal(/\bisZhUI\b/.test(content), false, `${rel} must use modules/i18n.js DICT instead of inline isZhUI`);
    assert.equal(
      /brandStageLabelEl\.textContent\s*=\s*"(PROBING|HANDSHAKE|CONNECTED|DESKTOP)"/.test(content),
      false,
      `${rel} colophon must use localized human stage labels`,
    );
    assert.equal(
      /showToast\(\s*err\s+instanceof\s+Error\s*\?\s*err\.message/.test(content),
      false,
      `${rel} must route all toast errors through humanizeError()`,
    );
    assert.equal(
      /\.className\s*=\s*"switch"/.test(content),
      false,
      `${rel} must use createToneSwitch instead of broken className = "switch"`,
    );
    assert.equal(
      /skipped\$\{syncRes\.failed/.test(content),
      false,
      `${rel} watch folder toast must not mix raw English 'skipped'/'failed' into Chinese UI`,
    );
  }

  assert.ok(readLauncher("modules/error-humanizer.ts").includes("export function humanizeError("));
  assert.ok(readLauncher("modules/disclosure.ts").includes("export function createL2Disclosure("));
  assert.ok(readLauncher("modules/prefs-view.ts").includes("navGroupDaily") && readLauncher("modules/prefs-view.ts").includes("navGroupAdvanced"));
});

test("HCI guardrail: Preferences v1.3 shell enforces seamless sidebar, 660px width, pure-token theme cards & zero #hex", () => {
  const indexHtml = readLauncher("index.html");
  const css = readLauncher("launcher.css");
  const tokensCss = readLauncher("tone-tokens.css");
  const overrideCss = readLauncher("tone-theme-override.css");

  assert.ok(indexHtml.includes('id="prefs-search-input"'), "index.html must include live Settings search input");
  assert.ok(indexHtml.includes('id="prefs-search-results"'), "index.html must include Settings search results container");
  assert.ok(/main#shell-main\.prefs-mode\s*\{[^}]*top:\s*0/.test(css), "prefs-mode must extend seamlessly to top: 0 without double-topbar seam");
  assert.ok(/\.prefs-pane\s*\{[^}]*max-width:\s*660px/.test(css), ".prefs-pane must constrain reading width to 660px");
  assert.ok(css.includes(".theme-cards-grid") && css.includes(".theme-preview-window"), "launcher.css must define pure-CSS miniature theme preview cards");
  assert.ok(css.includes(".health-strip") && css.includes(".shortcut-list"), "launcher.css must define calm health strip and borderless shortcut list");
  assert.equal(css.includes(".shortcut-grid"), false, "launcher.css must replace heavy bordered .shortcut-grid with borderless .shortcut-list");
  assert.ok(css.includes(".settings-row.pref-section-highlight"), "launcher.css must provide inset highlight for rows inside overflow:hidden groups");
  assert.ok(css.includes('.theme-card[aria-checked="true"]:focus-visible'), "selected theme card must preserve :focus-visible ring (P1-11)");
  assert.equal(/max-width:\s*760px[\s\S]*body\.platform-nonmac\s+\.prefs-sidebar\s*\{\s*padding-top:\s*10px/.test(css), false, "narrow non-mac sidebar must clear fixed 46px topbar");
  assert.ok(tokensCss.includes('[data-theme="light"]'), "tone-tokens.css must scope [data-theme=\"light\"] tokens for miniature theme cards");
  assert.ok(overrideCss.includes('[data-theme="light"]'), "tone-theme-override.css must scope [data-theme=\"light\"] accent tokens");

  // Issue #17 extreme Tone UI v1.3 polish invariants
  const i18nJs = readLauncher("modules/i18n.ts");
  const prefsJs = readLauncher("modules/prefs-view.ts");
  const qcHtml = readLauncher("quick-capture.html");
  assert.equal(/topbarPair:\s*""/.test(i18nJs) && /topbarOffline:\s*""/.test(i18nJs), true, "Split-stage pair/offline views must keep #topbar-title empty");
  assert.ok(css.includes(".topbar-title:empty"), "Empty #topbar-title must collapse completely");
  assert.ok(prefsJs.includes("servers.length > 1"), "Capabilities tab must omit target workspace selector when servers.length <= 1");
  assert.ok(prefsJs.includes("notice-action-btn") && i18nJs.includes("signInToWorkspace"), "NODE_UNBOUND notice bar must provide an actionable Sign in CTA");
  assert.ok(css.includes("@media (max-width: 960px)"), "launcher.css must handle narrow 760px-960px Preferences windows without header collision");
  assert.ok(css.includes("body.prefs-mode.has-scroll .shell-topbar"), "Preferences topbar must render a solid hairline divider only when scrolled (has-scroll)");
  assert.ok(css.includes("scroll-behavior: smooth"), ".prefs-content must scroll smoothly with reduced-motion override");
  assert.ok(css.includes("color: var(--tone-warning-ink)") && css.includes("color: var(--tone-danger-ink)"), "Semantic badges must use WCAG AA --tone-*-ink tokens");
  assert.ok(qcHtml.includes("color: var(--tone-success-ink)") && qcHtml.includes("color: var(--tone-danger-ink)"), "Quick Capture toast must use WCAG AA --tone-*-ink tokens");
});

test("Security & ESM integrity: fdb-app:// supports same-origin corsEnabled without wildcard ACAO, and all dist ESM imports resolve", async () => {
  const mainTs = fs.readFileSync(path.join(desktopRoot, "src/main.ts"), "utf8");
  assert.ok(
    /scheme:\s*SHELL_APP_SCHEME[\s\S]*corsEnabled:\s*true/.test(mainTs),
    "main.ts must register fdb-app:// with corsEnabled: true for same-origin ESM",
  );
  assert.equal(
    /Access-Control-Allow-Origin/i.test(mainTs),
    false,
    "main.ts must NEVER emit Access-Control-Allow-Origin headers (strict same-origin only)",
  );

  // Verify every relative ESM import in dist/launcher/ resolves to a real file on disk
  const distFiles = listFilesWithExtRecursive(distLauncherDir, ".js");
  assert.ok(distFiles.includes("launcher.js"), "dist/launcher/launcher.js must exist");
  assert.ok(distFiles.includes("modules/i18n.js"), "dist/launcher/modules/i18n.js must exist");
  const importRe = /\bfrom\s+["'](\.[^"']+)["']/g;
  let importCount = 0;
  for (const rel of distFiles) {
    const absFile = path.join(distLauncherDir, rel);
    const src = fs.readFileSync(absFile, "utf8");
    for (const match of src.matchAll(importRe)) {
      importCount++;
      const targetPath = path.resolve(path.dirname(absFile), match[1]!);
      assert.equal(fs.existsSync(targetPath), true, `Broken ESM import in dist/launcher/${rel}: ${match[1]}`);
    }
  }
  assert.ok(importCount >= 8, `Expected modular ESM imports across launcher, found ${importCount}`);

  // Exercise the actual fdb-app:// protocol handler registered by FDBaseDesktopApp
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "fdbase-shell-proto-"));
  try {
    const captured: { handler: ((req: Request) => Response | Promise<Response>) | null } = { handler: null };
    let readyResolve!: () => void;
    const mockRuntime: ElectronRuntimeLike = {
      app: {
        requestSingleInstanceLock: () => true,
        setAsDefaultProtocolClient: () => true,
        whenReady: () => new Promise<void>((r) => { readyResolve = r; }),
        getPath: () => userDataDir,
        getVersion: () => "0.3.0",
        setName: () => {},
        quit: () => {},
        on: () => {},
      },
      BrowserWindow: class {} as never,
      BaseWindow: class {
        readonly contentView = { addChildView() {}, removeChildView() {} };
        getContentBounds() { return { x: 0, y: 0, width: 1360, height: 860 }; }
        show() {} hide() {} focus() {} restore() {} isMinimized() { return false; } isDestroyed() { return false; }
        setTitle() {} setBackgroundColor() {} on() { return this; }
      } as never,
      WebContentsView: class {
        readonly webContents = {
          id: 1,
          loadURL: async () => {},
          getURL: () => `${SHELL_APP_ORIGIN}/`,
          send: () => {},
          setWindowOpenHandler: () => {},
          on: () => {},
          isDestroyed: () => false,
          close: () => {},
        };
        setBounds() {}
      } as never,
      protocol: {
        handle: (scheme, fn) => {
          if (scheme === SHELL_APP_SCHEME) captured.handler = fn;
        },
      },
      session: { fromPartition: () => ({ protocol: { handle: () => {} } }) },
      Menu: { buildFromTemplate: (items) => ({ items }) },
      Tray: class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} } as never,
      nativeImage: { createEmpty: () => ({ isEmpty: () => true }) },
      nativeTheme: { shouldUseDarkColors: false },
      shell: { openExternal: async () => {} },
      ipcMain: { handle: () => {} },
    };

    const app = new FDBaseDesktopApp(mockRuntime, {
      userDataDir,
      launcherDir: distLauncherDir,
      disableEdgeSidecar: true,
      autoUpdater: { quitAndInstall: () => {} },
    });
    app.start();
    readyResolve();
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(captured.handler, "fdb-app:// protocol handler must be registered");
    const invokeShell = captured.handler;

    const okRes = await invokeShell(new Request(`${SHELL_APP_ORIGIN}/modules/i18n.js`));
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("content-type"), "application/javascript; charset=utf-8");
    assert.equal(okRes.headers.get("access-control-allow-origin"), null, "Must never emit ACAO header");

    const wrongOriginRes = await invokeShell(new Request("fdb-app://evil/modules/i18n.js"));
    assert.equal(wrongOriginRes.status, 403, "Non-shell fdb-app host must be rejected with 403");

    const traversalRes = await invokeShell(new Request(`${SHELL_APP_ORIGIN}/..%2fpackage.json`));
    assert.equal(traversalRes.status, 403, "Raw .. traversal must be rejected with 403");

    const normalizedEscapeRes = await invokeShell(new Request(`${SHELL_APP_ORIGIN}/../package.json`));
    assert.ok(
      normalizedEscapeRes.status === 403 || normalizedEscapeRes.status === 404,
      "Normalized traversal must never escape launcherDir",
    );
  } finally {
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});

test("HCI guardrail: main/oidc/preload IPC uses structured errorCode & zero hardcoded English UI strings", async () => {
  const mainTs = fs.readFileSync(path.join(desktopRoot, "src/main.ts"), "utf8");
  const oidcTs = fs.readFileSync(path.join(desktopRoot, "src/oidc-loopback.ts"), "utf8");
  const qcJs = readLauncher("quick-capture.ts");

  const forbiddenMainLiterals = [
    '"No active server configured"',
    'message: "Saved"',
    '"Edge sidecar unavailable"',
    '"Native audio engine unavailable"',
    '"URL must belong to active server origin"',
    '"Upload retry requires active meeting transcription upload"',
    'label: "Preferences…"',
  ];
  for (const lit of forbiddenMainLiterals) {
    assert.equal(mainTs.includes(lit), false, `main.ts must return/localize structured codes instead of ${lit}`);
  }

  for (const lit of ['"Invalid OIDC provider slug"', '"OIDC sign-in timed out"', '"OIDC callback origin mismatch"']) {
    assert.equal(oidcTs.includes(lit), false, `oidc-loopback.ts must return structured errorCode instead of ${lit}`);
  }

  assert.ok(qcJs.includes("CAPTURE_ERROR_CODE_MAP"), "quick-capture.js must map structured errorCode");
  assert.ok(qcJs.includes('code === "SAVED"'), "quick-capture.js must map structured result code SAVED");

  // Dynamically import dist/launcher ESM modules under minimal browser globals to verify O(1) errorCode mapping
  const prevWindow = (globalThis as Record<string, unknown>).window;
  const prevNavigator = (globalThis as Record<string, unknown>).navigator;
  (globalThis as Record<string, unknown>).window = { localStorage: { getItem: () => "zh", setItem: () => {} } };
  Object.defineProperty(globalThis, "navigator", { value: { language: "zh-CN" }, configurable: true });
  try {
    const { setLocalePrefState } = (await import(
      new URL("../launcher/modules/i18n.js", import.meta.url).href
    )) as { setLocalePrefState: (pref: string) => string };
    const { extractErrorCode, humanizeError } = (await import(
      new URL("../launcher/modules/error-humanizer.js", import.meta.url).href
    )) as {
      extractErrorCode: (err: unknown) => string;
      humanizeError: (err: unknown, fallback?: string) => string;
    };

    setLocalePrefState("zh");
    assert.equal(extractErrorCode({ errorCode: "NO_ACTIVE_SERVER" }), "NO_ACTIVE_SERVER");
    assert.equal(
      extractErrorCode(new Error("Error invoking remote method 'fdbase:audio:start': Error: [AUDIO_UNAVAILABLE]")),
      "AUDIO_UNAVAILABLE",
    );
    assert.equal(humanizeError({ errorCode: "NO_ACTIVE_SERVER" }), "请先连接一个工作台后再试");
    assert.equal(
      humanizeError(new Error("Error invoking remote method 'fdbase:shell:watch-folders:sync-now': Error: [EDGE_UNAVAILABLE]")),
      "本机助手服务正在启动中，请稍后重试",
    );
    assert.equal(humanizeError({ errorCode: "HTTP_502" }), "工作台暂时无法响应");
    assert.equal(humanizeError(new Error("[INVALID_URL] bad")), "工作台地址格式有误，请检查后重试");

    setLocalePrefState("en");
    assert.equal(humanizeError({ errorCode: "EDGE_UNAVAILABLE" }), "Local assistant service is starting — please try again shortly");
    assert.equal(humanizeError({ errorCode: "ORIGIN_MISMATCH" }), "Target address does not match the active workspace");
  } finally {
    if (prevWindow === undefined) delete (globalThis as Record<string, unknown>).window;
    else (globalThis as Record<string, unknown>).window = prevWindow;
    if (prevNavigator !== undefined) Object.defineProperty(globalThis, "navigator", { value: prevNavigator, configurable: true });
  }

  const css = readLauncher("launcher.css");
  assert.ok(css.includes(".workspace-editor .segmented"), "Workspace editor segmented control must define crisp card contrast on subtle drawer");
  assert.ok(css.includes(".trust-option") && css.includes("border: 1px solid var(--tone-border)"), "Unselected trust option card must keep a visible hairline border");
  assert.ok(css.includes('.trust-option[aria-pressed="true"]:focus-visible'), "Selected trust option card must preserve --tone-shadow-focus ring (P1-11)");

  const afterPack = fs.readFileSync(path.join(desktopRoot, "scripts/after-pack.mjs"), "utf8");
  assert.ok(afterPack.includes('identity !== "-"'), "after-pack.mjs must route ad-hoc '-' identity to ad-hoc codesign without hardened runtime");
});
