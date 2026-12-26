import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

// Lightweight, strict in-memory DOM shim with a hard XSS sink trap (any write to
// innerHTML / outerHTML / insertAdjacentHTML immediately throws an AssertionError).
class FakeClassList {
  private readonly tokens = new Set<string>();
  private readonly onChange: () => void;
  constructor(onChange: () => void) { this.onChange = onChange; }
  syncFrom(className: string): void {
    this.tokens.clear();
    for (const part of className.split(/\s+/)) if (part) this.tokens.add(part);
  }
  toString(): string { return [...this.tokens].join(" "); }
  add(...names: string[]): void { for (const n of names) if (n) this.tokens.add(n); this.onChange(); }
  remove(...names: string[]): void { for (const n of names) this.tokens.delete(n); this.onChange(); }
  contains(name: string): boolean { return this.tokens.has(name); }
  toggle(name: string, force?: boolean): boolean {
    const next = force === undefined ? !this.tokens.has(name) : Boolean(force);
    if (next) this.tokens.add(name); else this.tokens.delete(name);
    this.onChange();
    return next;
  }
}

class FakeNode {
  readonly nodeType: number;
  parentNode: FakeNode | null = null;
  readonly childNodes: FakeNode[] = [];
  protected rawText = "";

  constructor(nodeType: number, text = "") {
    this.nodeType = nodeType;
    this.rawText = text;
  }

  get textContent(): string {
    if (this.nodeType === 3) return this.rawText;
    return this.childNodes.map((c) => c.textContent).join("");
  }

  set textContent(v: string) {
    if (this.nodeType === 3) { this.rawText = String(v ?? ""); return; }
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes.length = 0;
    const s = String(v ?? "");
    if (s) this.appendChild(new FakeNode(3, s));
  }

  appendChild<T extends FakeNode>(child: T): T {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  removeChild<T extends FakeNode>(child: T): T {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) { this.childNodes.splice(idx, 1); child.parentNode = null; }
    return child;
  }
}

class FakeElement extends FakeNode {
  readonly tagName: string;
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(e: any) => void>>();
  readonly style: Record<string, string | ((k: string, v: string) => void)> = {
    setProperty: (k: string, v: string) => { this.style[k] = v; },
  };
  readonly classList: FakeClassList;
  private _id = "";
  private _className = "";
  value = "";
  placeholder = "";
  title = "";
  disabled = false;
  type = "";
  scrollTop = 0;
  offsetWidth = 80;
  offsetLeft = 0;
  onclick: ((e: any) => void) | null = null;
  private readonly doc: FakeDocument;

  constructor(tagName: string, doc: FakeDocument) {
    super(1);
    this.tagName = tagName.toUpperCase();
    this.doc = doc;
    this.classList = new FakeClassList(() => { this._className = this.classList.toString(); });
  }

  get id(): string { return this._id; }
  set id(v: string) {
    if (this._id) this.doc.unregisterId(this._id, this);
    this._id = String(v);
    if (this._id) this.doc.registerId(this._id, this);
  }

  get className(): string { return this._className; }
  set className(v: string) { this._className = String(v ?? ""); this.classList.syncFrom(this._className); }

  // Strict DOM XSS trap: launcher must NEVER touch HTML injection sinks.
  get innerHTML(): string { throw new assert.AssertionError({ message: `DOM XSS violation: read innerHTML on <${this.tagName}>` }); }
  set innerHTML(_v: string) { throw new assert.AssertionError({ message: `DOM XSS violation: write innerHTML on <${this.tagName}>` }); }
  get outerHTML(): string { throw new assert.AssertionError({ message: `DOM XSS violation: read outerHTML on <${this.tagName}>` }); }
  set outerHTML(_v: string) { throw new assert.AssertionError({ message: `DOM XSS violation: write outerHTML on <${this.tagName}>` }); }
  insertAdjacentHTML(): never { throw new assert.AssertionError({ message: `DOM XSS violation: insertAdjacentHTML on <${this.tagName}>` }); }

  setAttribute(k: string, v: string): void {
    const val = String(v);
    if (k === "id") { this.id = val; return; }
    if (k === "class") { this.className = val; return; }
    this.attributes.set(k, val);
  }
  getAttribute(k: string): string | null {
    if (k === "id") return this._id || null;
    if (k === "class") return this._className || null;
    return this.attributes.get(k) ?? null;
  }
  removeAttribute(k: string): void { this.attributes.delete(k); }

  addEventListener(type: string, fn: (e: any) => void): void {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type)!.push(fn);
  }
  dispatchEvent(ev: Record<string, unknown>): void {
    const type = String(ev["type"] ?? "");
    const e = { preventDefault() {}, stopPropagation() {}, ...ev };
    if (type === "click" && typeof this.onclick === "function") this.onclick(e);
    for (const fn of this.listeners.get(type) ?? []) fn(e);
  }
  click(): void { if (!this.disabled) this.dispatchEvent({ type: "click" }); }
  focus(): void { this.doc.activeElement = this; this.dispatchEvent({ type: "focus" }); }
  blur(): void { if (this.doc.activeElement === this) this.doc.activeElement = this.doc.body; this.dispatchEvent({ type: "blur" }); }
  select(): void {}

  matchesSelector(sel: string): boolean {
    if (sel.startsWith("#")) return this._id === sel.slice(1);
    const attrMatch = sel.match(/^\.([A-Za-z0-9_-]+)\[([^=\]]+)="([^"]*)"\]$/);
    if (attrMatch) return this.classList.contains(attrMatch[1]!) && this.getAttribute(attrMatch[2]!) === attrMatch[3]!;
    if (sel.startsWith(".")) return this.classList.contains(sel.slice(1));
    return this.tagName === sel.toUpperCase();
  }

  querySelectorAll(sel: string): FakeElement[] {
    const out: FakeElement[] = [];
    const walk = (n: FakeNode) => {
      for (const c of n.childNodes) {
        if (c instanceof FakeElement) {
          if (c.matchesSelector(sel)) out.push(c);
          walk(c);
        }
      }
    };
    walk(this);
    return out;
  }

  querySelector(sel: string): FakeElement | null { return this.querySelectorAll(sel)[0] ?? null; }
}

class FakeDocument {
  readonly documentElement: FakeElement;
  readonly body: FakeElement;
  activeElement: FakeElement;
  private readonly idMap = new Map<string, FakeElement>();
  private readonly listeners = new Map<string, Array<(e: any) => void>>();

  constructor() {
    this.documentElement = new FakeElement("html", this);
    this.body = new FakeElement("body", this);
    this.documentElement.appendChild(this.body);
    this.activeElement = this.body;
  }

  registerId(id: string, el: FakeElement): void { this.idMap.set(id, el); }
  unregisterId(id: string, el: FakeElement): void { if (this.idMap.get(id) === el) this.idMap.delete(id); }
  createElement(tag: string): FakeElement { return new FakeElement(tag, this); }
  createElementNS(_ns: string, tag: string): FakeElement { return new FakeElement(tag, this); }
  createTextNode(text: string): FakeNode { return new FakeNode(3, text); }
  getElementById(id: string): FakeElement | null { return this.idMap.get(id) ?? null; }
  querySelectorAll(sel: string): FakeElement[] { return this.documentElement.querySelectorAll(sel); }
  querySelector(sel: string): FakeElement | null { return this.documentElement.querySelector(sel); }
  addEventListener(type: string, fn: (e: any) => void): void {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type)!.push(fn);
  }
  dispatchEvent(ev: Record<string, unknown>): void {
    const type = String(ev["type"] ?? "");
    const e = { preventDefault() {}, stopPropagation() {}, ...ev };
    for (const fn of this.listeners.get(type) ?? []) fn(e);
  }
  execCommand(): boolean { return true; }
  write(): never { throw new assert.AssertionError({ message: "DOM XSS violation: document.write called" }); }
}

function populateLauncherDom(doc: FakeDocument): void {
  const mk = (tag: string, id: string, cls = ""): FakeElement => {
    const el = doc.createElement(tag);
    if (id) el.id = id;
    if (cls) el.className = cls;
    return el;
  };
  const ids: Array<[string, string, string?]> = [
    ["main", "shell-main"], ["div", "stage-pane"], ["aside", "brand-panel"], ["svg", "brand-fdbase-mark"],
    ["svg", "card-fdbase-mark"], ["span", "brand-stage-label"], ["button", "brand-version-btn"], ["span", "brand-version"],
    ["span", "topbar-title"], ["button", "topbar-return-btn", "hidden"], ["button", "topbar-prefs-btn", "hidden"],
    ["button", "topbar-launcher-btn", "hidden"], ["button", "topbar-done-btn", "hidden"],
    ["section", "view-launcher"], ["section", "view-pair", "hidden"], ["section", "view-offline", "hidden"],
    ["section", "view-preferences", "hidden"], ["h1", "launcher-title"],
    ["div", "connect-form-stage"], ["div", "connect-ritual", "hidden"], ["div", "ritual-title"], ["div", "ritual-host"],
    ["button", "ritual-cancel-btn"], ["ol", "ritual-steps"],
    ["div", "launcher-mode-seg"], ["span", "launcher-mode-thumb"], ["button", "mode-url-btn"], ["button", "mode-personal-btn"], ["button", "mode-pair-btn"],
    ["div", "personal-panel", "hidden"],
    ["label", "connect-field-label"], ["div", "connect-input-shell"], ["span", "connect-input-icon"],
    ["input", "server-url"], ["button", "server-url-clear", "hidden"], ["form", "connect-form"],
    ["button", "connect-btn"], ["span", "connect-btn-icon"], ["span", "connect-btn-label"],
    ["div", "probe-status", "hidden"], ["span", "probe-dot"], ["span", "probe-text"], ["span", "probe-meta", "hidden"],
    ["div", "probe-diagnostic", "hidden"],
    ["div", "local-section", "hidden"], ["span", "local-section-label"], ["span", "local-section-hint"], ["div", "local-candidates"],
    ["div", "servers-section", "hidden"], ["div", "empty-guide", "hidden"], ["div", "toast-host"],
    ["h1", "pair-title"], ["p", "pair-subtitle"], ["div", "pair-kv"], ["div", "pair-fp-wrap", "hidden"],
    ["div", "pair-status", "hidden"], ["span", "pair-dot"], ["span", "pair-text"],
    ["button", "pair-cancel-btn"], ["button", "pair-confirm-btn"],
    ["h1", "offline-title"], ["p", "offline-subtitle"], ["div", "offline-kv"], ["div", "offline-reason-wrap", "hidden"],
    ["span", "offline-dot"], ["span", "offline-text"], ["button", "offline-pause-btn"],
    ["div", "offline-extra-actions"], ["button", "offline-prefs-btn"], ["button", "offline-switch-btn"], ["button", "offline-retry-btn"],
    ["nav", "prefs-nav"], ["input", "prefs-search-input"], ["kbd", "prefs-search-kbd"],
    ["button", "prefs-search-clear", "hidden"], ["div", "prefs-search-results", "hidden"],
    ["div", "prefs-sidebar-ver"], ["div", "prefs-content"],
    ["div", "prefs-panel-servers"], ["div", "prefs-panel-capabilities", "hidden"],
    ["div", "prefs-panel-engines", "hidden"], ["div", "prefs-panel-companion", "hidden"], ["div", "prefs-panel-general", "hidden"],
    ["button", "prefs-add-server-btn"],
  ];
  const prefsChildIds = new Set([
    "prefs-nav", "prefs-search-input", "prefs-search-kbd", "prefs-search-clear", "prefs-search-results",
    "prefs-sidebar-ver", "prefs-content", "prefs-panel-servers", "prefs-panel-capabilities",
    "prefs-panel-engines", "prefs-panel-companion", "prefs-panel-general",
  ]);
  for (const [tag, id, cls] of ids) {
    const node = mk(tag, id, cls ?? "");
    const prefsRoot = prefsChildIds.has(id) ? doc.getElementById("view-preferences") : null;
    (prefsRoot ?? doc.body).appendChild(node);
  }

  const stepsEl = doc.getElementById("ritual-steps")!;
  for (let i = 0; i < 3; i++) {
    const li = doc.createElement("li");
    li.className = "ritual-step";
    li.setAttribute("data-step", String(i));
    const ind = doc.createElement("span");
    ind.className = "ritual-step-indicator";
    const lbl = doc.createElement("span");
    lbl.id = `ritual-step-${i}`;
    li.appendChild(ind);
    li.appendChild(lbl);
    stepsEl.appendChild(li);
  }
}

async function waitUntil(pred: () => boolean, timeoutMs = 1500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!pred()) {
    if (Date.now() >= deadline) throw new Error("waitUntil timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("Launcher modules: URL normalization/validation, pair link detection, error humanizer & disclosure DOM XSS safety", async () => {
  const prevWin = (globalThis as Record<string, unknown>)["window"];
  const prevNav = (globalThis as Record<string, unknown>)["navigator"];
  const prevDoc = (globalThis as Record<string, unknown>)["document"];
  const storage = new Map<string, string>();
  const doc = new FakeDocument();

  (globalThis as Record<string, unknown>)["window"] = {
    localStorage: { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => storage.set(k, v) },
  };
  Object.defineProperty(globalThis, "navigator", { value: { language: "en-US" }, configurable: true });
  (globalThis as Record<string, unknown>)["document"] = doc;

  try {
    const i18n = await import(new URL("../launcher/modules/i18n.js", import.meta.url).href) as Record<string, any>;
    const errMod = await import(new URL("../launcher/modules/error-humanizer.js", import.meta.url).href) as Record<string, any>;
    const disc = await import(new URL("../launcher/modules/disclosure.js", import.meta.url).href) as Record<string, any>;

    // 1. normalizeInputUrl: scheme defaults, canonical origin, and strict rejection of unsafe/malformed inputs
    assert.equal(i18n.normalizeInputUrl("workspace.company.com"), "https://workspace.company.com");
    assert.equal(i18n.normalizeInputUrl("https://workspace.company.com:443/spaces/demo/"), "https://workspace.company.com");
    assert.equal(i18n.normalizeInputUrl("127.0.0.1:8080"), "http://127.0.0.1:8080");
    assert.equal(i18n.normalizeInputUrl("localhost:18080/health"), "http://localhost:18080");
    assert.equal(i18n.normalizeInputUrl("[::1]:8080"), "http://[::1]:8080");
    assert.equal(i18n.normalizeInputUrl("192.168.1.42:8080"), "https://192.168.1.42:8080");
    assert.equal(i18n.normalizeInputUrl("http://192.168.1.42:8080/"), "http://192.168.1.42:8080");

    for (const bad of [
      "", "   ", "javascript:alert(1)", "JAVASCRIPT:void(0)", "data:text/html,<script>alert(1)</script>",
      "file:///etc/passwd", "smb://attacker/share", "vbscript:msgbox(1)", "ftp://files.example.com",
      "https://user:pass@workspace.example.com", "https://workspace.example.com\r\nX-Inject: 1",
      "https://workspace.example.com\0evil", "not a valid host name",
    ]) {
      assert.equal(i18n.normalizeInputUrl(bad), "", `normalizeInputUrl must reject: ${JSON.stringify(bad)}`);
    }

    // 2. isPairDeepLinkInput matches both fdb://pair? and fdb://pair/? and rejects spoofs
    assert.equal(i18n.isPairDeepLinkInput("fdb://pair?origin=https://box.example.com&code=ABCD"), true);
    assert.equal(i18n.isPairDeepLinkInput("fdb://pair/?origin=https://box.example.com"), true);
    assert.equal(i18n.isPairDeepLinkInput("FDB://PAIR?origin=https://box.example.com"), true);
    assert.equal(i18n.isPairDeepLinkInput("fdbase://pair?origin=https://box.example.com"), false);
    assert.equal(i18n.isPairDeepLinkInput("fdb://sales/vfs/file/1"), false);

    // 3. Error humanizer maps every structured error code & raw fallback across EN/ZH without leaking raw jargon
    i18n.setLocalePrefState("en");
    assert.equal(errMod.formatProbeDiagnostic({ status: "not_fdbase" }), i18n.DICT.en.errNotFdbase);
    assert.equal(errMod.formatProbeDiagnostic({ errorCode: "ECONNREFUSED" }), i18n.DICT.en.errRefused);
    assert.equal(errMod.formatProbeDiagnostic({ errorCode: "ENOTFOUND" }), i18n.DICT.en.errDns);
    assert.equal(errMod.formatProbeDiagnostic({ errorCode: "TIMEOUT" }), i18n.DICT.en.errTimeout);
    assert.equal(errMod.formatProbeDiagnostic({ errorCode: "CERT_SELF_SIGNED" }), i18n.DICT.en.errCertSelfSigned);
    assert.equal(errMod.formatProbeDiagnostic({ errorCode: "HTTP_502" }), i18n.DICT.en.errHttpPrefix);
    assert.equal(errMod.describeOfflineReason("ERR_CERT_AUTHORITY_INVALID").isCert, true);
    assert.equal(errMod.describeOfflineReason("ERR_CONNECTION_REFUSED").human, i18n.DICT.en.errRefused);
    assert.equal(errMod.describeOfflineReason("ERR_NAME_NOT_RESOLVED").human, i18n.DICT.en.errDns);
    assert.equal(errMod.describeOfflineReason("ERR_TIMED_OUT").human, i18n.DICT.en.errTimeout);

    i18n.setLocalePrefState("zh");
    assert.equal(errMod.humanizeError({ errorCode: "PAIR_FAILED" }), i18n.DICT.zh.errPairFailed);
    assert.equal(errMod.humanizeError("raw ETIMEDOUT failure"), i18n.DICT.zh.errTimeout);
    assert.equal(errMod.humanizeError("totally unknown internal stack trace"), i18n.DICT.zh.actionFailed);

    // 4. Disclosure helpers render XSS payloads strictly as textContent (zero innerHTML sinks) & revert failed switch
    const xss = '<img src=x onerror="alert(1)">';
    const kvBox = doc.createElement("div");
    disc.appendKvRow(kvBox, xss, xss, { mono: true });
    assert.equal(kvBox.textContent, `${xss}${xss}`);
    assert.equal(kvBox.querySelector("img"), null, "XSS payload must remain inert text, never parsed as HTML");

    const l2 = disc.createL2Disclosure("Details", (body: FakeElement) => {
      const p = doc.createElement("p");
      p.textContent = xss;
      body.appendChild(p);
    });
    assert.equal(l2.querySelector("img"), null);

    let toastMsg = "";
    const sw = disc.createToneSwitch(
      false,
      "Toggle",
      async () => { throw new Error("[EDGE_UNAVAILABLE] down"); },
      (msg: string) => { toastMsg = msg; },
    );
    sw.click();
    await waitUntil(() => !sw.disabled);
    assert.equal(sw.getAttribute("aria-checked"), "false", "Failed switch must roll back aria-checked");
    assert.equal(toastMsg, i18n.DICT.zh.errEdgeUnavailable);
    i18n.setLocalePrefState("en");
  } finally {
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>)["window"];
    else (globalThis as Record<string, unknown>)["window"] = prevWin;
    if (prevNav !== undefined) Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>)["document"];
    else (globalThis as Record<string, unknown>)["document"] = prevDoc;
  }
});

test("Launcher DOM E2E: probe states, cert trust & pin, server dedup/switch/delete, offline/retry, pair flow & zero-innerHTML XSS safety", async () => {
  const prevWin = (globalThis as Record<string, unknown>)["window"];
  const prevNav = (globalThis as Record<string, unknown>)["navigator"];
  const prevDoc = (globalThis as Record<string, unknown>)["document"];
  const prevRaf = (globalThis as Record<string, unknown>)["requestAnimationFrame"];

  const doc = new FakeDocument();
  populateLauncherDom(doc);

  const xssName = '<script>alert("xss")</script><img src=x onerror=alert(2)>';
  let serversState: Array<Record<string, any>> = [
    { id: "srv-1", name: xssName, url: "https://alpha.example.com", trustLevel: "standard", hasToken: false },
    { id: "srv-local", name: "Local FDBase", url: "http://127.0.0.1:8080", trustLevel: "standard", hasToken: false },
  ];
  let activeId: string | null = "srv-1";
  const localCandidates = [
    // Duplicate of srv-local -> MUST be deduplicated out of local-candidates!
    { ok: true, reachable: true, healthy: true, url: "http://127.0.0.1:8080", brandName: "Local FDBase", version: "0.3.0", latencyMs: 2 },
    // Unsaved second local server -> MUST appear in local-candidates!
    { ok: true, reachable: true, healthy: true, url: "http://127.0.0.1:18080", brandName: xssName, version: "0.3.0", latencyMs: 3 },
  ];

  const hooks: { routeCb: ((r: { path: string; tab?: string }) => void) | null; updateCb: ((st: any) => void) | null } = { routeCb: null, updateCb: null };
  let probeHandler: (target: string, opts?: any) => Promise<any> = async (target) => ({
    ok: true, reachable: true, healthy: true, url: target.startsWith("http") ? target : "https://alpha.example.com", version: "0.3.0", latencyMs: 5,
  });
  let certInfoResp: any = null;
  let pendingPairResp: any = null;
  let offlineStateResp: any = null;

  const calls: Array<{ fn: string; args: unknown[] }> = [];
  const shellApi = {
    getAppPreferences: async () => ({ launchAtLogin: false, minimizeToTray: true, themeSource: "light" }),
    getAppInfo: async () => ({ version: "0.3.0", platform: "darwin", arch: "arm64" }),
    listServers: async () => [...serversState],
    getActiveServer: async () => serversState.find((s) => s.id === activeId) ?? null,
    detectLocalDevServers: async () => localCandidates,
    detectLocalRuntime: async () => ({ containerRuntime: "orbstack", fdbaseCliFound: true, localServers: [] }),
    getServersComputeSummary: async () => [{ serverId: "srv-1", bound: true, computeEnabled: true, wsState: "backoff", activeSlots: 0 }],
    probeServer: async (target: string, opts?: any) => { calls.push({ fn: "probeServer", args: [target, opts] }); return probeHandler(target, opts); },
    inspectServerCert: async (origin: string) => { calls.push({ fn: "inspectServerCert", args: [origin] }); return certInfoResp; },
    addServer: async (input: any) => {
      calls.push({ fn: "addServer", args: [input] });
      const created = { id: `srv-${serversState.length + 1}`, trustLevel: "standard", hasToken: false, ...input };
      serversState.push(created);
      activeId = created.id;
      return created;
    },
    updateServer: async (id: string, patch: any) => { calls.push({ fn: "updateServer", args: [id, patch] }); return { id, ...patch }; },
    removeServer: async (id: string) => {
      calls.push({ fn: "removeServer", args: [id] });
      serversState = serversState.filter((s) => s.id !== id);
      if (activeId === id) activeId = serversState[0]?.id ?? null;
      return true;
    },
    switchServer: async (id: string) => { calls.push({ fn: "switchServer", args: [id] }); activeId = id; return serversState.find((s) => s.id === id); },
    getPendingPair: async () => pendingPairResp,
    openPairLink: async (u: string) => { calls.push({ fn: "openPairLink", args: [u] }); return true; },
    confirmPair: async () => { calls.push({ fn: "confirmPair", args: [] }); return serversState[0]; },
    cancelPair: async () => { calls.push({ fn: "cancelPair", args: [] }); pendingPairResp = null; return true; },
    getOfflineState: async () => offlineStateResp,
    retryActiveServer: async () => { calls.push({ fn: "retryActiveServer", args: [] }); return true; },
    returnToServer: async () => { calls.push({ fn: "returnToServer", args: [] }); return true; },
    openDataDir: async () => true,
    openExternal: async (u: string) => { calls.push({ fn: "openExternal", args: [u] }); return true; },
    checkForUpdates: async (o?: any) => { calls.push({ fn: "checkForUpdates", args: [o] }); return { status: "not_available", currentVersion: "0.3.0" }; },
    downloadUpdate: async () => ({ status: "downloading", currentVersion: "0.3.0", progressPercent: 50 }),
    installUpdate: async () => ({ ok: true }),
    onShellRoute: (cb: any) => { hooks.routeCb = cb; return () => {}; },
    onUpdateState: (cb: any) => { hooks.updateCb = cb; return () => {}; },
  };

  const storage = new Map<string, string>();
  const winObj: Record<string, any> = {
    fdbaseShell: shellApi,
    location: { pathname: "/" },
    localStorage: { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => storage.set(k, v) },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
  };

  (globalThis as Record<string, unknown>)["window"] = winObj;
  (globalThis as Record<string, unknown>)["document"] = doc;
  Object.defineProperty(globalThis, "navigator", { value: { language: "en-US", clipboard: { writeText: async () => {} } }, configurable: true });
  (globalThis as Record<string, unknown>)["requestAnimationFrame"] = (cb: () => void) => { cb(); return 1; };

  try {
    // Load REAL launcher.js module (cache-busting query guarantees fresh execution)
    await import(new URL(`../launcher/launcher.js?t=${Date.now()}`, import.meta.url).href);

    const serversSection = doc.getElementById("servers-section")!;
    const localCandidatesEl = doc.getElementById("local-candidates")!;
    const urlInput = doc.getElementById("server-url")!;
    const connectForm = doc.getElementById("connect-form")!;
    const probeDiag = doc.getElementById("probe-diagnostic")!;
    const connectBtn = doc.getElementById("connect-btn")!;

    // 1. Initial render: saved servers rendered safely (XSS inert), local candidates deduplicated, topbar-title clean!
    await waitUntil(() => serversSection.querySelectorAll(".server-item").length === 2);
    assert.equal(doc.getElementById("topbar-title")!.textContent, "", "Split-stage launcher view must keep #topbar-title empty");
    assert.equal(doc.getElementById("topbar-title")!.classList.contains("hidden"), true);
    assert.equal(localCandidatesEl.querySelectorAll(".local-instance-card").length, 1, "Duplicate 127.0.0.1:8080 must be deduplicated");
    assert.equal(serversSection.querySelector("script"), null, "XSS <script> must never be injected into DOM");
    assert.equal(serversSection.querySelector("img"), null, "XSS <img> must never be injected into DOM");
    assert.ok(serversSection.textContent.includes(xssName), "Server name must render verbatim as safe textContent");

    // 2. Submitting invalid/unsafe URL shows error diagnostic card instead of probing
    calls.length = 0;
    urlInput.value = "javascript:alert(1)";
    connectForm.dispatchEvent({ type: "submit" });
    await waitUntil(() => !probeDiag.classList.contains("hidden"));
    assert.equal(connectBtn.getAttribute("data-status"), "error");
    assert.equal(calls.filter((c) => c.fn === "probeServer").length, 0);

    // 3. Probe error state on private LAN host offers "Try HTTP" & "Retry" buttons
    probeHandler = async () => ({ ok: false, reachable: false, healthy: false, url: "https://192.168.1.50:8080", errorCode: "ECONNREFUSED", latencyMs: 4 });
    urlInput.value = "192.168.1.50:8080";
    connectForm.dispatchEvent({ type: "submit" });
    await waitUntil(() => probeDiag.querySelectorAll("button").length === 2);
    assert.equal(urlInput.getAttribute("aria-invalid"), "true");

    // 4. Hard-blocked version skew renders destructive upgrade card and reacts to update state events
    probeHandler = async (t) => ({
      ok: true, reachable: true, healthy: true, url: t, version: "1.0.0",
      versionSkew: "hard_blocked", hardBlockBelow: "0.5.0", desktopUpdateFeedUrl: "https://github.com/fdbase/desktop/releases/", latencyMs: 5,
    });
    urlInput.value = "https://strict.example.com";
    connectForm.dispatchEvent({ type: "submit" });
    await waitUntil(() => probeDiag.textContent.includes("0.5.0"));
    hooks.updateCb?.({ status: "downloaded", currentVersion: "0.3.0", availableVersion: "0.5.0", feedSource: "default" });
    assert.ok(probeDiag.textContent.includes("0.5.0"));

    // 5. Self-signed TLS cert probe triggers inspectServerCert -> Trust & Pin -> addServer with SPKI pin (XSS-safe!)
    const pinHex = "ab".repeat(32);
    certInfoResp = {
      origin: "https://intranet.corp", hostname: "intranet.corp", port: 443,
      subject: `CN=${xssName}`, issuer: `CN=${xssName}`, selfSigned: true, hostnameMatch: true,
      validFrom: "2026-01-01T00:00:00Z", validTo: "2027-01-01T00:00:00Z", spkiSha256: pinHex,
    };
    let probeCount = 0;
    probeHandler = async (t, opts) => {
      probeCount++;
      if (opts?.pinnedCertSpkiSha256 === pinHex) {
        return { ok: true, reachable: true, healthy: true, url: t, brandName: "CorpBox", version: "0.3.0", latencyMs: 8 };
      }
      return { ok: false, reachable: false, healthy: false, url: t, errorCode: "CERT_SELF_SIGNED", certError: true, latencyMs: 8 };
    };
    urlInput.value = "https://intranet.corp";
    connectForm.dispatchEvent({ type: "submit" });
    await waitUntil(() => probeDiag.querySelector(".primary") !== null && probeCount >= 1);
    assert.equal(probeDiag.querySelector("script"), null, "Cert subject XSS must remain inert");
    probeDiag.querySelector(".primary")!.click();
    await waitUntil(() => calls.some((c) => c.fn === "addServer" && (c.args[0] as any)?.pinnedCertSpkiSha256 === pinHex));

    // 6. Connecting to an already-saved URL deduplicates by switching instead of adding duplicate
    calls.length = 0;
    probeHandler = async () => ({ ok: true, reachable: true, healthy: true, url: "https://alpha.example.com", version: "0.3.0", latencyMs: 3 });
    urlInput.value = "https://alpha.example.com/";
    connectForm.dispatchEvent({ type: "submit" });
    await waitUntil(() => calls.some((c) => c.fn === "switchServer" && c.args[0] === "srv-1"));
    assert.equal(calls.filter((c) => c.fn === "addServer").length, 0, "Connecting to saved server must switch, never duplicate");

    // 6b. CJK IME Enter guard (P1-11): Enter with isComposing or keyCode 229 must NEVER submit or switch servers
    calls.length = 0;
    let prevented = false;
    urlInput.dispatchEvent({
      type: "keydown",
      key: "Enter",
      isComposing: true,
      preventDefault: () => { prevented = true; },
    });
    assert.equal(prevented, true, "urlInput Enter during isComposing must preventDefault");
    let prevented229 = false;
    urlInput.dispatchEvent({
      type: "keydown",
      key: "Enter",
      keyCode: 229,
      preventDefault: () => { prevented229 = true; },
    });
    assert.equal(prevented229, true, "urlInput Enter with keyCode 229 must preventDefault");
    doc.dispatchEvent({ type: "compositionstart" });
    urlInput.value = "https://ime-test.example.com";
    connectForm.dispatchEvent({ type: "submit" });
    assert.equal(calls.filter((c) => c.fn === "probeServer").length, 0, "Form submit during active IME composition must be blocked");
    doc.dispatchEvent({ type: "compositionend" });
    // Saved-server ArrowDown + Enter during IME composition must not switch server
    doc.activeElement = doc.body;
    doc.dispatchEvent({ type: "keydown", key: "ArrowDown" });
    doc.dispatchEvent({ type: "keydown", key: "Enter", isComposing: true });
    doc.dispatchEvent({ type: "keydown", key: "Enter", keyCode: 229 });
    assert.equal(calls.filter((c) => c.fn === "switchServer").length, 0, "Saved server Enter during CJK IME must not switch");

    // 6c. Cmd+K focuses workspace address input (P1-08)
    doc.activeElement = doc.body;
    doc.dispatchEvent({ type: "keydown", key: "k", metaKey: true });
    assert.equal(doc.activeElement, urlInput, "Cmd+K must focus server address input");

    // 7. Keyboard shortcut Cmd+2 switches directly to second saved server
    calls.length = 0;
    doc.dispatchEvent({ type: "keydown", key: "2", metaKey: true });
    assert.ok(calls.some((c) => c.fn === "switchServer" && c.args[0] === "srv-local"));

    // 8. Inline delete confirmation flow removes server cleanly
    calls.length = 0;
    const delBtn = serversSection.querySelector(".danger-icon")!;
    delBtn.click();
    const confirmDelBtn = serversSection.querySelector(".danger")!;
    confirmDelBtn.click();
    await waitUntil(() => calls.some((c) => c.fn === "removeServer" && c.args[0] === "srv-1"));

    // 8b. Personal local onboarding track: detect runtime, render fdbase local up & Personal Cloud slot, auto-probe & connect
    const personalBtn = doc.getElementById("mode-personal-btn")!;
    const personalPanel = doc.getElementById("personal-panel")!;
    personalBtn.click();
    await waitUntil(() => !personalPanel.classList.contains("hidden") && personalPanel.textContent.includes("fdbase local up"));
    assert.equal(connectForm.classList.contains("hidden"), true, "Personal mode must hide remote URL form");
    assert.ok(personalPanel.textContent.includes("OrbStack"), "Personal panel must surface detected container runtime");
    assert.ok(personalPanel.textContent.includes("FDBase Personal Cloud"), "Personal panel must include reserved Personal Cloud slot");
    assert.equal(personalPanel.querySelector("script"), null, "Personal panel must never inject raw HTML");
    // Switch back to URL track cleanly
    doc.getElementById("mode-url-btn")!.click();
    assert.equal(connectForm.classList.contains("hidden"), false, "Switching back to URL mode must restore connect form");
    assert.equal(personalPanel.classList.contains("hidden"), true, "Switching back to URL mode must hide personal panel");

    // 9. Pair view renders XSS-safe fields and handles confirmPair
    pendingPairResp = {
      origin: "https://paired.example.com", code: "PAIR-999", fingerprint: pinHex,
      preview: { orgName: xssName, username: "alice", displayName: xssName, expiresAt: new Date(Date.now() + 120_000).toISOString() },
    };
    hooks.routeCb?.({ path: "/confirm-pair" });
    await waitUntil(() => doc.getElementById("pair-kv")!.childNodes.length > 0);
    assert.equal(doc.getElementById("topbar-title")!.textContent, "", "Split-stage pair view must keep #topbar-title empty (Issue #17)");
    assert.equal(doc.getElementById("topbar-title")!.classList.contains("hidden"), true);
    const pairKv = doc.getElementById("pair-kv")!;
    assert.equal(pairKv.querySelector("script"), null);
    assert.ok(pairKv.textContent.includes(xssName));
    calls.length = 0;
    doc.getElementById("pair-confirm-btn")!.click();
    await waitUntil(() => calls.some((c) => c.fn === "confirmPair"));

    // 10. Offline view: cert error shows clear-pin-and-retry, pause/resume works, manual retry works, leaving view clears timer!
    offlineStateResp = {
      serverId: "srv-local", serverName: xssName, serverUrl: "http://127.0.0.1:8080",
      errorCode: -202, errorDescription: "ERR_CERT_AUTHORITY_INVALID", failedAt: "2026-12-24T00:00:00Z",
    };
    hooks.routeCb?.({ path: "/offline" });
    await waitUntil(() => doc.getElementById("offline-extra-actions")!.querySelectorAll("button").length > 0);
    assert.equal(doc.getElementById("topbar-title")!.textContent, "", "Split-stage offline view must keep #topbar-title empty (Issue #17)");
    assert.equal(doc.getElementById("topbar-title")!.classList.contains("hidden"), true);
    assert.equal(doc.getElementById("offline-kv")!.querySelector("script"), null);

    // Pause and resume countdown
    const pauseBtn = doc.getElementById("offline-pause-btn")!;
    pauseBtn.click();
    assert.ok(doc.getElementById("offline-text")!.textContent.toLowerCase().includes("paused"));
    pauseBtn.click();

    // Clear pin & retry button (first button in offline-extra-actions for cert errors)
    calls.length = 0;
    const clearPinBtn = doc.getElementById("offline-extra-actions")!.querySelector("button")!;
    clearPinBtn.click();
    await waitUntil(() => calls.some((c) => c.fn === "updateServer" && (c.args[1] as any)?.pinnedCertSpkiSha256 === null));
    assert.ok(calls.some((c) => c.fn === "retryActiveServer"));

    // Manual retry button
    calls.length = 0;
    doc.getElementById("offline-retry-btn")!.click();
    await waitUntil(() => calls.some((c) => c.fn === "retryActiveServer"));

    // Switch back to launcher so offlineCountdownTimer interval is cleanly cleared (zero handle leak!)
    doc.getElementById("offline-switch-btn")!.click();
    await waitUntil(() => !doc.getElementById("view-launcher")!.classList.contains("hidden") && serversSection.querySelectorAll(".server-item").length === serversState.length);
    // Let background probeSavedServersSilently settle before tearing down fake DOM globals
    await new Promise((r) => setTimeout(r, 25));
  } finally {
    // Only clear active countdown timers if test aborted while still on offline/pair view
    if (!doc.getElementById("view-offline")!.classList.contains("hidden") || !doc.getElementById("view-pair")!.classList.contains("hidden")) {
      try { doc.getElementById("offline-switch-btn")?.click(); } catch {}
      await new Promise((r) => setTimeout(r, 25));
    }
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>)["window"];
    else (globalThis as Record<string, unknown>)["window"] = prevWin;
    if (prevNav !== undefined) Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>)["document"];
    else (globalThis as Record<string, unknown>)["document"] = prevDoc;
    if (prevRaf === undefined) delete (globalThis as Record<string, unknown>)["requestAnimationFrame"];
    else (globalThis as Record<string, unknown>)["requestAnimationFrame"] = prevRaf;
  }
});

test("Launcher chrome.js & quick-capture.js DOM behavior: actions, silent idle pill, IME guard, clipboard paste & XSS safety", async () => {
  const prevWin = (globalThis as Record<string, unknown>)["window"];
  const prevNav = (globalThis as Record<string, unknown>)["navigator"];
  const prevDoc = (globalThis as Record<string, unknown>)["document"];

  // 1. chrome.js DOM E2E
  const chromeDoc = new FakeDocument();
  for (const [tag, id] of [
    ["button", "chrome-back-btn"], ["button", "chrome-fwd-btn"], ["button", "chrome-reload-btn"],
    ["button", "chrome-server-btn"], ["span", "chrome-env-dot"], ["span", "chrome-server-title"],
    ["span", "chrome-lock-icon"], ["button", "chrome-compute-btn"], ["span", "chrome-compute-dot"],
    ["span", "chrome-compute-label"], ["button", "chrome-prefs-btn"],
  ] as const) {
    const el = chromeDoc.createElement(tag);
    el.id = id;
    chromeDoc.body.appendChild(el);
  }
  const chromeActions: string[] = [];
  let chromeStateCb: ((st: any) => void) | null = null;
  (globalThis as Record<string, unknown>)["document"] = chromeDoc;
  (globalThis as Record<string, unknown>)["window"] = {
    setTimeout: (fn: () => void, ms: number) => { const t = setTimeout(fn, ms); t.unref(); return t; },
    clearTimeout,
    fdbaseShell: {
      sendChromeAction: async (a: { action: string }) => { chromeActions.push(a.action); return true; },
      onChromeState: (cb: (st: any) => void) => { chromeStateCb = cb; return () => {}; },
      getChromeState: async () => ({
        serverTitle: '<img src=x onerror=alert(1)>', envColor: "prod", hasPinnedCert: true,
        canGoBack: true, canGoForward: false, computeEnabled: true, wsState: "connected", activeSlots: 0,
        themeSource: "dark", shouldUseDarkColors: true, locale: "en-US", platform: "darwin",
      }),
    },
  };
  try {
    await import(new URL(`../launcher/chrome.js?t=${Date.now()}`, import.meta.url).href);
    await waitUntil(() => chromeDoc.getElementById("chrome-server-title")!.textContent.includes("<img"));
    assert.equal(chromeDoc.getElementById("chrome-server-title")!.querySelector("img"), null);
    assert.equal(chromeDoc.getElementById("chrome-compute-btn")!.classList.contains("hidden"), true, "Idle healthy compute pill must stay hidden");
    assert.equal(chromeDoc.getElementById("chrome-lock-icon")!.classList.contains("hidden"), false);

    // Active compute slots surface the pill
    (chromeStateCb as ((st: any) => void) | null)?.({
      serverTitle: "Local FDBase", hasPinnedCert: false, canGoBack: false, canGoForward: true,
      computeEnabled: true, wsState: "connected", activeSlots: 2, locale: "zh-CN", platform: "linux",
    });
    assert.equal(chromeDoc.getElementById("chrome-compute-btn")!.classList.contains("hidden"), false);
    assert.equal(chromeDoc.getElementById("chrome-server-title")!.textContent, "本机工作台");
    assert.equal(chromeDoc.getElementById("chrome-back-btn")!.getAttribute("aria-label"), "后退");
    assert.equal(chromeDoc.getElementById("chrome-prefs-btn")!.getAttribute("aria-label"), "偏好设置");
    assert.equal(chromeDoc.getElementById("chrome-compute-btn")!.getAttribute("aria-label"), "管理本机协作设置");

    // CJK IME Enter guard on chrome.js (P1-11)
    let chromeImePrevented = false;
    chromeDoc.dispatchEvent({
      type: "keydown",
      key: "Enter",
      isComposing: true,
      preventDefault: () => { chromeImePrevented = true; },
    });
    assert.equal(chromeImePrevented, true, "chrome.js Enter during isComposing must preventDefault");
    let chromeIme229Prevented = false;
    chromeDoc.dispatchEvent({
      type: "keydown",
      key: "Enter",
      keyCode: 229,
      preventDefault: () => { chromeIme229Prevented = true; },
    });
    assert.equal(chromeIme229Prevented, true, "chrome.js Enter with keyCode 229 must preventDefault");

    chromeDoc.getElementById("chrome-fwd-btn")!.click();
    chromeDoc.getElementById("chrome-reload-btn")!.dispatchEvent({ type: "click", shiftKey: true });
    chromeDoc.getElementById("chrome-server-btn")!.click();
    chromeDoc.getElementById("chrome-prefs-btn")!.click();
    assert.deepEqual(chromeActions, ["forward", "force-reload", "open-launcher", "open-prefs"]);

    // 2. quick-capture.js DOM E2E
    const qcDoc = new FakeDocument();
    const card = qcDoc.createElement("div");
    card.className = "qc-card";
    qcDoc.body.appendChild(card);
    const modes = qcDoc.createElement("div");
    modes.className = "qc-modes";
    for (const m of ["note", "agent", "task"]) {
      const b = qcDoc.createElement("button");
      b.className = "qc-mode-pill";
      b.setAttribute("data-mode", m);
      modes.appendChild(b);
    }
    card.appendChild(modes);
    for (const [tag, id, cls] of [
      ["span", "qc-server-label", ""], ["span", "qc-esc-hint", ""], ["textarea", "qc-input", ""],
      ["div", "qc-attachment", "hidden"], ["img", "qc-attachment-thumb", ""], ["span", "qc-attachment-label", ""],
      ["button", "qc-attachment-clear", ""], ["button", "qc-paste-btn", ""], ["span", "qc-paste-label", ""],
      ["span", "qc-clipboard-dot", "hidden"], ["div", "qc-toast", ""], ["span", "qc-shortcut-hint", ""],
      ["button", "qc-submit-btn", ""],
    ] as const) {
      const el = qcDoc.createElement(tag);
      el.id = id;
      if (cls) el.className = cls;
      card.appendChild(el);
    }
    const submitted: any[] = [];
    let hideCalls = 0;
    (globalThis as Record<string, unknown>)["document"] = qcDoc;
    Object.defineProperty(globalThis, "navigator", { value: { language: "en-US", platform: "MacIntel" }, configurable: true });
    (globalThis as Record<string, unknown>)["window"] = {
      setTimeout: (fn: () => void, ms: number) => { const t = setTimeout(fn, ms); t.unref(); return t; },
      clearTimeout,
      requestAnimationFrame: (cb: () => void) => { cb(); return 1; },
      addEventListener: () => {},
      fdbaseQuickCapture: {
        getContext: async () => ({ serverName: "<b>Box</b>", serverOrigin: "https://box.example", themeSource: "light", shouldUseDarkColors: false, locale: "en-US", hasClipboardText: true, hasClipboardImage: false }),
        readClipboard: async () => ({ text: "Clipped text", imageDataUrl: "data:image/png;base64,AAAA" }),
        submit: async (payload: any) => { submitted.push(payload); return { ok: true, code: "SAVED" }; },
        hide: async () => { hideCalls += 1; return true; },
        onOpen: () => () => {},
      },
    };
    await import(new URL(`../launcher/quick-capture.js?t=${Date.now()}`, import.meta.url).href);
    await waitUntil(() => qcDoc.getElementById("qc-server-label")!.textContent === "<b>Box</b>");
    assert.equal(qcDoc.getElementById("qc-server-label")!.querySelector("b"), null, "Quick capture server label must not parse HTML");

    // Paste clipboard text + screenshot image, switch to agent mode via Cmd+2
    qcDoc.getElementById("qc-paste-btn")!.click();
    await waitUntil(() => qcDoc.getElementById("qc-input")!.value === "Clipped text");
    assert.equal(qcDoc.getElementById("qc-attachment")!.classList.contains("hidden"), false);
    qcDoc.dispatchEvent({ type: "keydown", key: "2", metaKey: true });

    // CJK IME Enter guard on quick-capture.js (P1-11): must NOT submit during isComposing or keyCode 229
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "keydown", key: "Enter", metaKey: true, isComposing: true });
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "keydown", key: "Enter", metaKey: true, keyCode: 229 });
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "compositionstart" });
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "keydown", key: "Enter", metaKey: true });
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "compositionend" });
    assert.equal(submitted.length, 0, "Quick capture must NOT submit during CJK IME composition");

    // Concrete <Verb> <Obj> submit label (P0-07)
    assert.equal(qcDoc.getElementById("qc-submit-btn")!.textContent, "Send Prompt");

    // Normal Cmd+Enter submits cleanly
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "keydown", key: "Enter", metaKey: true });
    await waitUntil(() => submitted.length === 1);
    assert.deepEqual(submitted[0], { mode: "agent", text: "Clipped text", includeImage: true });
    assert.equal(hideCalls, 1);

    // Tablist ArrowRight navigation & Esc dismissal (Issue #16/#17)
    const notePill = modes.querySelectorAll(".qc-mode-pill")[0]!;
    notePill.click();
    assert.equal(notePill.getAttribute("aria-selected"), "true");
    notePill.dispatchEvent({ type: "keydown", key: "ArrowRight" });
    assert.equal(modes.querySelectorAll(".qc-mode-pill")[1]!.getAttribute("aria-selected"), "true", "ArrowRight must advance tablist selection");
    qcDoc.getElementById("qc-input")!.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(hideCalls, 2, "Esc in Quick Capture input must hide window cleanly");
  } finally {
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>)["window"];
    else (globalThis as Record<string, unknown>)["window"] = prevWin;
    if (prevNav !== undefined) Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>)["document"];
    else (globalThis as Record<string, unknown>)["document"] = prevDoc;
  }
});

test("Preferences Redesign DOM E2E: live search, compact L0 workspaces, visual theme cards, notification disclosure, calm health, watchFolders drawer & Esc/Cmd+, ergonomics", async () => {
  const prevWin = (globalThis as Record<string, unknown>)["window"];
  const prevNav = (globalThis as Record<string, unknown>)["navigator"];
  const prevDoc = (globalThis as Record<string, unknown>)["document"];
  const prevRaf = (globalThis as Record<string, unknown>)["requestAnimationFrame"];

  const doc = new FakeDocument();
  populateLauncherDom(doc);

  const xssAlias = '<img src=x onerror=alert(9)>';
  let serversState: Array<Record<string, any>> = [
    { id: "srv-1", name: "Alpha Box", alias: xssAlias, url: "https://alpha.example.com", envColor: "prod", trustLevel: "standard", hasToken: true },
    { id: "srv-2", name: "Beta Box", url: "https://beta.example.com", trustLevel: "trusted", hasToken: false },
  ];
  let activeId: string | null = "srv-1";
  let prefsState: Record<string, any> = {
    launchAtLogin: false,
    minimizeToTray: true,
    showTopChrome: true,
    quickCaptureEnabled: true,
    notificationsEnabled: true,
    notifyOnlyWhenUnfocused: true,
    notifyApprovals: true,
    notifyAgentEvents: true,
    notifyMeetings: true,
    notifyWatchFolder: true,
    themeSource: "light",
    autoUpdateEnabled: true,
    offlineMode: false,
  };
  let capResponseOverride: Record<string, any> | null = null;
  let fileCacheState = { fileCount: 3, totalBytes: 2048, maxBytes: 1024 * 1024, cacheDir: "/tmp/cache" };
  let failNextSetPrefs = false;
  let routeCb: ((r: { path: string; tab?: string; toggle?: boolean }) => void) | null = null;
  const calls: Array<{ fn: string; args: unknown[] }> = [];

  const shellApi = {
    getAppPreferences: async () => ({ ...prefsState }),
    setAppPreferences: async (patch: Record<string, any>) => {
      calls.push({ fn: "setAppPreferences", args: [patch] });
      if (failNextSetPrefs) {
        failNextSetPrefs = false;
        throw new Error("[EDGE_UNAVAILABLE] simulated write failure");
      }
      prefsState = { ...prefsState, ...patch };
      return { ...prefsState };
    },
    getAppInfo: async () => ({ version: "0.3.0", platform: "darwin", arch: "arm64", hostname: "mac-studio", deviceId: "dev-123", edgeSidecarVersion: "0.3.0" }),
    listServers: async () => [...serversState],
    getActiveServer: async () => serversState.find((s) => s.id === activeId) ?? null,
    detectLocalDevServers: async () => [],
    getServersComputeSummary: async () => [{ serverId: "srv-1", bound: true, computeEnabled: true, wsState: "connected", activeSlots: 0 }],
    probeServer: async (target: string, opts?: any) => {
      calls.push({ fn: "probeServer", args: [target, opts] });
      return { ok: true, reachable: true, healthy: true, url: "https://alpha.example.com", latencyMs: 4 };
    },
    updateServer: async (id: string, patch: any) => {
      calls.push({ fn: "updateServer", args: [id, patch] });
      serversState = serversState.map((s) => (s.id === id ? { ...s, ...patch } : s));
      return serversState.find((s) => s.id === id);
    },
    removeServer: async (id: string) => {
      calls.push({ fn: "removeServer", args: [id] });
      serversState = serversState.filter((s) => s.id !== id);
      if (activeId === id) activeId = serversState[0]?.id ?? null;
      return true;
    },
    switchServer: async (id: string) => { calls.push({ fn: "switchServer", args: [id] }); activeId = id; return serversState.find((s) => s.id === id); },
    returnToServer: async () => { calls.push({ fn: "returnToServer", args: [] }); return true; },
    getServerCapabilities: async (id: string) => ({
      serverId: id, bound: true, wsState: "connected", computeEnabled: true, secureOrigin: true,
      localCapabilities: { localFiles: true, browserAutomation: false, localCliAgents: false, localModelBridge: false },
      allowedRoots: ["/srv/demo/docs"],
      ...(capResponseOverride ?? {}),
    }),
    setServerComputeEnabled: async (id: string, enabled: boolean) => ({ serverId: id, bound: true, wsState: "connected", computeEnabled: enabled, secureOrigin: true, localCapabilities: {}, allowedRoots: [] }),
    setServerLocalCapabilities: async (_id: string, patch: any) => patch,
    selectServerAllowedRoot: async () => ({ canceled: true, snapshot: { allowedRoots: [], count: 0, failClosed: true } }),
    removeServerAllowedRoot: async () => ({ allowedRoots: [], count: 0, failClosed: true }),
    listWatchFolders: async () => [],
    addWatchFolder: async (input: any) => { calls.push({ fn: "addWatchFolder", args: [input] }); return { canceled: false, folders: [] }; },
    removeWatchFolder: async () => true,
    syncWatchFolderNow: async () => ({ folderId: "wf-1", ok: true, uploaded: 0, skipped: 0 }),
    toggleWatchFolder: async () => ({}),
    discoverLocalIntelligence: async () => ({ discovered_at: "2026-12-25T00:00:00Z", installed_agents: [], cli_agents: [], local_models: [] }),
    getCompanionConfig: async () => ({ mode: "follow_active", lockedServerId: null, status: { activeServerUrl: null, activeServerName: null, targets: [] } }),
    getUpdateState: async () => ({ status: "not_available", currentVersion: "0.3.0", feedSource: "default", autoUpdateEnabled: true, offlineMode: false, deferredByRecording: false }),
    checkForUpdates: async () => ({ status: "not_available", currentVersion: "0.3.0", feedSource: "default", autoUpdateEnabled: true, offlineMode: false, deferredByRecording: false }),
    getFileCacheStats: async () => ({ ...fileCacheState }),
    clearFileCache: async () => {
      calls.push({ fn: "clearFileCache", args: [] });
      fileCacheState = { ...fileCacheState, fileCount: 0, totalBytes: 0 };
      return { ok: true, clearedFiles: 3, freedBytes: 2048 };
    },
    sendTestNotification: async () => true,
    getDiagnostics: async () => ({ generatedAt: "2026-12-25T00:00:00Z", appVersion: "0.3.0", sidecarVersion: "0.3.0", recentEvents: [] }),
    exportDiagnostics: async () => ({ canceled: false, path: "/tmp/diag.json" }),
    openDataDir: async () => true,
    onShellRoute: (cb: any) => { routeCb = cb; return () => {}; },
    onUpdateState: () => () => {},
  };

  const storage = new Map<string, string>();
  (globalThis as Record<string, unknown>)["window"] = {
    fdbaseShell: shellApi,
    location: { pathname: "/preferences" },
    localStorage: { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => storage.set(k, v) },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
  };
  (globalThis as Record<string, unknown>)["document"] = doc;
  Object.defineProperty(globalThis, "navigator", { value: { language: "en-US", clipboard: { writeText: async () => {} } }, configurable: true });
  (globalThis as Record<string, unknown>)["requestAnimationFrame"] = (cb: () => void) => { cb(); return 1; };

  try {
    await import(new URL(`../launcher/launcher.js?prefs=${Date.now()}`, import.meta.url).href);

    const viewPrefs = doc.getElementById("view-preferences")!;
    const serversPanel = doc.getElementById("prefs-panel-servers")!;
    const generalPanel = doc.getElementById("prefs-panel-general")!;
    const capPanel = doc.getElementById("prefs-panel-capabilities")!;
    const searchInput = doc.getElementById("prefs-search-input")!;
    const searchResults = doc.getElementById("prefs-search-results")!;
    const prefsNav = doc.getElementById("prefs-nav")!;

    // 1. Compact L0 Workspaces list: 2 crisp 1-line rows, ZERO editors expanded on first paint, XSS-safe
    await waitUntil(() => serversPanel.querySelectorAll(".workspace-row").length === 2);
    assert.equal(viewPrefs.classList.contains("hidden"), false);
    assert.equal(doc.body.classList.contains("prefs-mode"), true);
    assert.equal(serversPanel.querySelectorAll(".workspace-editor").length, 0, "Workspaces must default to compact L0 rows");
    assert.equal(serversPanel.querySelector("img"), null, "Workspace alias XSS must stay inert");
    assert.ok(serversPanel.textContent.includes(xssAlias));

    // Expand-to-edit toggle opens L1 editor for srv-1; overlapping rapid clicks must not duplicate DOM; Esc collapses editor
    const editBtn = serversPanel.querySelector('.workspace-edit-btn[data-edit-server="srv-1"]')!;
    editBtn.click();
    editBtn.click();
    editBtn.click();
    await waitUntil(() => serversPanel.querySelectorAll(".workspace-editor").length === 1);
    assert.equal(serversPanel.querySelectorAll(".workspace-row").length, 2, "Overlapping async server renders must never duplicate rows");
    const aliasInput = serversPanel.querySelector("input")!;
    aliasInput.value = "Primary HQ";
    aliasInput.dispatchEvent({ type: "change" });
    await waitUntil(() => calls.some((c) => c.fn === "updateServer" && c.args[0] === "srv-1"));

    // L2 extra pinned certificates disclosure inside workspace editor is collapsed by default and saves via updateServer
    const extraDetails = serversPanel.querySelector(".l2-disclosure")!;
    assert.ok(extraDetails && extraDetails.tagName === "DETAILS", "Workspace editor must expose collapsed L2 extra pinned certificates disclosure");
    assert.equal(extraDetails.getAttribute("open"), null, "Extra pinned certificates must remain collapsed in L2 by default");
    const extraInputs = extraDetails.querySelectorAll("input");
    assert.equal(extraInputs.length, 2, "Extra pinned certificates L2 drawer must expose origin and fingerprint inputs");
    extraInputs[0]!.value = "https://wopi.corp.internal:9980";
    extraInputs[1]!.value = "cd".repeat(32);
    calls.length = 0;
    extraDetails.querySelector(".primary")!.click();
    await waitUntil(() => calls.some((c) => c.fn === "updateServer" && Array.isArray((c.args[1] as any)?.extraPinnedOrigins)));
    const pinCall = calls.find((c) => c.fn === "updateServer" && Array.isArray((c.args[1] as any)?.extraPinnedOrigins));
    assert.deepEqual((pinCall?.args[1] as any).extraPinnedOrigins, [{ origin: "https://wopi.corp.internal:9980", spkiSha256: "cd".repeat(32) }]);

    calls.length = 0;
    doc.dispatchEvent({ type: "keydown", key: "Escape" });
    await waitUntil(() => serversPanel.querySelectorAll(".workspace-editor").length === 0);
    assert.equal(calls.filter((c) => c.fn === "returnToServer").length, 0, "Esc must collapse expanded editor before exiting Settings");

    // 2. Live cross-tab Settings search: Cmd+K focuses search, IME Enter ignored, normal Enter jumps to General > Appearance
    doc.activeElement = doc.body;
    doc.dispatchEvent({ type: "keydown", key: "k", metaKey: true });
    assert.equal(doc.activeElement, searchInput, "Cmd+K inside Settings must focus #prefs-search-input");

    searchInput.value = "theme";
    searchInput.dispatchEvent({ type: "input" });
    assert.equal(searchResults.classList.contains("hidden"), false);
    assert.equal(prefsNav.classList.contains("hidden"), true);
    assert.ok(searchResults.querySelectorAll(".prefs-search-hit").length >= 1);

    // IME Enter guard on search input (P1-11)
    searchInput.dispatchEvent({ type: "keydown", key: "Enter", isComposing: true });
    searchInput.dispatchEvent({ type: "keydown", key: "Enter", keyCode: 229 });
    assert.equal(generalPanel.classList.contains("hidden"), true, "IME Enter must not trigger search jump");

    // Esc clears active search without exiting Settings
    doc.dispatchEvent({ type: "keydown", key: "Escape" });
    assert.equal(searchInput.value, "", "Esc must clear active search query first");
    assert.equal(prefsNav.classList.contains("hidden"), false, "Clearing search must restore nav");

    // Search again and press Enter to jump to General > Appearance (blurs sidebar search input cleanly)
    searchInput.focus();
    searchInput.value = "theme";
    searchInput.dispatchEvent({ type: "input" });
    searchInput.dispatchEvent({ type: "keydown", key: "Enter" });
    await waitUntil(() => !generalPanel.classList.contains("hidden") && generalPanel.querySelectorAll(".theme-card").length === 3);
    assert.notEqual(doc.activeElement, searchInput, "Jumping from search result must blur #prefs-search-input to avoid stale sidebar focus ring");

    // 3. Visual Theme Preview Cards: 3 radio cards with scoped data-theme="light"/"dark" & click applies dark theme
    const themeCards = generalPanel.querySelectorAll(".theme-card");
    assert.equal(themeCards.length, 3);
    assert.ok(generalPanel.querySelector('.theme-preview-window[data-theme="light"]'), "Light preview card must use scoped data-theme=light");
    assert.ok(generalPanel.querySelector('.theme-preview-window[data-theme="dark"]'), "Dark preview card must use scoped data-theme=dark");
    const darkCard = generalPanel.querySelector('.theme-card[data-theme-value="dark"]')!;
    calls.length = 0;
    darkCard.click();
    await waitUntil(() => calls.some((c) => c.fn === "setAppPreferences" && (c.args[0] as any)?.themeSource === "dark"));
    assert.equal(doc.documentElement.getAttribute("data-theme"), "dark");
    assert.equal(darkCard.getAttribute("aria-checked"), "true");

    // Theme card IPC failure rolls back aria-checked and data-theme cleanly
    const lightCard = generalPanel.querySelector('.theme-card[data-theme-value="light"]')!;
    failNextSetPrefs = true;
    lightCard.click();
    await waitUntil(() => !failNextSetPrefs && darkCard.getAttribute("aria-checked") === "true");
    assert.equal(doc.documentElement.getAttribute("data-theme"), "dark", "Failed theme IPC must roll back data-theme");
    assert.equal(lightCard.getAttribute("aria-checked"), "false", "Failed theme IPC must roll back aria-checked");

    // 4. Notification master-switch progressive disclosure collapses 5 child toggles when OFF & rolls back on IPC failure
    const notifSection = generalPanel.querySelector('.pref-section[data-pref-section="section-notifications"]')!;
    const notifChildren = notifSection.querySelector(".notif-children")!;
    assert.equal(notifChildren.classList.contains("hidden"), false, "Notification children start visible when enabled");
    const masterNotifSwitch = notifSection.querySelector(".tone-switch")!;
    failNextSetPrefs = true;
    masterNotifSwitch.click();
    await waitUntil(() => !failNextSetPrefs && !masterNotifSwitch.disabled);
    assert.equal(masterNotifSwitch.getAttribute("aria-checked"), "true", "Failed notification toggle must roll back switch");
    assert.equal(notifChildren.classList.contains("hidden"), false, "Failed notification toggle must keep child rows in sync");

    masterNotifSwitch.click();
    await waitUntil(() => notifChildren.classList.contains("hidden") && !masterNotifSwitch.disabled);
    masterNotifSwitch.click();
    await waitUntil(() => !notifChildren.classList.contains("hidden") && !masterNotifSwitch.disabled);

    // 5. Zero version duplication & Calm Health Overview (zero permanent green banners)
    const healthSection = generalPanel.querySelector('.pref-section[data-pref-section="section-health"]')!;
    assert.equal(healthSection.querySelectorAll(".health-cell").length, 3, "Health summary must render 3 calm key-value cells");
    assert.equal(healthSection.querySelector(".badge.ok"), null, "Calm health strip must not show permanent green online pills");
    const versionMatches = (generalPanel.textContent.match(/Desktop Version/g) || []).length;
    assert.equal(versionMatches, 2, "Version should appear once in Updates row and once in L2 Device Details (zero About duplication)");

    // Clear cache updates health metric
    calls.length = 0;
    const clearCacheBtn = healthSection.querySelectorAll("button").find((b) => b.textContent.includes("Clear Cache"))!;
    clearCacheBtn.click();
    await waitUntil(() => calls.some((c) => c.fn === "clearFileCache"));

    // 6. Borderless 2-col shortcuts drawer auto-opens via search jump
    searchInput.value = "shortcuts";
    searchInput.dispatchEvent({ type: "input" });
    searchInput.dispatchEvent({ type: "keydown", key: "Enter" });
    await waitUntil(() => {
      const scDetails = generalPanel.querySelector('.pref-section[data-pref-section="section-shortcuts"]');
      return Boolean(scDetails && scDetails.getAttribute("open") !== null);
    });
    assert.equal(generalPanel.querySelectorAll(".shortcut-item").length >= 9, true);

    // 7. Capabilities tab: multi-server shows target selector, watchFolders tucked behind toggle; single-server omits selector & NODE_UNBOUND offers Sign in CTA (Issue #17)
    const prefsContent = doc.getElementById("prefs-content")!;
    prefsContent.scrollTop = 40;
    prefsContent.dispatchEvent({ type: "scroll" });
    assert.equal(doc.body.classList.contains("prefs-scrolled"), true, "Scrolling prefs-content must set prefs-scrolled");
    assert.equal(doc.body.classList.contains("has-scroll"), true, "Scrolling prefs-content must set has-scroll hairline class");

    const capNavBtn = prefsNav.querySelector('.prefs-nav-btn[data-tab="capabilities"]')!;
    capNavBtn.click();
    await waitUntil(() => !capPanel.classList.contains("hidden") && capPanel.querySelector(".watch-folder-toggle-btn") !== null);
    assert.equal(doc.body.classList.contains("has-scroll"), false, "Switching tabs must reset has-scroll");
    assert.equal(capPanel.querySelectorAll("select").length, 1, "Multi-server Capabilities tab must show target workspace selector");
    assert.equal(capPanel.querySelector(".watch-folder-drawer"), null, "watchFolders add form must be collapsed on first paint (P0-05)");
    capPanel.querySelector(".watch-folder-toggle-btn")!.click();
    await waitUntil(() => capPanel.querySelector(".watch-folder-drawer") !== null);
    // Esc closes watchFolders drawer without exiting Settings
    calls.length = 0;
    doc.dispatchEvent({ type: "keydown", key: "Escape" });
    await waitUntil(() => capPanel.querySelector(".watch-folder-toggle-btn") !== null && capPanel.querySelector(".watch-folder-drawer") === null);
    assert.equal(calls.filter((c) => c.fn === "returnToServer").length, 0);

    // Single-server declutter + actionable NODE_UNBOUND Sign in CTA
    serversState = [serversState[0]!];
    capResponseOverride = { bound: false, wsState: "disconnected", computeEnabled: false, computeError: "NODE_UNBOUND" };
    capNavBtn.click();
    await waitUntil(() => capPanel.querySelector(".notice-action-btn") !== null);
    assert.equal(capPanel.querySelectorAll("select").length, 0, "Single-server Capabilities tab must omit redundant target workspace selector (Issue #17)");
    const signInBtn = capPanel.querySelector(".notice-action-btn")!;
    assert.equal(signInBtn.textContent, "Sign in");
    calls.length = 0;
    signInBtn.click();
    await waitUntil(() => calls.some((c) => c.fn === "switchServer" && c.args[0] === "srv-1"));
    capResponseOverride = null;

    // 8. Final Esc, renderer Cmd+, and native macOS menu shell-route toggle exit cleanly to active workspace
    calls.length = 0;
    doc.dispatchEvent({ type: "keydown", key: "Escape" });
    await waitUntil(() => calls.some((c) => c.fn === "returnToServer"));

    calls.length = 0;
    doc.dispatchEvent({ type: "keydown", key: ",", metaKey: true });
    await waitUntil(() => calls.some((c) => c.fn === "returnToServer"));

    // Native macOS menu Cmd+, with toggle:true toggles Preferences closed; without toggle (from server view) stays open
    calls.length = 0;
    (routeCb as ((r: { path: string; tab?: string; toggle?: boolean }) => void) | null)?.({ path: "/preferences" });
    await waitUntil(() => !viewPrefs.classList.contains("hidden"));
    assert.equal(calls.filter((c) => c.fn === "returnToServer").length, 0, "Non-toggle /preferences route must open/stay in Preferences");

    calls.length = 0;
    (routeCb as ((r: { path: string; tab?: string; toggle?: boolean }) => void) | null)?.({ path: "/preferences", toggle: true });
    await waitUntil(() => calls.some((c) => c.fn === "returnToServer"));
    await new Promise((r) => setTimeout(r, 25));
  } finally {
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>)["window"];
    else (globalThis as Record<string, unknown>)["window"] = prevWin;
    if (prevNav !== undefined) Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>)["document"];
    else (globalThis as Record<string, unknown>)["document"] = prevDoc;
    if (prevRaf === undefined) delete (globalThis as Record<string, unknown>)["requestAnimationFrame"];
    else (globalThis as Record<string, unknown>)["requestAnimationFrame"] = prevRaf;
  }
});

test("Launcher HTML <script> loading contract: classic scripts parse in vm.Script without export {}; and ES modules resolve ./modules/*.js", () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const distLauncherDir = path.resolve(__dirname, "../launcher");
  const srcLauncherDir = path.resolve(__dirname, "../../src/launcher");

  const htmlFiles = fs.readdirSync(srcLauncherDir).filter((f) => f.endsWith(".html")).sort();
  assert.ok(
    htmlFiles.includes("index.html") && htmlFiles.includes("chrome.html") && htmlFiles.includes("quick-capture.html"),
    `Expected index.html, chrome.html, and quick-capture.html in ${srcLauncherDir}`,
  );

  const classicScripts = new Set<string>();
  const moduleScripts = new Set<string>();
  const scriptTagRe = /<script\b([^>]*)>/gi;

  for (const htmlFile of htmlFiles) {
    const html = fs.readFileSync(path.join(srcLauncherDir, htmlFile), "utf8");
    for (const match of html.matchAll(scriptTagRe)) {
      const attrs = match[1] ?? "";
      const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
      if (!srcMatch?.[1]) continue;

      const relSrc = srcMatch[1].replace(/^\/+/, "");
      const distFile = path.resolve(distLauncherDir, relSrc);
      assert.ok(fs.existsSync(distFile), `${htmlFile} references missing compiled script: ${relSrc}`);

      const isModule = /\btype\s*=\s*["']module["']/i.test(attrs);
      const code = fs.readFileSync(distFile, "utf8");

      if (isModule) {
        moduleScripts.add(relSrc);
        // Verify V8 ES module syntax check succeeds.
        execFileSync(process.execPath, ["--check", distFile], { stdio: "pipe" });

        // Verify every relative ES module import keeps an explicit .js extension and exists on disk.
        const importRe = /\b(?:import|export)\b[^;]*?\bfrom\s*["'](\.\/[^"']+)["']/g;
        const visited = new Set<string>([distFile]);
        const queue: Array<{ file: string; source: string }> = [{ file: distFile, source: code }];
        while (queue.length > 0) {
          const current = queue.shift()!;
          for (const imp of current.source.matchAll(importRe)) {
            const spec = imp[1]!;
            assert.ok(spec.endsWith(".js"), `${path.relative(distLauncherDir, current.file)} relative import must end with .js: ${spec}`);
            const resolved = path.resolve(path.dirname(current.file), spec);
            assert.ok(fs.existsSync(resolved), `${path.relative(distLauncherDir, current.file)} imports missing file: ${spec}`);
            if (!visited.has(resolved)) {
              visited.add(resolved);
              execFileSync(process.execPath, ["--check", resolved], { stdio: "pipe" });
              queue.push({ file: resolved, source: fs.readFileSync(resolved, "utf8") });
            }
          }
        }
      } else {
        classicScripts.add(relSrc);
        assert.equal(
          /\bexport\s*\{\s*\}\s*;?/.test(code),
          false,
          `Classic <script> ${relSrc} (loaded by ${htmlFile}) must NOT contain export {};`,
        );
        assert.doesNotThrow(
          () => new vm.Script(code, { filename: distFile }),
          `Classic <script> ${relSrc} (loaded by ${htmlFile}) must parse cleanly in V8 classic script mode`,
        );
      }
    }
  }

  for (const expectedClassic of ["theme-init.js", "chrome.js", "quick-capture.js"]) {
    assert.ok(classicScripts.has(expectedClassic), `Expected classic script ${expectedClassic} to be verified`);
  }
  assert.ok(moduleScripts.has("launcher.js"), "Expected ES module script launcher.js to be verified");

  // Also verify every src/launcher/modules/*.ts compiled into dist/launcher/modules/*.js and parses cleanly.
  const srcModulesDir = path.join(srcLauncherDir, "modules");
  const distModulesDir = path.join(distLauncherDir, "modules");
  const tsModules = fs.readdirSync(srcModulesDir).filter((f) => f.endsWith(".ts"));
  assert.ok(tsModules.length > 0, "Expected launcher ES modules in src/launcher/modules");
  for (const tsFile of tsModules) {
    const jsFile = tsFile.replace(/\.ts$/, ".js");
    const distMod = path.join(distModulesDir, jsFile);
    assert.ok(fs.existsSync(distMod), `Missing compiled ES module: modules/${jsFile}`);
    execFileSync(process.execPath, ["--check", distMod], { stdio: "pipe" });
  }
});
