import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { WebPreferences } from "electron";
import type { PinnedOriginEntry } from "./ipc-types.js";

export const SHELL_APP_SCHEME = "fdb-app";
export const SHELL_APP_HOST = "shell";
export const SHELL_APP_ORIGIN = `${SHELL_APP_SCHEME}://${SHELL_APP_HOST}`;
export const FDB_URI_SCHEME = "fdb://";
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
export const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

export const SECURE_WEB_PREFERENCES = Object.freeze({
  contextIsolation: true, sandbox: true, nodeIntegration: false, nodeIntegrationInWorker: false,
  nodeIntegrationInSubFrames: false, webSecurity: true, allowRunningInsecureContent: false, webviewTag: false, navigateOnDragDrop: false,
} as const);

export const buildSecureWebPreferences = (preloadPath?: string, partition?: string): WebPreferences => ({
  ...(preloadPath ? { preload: preloadPath } : {}), ...(partition ? { partition } : {}), ...SECURE_WEB_PREFERENCES,
});

const ALLOWED_WEB_PROTOCOLS = new Set(["http:", "https:"]);
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|252e|252f|255c)/i;
const RE_SAFE_MAILTO = /^mailto:[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\?[^\s<>"'`\\]*)?$/;
const SAFE_OPEN_EXTS = new Set([".pdf", ".txt", ".md", ".csv", ".tsv", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".mp3", ".wav", ".m4a", ".flac", ".ogg", ".mp4", ".mov", ".webm", ".docx", ".xlsx", ".pptx", ".rtf"]);
const MAX_FDB_URI_BYTES = 2048;
const RE_SPACE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const RE_BUILTIN_PROV = /^[a-z][a-z0-9_-]{0,31}$/;
const RE_EXT_PROV = /^ext:[a-z][a-z0-9-]{0,46}[a-z0-9]$|^ext:[a-z]$/;
const RE_KIND = /^[a-z][a-z0-9_-]{0,31}$/;
const DISALLOWED_URI_CHARS = new Set(["\\", "<", ">", '"', "'", ";", "`", "?"]);
const DISALLOWED_PAIR_CHARS = new Set(["\\", "<", ">", '"', "'", ";", "`"]);
const FORBIDDEN_CRED_KEYS = new Set(["token", "api_token", "apitoken", "node_token", "nodetoken", "access_token", "accesstoken", "refresh_token", "refreshtoken", "secret", "password", "passwd", "api_key", "apikey", "auth", "authorization", "key"]);
const RE_PAIR_CODE = /^[A-Za-z0-9._-]{4,128}$/;
const RE_PAIR_FP = /^(?:sha256:)?[A-Fa-f0-9:]{32,96}$|^[A-Za-z0-9+/_=-]{32,64}$/;

const isCleanUrlInput = (raw: string): boolean => Boolean(raw) && raw.length <= 4096 && raw === raw.trim() && !CONTROL_CHAR_RE.test(raw);
const parseStrictUrl = (raw: string): URL | null => { if (!isCleanUrlInput(raw)) return null; try { return new URL(raw); } catch { return null; } };
const isSafeWebUrlObj = (p: URL | null): p is URL => Boolean(p && ALLOWED_WEB_PROTOCOLS.has(p.protocol) && !p.username && !p.password && p.hostname);
export const isSafeOpenableFilename = (name: string): boolean => SAFE_OPEN_EXTS.has(path.extname(name).toLowerCase());
export const extractFDBDeepLinkFromArgv = (argv: readonly string[]): string | null => argv.find((a) => typeof a === "string" && a.startsWith(FDB_URI_SCHEME)) ?? null;

export function isShellAppOrigin(rawUrl: string): boolean {
  const p = parseStrictUrl(rawUrl);
  return Boolean(p && p.protocol === `${SHELL_APP_SCHEME}:` && p.hostname === SHELL_APP_HOST && !p.username && !p.password);
}

export function normalizeServerOrigin(rawServerUrl: string): string {
  const trimmed = rawServerUrl.trim();
  if (!trimmed || trimmed.length > 4096 || CONTROL_CHAR_RE.test(trimmed)) throw new Error("[INVALID_URL] empty or control chars");
  let p: URL;
  try { p = new URL(trimmed); } catch { throw new Error(`[INVALID_URL] ${rawServerUrl}`); }
  if (!ALLOWED_WEB_PROTOCOLS.has(p.protocol)) throw new Error(`[INVALID_URL] unsupported protocol ${p.protocol}`);
  if (p.username || p.password) throw new Error("[INVALID_URL] embedded credentials");
  if (!p.hostname) throw new Error("[INVALID_URL] missing hostname");
  return p.origin;
}

export function isAllowedNavigation(targetUrl: string, serverOrigin: string): boolean {
  const target = parseStrictUrl(targetUrl);
  if (!isSafeWebUrlObj(target) || !serverOrigin || CONTROL_CHAR_RE.test(serverOrigin)) return false;
  try { return target.origin === normalizeServerOrigin(serverOrigin); } catch { return false; }
}

export function isSafeExternalUrl(rawUrl: string): boolean {
  if (!isCleanUrlInput(rawUrl) || /%(?:0a|0d|00)/i.test(rawUrl)) return false;
  if (rawUrl.length <= 2048 && rawUrl.toLowerCase().startsWith("mailto:")) return RE_SAFE_MAILTO.test(rawUrl);
  return isSafeWebUrlObj(parseStrictUrl(rawUrl));
}

export function normalizeSpkiFingerprint(raw: string): string {
  const t = raw.trim();
  const s = t.toLowerCase().startsWith("sha256:") ? t.slice(7) : t;
  if (/^[a-fA-F0-9:]+$/.test(s)) return s.replace(/:/g, "").toLowerCase();
  if (/^[A-Za-z0-9+/_-]{43,44}={0,2}$/.test(s)) {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    try { const buf = Buffer.from(b64, "base64"); if (buf.length === 32 && buf.toString("base64").replace(/=+$/, "") === b64.replace(/=+$/, "")) return buf.toString("hex"); } catch { /* ignore */ }
  }
  return s.toLowerCase();
}

export function computeCertSpkiSha256(certPemOrDer: string | Buffer): string {
  return crypto.createHash("sha256").update(new crypto.X509Certificate(certPemOrDer).publicKey.export({ type: "spki", format: "der" })).digest("hex");
}

const canonHost = (h: string): string => h.trim().replace(/^\[|\]$/g, "").toLowerCase();
const parseHttpsHostPort = (raw: string): { host: string; port: string } | null => {
  const u = parseStrictUrl(raw);
  return u && (u.protocol === "https:" || u.protocol === "wss:") && !u.username && !u.password && u.hostname && !u.hostname.includes("*") ? { host: canonHost(u.hostname), port: u.port || "443" } : null;
};
export function normalizePinnedOrigin(rawOrigin: string): string {
  const origin = normalizeServerOrigin(rawOrigin), u = new URL(origin);
  if (u.protocol !== "https:" || u.hostname.includes("*")) throw new Error("[INVALID_URL] pinned origin requires https://");
  return u.origin;
}
export function verifyPinnedCertificate(
  pins: readonly PinnedOriginEntry[],
  target: { readonly hostname?: string; readonly port?: number | string; readonly url?: string; readonly certData: string | Buffer },
): 0 | -2 | -3 {
  if (!pins.length) return -3;
  const parsed = target.url !== undefined ? parseHttpsHostPort(target.url) : null;
  if (target.url !== undefined && !parsed) return -2;
  const host = parsed ? parsed.host : canonHost(target.hostname ?? "");
  if (!host || CONTROL_CHAR_RE.test(host)) return -2;
  let port = parsed?.port;
  if (!parsed && target.port !== undefined && target.port !== "") { const n = Number(target.port); if (!Number.isInteger(n) || n < 1 || n > 65535) return -2; port = String(n); }
  const matched = pins.filter((e) => { const ep = parseHttpsHostPort(e.origin); return Boolean(ep && ep.host === host && (port === undefined || ep.port === port)); });
  if (!matched.length) return -3;
  let actual: Buffer;
  try { actual = Buffer.from(computeCertSpkiSha256(target.certData), "hex"); } catch { return -2; }
  return matched.some((e) => { const fp = normalizeSpkiFingerprint(e.spkiSha256 ?? ""); if (!SHA256_HEX_RE.test(fp)) return false; const exp = Buffer.from(fp, "hex"); return actual.length === exp.length && crypto.timingSafeEqual(actual, exp); }) ? 0 : -2;
}

export class FDBDeepLinkError extends Error {
  readonly code: string;
  constructor(code: string, message: string) { super(message); this.name = "FDBDeepLinkError"; this.code = code; }
}
export interface ParsedFDBDeepLink { readonly raw: string; readonly canonicalUri: string; readonly space: string; readonly provider: string; readonly kind: string; readonly id: string; readonly anchor?: string; readonly routePath: string; }
export interface ParsedFDBPairDeepLink { readonly raw: string; readonly origin: string; readonly code?: string; readonly fingerprint?: string; }
export interface ParsedFDBAuthCallbackDeepLink { readonly raw: string; readonly origin: string; readonly code: string; }
export type ClassifiedFDBDeepLink = { readonly kind: "pair"; readonly pair: ParsedFDBPairDeepLink } | { readonly kind: "auth-callback"; readonly authCallback: ParsedFDBAuthCallbackDeepLink } | { readonly kind: "resource"; readonly resource: ParsedFDBDeepLink };

function assertRawChars(raw: string, disallowed: Set<string>, label: string): void {
  if (!raw) throw new FDBDeepLinkError("EMPTY_URI", `${label} URI is empty`);
  if (Buffer.byteLength(raw, "utf8") > MAX_FDB_URI_BYTES) throw new FDBDeepLinkError("URI_TOO_LONG", `${label} URI too long`);
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f || (c >= 0x80 && c <= 0x9f)) throw new FDBDeepLinkError("CONTROL_CHAR", `Disallowed char 0x${c.toString(16)}`);
    if (disallowed.has(raw[i]!)) throw new FDBDeepLinkError("DISALLOWED_CHAR", `Disallowed char "${raw[i]}"`);
  }
}

export function parseFDBDeepLink(rawUrl: string): ParsedFDBDeepLink {
  assertRawChars(rawUrl, DISALLOWED_URI_CHARS, "fdb://");
  if (ENCODED_TRAVERSAL_RE.test(rawUrl)) throw new FDBDeepLinkError("ENCODED_TRAVERSAL", "Disallowed percent-encoded traversal");
  if (!rawUrl.startsWith(FDB_URI_SCHEME)) throw new FDBDeepLinkError("INVALID_SCHEME", `Expected "${FDB_URI_SCHEME}"`);
  let rest = rawUrl.slice(FDB_URI_SCHEME.length);
  let anchor: string | undefined;
  const hashIdx = rest.indexOf("#");
  if (hashIdx >= 0) {
    anchor = rest.slice(hashIdx + 1); rest = rest.slice(0, hashIdx);
    if (!anchor) throw new FDBDeepLinkError("EMPTY_ANCHOR", "Empty anchor");
    if (anchor.includes("#")) throw new FDBDeepLinkError("MULTIPLE_ANCHORS", "Multiple anchors");
  }
  const s1 = rest.indexOf("/"); const s2 = s1 >= 0 ? rest.indexOf("/", s1 + 1) : -1; const s3 = s2 >= 0 ? rest.indexOf("/", s2 + 1) : -1;
  if (s1 < 0 || s2 < 0 || s3 < 0) throw new FDBDeepLinkError("INVALID_FORMAT", "Expected fdb://<space>/<provider>/<kind>/<id>");
  const [space, provider, kind, id] = [rest.slice(0, s1), rest.slice(s1 + 1, s2), rest.slice(s2 + 1, s3), rest.slice(s3 + 1)];
  if (!RE_SPACE.test(space)) throw new FDBDeepLinkError("INVALID_SPACE", `Invalid space "${space}"`);
  if (provider.includes("--") || (!RE_BUILTIN_PROV.test(provider) && !RE_EXT_PROV.test(provider))) throw new FDBDeepLinkError("INVALID_PROVIDER", `Invalid provider "${provider}"`);
  if (!RE_KIND.test(kind)) throw new FDBDeepLinkError("INVALID_KIND", `Invalid kind "${kind}"`);
  if (!id || id.startsWith("/") || id.endsWith("/") || id.includes("#")) throw new FDBDeepLinkError("INVALID_RESOURCE_ID", "Invalid id");
  for (const seg of id.split("/")) {
    if (!seg) throw new FDBDeepLinkError("EMPTY_SEGMENT", "Empty segment");
    if (seg === "." || seg === "..") throw new FDBDeepLinkError("PATH_TRAVERSAL", "Path traversal forbidden");
    const col = seg.indexOf(":");
    if (col >= 0 && (seg.slice(col + 1) === "." || seg.slice(col + 1) === "..")) throw new FDBDeepLinkError("PATH_TRAVERSAL", "Colon path traversal forbidden");
  }
  const canonicalBase = `${FDB_URI_SCHEME}${space}/${provider}/${kind}/${id}`;
  const baseRoute = `/spaces/${encodeURIComponent(space)}/resources/${encodeURIComponent(provider)}/${encodeURIComponent(kind)}/${id.split("/").map(encodeURIComponent).join("/")}`;
  return { raw: rawUrl, canonicalUri: anchor ? `${canonicalBase}#${anchor}` : canonicalBase, space, provider, kind, id, ...(anchor ? { anchor } : {}), routePath: anchor ? `${baseRoute}#${encodeURIComponent(anchor)}` : baseRoute };
}

function parseQueryDeepLink(rawUrl: string, prefix: string, allowedKeys: Set<string>): { origin: string; params: URLSearchParams } {
  assertRawChars(rawUrl, DISALLOWED_PAIR_CHARS, prefix);
  if (!rawUrl.startsWith(`${prefix}?`) && !rawUrl.startsWith(`${prefix}/?`)) throw new FDBDeepLinkError("INVALID_QUERY_URI", `Expected ${prefix}?...`);
  const q = rawUrl.slice(rawUrl.indexOf("?") + 1);
  if (q.includes("#")) throw new FDBDeepLinkError("INVALID_QUERY_URI", "Fragment forbidden");
  const params = new URLSearchParams(q);
  for (const [key] of params.entries()) {
    const k = key.toLowerCase();
    if (FORBIDDEN_CRED_KEYS.has(k)) throw new FDBDeepLinkError("FORBIDDEN_CREDENTIAL_PARAM", `Credential param "${key}" forbidden`);
    if (!allowedKeys.has(k)) throw new FDBDeepLinkError("UNKNOWN_PARAM", `Unknown param "${key}"`);
  }
  const rawOrigin = params.get("origin");
  if (!rawOrigin) throw new FDBDeepLinkError("MISSING_ORIGIN", "Missing origin");
  try { return { origin: normalizeServerOrigin(rawOrigin), params }; }
  catch (err) { throw new FDBDeepLinkError("INVALID_ORIGIN", err instanceof Error ? err.message : "Invalid origin"); }
}

export function parseFDBPairDeepLink(rawUrl: string): ParsedFDBPairDeepLink {
  const { origin, params } = parseQueryDeepLink(rawUrl, "fdb://pair", new Set(["origin", "code", "fp"]));
  const parsed = new URL(origin);
  if (parsed.protocol !== "https:" && !LOOPBACK_HOSTNAMES.has(parsed.hostname.toLowerCase())) throw new FDBDeepLinkError("INSECURE_ORIGIN", "fdb://pair requires https:// for non-loopback origins");
  const code = params.get("code") ?? undefined;
  if (code !== undefined && !RE_PAIR_CODE.test(code)) throw new FDBDeepLinkError("INVALID_PAIR_CODE", "Invalid pair code");
  const fp = params.get("fp") ?? undefined;
  if (fp !== undefined && !RE_PAIR_FP.test(fp)) throw new FDBDeepLinkError("INVALID_PAIR_FP", "Invalid fingerprint");
  return { raw: rawUrl, origin, ...(code ? { code } : {}), ...(fp ? { fingerprint: fp } : {}) };
}

export function parseFDBAuthCallbackDeepLink(rawUrl: string): ParsedFDBAuthCallbackDeepLink {
  const { origin, params } = parseQueryDeepLink(rawUrl, "fdb://auth-callback", new Set(["origin", "code"]));
  const code = params.get("code");
  if (!code || !RE_PAIR_CODE.test(code)) throw new FDBDeepLinkError("INVALID_AUTH_CODE", "Invalid auth code");
  return { raw: rawUrl, origin, code };
}

const hasPrefixRoute = (raw: string, base: string): boolean => raw === base || raw === `${base}/` || raw.startsWith(`${base}?`) || raw.startsWith(`${base}/?`);
export function classifyFDBDeepLink(rawUrl: string): ClassifiedFDBDeepLink {
  if (hasPrefixRoute(rawUrl, "fdb://pair")) return { kind: "pair", pair: parseFDBPairDeepLink(rawUrl) };
  if (hasPrefixRoute(rawUrl, "fdb://auth-callback")) return { kind: "auth-callback", authCallback: parseFDBAuthCallbackDeepLink(rawUrl) };
  return { kind: "resource", resource: parseFDBDeepLink(rawUrl) };
}

export function resolveDeepLinkUrl(serverOrigin: string, rawFdbUrl: string): { parsed: ParsedFDBDeepLink; url: string } {
  const origin = normalizeServerOrigin(serverOrigin);
  const parsed = parseFDBDeepLink(rawFdbUrl);
  const resolved = new URL(parsed.routePath, origin).toString();
  if (!isAllowedNavigation(resolved, origin)) throw new FDBDeepLinkError("ORIGIN_ESCAPE", "Resolved URL escaped server origin");
  return { parsed, url: resolved };
}

export function normalizeUpdateFeedUrl(raw?: string, opts?: { readonly allowLoopbackHttp?: boolean }): string | undefined {
  const u = parseStrictUrl(raw?.trim() ?? "");
  if (!isSafeWebUrlObj(u)) return undefined;
  return u.protocol === "https:" || ((opts?.allowLoopbackHttp ?? true) && LOOPBACK_HOSTNAMES.has(u.hostname.toLowerCase())) ? u.toString() : undefined;
}

export function isTrustedReleaseFeedUrl(rawUrl: string): boolean {
  const u = parseStrictUrl(rawUrl.trim());
  if (!u || u.protocol !== "https:" || u.username || u.password || ENCODED_TRAVERSAL_RE.test(u.pathname)) return false;
  return u.origin === "https://fdbase.com"
    || (u.origin === "https://github.com" && (u.pathname === "/fdbase/desktop" || u.pathname.startsWith("/fdbase/desktop/") || u.pathname === "/fdbase/fdbase" || u.pathname.startsWith("/fdbase/fdbase/")));
}

export function isAllowedServerFeedUrl(rawFeedUrl: string, serverOrigin: string, opts?: { readonly allowLoopbackHttp?: boolean }): boolean {
  const norm = normalizeUpdateFeedUrl(rawFeedUrl, opts);
  return Boolean(norm && (isTrustedReleaseFeedUrl(norm) || isAllowedNavigation(norm, serverOrigin)));
}

export function isPathWithinRoot(targetPath: string, rootDir: string): boolean {
  if (!targetPath || !rootDir || CONTROL_CHAR_RE.test(targetPath) || CONTROL_CHAR_RE.test(rootDir)) return false;
  const canon = (p: string): string => { const a = path.resolve(p); try { return fs.realpathSync(a); } catch { const d = path.dirname(a); return d === a ? a : path.join(canon(d), path.basename(a)); } };
  const root = canon(rootDir); const target = canon(targetPath);
  return target === root || target.startsWith(root.endsWith(path.sep) ? root : `${root}${path.sep}`);
}
