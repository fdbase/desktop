import type { WebPreferences } from "electron";

/**
 * Custom privileged scheme for the built-in FDBase Desktop launcher / pair / offline UI.
 */
export const SHELL_APP_SCHEME = "fdb-app";
export const SHELL_APP_HOST = "shell";
export const SHELL_APP_ORIGIN = `${SHELL_APP_SCHEME}://${SHELL_APP_HOST}`;

/**
 * Ironclad browser isolation policy for every FDBase Desktop BrowserWindow / WebContentsView.
 * Remote HTTP/HTTPS pages rendered inside the shell MUST NEVER gain Node.js
 * primitives, unsandboxed renderer access, or disabled webSecurity.
 */
export const SECURE_WEB_PREFERENCES = Object.freeze({
  contextIsolation: true,
  sandbox: true,
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  nodeIntegrationInSubFrames: false,
  webSecurity: true,
  allowRunningInsecureContent: false,
  webviewTag: false,
  navigateOnDragDrop: false,
} as const);

export type SecureWebPreferences = typeof SECURE_WEB_PREFERENCES;

/**
 * Builds hardened WebPreferences with an optional preload script and optional session partition.
 * Security flags from SECURE_WEB_PREFERENCES are applied last so callers cannot
 * accidentally weaken isolation.
 */
export interface ExtraWebPreferencesOptions {
  readonly spellcheck?: boolean;
  readonly backgroundThrottling?: boolean;
  readonly v8CacheOptions?: "none" | "code" | "bypassHeatCheck" | "bypassHeatCheckAndEagerCompile";
}

export function buildSecureWebPreferences(
  preloadPath?: string,
  partition?: string,
  extra?: ExtraWebPreferencesOptions,
): WebPreferences {
  const prefs: WebPreferences = {
    ...(preloadPath ? { preload: preloadPath } : {}),
    ...(partition ? { partition } : {}),
    ...(extra?.spellcheck !== undefined ? { spellcheck: extra.spellcheck } : {}),
    ...(extra?.backgroundThrottling !== undefined
      ? { backgroundThrottling: extra.backgroundThrottling }
      : {}),
    ...(extra?.v8CacheOptions ? { v8CacheOptions: extra.v8CacheOptions } : {}),
    ...SECURE_WEB_PREFERENCES,
  };
  return prefs;
}

const ALLOWED_WEB_PROTOCOLS = new Set(["http:", "https:"]);
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

/**
 * Checks whether a URL belongs strictly to the built-in privileged shell (`fdb-app://shell`).
 */
export function isShellAppOrigin(rawUrl: string): boolean {
  if (!rawUrl || rawUrl !== rawUrl.trim() || CONTROL_CHAR_RE.test(rawUrl)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  return (
    parsed.protocol === `${SHELL_APP_SCHEME}:` &&
    parsed.hostname === SHELL_APP_HOST &&
    !parsed.username &&
    !parsed.password
  );
}

/**
 * Normalizes a configured FDBase server URL to its canonical origin (scheme + host + port).
 * Throws if the URL is invalid, non-HTTP(S), or contains embedded credentials.
 */
export function normalizeServerOrigin(rawServerUrl: string): string {
  const trimmed = rawServerUrl.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) {
    throw new Error("Server URL must be a non-empty string without control characters");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid server URL: ${rawServerUrl}`);
  }
  if (!ALLOWED_WEB_PROTOCOLS.has(parsed.protocol)) {
    throw new Error(`Unsupported server protocol "${parsed.protocol}"; only http: and https: are allowed`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded username or password credentials");
  }
  if (!parsed.hostname) {
    throw new Error("Server URL must include a valid hostname");
  }
  return parsed.origin;
}

/**
 * Enforces strict same-origin navigation inside BrowserWindow / WebContentsView webContents.
 * Blocks javascript:, file:, data:, protocol downgrades, subdomain spoofing,
 * embedded credentials, and open redirects to non-whitelisted origins.
 */
export function isAllowedNavigation(targetUrl: string, serverOrigin: string): boolean {
  if (!targetUrl || !serverOrigin) {
    return false;
  }
  if (CONTROL_CHAR_RE.test(targetUrl) || CONTROL_CHAR_RE.test(serverOrigin)) {
    return false;
  }
  // Reject leading/trailing whitespace smuggling.
  if (targetUrl !== targetUrl.trim()) {
    return false;
  }

  let expectedOrigin: string;
  try {
    expectedOrigin = normalizeServerOrigin(serverOrigin);
  } catch {
    return false;
  }

  let target: URL;
  try {
    target = new URL(targetUrl);
  } catch {
    return false;
  }

  if (!ALLOWED_WEB_PROTOCOLS.has(target.protocol)) {
    return false;
  }
  if (target.username || target.password) {
    return false;
  }
  return target.origin === expectedOrigin;
}

/**
 * Validates that a URL is safe to hand off to OS `shell.openExternal`.
 * Only clean http: and https: URLs without control characters or embedded
 * credentials are permitted.
 */
export function isSafeExternalUrl(rawUrl: string): boolean {
  if (!rawUrl || rawUrl !== rawUrl.trim() || CONTROL_CHAR_RE.test(rawUrl)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (!ALLOWED_WEB_PROTOCOLS.has(parsed.protocol)) {
    return false;
  }
  if (parsed.username || parsed.password || !parsed.hostname) {
    return false;
  }
  return true;
}

// --- Global fdb:// Deep Link Parsing (aligned 1:1 with server/pkg/extsdk/uri.go) ---

export const FDB_URI_SCHEME = "fdb://";
const MAX_FDB_URI_BYTES = 2048;

const RE_SPACE_SEGMENT = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const RE_BUILTIN_PROVIDER = /^[a-z][a-z0-9_-]{0,31}$/;
const RE_EXT_PROVIDER = /^ext:[a-z][a-z0-9-]{0,46}[a-z0-9]$|^ext:[a-z]$/;
const RE_KIND_SEGMENT = /^[a-z][a-z0-9_-]{0,31}$/;

// Preserved verbatim (including `?`) to maintain 1:1 parity with server/pkg/extsdk/uri.go.
const DISALLOWED_URI_CHARS = new Set(["\\", "<", ">", '"', "'", ";", "`", "?"]);
const DISALLOWED_PERCENT_SEQUENCES = [
  "%2e",
  "%2f",
  "%5c",
  "%00",
  "%0a",
  "%0d",
  "%252e",
  "%252f",
  "%255c",
];

// Separate strict character & key rules for `fdb://pair?...` pre-router (ADR-04).
const DISALLOWED_PAIR_CHARS = new Set(["\\", "<", ">", '"', "'", ";", "`"]);
const FORBIDDEN_PAIR_QUERY_KEYS = new Set([
  "token",
  "api_token",
  "apitoken",
  "node_token",
  "nodetoken",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "secret",
  "password",
  "passwd",
  "api_key",
  "apikey",
  "auth",
  "authorization",
  "key",
]);
const ALLOWED_PAIR_QUERY_KEYS = new Set(["origin", "code", "fp"]);
const RE_PAIR_CODE = /^[A-Za-z0-9._-]{4,128}$/;
const RE_PAIR_FP = /^(?:sha256:)?[A-Fa-f0-9:]{32,96}$|^[A-Za-z0-9+/_=-]{32,64}$/;

export class FDBDeepLinkError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "FDBDeepLinkError";
    this.code = code;
  }
}

export interface ParsedFDBDeepLink {
  readonly raw: string;
  readonly canonicalUri: string;
  readonly space: string;
  readonly provider: string;
  readonly kind: string;
  readonly id: string;
  readonly anchor?: string;
  readonly routePath: string;
}

export interface ParsedFDBPairDeepLink {
  readonly raw: string;
  readonly origin: string;
  readonly code?: string;
  readonly fingerprint?: string;
}

export interface ParsedFDBAuthCallbackDeepLink {
  readonly raw: string;
  readonly origin: string;
  readonly code: string;
}

export type ClassifiedFDBDeepLink =
  | { readonly kind: "pair"; readonly pair: ParsedFDBPairDeepLink }
  | { readonly kind: "auth-callback"; readonly authCallback: ParsedFDBAuthCallbackDeepLink }
  | { readonly kind: "resource"; readonly resource: ParsedFDBDeepLink };

function assertRawUriSafety(raw: string): void {
  if (!raw) {
    throw new FDBDeepLinkError("EMPTY_URI", "fdb:// URI is empty");
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_FDB_URI_BYTES) {
    throw new FDBDeepLinkError(
      "URI_TOO_LONG",
      `fdb:// URI exceeds maximum length of ${MAX_FDB_URI_BYTES} bytes`,
    );
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      throw new FDBDeepLinkError(
        "CONTROL_CHAR",
        `fdb:// URI contains disallowed whitespace or control character 0x${code.toString(16)}`,
      );
    }
    const ch = raw[i]!;
    if (DISALLOWED_URI_CHARS.has(ch)) {
      throw new FDBDeepLinkError("DISALLOWED_CHAR", `fdb:// URI contains disallowed character "${ch}"`);
    }
  }
  const lower = raw.toLowerCase();
  for (const seq of DISALLOWED_PERCENT_SEQUENCES) {
    if (lower.includes(seq)) {
      throw new FDBDeepLinkError(
        "ENCODED_TRAVERSAL",
        `fdb:// URI contains disallowed percent-encoded sequence "${seq}"`,
      );
    }
  }
}

function isValidProviderSegment(provider: string): boolean {
  if (provider.includes("--")) {
    return false;
  }
  return RE_BUILTIN_PROVIDER.test(provider) || RE_EXT_PROVIDER.test(provider);
}

function assertNoPathTraversal(resourceId: string): void {
  if (!resourceId) {
    throw new FDBDeepLinkError("EMPTY_RESOURCE_ID", "fdb:// URI resource id is empty");
  }
  if (resourceId.startsWith("/") || resourceId.endsWith("/")) {
    throw new FDBDeepLinkError(
      "INVALID_RESOURCE_ID",
      `fdb:// URI resource id "${resourceId}" must not have leading or trailing '/'`,
    );
  }
  if (resourceId.includes("#")) {
    throw new FDBDeepLinkError("INVALID_RESOURCE_ID", "fdb:// URI resource id must not contain '#'");
  }
  const segments = resourceId.split("/");
  for (const seg of segments) {
    if (!seg) {
      throw new FDBDeepLinkError(
        "EMPTY_SEGMENT",
        `fdb:// URI resource id "${resourceId}" contains an empty path segment`,
      );
    }
    if (seg === "." || seg === "..") {
      throw new FDBDeepLinkError(
        "PATH_TRAVERSAL",
        `fdb:// URI path traversal segment "${seg}" is forbidden`,
      );
    }
    // Guard against embedded colon-delimited traversal like repo@main:../secret.
    const colonIdx = seg.indexOf(":");
    if (colonIdx >= 0) {
      const afterColon = seg.slice(colonIdx + 1);
      if (afterColon === "." || afterColon === "..") {
        throw new FDBDeepLinkError(
          "PATH_TRAVERSAL",
          `fdb:// URI colon-delimited traversal segment "${seg}" is forbidden`,
        );
      }
    }
  }
}

/**
 * Strictly parses a global FDBase deep link:
 *   `fdb://<space>/<provider>/<kind>/<id>[#<anchor>]`
 * and converts it into an escaped frontend workbench route path.
 *
 * Rejects non-`fdb://` schemes, path traversal (`..`, `.`, `%2e`),
 * control characters, disallowed delimiters (including `?`), and malformed segments.
 */
export function parseFDBDeepLink(rawUrl: string): ParsedFDBDeepLink {
  assertRawUriSafety(rawUrl);

  if (!rawUrl.startsWith(FDB_URI_SCHEME)) {
    throw new FDBDeepLinkError(
      "INVALID_SCHEME",
      `Unsupported deep-link protocol; expected "${FDB_URI_SCHEME}"`,
    );
  }

  let rest = rawUrl.slice(FDB_URI_SCHEME.length);
  let anchor: string | undefined;

  const hashIdx = rest.indexOf("#");
  if (hashIdx >= 0) {
    anchor = rest.slice(hashIdx + 1);
    rest = rest.slice(0, hashIdx);
    if (!anchor) {
      throw new FDBDeepLinkError("EMPTY_ANCHOR", "fdb:// URI has empty anchor after '#'");
    }
    if (anchor.includes("#")) {
      throw new FDBDeepLinkError("MULTIPLE_ANCHORS", "fdb:// URI must not contain multiple '#' anchors");
    }
  }

  // Split into exactly 4 components: space / provider / kind / id (id may contain '/').
  const firstSlash = rest.indexOf("/");
  const secondSlash = firstSlash >= 0 ? rest.indexOf("/", firstSlash + 1) : -1;
  const thirdSlash = secondSlash >= 0 ? rest.indexOf("/", secondSlash + 1) : -1;
  if (firstSlash < 0 || secondSlash < 0 || thirdSlash < 0) {
    throw new FDBDeepLinkError(
      "INVALID_FORMAT",
      "Expected fdb://<space>/<provider>/<kind>/<id>[#<anchor>]",
    );
  }

  const space = rest.slice(0, firstSlash);
  const provider = rest.slice(firstSlash + 1, secondSlash);
  const kind = rest.slice(secondSlash + 1, thirdSlash);
  const id = rest.slice(thirdSlash + 1);

  if (!RE_SPACE_SEGMENT.test(space)) {
    throw new FDBDeepLinkError("INVALID_SPACE", `Invalid fdb:// space segment "${space}"`);
  }
  if (!isValidProviderSegment(provider)) {
    throw new FDBDeepLinkError("INVALID_PROVIDER", `Invalid fdb:// provider segment "${provider}"`);
  }
  if (!RE_KIND_SEGMENT.test(kind)) {
    throw new FDBDeepLinkError("INVALID_KIND", `Invalid fdb:// kind segment "${kind}"`);
  }
  assertNoPathTraversal(id);

  const canonicalBase = `${FDB_URI_SCHEME}${space}/${provider}/${kind}/${id}`;
  const canonicalUri = anchor ? `${canonicalBase}#${anchor}` : canonicalBase;

  const encodedId = id
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");

  const baseRoute = `/spaces/${encodeURIComponent(space)}/resources/${encodeURIComponent(provider)}/${encodeURIComponent(kind)}/${encodedId}`;
  const routePath = anchor ? `${baseRoute}#${encodeURIComponent(anchor)}` : baseRoute;

  return {
    raw: rawUrl,
    canonicalUri,
    space,
    provider,
    kind,
    id,
    ...(anchor ? { anchor } : {}),
    routePath,
  };
}

/**
 * Parses a zero-trust server pairing deep link (ADR-04):
 *   `fdb://pair?origin=<https-origin>[&code=<one_time_code>][&fp=<sha256_spki>]`
 *
 * Hard-rejects any credential-bearing parameters (`token`, `secret`, `password`, `api_key`, etc.)
 * and rejects non-HTTPS remote origins (loopback HTTP allowed for local development only).
 */
export function parseFDBPairDeepLink(rawUrl: string): ParsedFDBPairDeepLink {
  if (!rawUrl) {
    throw new FDBDeepLinkError("EMPTY_URI", "fdb://pair URI is empty");
  }
  if (Buffer.byteLength(rawUrl, "utf8") > MAX_FDB_URI_BYTES) {
    throw new FDBDeepLinkError(
      "URI_TOO_LONG",
      `fdb://pair URI exceeds maximum length of ${MAX_FDB_URI_BYTES} bytes`,
    );
  }
  for (let i = 0; i < rawUrl.length; i++) {
    const code = rawUrl.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      throw new FDBDeepLinkError(
        "CONTROL_CHAR",
        `fdb://pair URI contains disallowed whitespace or control character 0x${code.toString(16)}`,
      );
    }
    const ch = rawUrl[i]!;
    if (DISALLOWED_PAIR_CHARS.has(ch)) {
      throw new FDBDeepLinkError("DISALLOWED_CHAR", `fdb://pair URI contains disallowed character "${ch}"`);
    }
  }
  if (!rawUrl.startsWith("fdb://pair?") && !rawUrl.startsWith("fdb://pair/?")) {
    throw new FDBDeepLinkError(
      "INVALID_PAIR_URI",
      "Expected fdb://pair?origin=<https-origin>[&code=<one_time_code>][&fp=<sha256_spki>]",
    );
  }

  const queryStart = rawUrl.indexOf("?");
  const queryPart = rawUrl.slice(queryStart + 1);
  if (queryPart.includes("#")) {
    throw new FDBDeepLinkError("INVALID_PAIR_URI", "fdb://pair URI must not contain a fragment");
  }

  const params = new URLSearchParams(queryPart);
  for (const [key] of params.entries()) {
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_PAIR_QUERY_KEYS.has(lowerKey)) {
      throw new FDBDeepLinkError(
        "FORBIDDEN_CREDENTIAL_PARAM",
        `fdb://pair URI must NEVER carry credential parameter "${key}"`,
      );
    }
    if (!ALLOWED_PAIR_QUERY_KEYS.has(lowerKey)) {
      throw new FDBDeepLinkError(
        "UNKNOWN_PAIR_PARAM",
        `fdb://pair URI parameter "${key}" is not allowlisted`,
      );
    }
  }

  const rawOrigin = params.get("origin");
  if (!rawOrigin) {
    throw new FDBDeepLinkError("MISSING_ORIGIN", "fdb://pair URI requires an origin parameter");
  }

  let normalizedOrigin: string;
  try {
    normalizedOrigin = normalizeServerOrigin(rawOrigin);
  } catch (err) {
    throw new FDBDeepLinkError(
      "INVALID_ORIGIN",
      err instanceof Error ? err.message : "Invalid pair origin",
    );
  }

  const parsedOrigin = new URL(normalizedOrigin);
  const isLoopback = LOOPBACK_HOSTNAMES.has(parsedOrigin.hostname.toLowerCase());
  if (parsedOrigin.protocol !== "https:" && !isLoopback) {
    throw new FDBDeepLinkError(
      "INSECURE_ORIGIN",
      "fdb://pair requires an https:// origin for non-loopback servers",
    );
  }

  const rawCode = params.get("code");
  let code: string | undefined;
  if (rawCode !== null) {
    if (!RE_PAIR_CODE.test(rawCode)) {
      throw new FDBDeepLinkError("INVALID_PAIR_CODE", "fdb://pair code has invalid format");
    }
    code = rawCode;
  }

  const rawFp = params.get("fp");
  let fingerprint: string | undefined;
  if (rawFp !== null) {
    if (!RE_PAIR_FP.test(rawFp)) {
      throw new FDBDeepLinkError("INVALID_PAIR_FP", "fdb://pair fingerprint has invalid format");
    }
    fingerprint = rawFp;
  }

  return {
    raw: rawUrl,
    origin: normalizedOrigin,
    ...(code ? { code } : {}),
    ...(fingerprint ? { fingerprint } : {}),
  };
}

/**
 * Parses an external OIDC system-browser callback deep link:
 *   `fdb://auth-callback?origin=<origin>&code=<one_time_exchange_code>`
 *
 * Strictly allowlists ONLY `origin` and `code`, rejects credentials and control chars.
 */
export function parseFDBAuthCallbackDeepLink(rawUrl: string): ParsedFDBAuthCallbackDeepLink {
  if (!rawUrl) {
    throw new FDBDeepLinkError("EMPTY_URI", "fdb://auth-callback URI is empty");
  }
  if (Buffer.byteLength(rawUrl, "utf8") > MAX_FDB_URI_BYTES) {
    throw new FDBDeepLinkError(
      "URI_TOO_LONG",
      `fdb://auth-callback URI exceeds maximum length of ${MAX_FDB_URI_BYTES} bytes`,
    );
  }
  for (let i = 0; i < rawUrl.length; i++) {
    const code = rawUrl.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      throw new FDBDeepLinkError(
        "CONTROL_CHAR",
        `fdb://auth-callback URI contains disallowed control character 0x${code.toString(16)}`,
      );
    }
    const ch = rawUrl[i]!;
    if (DISALLOWED_PAIR_CHARS.has(ch)) {
      throw new FDBDeepLinkError(
        "DISALLOWED_CHAR",
        `fdb://auth-callback URI contains disallowed character "${ch}"`,
      );
    }
  }
  if (!rawUrl.startsWith("fdb://auth-callback?") && !rawUrl.startsWith("fdb://auth-callback/?")) {
    throw new FDBDeepLinkError(
      "INVALID_AUTH_CALLBACK_URI",
      "Expected fdb://auth-callback?origin=<origin>&code=<one_time_code>",
    );
  }
  const queryStart = rawUrl.indexOf("?");
  const queryPart = rawUrl.slice(queryStart + 1);
  if (queryPart.includes("#")) {
    throw new FDBDeepLinkError(
      "INVALID_AUTH_CALLBACK_URI",
      "fdb://auth-callback URI must not contain a fragment",
    );
  }
  const params = new URLSearchParams(queryPart);
  for (const [key] of params.entries()) {
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_PAIR_QUERY_KEYS.has(lowerKey)) {
      throw new FDBDeepLinkError(
        "FORBIDDEN_CREDENTIAL_PARAM",
        `fdb://auth-callback URI must NEVER carry credential parameter "${key}"`,
      );
    }
    if (lowerKey !== "origin" && lowerKey !== "code") {
      throw new FDBDeepLinkError(
        "UNKNOWN_AUTH_CALLBACK_PARAM",
        `fdb://auth-callback URI parameter "${key}" is not allowlisted`,
      );
    }
  }
  const rawOrigin = params.get("origin");
  if (!rawOrigin) {
    throw new FDBDeepLinkError("MISSING_ORIGIN", "fdb://auth-callback requires origin");
  }
  let normalizedOrigin: string;
  try {
    normalizedOrigin = normalizeServerOrigin(rawOrigin);
  } catch (err) {
    throw new FDBDeepLinkError(
      "INVALID_ORIGIN",
      err instanceof Error ? err.message : "Invalid auth-callback origin",
    );
  }
  const rawCode = params.get("code");
  if (!rawCode || !RE_PAIR_CODE.test(rawCode)) {
    throw new FDBDeepLinkError("INVALID_AUTH_CODE", "fdb://auth-callback requires valid code");
  }
  return {
    raw: rawUrl,
    origin: normalizedOrigin,
    code: rawCode,
  };
}

/**
 * Pre-router classifying incoming `fdb://` deep links into either:
 * - `pair`: `fdb://pair?...` -> routed to `fdb-app://shell/confirm-pair` (human confirmation)
 * - `auth-callback`: `fdb://auth-callback?origin=...&code=...` -> Desktop OIDC exchange
 * - `resource`: `fdb://<space>/<provider>/<kind>/<id>[#<anchor>]` -> 1:1 `parseFDBDeepLink()`
 */
export function classifyFDBDeepLink(rawUrl: string): ClassifiedFDBDeepLink {
  if (
    rawUrl === "fdb://pair" ||
    rawUrl === "fdb://pair/" ||
    rawUrl.startsWith("fdb://pair?") ||
    rawUrl.startsWith("fdb://pair/?")
  ) {
    return { kind: "pair", pair: parseFDBPairDeepLink(rawUrl) };
  }
  if (
    rawUrl === "fdb://auth-callback" ||
    rawUrl === "fdb://auth-callback/" ||
    rawUrl.startsWith("fdb://auth-callback?") ||
    rawUrl.startsWith("fdb://auth-callback/?")
  ) {
    return { kind: "auth-callback", authCallback: parseFDBAuthCallbackDeepLink(rawUrl) };
  }
  return { kind: "resource", resource: parseFDBDeepLink(rawUrl) };
}

/**
 * Resolves an `fdb://` deep link against the active server origin and double-checks
 * that the resulting URL strictly passes `isAllowedNavigation`.
 */
export function resolveDeepLinkUrl(
  serverOrigin: string,
  rawFdbUrl: string,
): { parsed: ParsedFDBDeepLink; url: string } {
  const origin = normalizeServerOrigin(serverOrigin);
  const parsed = parseFDBDeepLink(rawFdbUrl);
  const resolved = new URL(parsed.routePath, origin).toString();
  if (!isAllowedNavigation(resolved, origin)) {
    throw new FDBDeepLinkError("ORIGIN_ESCAPE", "Resolved deep-link URL escaped server origin");
  }
  return { parsed, url: resolved };
}

/**
 * Scans process argv for the first argument starting with `fdb://`.
 */
export function extractFDBDeepLinkFromArgv(argv: readonly string[]): string | null {
  for (const arg of argv) {
    if (typeof arg === "string" && arg.startsWith(FDB_URI_SCHEME)) {
      return arg;
    }
  }
  return null;
}
