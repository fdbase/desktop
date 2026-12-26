import { tr } from "./i18n.js";

const ERROR_CODE_DICT_KEY: Readonly<Record<string, string>> = Object.freeze({
  NO_ACTIVE_SERVER: "errNoActiveServer",
  EDGE_UNAVAILABLE: "errEdgeUnavailable",
  AUDIO_UNAVAILABLE: "errAudioUnavailable",
  SERVER_UNREACHABLE: "unreachable",
  SERVER_NOT_FOUND: "errNotFound",
  INVALID_INPUT: "errInvalidInput",
  INVALID_URL: "errInvalidUrl",
  PAIR_FAILED: "errPairFailed",
  UPLOAD_FAILED: "errUploadFailed",
  DOWNLOAD_FAILED: "errDownloadFailed",
  ORIGIN_MISMATCH: "errOriginMismatch",
  OIDC_FAILED: "errOidcFailed",
  OIDC_TIMEOUT: "errTimeout",
  OIDC_CANCELLED: "errOidcFailed",
  UPDATE_FAILED: "updateStatusError",
  CERT_SELF_SIGNED: "errCertSelfSigned",
  CERT_INVALID: "errCert",
  ECONNREFUSED: "errRefused",
  ENOTFOUND: "errDns",
  EAI_AGAIN: "errDns",
  TIMEOUT: "errTimeout",
  NOT_FDBASE: "errNotFdbase",
  INSECURE_ORIGIN: "capHttpsRequired",
  NODE_UNBOUND: "computeUnbound",
});

/**
 * Extracts a structured DesktopErrorCode from IPC result objects, Error.code,
 * or Electron-wrapped IPC error strings (`Error invoking remote method '...': Error: [CODE] ...`).
 */
export function extractErrorCode(err: unknown): string {
  if (!err) return "";
  if (typeof err === "object") {
    const obj = err as Record<string, unknown>;
    if (typeof obj.errorCode === "string" && obj.errorCode.trim()) return obj.errorCode.trim().toUpperCase();
    if (typeof obj.code === "string" && obj.code.trim()) return obj.code.trim().toUpperCase();
  }
  const raw = typeof err === "string" ? err.trim() : err instanceof Error ? err.message.trim() : "";
  if (!raw) return "";
  const bracketed = raw.match(/\[([A-Z][A-Z0-9_]{2,40})\]/);
  if (bracketed && bracketed[1]) return bracketed[1];
  const bareCode = raw.match(/^([A-Z][A-Z0-9_]{2,40})$/);
  if (bareCode && bareCode[1]) return bareCode[1];
  return "";
}

export function mapErrorCodeToHuman(code: unknown, fallback?: string): string {
  const t = tr() as Record<string, string>;
  const normalized = String(code || "").trim().toUpperCase();
  if (!normalized) return "";
  const dictKey = ERROR_CODE_DICT_KEY[normalized];
  if (dictKey && t[dictKey]) return t[dictKey];
  if (normalized.startsWith("CERT_") || normalized.startsWith("ERR_TLS") || normalized.startsWith("ERR_SSL")) {
    return t.errCert;
  }
  if (normalized.startsWith("HTTP_")) return t.errHttpPrefix;
  return fallback || "";
}

/**
 * Central Error-to-Human Boundary for Desktop Shell views.
 * Resolves structured `errorCode` first via O(1) table lookup; never leaks raw English errors to L0 UI.
 */
export function humanizeError(err: unknown, fallback?: string): string {
  const t = tr();
  const fb = fallback || t.actionFailed;
  const code = extractErrorCode(err);
  if (code) {
    const mapped = mapErrorCodeToHuman(code);
    if (mapped) return mapped;
  }
  const obj = err && typeof err === "object" ? (err as Record<string, unknown>) : null;
  const raw =
    typeof err === "string"
      ? err.trim()
      : err instanceof Error
        ? err.message.trim()
        : obj && typeof obj.error === "string"
          ? obj.error.trim()
          : "";
  if (!raw) return fb;
  if (/edge sidecar unavailable|fdbase-edge/i.test(raw)) return t.errEdgeUnavailable;
  if (/native audio engine unavailable/i.test(raw)) return t.errAudioUnavailable;
  if (/HTTPS\/tsnet|insecure_origin/i.test(raw)) return t.capHttpsRequired;
  if (/ECONNREFUSED|ERR_CONNECTION_REFUSED/i.test(raw)) return t.errRefused;
  if (/ENOTFOUND|EAI_AGAIN|ERR_NAME_NOT_RESOLVED/i.test(raw)) return t.errDns;
  if (/ETIMEDOUT|TIMED_OUT|timeout|abort/i.test(raw)) return t.errTimeout;
  if (/CERT_|ERR_TLS|ERR_SSL|self[- ]signed|certificate/i.test(raw)) return t.errCert;
  if (/Invalid server URL|Unsupported protocol|embedded credentials|valid hostname/i.test(raw)) {
    return t.errInvalidUrl;
  }
  if (/not found/i.test(raw)) return t.errNotFound;
  if (/^HTTP[\s_]\d{3}/i.test(raw)) return t.errHttpPrefix;
  return fb;
}

export function formatProbeDiagnostic(res: { status?: string } | null | undefined): string {
  const t = tr();
  if (!res) return t.unreachable;
  if (res.status === "not_fdbase") return t.errNotFdbase;
  return humanizeError(res, t.unreachable);
}

export function describeOfflineReason(desc: unknown): { human: string; code: string; isCert: boolean } {
  const t = tr();
  const raw = String(desc || "").trim();
  if (/ERR_CERT_|CERT_|SSL/i.test(raw)) {
    return { human: t.offlineCertHint, code: raw, isCert: true };
  }
  if (/ERR_CONNECTION_REFUSED/i.test(raw)) {
    return { human: t.errRefused, code: raw, isCert: false };
  }
  if (/ERR_NAME_NOT_RESOLVED/i.test(raw)) {
    return { human: t.errDns, code: raw, isCert: false };
  }
  if (/ERR_TIMED_OUT|ERR_CONNECTION_TIMED_OUT/i.test(raw)) {
    return { human: t.errTimeout, code: raw, isCert: false };
  }
  return { human: humanizeError(raw, t.unreachable), code: raw, isCert: false };
}
