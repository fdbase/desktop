import { tr } from "./i18n.js";

/**
 * Central Error-to-Human Boundary for Desktop Shell views.
 * Never leak raw English IPC, HTTP, Node/undici, or Chromium error strings to L0 UI.
 */
export function humanizeError(err, fallback) {
  const t = tr();
  const fb = fallback || t.actionFailed;
  const raw = typeof err === "string" ? err.trim() : err instanceof Error ? err.message.trim() : "";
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

export function formatProbeDiagnostic(res) {
  const t = tr();
  if (!res) return t.unreachable;
  const code = res.errorCode || "";
  if (code === "ECONNREFUSED") return t.errRefused;
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return t.errDns;
  if (code === "TIMEOUT") return t.errTimeout;
  if (code === "CERT_SELF_SIGNED") return t.errCertSelfSigned;
  if (code.startsWith("CERT_") || code.startsWith("ERR_TLS") || code.startsWith("ERR_SSL")) {
    return t.errCert;
  }
  if (code === "NOT_FDBASE" || res.status === "not_fdbase") return t.errNotFdbase;
  if (code.startsWith("HTTP_")) return t.errHttpPrefix;
  return humanizeError(res.error, t.unreachable);
}

export function describeOfflineReason(desc) {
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
