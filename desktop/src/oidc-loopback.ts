import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { OidcLoginResult } from "./ipc-types.js";
import { CONTROL_CHAR_RE, normalizeServerOrigin } from "./security.js";

export interface PkcePair { readonly codeVerifier: string; readonly codeChallenge: string; }
export function generatePkcePair(): PkcePair {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  return { codeVerifier, codeChallenge: crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64url") };
}
export interface DesktopOidcExchangeInput { readonly serverId: string; readonly origin: string; readonly code: string; readonly codeVerifier: string; }
export interface StartDesktopOidcOptions {
  readonly serverId: string; readonly origin: string; readonly providerSlug: string; readonly timeoutMs?: number;
  readonly openExternal: (url: string) => Promise<void>; readonly exchangeCode: (input: DesktopOidcExchangeInput) => Promise<OidcLoginResult>;
}
interface PendingOidcFlow {
  readonly serverId: string; readonly origin: string; readonly codeVerifier: string; readonly codeChallenge: string;
  readonly port: number; readonly expiresAt: number; readonly server: http.Server; readonly timer: ReturnType<typeof setTimeout>;
  readonly exchangeCode: (input: DesktopOidcExchangeInput) => Promise<OidcLoginResult>; readonly finish: (result: OidcLoginResult) => void;
  settled: boolean; exchanging?: boolean;
}
export type OidcLoopbackErrorKind = "expired" | "missing_params" | "invalid_origin" | "origin_mismatch" | "exchange_failed";
const DEFAULT_OIDC_TIMEOUT_MS = 5 * 60_000;
const RE_PROVIDER_SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
const LOOPBACK_HEADERS = { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'" } as const;
const isValidOidcCode = (code: string): boolean => Boolean(code) && code.length <= 512 && !CONTROL_CHAR_RE.test(code);

export function renderLoopbackHtml(ok: boolean, acceptLanguage?: string, errorKind?: OidcLoopbackErrorKind): string {
  const isZh = typeof acceptLanguage === "string" && acceptLanguage.toLowerCase().includes("zh");
  const title = ok ? (isZh ? "FDBase 登录成功" : "FDBase Sign-In") : isZh ? "FDBase 登录失败" : "FDBase Sign-In Failed";
  const heading = ok ? (isZh ? "已登录到 FDBase" : "Signed in to FDBase") : isZh ? "无法完成登录" : "Sign-in failed";
  const body = ok
    ? (isZh ? "验证已完成，可关闭此标签页并返回 FDBase 桌面端。" : "Sign-in complete. You can close this tab and return to FDBase Desktop.")
    : errorKind === "origin_mismatch" || errorKind === "invalid_origin"
      ? (isZh ? "登录验证信息不一致，请返回 FDBase 桌面端重试。" : "Sign-in verification did not match. Return to FDBase Desktop to try again.")
      : errorKind === "expired"
        ? (isZh ? "本次登录链接已过期，请返回 FDBase 桌面端重新登录。" : "This sign-in link has expired. Return to FDBase Desktop to sign in again.")
        : (isZh ? "登录未能完成，请返回 FDBase 桌面端重试。" : "Sign-in could not be completed. Return to FDBase Desktop to try again.");
  return `<!doctype html><html lang="${isZh ? "zh-CN" : "en"}"><head><meta charset="utf-8"><title>${title}</title>` +
    `<style>:root{color-scheme:light dark;--tone-bg:oklch(1 0 0);--tone-bg-surface:oklch(0.985 0 0);--tone-border:oklch(0.92 0 0);--tone-ink:oklch(0.141 0.005 285.8);--tone-font-sans:"Instrument Sans","Inter","MiSans",system-ui,sans-serif;}@media(prefers-color-scheme:dark){:root{--tone-bg:oklch(0.145 0.004 285.8);--tone-bg-surface:oklch(0.185 0.005 285.8);--tone-border:oklch(0.27 0.006 285.8);--tone-ink:oklch(0.985 0 0);}}body{font-family:var(--tone-font-sans);display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:var(--tone-bg);color:var(--tone-ink);}.card{max-width:380px;padding:24px;border:1px solid var(--tone-border);border-radius:12px;background:var(--tone-bg-surface);text-align:center;}h1{margin:0 0 8px;font-size:18px;}p{margin:0;font-size:13px;opacity:.78;}</style>` +
    `</head><body><main class="card"><h1>${heading}</h1><p>${body}</p></main></body></html>`;
}

export class DesktopOidcLoopbackManager {
  private pending: PendingOidcFlow | null = null;
  getPendingMeta() {
    if (!this.pending || this.pending.settled) return null;
    const { serverId, origin, port, codeChallenge, expiresAt } = this.pending;
    return { serverId, origin, port, codeChallenge, expiresAt };
  }

  async startLogin(options: StartDesktopOidcOptions): Promise<OidcLoginResult> {
    const slug = options.providerSlug.trim();
    if (!slug || !RE_PROVIDER_SLUG.test(slug)) return { ok: false, errorCode: "INVALID_INPUT" };
    const origin = normalizeServerOrigin(options.origin);
    const timeoutMs = Math.max(500, Math.floor(options.timeoutMs ?? DEFAULT_OIDC_TIMEOUT_MS));
    this.cancelAll("Superseded by a new sign-in request");
    const { codeVerifier, codeChallenge } = generatePkcePair();
    let resolveFlow!: (result: OidcLoginResult) => void;
    const flowPromise = new Promise<OidcLoginResult>((r) => { resolveFlow = r; });

    const server = http.createServer({ maxHeaderSize: 8192 }, (req, res) => void this.handleLoopbackHttp(req, res));
    server.headersTimeout = 5_000; server.requestTimeout = 10_000;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => { server.removeListener("error", reject); resolve(); });
    });
    const addr = server.address() as AddressInfo | null;
    if (!addr || typeof addr.port !== "number") { server.close(); return { ok: false, errorCode: "OIDC_FAILED", rawDetail: "loopback_bind_failed" }; }

    const timer = setTimeout(() => this.finishPending({ ok: false, errorCode: "OIDC_TIMEOUT" }), timeoutMs);
    timer.unref();
    this.pending = { serverId: options.serverId, origin, codeVerifier, codeChallenge, port: addr.port, expiresAt: Date.now() + timeoutMs, server, timer, exchangeCode: options.exchangeCode, finish: resolveFlow, settled: false };
    const loginUrl = `${origin}/api/v1/auth/oidc/${encodeURIComponent(slug)}/login?client=desktop&code_challenge=${encodeURIComponent(codeChallenge)}&loopback_port=${addr.port}`;
    try { await options.openExternal(loginUrl); }
    catch (err) { this.finishPending({ ok: false, errorCode: "OIDC_FAILED", rawDetail: err instanceof Error ? err.message : String(err) }); }
    return flowPromise;
  }

  private activeFlow(): PendingOidcFlow | null { const f = this.pending; return f && !f.settled && Date.now() <= f.expiresAt ? f : null; }

  async handleDeepLinkCallback(rawOrigin: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.activeFlow();
    if (!flow) return { ok: false, errorCode: "OIDC_TIMEOUT" };
    let cbOrigin: string;
    try { cbOrigin = normalizeServerOrigin(rawOrigin); } catch { return { ok: false, errorCode: "INVALID_URL" }; }
    if (cbOrigin !== flow.origin) return { ok: false, errorCode: "ORIGIN_MISMATCH" };
    const code = rawCode.trim();
    return isValidOidcCode(code) ? this.executeExchange(flow, code) : { ok: false, errorCode: "INVALID_INPUT" };
  }

  async redeemManualCode(serverId: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.activeFlow();
    if (!flow) return { ok: false, errorCode: "OIDC_TIMEOUT" };
    if (flow.serverId !== serverId) return { ok: false, errorCode: "ORIGIN_MISMATCH" };
    const code = rawCode.trim();
    return isValidOidcCode(code) ? this.executeExchange(flow, code) : { ok: false, errorCode: "INVALID_INPUT" };
  }

  cancelAll(reason = "cancelled"): void { if (this.pending && !this.pending.settled) this.finishPending({ ok: false, errorCode: "OIDC_CANCELLED", rawDetail: reason }); }

  private async handleLoopbackHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const plainHeaders = { ...LOOPBACK_HEADERS, "Content-Type": "text/plain; charset=utf-8" };
    if (req.method !== "GET") { res.writeHead(405, { ...plainHeaders, Allow: "GET" }); res.end("Method Not Allowed"); return; }
    const acceptLang = typeof req.headers["accept-language"] === "string" ? req.headers["accept-language"] : undefined;
    const sendHtml = (status: number, ok: boolean, kind?: OidcLoopbackErrorKind, extra?: Record<string, string>, cb?: () => void) => {
      res.writeHead(status, extra ? { ...LOOPBACK_HEADERS, ...extra } : LOOPBACK_HEADERS);
      res.end(renderLoopbackHtml(ok, acceptLang, kind), cb);
    };
    const flow = this.pending;
    if (!flow || flow.settled || Date.now() > flow.expiresAt) return sendHtml(410, false, "expired");
    let reqUrl: URL;
    try { reqUrl = new URL(req.url || "/", `http://127.0.0.1:${flow.port}`); } catch { return sendHtml(400, false, "missing_params"); }
    if (reqUrl.pathname !== "/cb") { res.writeHead(404, plainHeaders); res.end("Not Found"); return; }
    const code = reqUrl.searchParams.get("code")?.trim() ?? "";
    const rawOrigin = reqUrl.searchParams.get("origin")?.trim() ?? "";
    if (!isValidOidcCode(code) || !rawOrigin) return sendHtml(400, false, "missing_params");
    let parsedOrigin: string;
    try { parsedOrigin = normalizeServerOrigin(rawOrigin); } catch { return sendHtml(400, false, "invalid_origin"); }
    if (parsedOrigin !== flow.origin) return sendHtml(403, false, "origin_mismatch");
    const result = await this.executeExchange(flow, code, true);
    sendHtml(result.ok ? 200 : 400, result.ok, result.ok ? undefined : "exchange_failed", { Connection: "close" }, () => { this.finishPending(result); });
  }

  private async executeExchange(flow: PendingOidcFlow, code: string, deferFinish = false): Promise<OidcLoginResult> {
    if (flow.settled || flow.exchanging) return { ok: false, errorCode: "OIDC_FAILED", rawDetail: "already_completed" };
    flow.exchanging = true;
    let result: OidcLoginResult;
    try { result = await flow.exchangeCode({ serverId: flow.serverId, origin: flow.origin, code, codeVerifier: flow.codeVerifier }); }
    catch (err) { result = { ok: false, errorCode: "OIDC_FAILED", rawDetail: err instanceof Error ? err.message : String(err) }; }
    if (!deferFinish) this.finishPending(result);
    return result;
  }

  private finishPending(result: OidcLoginResult): void {
    const flow = this.pending;
    if (!flow || flow.settled) return;
    flow.settled = true; this.pending = null; clearTimeout(flow.timer);
    try { flow.server.closeAllConnections?.(); flow.server.close(); } catch { /* ignore */ }
    flow.finish(result);
  }
}
