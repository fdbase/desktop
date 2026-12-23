import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { OidcLoginResult } from "./ipc-types.js";
import { normalizeServerOrigin } from "./security.js";

export interface PkcePair {
  readonly codeVerifier: string;
  readonly codeChallenge: string;
}

export function generatePkcePair(): PkcePair {
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  return { codeVerifier, codeChallenge };
}

export interface DesktopOidcExchangeInput {
  readonly serverId: string;
  readonly origin: string;
  readonly code: string;
  readonly codeVerifier: string;
}

export interface StartDesktopOidcOptions {
  readonly serverId: string;
  readonly origin: string;
  readonly providerSlug: string;
  readonly openExternal: (url: string) => Promise<void>;
  readonly exchangeCode: (input: DesktopOidcExchangeInput) => Promise<OidcLoginResult>;
  readonly timeoutMs?: number;
}

interface PendingOidcFlow {
  readonly serverId: string;
  readonly origin: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly port: number;
  readonly expiresAt: number;
  readonly server: http.Server;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly exchangeCode: (input: DesktopOidcExchangeInput) => Promise<OidcLoginResult>;
  readonly finish: (result: OidcLoginResult) => void;
  settled: boolean;
}

const DEFAULT_OIDC_TIMEOUT_MS = 5 * 60_000;
const RE_PROVIDER_SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/i;

export type OidcLoopbackErrorKind =
  | "expired"
  | "missing_params"
  | "invalid_origin"
  | "origin_mismatch"
  | "exchange_failed";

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
    `<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#fff;color:#09090b;}@media(prefers-color-scheme:dark){body{background:#0a0a0b;color:#fafafa;}.card{background:#121215;border-color:#242428;}}.card{max-width:380px;padding:24px;border:1px solid #e6e6e8;border-radius:12px;background:#fafafa;text-align:center;}h1{margin:0 0 8px;font-size:18px;}p{margin:0;font-size:13px;opacity:.78;}</style>` +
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
    if (!slug || !RE_PROVIDER_SLUG.test(slug)) return { ok: false, error: "Invalid OIDC provider slug" };
    const origin = normalizeServerOrigin(options.origin);
    const timeoutMs = Math.max(500, Math.floor(options.timeoutMs ?? DEFAULT_OIDC_TIMEOUT_MS));
    this.cancelAll("Superseded by a new sign-in request");

    const { codeVerifier, codeChallenge } = generatePkcePair();
    let resolveFlow!: (result: OidcLoginResult) => void;
    const flowPromise = new Promise<OidcLoginResult>((r) => {
      resolveFlow = r;
    });

    const server = http.createServer((req, res) => void this.handleLoopbackHttp(req, res));
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.removeListener("error", reject);
        resolve();
      });
    });

    const addr = server.address() as AddressInfo | null;
    if (!addr || typeof addr.port !== "number") {
      server.close();
      return { ok: false, error: "Failed to bind OIDC loopback port" };
    }

    const timer = setTimeout(() => this.finishPending({ ok: false, error: "OIDC sign-in timed out" }), timeoutMs);
    timer.unref();

    this.pending = {
      serverId: options.serverId,
      origin,
      codeVerifier,
      codeChallenge,
      port: addr.port,
      expiresAt: Date.now() + timeoutMs,
      server,
      timer,
      exchangeCode: options.exchangeCode,
      finish: resolveFlow,
      settled: false,
    };

    const loginUrl =
      `${origin}/api/v1/auth/oidc/${encodeURIComponent(slug)}/login` +
      `?client=desktop&code_challenge=${encodeURIComponent(codeChallenge)}&loopback_port=${addr.port}`;

    try {
      await options.openExternal(loginUrl);
    } catch (err) {
      this.finishPending({ ok: false, error: `Failed to open browser: ${err instanceof Error ? err.message : String(err)}` });
    }
    return flowPromise;
  }

  async handleDeepLinkCallback(rawOrigin: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.pending;
    if (!flow || flow.settled || Date.now() > flow.expiresAt) return { ok: false, error: "No pending desktop OIDC login" };
    let cbOrigin: string;
    try {
      cbOrigin = normalizeServerOrigin(rawOrigin);
    } catch {
      return { ok: false, error: "Invalid callback origin" };
    }
    if (cbOrigin !== flow.origin) return { ok: false, error: "OIDC callback origin mismatch" };
    const code = rawCode.trim();
    if (!code) return { ok: false, error: "Missing OIDC exchange code" };
    return this.executeExchange(flow, code);
  }

  async redeemManualCode(serverId: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.pending;
    if (!flow || flow.settled || Date.now() > flow.expiresAt) {
      return { ok: false, error: "No pending desktop OIDC login" };
    }
    if (flow.serverId !== serverId) return { ok: false, error: "Pending OIDC login belongs to another server" };
    const code = rawCode.trim();
    if (!code) return { ok: false, error: "Exchange code is required" };
    return this.executeExchange(flow, code);
  }

  cancelAll(reason = "OIDC sign-in cancelled"): void {
    if (this.pending && !this.pending.settled) this.finishPending({ ok: false, error: reason });
  }

  private async handleLoopbackHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const acceptLang = typeof req.headers["accept-language"] === "string" ? req.headers["accept-language"] : undefined;
    const headers = { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
    const flow = this.pending;
    if (!flow || flow.settled) {
      res.writeHead(410, headers);
      res.end(renderLoopbackHtml(false, acceptLang, "expired"));
      return;
    }
    const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${flow.port}`);
    if (reqUrl.pathname !== "/cb") {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }
    const code = reqUrl.searchParams.get("code")?.trim() ?? "";
    const rawOrigin = reqUrl.searchParams.get("origin")?.trim() ?? "";
    if (!code || !rawOrigin) {
      res.writeHead(400, headers);
      res.end(renderLoopbackHtml(false, acceptLang, "missing_params"));
      return;
    }
    let parsedOrigin: string;
    try {
      parsedOrigin = normalizeServerOrigin(rawOrigin);
    } catch {
      res.writeHead(400, headers);
      res.end(renderLoopbackHtml(false, acceptLang, "invalid_origin"));
      return;
    }
    if (parsedOrigin !== flow.origin) {
      res.writeHead(403, headers);
      res.end(renderLoopbackHtml(false, acceptLang, "origin_mismatch"));
      return;
    }
    const result = await this.executeExchange(flow, code, true);
    res.writeHead(result.ok ? 200 : 400, { ...headers, Connection: "close" });
    res.end(renderLoopbackHtml(result.ok, acceptLang, result.ok ? undefined : "exchange_failed"), () => {
      this.finishPending(result);
    });
  }

  private async executeExchange(flow: PendingOidcFlow, code: string, deferFinish = false): Promise<OidcLoginResult> {
    if (flow.settled) return { ok: false, error: "OIDC flow already completed" };
    let result: OidcLoginResult;
    try {
      result = await flow.exchangeCode({
        serverId: flow.serverId,
        origin: flow.origin,
        code,
        codeVerifier: flow.codeVerifier,
      });
    } catch (err) {
      result = { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
    if (!deferFinish) this.finishPending(result);
    return result;
  }

  private finishPending(result: OidcLoginResult): void {
    const flow = this.pending;
    if (!flow || flow.settled) return;
    flow.settled = true;
    this.pending = null;
    clearTimeout(flow.timer);
    try {
      flow.server.closeAllConnections?.();
      flow.server.close();
    } catch {
      // Ignore close errors.
    }
    flow.finish(result);
  }
}
