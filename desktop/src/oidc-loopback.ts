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
  const codeChallenge = crypto
    .createHash("sha256")
    .update(codeVerifier, "ascii")
    .digest("base64url");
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

const SUCCESS_HTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>FDBase Sign-In</title></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;color:#111113;background:#ffffff;">
<div style="text-align:center;">
  <h2 style="margin:0 0 8px;font-size:18px;font-weight:600;">Signed in to FDBase</h2>
  <p style="margin:0;font-size:13px;color:#505056;">You may close this tab and return to FDBase Desktop.</p>
</div>
</body>
</html>`;

const ERROR_HTML = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>FDBase Sign-In Failed</title></head>
<body style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;color:#111113;background:#ffffff;">
<div style="text-align:center;">
  <h2 style="margin:0 0 8px;font-size:18px;font-weight:600;">Sign-in could not be completed</h2>
  <p style="margin:0;font-size:13px;color:#505056;">Please return to FDBase Desktop and try again.</p>
</div>
</body>
</html>`;

/**
 * RFC 8252 Server-Brokered OIDC external-browser loopback PKCE manager for FDBase Desktop:
 * - Generates ephemeral S256 PKCE verifier/challenge in Main memory
 * - Binds an ephemeral HTTP loopback listener on `127.0.0.1:0` (5-minute timeout)
 * - Opens system browser to `${origin}/api/v1/auth/oidc/${slug}/login?client=desktop&code_challenge=...&loopback_port=...`
 * - Accepts callback via loopback `/cb?code=...&origin=...`, `fdb://auth-callback?origin=...&code=...`,
 *   or manual 60-second code fallback (`redeemManualCode`), always validating strict origin match
 * - Exchanges code inside Main via the server's isolated session partition so `HttpOnly` cookies
 *   land directly in the partition without ever exposing tokens to renderer JS.
 */
export class DesktopOidcLoopbackManager {
  private pending: PendingOidcFlow | null = null;

  getPendingMeta(): {
    readonly serverId: string;
    readonly origin: string;
    readonly port: number;
    readonly codeChallenge: string;
    readonly expiresAt: number;
  } | null {
    if (!this.pending || this.pending.settled) {
      return null;
    }
    return {
      serverId: this.pending.serverId,
      origin: this.pending.origin,
      port: this.pending.port,
      codeChallenge: this.pending.codeChallenge,
      expiresAt: this.pending.expiresAt,
    };
  }

  async startLogin(options: StartDesktopOidcOptions): Promise<OidcLoginResult> {
    const slug = options.providerSlug.trim();
    if (!slug || !RE_PROVIDER_SLUG.test(slug)) {
      return { ok: false, error: "Invalid OIDC provider slug" };
    }
    const origin = normalizeServerOrigin(options.origin);
    const timeoutMs = Math.max(500, Math.floor(options.timeoutMs ?? DEFAULT_OIDC_TIMEOUT_MS));

    // Abort any prior in-flight login cleanly.
    this.cancelAll("Superseded by a new sign-in request");

    const { codeVerifier, codeChallenge } = generatePkcePair();

    let resolveFlow!: (result: OidcLoginResult) => void;
    const flowPromise = new Promise<OidcLoginResult>((resolve) => {
      resolveFlow = resolve;
    });

    const server = http.createServer((req, res) => {
      void this.handleLoopbackHttp(req, res);
    });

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

    const timer = setTimeout(() => {
      this.finishPending({ ok: false, error: "OIDC sign-in timed out" });
    }, timeoutMs);
    timer.unref();

    const flow: PendingOidcFlow = {
      serverId: options.serverId,
      origin,
      codeVerifier,
      codeChallenge,
      port: addr.port,
      expiresAt: Date.now() + timeoutMs,
      server,
      timer,
      exchangeCode: options.exchangeCode,
      finish: (result) => resolveFlow(result),
      settled: false,
    };
    this.pending = flow;

    const loginUrl =
      `${origin}/api/v1/auth/oidc/${encodeURIComponent(slug)}/login` +
      `?client=desktop&code_challenge=${encodeURIComponent(codeChallenge)}&loopback_port=${addr.port}`;

    try {
      await options.openExternal(loginUrl);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.finishPending({ ok: false, error: `Failed to open system browser: ${msg}` });
    }

    return flowPromise;
  }

  async handleDeepLinkCallback(rawOrigin: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.pending;
    if (!flow || flow.settled || Date.now() > flow.expiresAt) {
      return { ok: false, error: "No pending desktop OIDC login" };
    }
    let callbackOrigin: string;
    try {
      callbackOrigin = normalizeServerOrigin(rawOrigin);
    } catch {
      return { ok: false, error: "Invalid callback origin" };
    }
    if (callbackOrigin !== flow.origin) {
      return { ok: false, error: "OIDC callback origin mismatch" };
    }
    const code = rawCode.trim();
    if (!code) {
      return { ok: false, error: "Missing OIDC exchange code" };
    }
    return this.executeExchange(flow, code);
  }

  async redeemManualCode(serverId: string, rawCode: string): Promise<OidcLoginResult> {
    const flow = this.pending;
    if (!flow || flow.settled || Date.now() > flow.expiresAt) {
      return { ok: false, error: "No pending desktop OIDC login; start SSO sign-in first" };
    }
    if (flow.serverId !== serverId) {
      return { ok: false, error: "Pending OIDC login belongs to another server" };
    }
    const code = rawCode.trim();
    if (!code) {
      return { ok: false, error: "Exchange code is required" };
    }
    return this.executeExchange(flow, code);
  }

  cancelAll(reason = "OIDC sign-in cancelled"): void {
    if (this.pending && !this.pending.settled) {
      this.finishPending({ ok: false, error: reason });
    }
  }

  private async handleLoopbackHttp(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const flow = this.pending;
    if (!flow || flow.settled) {
      res.writeHead(410, { "Content-Type": "text/html; charset=utf-8" });
      res.end(ERROR_HTML);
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

    // Strictly validate origin match when provided (and require origin to match expected server).
    if (!code || !rawOrigin) {
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
      res.end(ERROR_HTML);
      return;
    }
    let parsedOrigin: string;
    try {
      parsedOrigin = normalizeServerOrigin(rawOrigin);
    } catch {
      res.writeHead(400, { "Content-Type": "text/html; charset=utf-8" });
      res.end(ERROR_HTML);
      return;
    }
    if (parsedOrigin !== flow.origin) {
      res.writeHead(403, { "Content-Type": "text/html; charset=utf-8" });
      res.end(ERROR_HTML);
      return;
    }

    const result = await this.executeExchange(flow, code, true);
    res.writeHead(result.ok ? 200 : 400, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      Connection: "close",
    });
    res.end(result.ok ? SUCCESS_HTML : ERROR_HTML, () => {
      this.finishPending(result);
    });
  }

  private async executeExchange(
    flow: PendingOidcFlow,
    code: string,
    deferFinish = false,
  ): Promise<OidcLoginResult> {
    if (flow.settled) {
      return { ok: false, error: "OIDC flow already completed" };
    }
    let result: OidcLoginResult;
    try {
      result = await flow.exchangeCode({
        serverId: flow.serverId,
        origin: flow.origin,
        code,
        codeVerifier: flow.codeVerifier,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      result = { ok: false, error: msg };
    }
    if (!deferFinish) {
      this.finishPending(result);
    }
    return result;
  }

  private finishPending(result: OidcLoginResult): void {
    const flow = this.pending;
    if (!flow || flow.settled) {
      return;
    }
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
