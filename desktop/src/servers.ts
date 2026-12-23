import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import tls from "node:tls";
import type {
  CompanionSyncMode,
  DesktopAppPreferences,
  DesktopAppPreferencesPatch,
  LocalDevServerCandidate,
  LocalCapabilities,
  ProbeServerOptions,
  ServerCertInspectionResult,
  ServerEnvColor,
  ServerTrustLevel,
} from "./ipc-types.js";
import { normalizeServerOrigin } from "./security.js";

export const DEFAULT_LOCAL_SERVER_URL = "http://127.0.0.1:8080";
export const ENCRYPTED_PREFIX = "enc:";
export const DEFAULT_DESKTOP_CLIENT_VERSION = "0.2.0";
export const DEFAULT_PROBE_CACHE_TTL_MS = 8_000;
const PROBE_DISK_SAVE_THROTTLE_MS = 60_000;

export type VersionSkewStatus = "compatible" | "upgrade_recommended" | "upgrade_required";

export interface ServerCapabilitiesResponse {
  readonly server_version?: string;
  readonly api_version?: string;
  readonly min_desktop_version?: string;
  readonly ws_protocol_version?: number;
  readonly setup_required?: boolean;
  readonly setup_token_required?: boolean;
  readonly password_login_enabled?: boolean;
  readonly oidc_enabled?: boolean;
  readonly features?: readonly string[];
}

export function normalizeSpkiFingerprint(raw: string): string {
  const trimmed = raw.trim();
  const stripped = trimmed.toLowerCase().startsWith("sha256:")
    ? trimmed.slice("sha256:".length)
    : trimmed;
  if (/^[a-fA-F0-9:]+$/.test(stripped)) {
    return stripped.replace(/:/g, "").toLowerCase();
  }
  // Support base64-encoded 32-byte SHA-256 digests as well.
  try {
    const decoded = Buffer.from(stripped, "base64");
    if (decoded.length === 32) {
      return decoded.toString("hex");
    }
  } catch {
    // Fall through.
  }
  return stripped.toLowerCase();
}

export function computeCertSpkiSha256(certPemOrDer: string | Buffer): string {
  const x509 = new crypto.X509Certificate(certPemOrDer);
  const spkiDer = x509.publicKey.export({ type: "spki", format: "der" });
  return crypto.createHash("sha256").update(spkiDer).digest("hex");
}

export type ServerTlsCertInspection = ServerCertInspectionResult;

/**
 * Pure read-only TLS certificate inspector for HTTPS servers (used to show self-signed
 * certificate SPKI SHA-256 fingerprints for explicit human confirmation & pinning).
 * Sends ZERO HTTP bytes and ZERO credentials; disconnects immediately after TLS handshake.
 */
export async function inspectServerTlsCertificate(
  originOrUrl: string,
  timeoutMs = 5_000,
): Promise<ServerCertInspectionResult> {
  const canonicalOrigin = normalizeUserServerUrl(originOrUrl);
  const parsed = new URL(canonicalOrigin);
  if (parsed.protocol !== "https:") {
    throw new Error(`TLS certificate inspection requires an https:// origin, got "${canonicalOrigin}"`);
  }

  const hostname = parsed.hostname;
  const port = parsed.port ? Number.parseInt(parsed.port, 10) : 443;
  const isIpLiteral = /^[\d.]+$/.test(hostname) || hostname.includes(":");
  const boundedTimeout = Math.max(500, Math.min(15_000, Math.floor(timeoutMs)));

  return new Promise<ServerCertInspectionResult>((resolve, reject) => {
    let settled = false;
    const finish = (err?: Error, result?: ServerCertInspectionResult): void => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors.
      }
      if (err) {
        reject(err);
      } else if (result) {
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: hostname,
        port,
        ...(isIpLiteral ? {} : { servername: hostname }),
        rejectUnauthorized: false,
      },
      () => {
        try {
          const peerCert = socket.getPeerCertificate(true);
          if (!peerCert || !peerCert.raw || peerCert.raw.length === 0) {
            finish(new Error("Remote server did not present a TLS certificate"));
            return;
          }
          const x509 = new crypto.X509Certificate(peerCert.raw);
          const spkiSha256 = computeCertSpkiSha256(peerCert.raw);
          const fingerprint256 = x509.fingerprint256.replace(/:/g, "").toLowerCase();
          const selfSigned = x509.subject === x509.issuer && x509.verify(x509.publicKey);
          const hostnameCheckErr = tls.checkServerIdentity(hostname, peerCert);
          const hostnameMatch = hostnameCheckErr === undefined;

          finish(undefined, {
            origin: canonicalOrigin,
            hostname,
            port,
            subject: x509.subject,
            issuer: x509.issuer,
            ...(x509.subjectAltName ? { subjectAltName: x509.subjectAltName } : {}),
            validFrom: x509.validFrom,
            validTo: x509.validTo,
            spkiSha256,
            fingerprint256,
            selfSigned,
            hostnameMatch,
          });
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
        }
      },
    );

    const timer = setTimeout(() => {
      const timeoutErr = new Error("TLS certificate inspection timed out");
      timeoutErr.name = "TimeoutError";
      finish(timeoutErr);
    }, boundedTimeout);
    timer.unref();

    socket.once("error", (err) => {
      finish(err instanceof Error ? err : new Error(String(err)));
    });
  });
}

/**
 * Creates a strict single-origin `FetchLike` that verifies the server's leaf X.509 SPKI SHA-256
 * fingerprint inside TLS `checkServerIdentity` BEFORE any HTTP request bytes or Authorization
 * headers are transmitted (defeating MITM credential leakage).
 */
export function createSpkiPinnedFetch(expectedOrigin: string, expectedFingerprint: string): FetchLike {
  const canonicalOrigin = new URL(expectedOrigin).origin;
  const expectedFp = normalizeSpkiFingerprint(expectedFingerprint);

  return (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" || parsed.origin !== canonicalOrigin) {
      return Promise.reject(new Error(`Pinned fetch rejected URL outside ${canonicalOrigin}`));
    }

    return new Promise<Response>((resolve, reject) => {
      const reqHeaders: Record<string, string> = {};
      if (init?.headers) {
        if (init.headers instanceof Headers) {
          init.headers.forEach((v, k) => {
            reqHeaders[k] = v;
          });
        } else if (Array.isArray(init.headers)) {
          for (const [k, v] of init.headers) {
            reqHeaders[k] = v;
          }
        } else {
          for (const [k, v] of Object.entries(init.headers)) {
            if (typeof v === "string") {
              reqHeaders[k] = v;
            }
          }
        }
      }

      const verifyCertBuffer = (raw?: Buffer): Error | undefined => {
        if (!raw || raw.length === 0) {
          const err = new Error("TLS SPKI fingerprint mismatch: missing peer certificate") as Error & {
            code?: string;
          };
          err.code = "TLS_PIN_MISMATCH";
          return err;
        }
        try {
          const actual = computeCertSpkiSha256(raw);
          if (actual !== expectedFp) {
            const err = new Error("TLS SPKI fingerprint mismatch") as Error & { code?: string };
            err.code = "TLS_PIN_MISMATCH";
            return err;
          }
          return undefined;
        } catch (err) {
          return err instanceof Error ? err : new Error("TLS SPKI verification failed");
        }
      };

      const isIpLiteral = /^[\d.]+$/.test(parsed.hostname) || parsed.hostname.includes(":");
      const targetPort = parsed.port ? Number.parseInt(parsed.port, 10) : 443;

      let settled = false;
      const doneReject = (err: Error): void => {
        if (settled) return;
        settled = true;
        init?.signal?.removeEventListener("abort", onAbort);
        reject(err);
      };
      const doneResolve = (resp: Response): void => {
        if (settled) return;
        settled = true;
        init?.signal?.removeEventListener("abort", onAbort);
        resolve(resp);
      };

      // Step 1: Establish TLS and verify leaf SPKI SHA-256 BEFORE creating http.ClientRequest.
      // It is mathematically impossible for any HTTP request line or Authorization header to be sent on mismatch.
      const tlsSocket = tls.connect({
        host: parsed.hostname,
        port: targetPort,
        ...(isIpLiteral ? {} : { servername: parsed.hostname }),
        rejectUnauthorized: false,
      });

      let activeReq: http.ClientRequest | null = null;
      const onAbort = () => {
        const abortErr = new Error("Request aborted");
        abortErr.name = "AbortError";
        if (activeReq) {
          activeReq.destroy(abortErr);
        }
        tlsSocket.destroy(abortErr);
        doneReject(abortErr);
      };

      if (init?.signal) {
        if (init.signal.aborted) {
          onAbort();
          return;
        }
        init.signal.addEventListener("abort", onAbort, { once: true });
      }

      tlsSocket.once("error", (err) => {
        doneReject(err instanceof Error ? err : new Error(String(err)));
      });

      tlsSocket.once("secureConnect", () => {
        if (settled) {
          tlsSocket.destroy();
          return;
        }
        const peerCert = tlsSocket.getPeerCertificate(true);
        const checkErr = verifyCertBuffer(peerCert?.raw);
        if (checkErr) {
          tlsSocket.destroy();
          doneReject(checkErr);
          return;
        }

        // Step 2: Leaf SPKI pin verified! Reuse the authenticated TLS socket for the single HTTP request.
        const singleUseAgent = new http.Agent({ keepAlive: false });
        (singleUseAgent as http.Agent & { createConnection: () => tls.TLSSocket }).createConnection =
          () => tlsSocket;
        const req = http.request(
          {
            hostname: parsed.hostname,
            port: targetPort,
            path: `${parsed.pathname}${parsed.search}`,
            method: init?.method || "GET",
            headers: {
              ...reqHeaders,
              Connection: "close",
            },
            agent: singleUseAgent,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (chunk: Buffer | string) => {
              chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
            });
            res.on("end", () => {
              const rawBody = Buffer.concat(chunks);
              const headers = new Headers();
              for (const [k, v] of Object.entries(res.headers)) {
                if (typeof v === "string") {
                  headers.set(k, v);
                } else if (Array.isArray(v)) {
                  headers.set(k, v.join(", "));
                }
              }
              doneResolve(
                new Response(rawBody, {
                  status: res.statusCode ?? 500,
                  statusText: res.statusMessage ?? "",
                  headers,
                }),
              );
            });
          },
        );
        activeReq = req;
        req.on("error", (err) => {
          doneReject(err instanceof Error ? err : new Error(String(err)));
        });

        if (typeof init?.body === "string") {
          req.write(init.body);
        } else if (init?.body instanceof Uint8Array) {
          req.write(Buffer.from(init.body));
        }
        req.end();
      });
    });
  };
}

function parseSemverTuple(raw: string): [number, number, number] | null {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(raw.trim());
  if (!match) {
    return null;
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemverTuple(a);
  const pb = parseSemverTuple(b);
  if (!pa || !pb) {
    return 0;
  }
  for (let i = 0; i < 3; i++) {
    if (pa[i]! !== pb[i]!) {
      return pa[i]! < pb[i]! ? -1 : 1;
    }
  }
  return 0;
}

export function evaluateVersionSkew(
  desktopVersion: string,
  capabilities?: ServerCapabilitiesResponse,
): VersionSkewStatus {
  if (!capabilities) {
    return "compatible";
  }
  if (
    capabilities.min_desktop_version &&
    compareSemver(desktopVersion, capabilities.min_desktop_version) < 0
  ) {
    return "upgrade_required";
  }
  if (capabilities.server_version) {
    const desk = parseSemverTuple(desktopVersion);
    const srv = parseSemverTuple(capabilities.server_version);
    if (desk && srv && (srv[0] > desk[0] || (srv[0] === desk[0] && srv[1] > desk[1]))) {
      return "upgrade_recommended";
    }
  }
  return "compatible";
}

const SAFE_STORAGE_PREFIX = "enc:safeStorage:v1:";
const AES_GCM_PREFIX = "enc:aes256gcm:v1:";
const AES_GCM_AAD = Buffer.from("fdbase-desktop-secret:v1", "utf8");
const AES_KEY_BYTES = 32;
const AES_IV_BYTES = 12;
const AES_TAG_BYTES = 16;

export interface SecretStore {
  readonly backendName: string;
  isEncryptionAvailable(): boolean;
  encrypt(plaintext: string): string;
  decrypt(ciphertext: string): string;
}

export interface SafeStorageLike {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

/**
 * SecretStore backed by Electron's OS keychain-integrated `safeStorage`.
 * Strictly refuses to operate in plaintext mode when OS encryption is unavailable.
 */
export class ElectronSafeStorageSecretStore implements SecretStore {
  readonly backendName = "electron-safe-storage";
  private readonly safeStorage: SafeStorageLike;

  constructor(safeStorage: SafeStorageLike) {
    this.safeStorage = safeStorage;
  }

  isEncryptionAvailable(): boolean {
    return Boolean(this.safeStorage.isEncryptionAvailable());
  }

  encrypt(plaintext: string): string {
    if (!this.isEncryptionAvailable()) {
      throw new Error("Electron safeStorage encryption is unavailable; refusing plaintext storage");
    }
    const buf = this.safeStorage.encryptString(plaintext);
    return `${SAFE_STORAGE_PREFIX}${buf.toString("base64")}`;
  }

  decrypt(ciphertext: string): string {
    if (!this.isEncryptionAvailable()) {
      throw new Error("Electron safeStorage decryption is unavailable");
    }
    if (!ciphertext.startsWith(SAFE_STORAGE_PREFIX)) {
      throw new Error("Invalid safeStorage ciphertext envelope");
    }
    const raw = Buffer.from(ciphertext.slice(SAFE_STORAGE_PREFIX.length), "base64");
    return this.safeStorage.decryptString(raw);
  }
}

export interface AesGcmSecretStoreOptions {
  /** Explicit 32-byte key (ideal for deterministic tests or caller-managed secrets). */
  key?: Buffer;
  /** Optional path to persist a generated 32-byte key file with 0600 permissions. */
  keyFilePath?: string;
}

/**
 * Verifiable AES-256-GCM SecretStore for headless/test environments or fallback
 * when Electron `safeStorage` is not present. Never writes plaintext secrets.
 */
export class AesGcmSecretStore implements SecretStore {
  readonly backendName = "aes-256-gcm";
  private readonly key: Buffer;

  constructor(options: AesGcmSecretStoreOptions = {}) {
    if (options.key) {
      if (options.key.length !== AES_KEY_BYTES) {
        throw new Error(`AES-256-GCM key must be exactly ${AES_KEY_BYTES} bytes`);
      }
      this.key = Buffer.from(options.key);
    } else if (options.keyFilePath) {
      this.key = loadOrCreateKeyFile(options.keyFilePath);
    } else {
      this.key = crypto.randomBytes(AES_KEY_BYTES);
    }
  }

  isEncryptionAvailable(): boolean {
    return this.key.length === AES_KEY_BYTES;
  }

  encrypt(plaintext: string): string {
    const iv = crypto.randomBytes(AES_IV_BYTES);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv, {
      authTagLength: AES_TAG_BYTES,
    });
    cipher.setAAD(AES_GCM_AAD);
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${AES_GCM_PREFIX}${iv.toString("base64")}:${tag.toString("base64")}:${encrypted.toString("base64")}`;
  }

  decrypt(ciphertext: string): string {
    if (!ciphertext.startsWith(AES_GCM_PREFIX)) {
      throw new Error("Invalid AES-256-GCM ciphertext envelope");
    }
    const payload = ciphertext.slice(AES_GCM_PREFIX.length);
    const parts = payload.split(":");
    if (parts.length !== 3) {
      throw new Error("Malformed AES-256-GCM ciphertext envelope");
    }
    const iv = Buffer.from(parts[0]!, "base64");
    const tag = Buffer.from(parts[1]!, "base64");
    const encrypted = Buffer.from(parts[2]!, "base64");
    if (iv.length !== AES_IV_BYTES || tag.length !== AES_TAG_BYTES) {
      throw new Error("Invalid AES-256-GCM IV or auth tag length");
    }
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.key, iv, {
      authTagLength: AES_TAG_BYTES,
    });
    decipher.setAAD(AES_GCM_AAD);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    return decrypted.toString("utf8");
  }
}

function loadOrCreateKeyFile(keyFilePath: string): Buffer {
  if (fs.existsSync(keyFilePath)) {
    const raw = fs.readFileSync(keyFilePath, "utf8").trim();
    const key = Buffer.from(raw, "hex");
    if (key.length !== AES_KEY_BYTES) {
      throw new Error(`Invalid key file length at ${keyFilePath}`);
    }
    return key;
  }
  fs.mkdirSync(path.dirname(keyFilePath), { recursive: true, mode: 0o700 });
  const key = crypto.randomBytes(AES_KEY_BYTES);
  const tmpPath = `${keyFilePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, key.toString("hex"), { mode: 0o600, encoding: "utf8" });
  fs.renameSync(tmpPath, keyFilePath);
  return key;
}

export function createSecretStore(options: {
  safeStorage?: SafeStorageLike;
  fallbackKeyFilePath?: string;
  fallbackKey?: Buffer;
  /** When true (e.g. unsigned/ad-hoc macOS dev builds), skip OS Keychain prompt and use AES-256-GCM 0600 key file. */
  preferAesGcmFallback?: boolean;
} = {}): SecretStore {
  if (!options.preferAesGcmFallback && options.safeStorage && options.safeStorage.isEncryptionAvailable()) {
    return new ElectronSafeStorageSecretStore(options.safeStorage);
  }
  return new AesGcmSecretStore({
    key: options.fallbackKey,
    keyFilePath: options.fallbackKeyFilePath,
  });
}

const RE_LOOPBACK_INPUT = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;

/**
 * Convenience URL normalizer for human input in the launcher:
 * - Auto-prepends `https://` for remote domains / IPs
 * - Auto-prepends `http://` ONLY for exact loopback hosts (`127.0.0.1`, `localhost`, `[::1]`)
 * - Validates and strips path/trailing slash via `normalizeServerOrigin`
 */
export function normalizeUserServerUrl(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error("Server URL is required");
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return normalizeServerOrigin(trimmed);
  }
  const isLoopback = RE_LOOPBACK_INPUT.test(trimmed);
  const prefixed = `${isLoopback ? "http" : "https"}://${trimmed}`;
  return normalizeServerOrigin(prefixed);
}

// --- Brand & Health Probe Schemas (aligned with server/internal/core/brand/brand.go & router.go) ---

export interface LocaleBrand {
  brandName: string;
  tagline: string;
}

export interface BrandDesktopConfig {
  appId?: string;
  protocolScheme?: string;
  otaFeedUrl?: string;
  requireSignedProcessTap?: boolean;
}

export interface BrandInfo {
  schemaVersion?: string;
  brandName: string;
  brandNameZh?: string;
  defaultLocale?: string;
  tagline?: string;
  locales?: Record<string, LocaleBrand>;
  ecosystem?: string;
  desktop?: BrandDesktopConfig;
}

export interface ServerProbeResult {
  readonly reachable: boolean;
  readonly healthy: boolean;
  readonly url: string;
  readonly status: string;
  readonly version?: string;
  readonly minDesktopVersion?: string;
  readonly setupRequired?: boolean;
  readonly oidcEnabled?: boolean;
  readonly features?: readonly string[];
  readonly versionSkew?: VersionSkewStatus;
  readonly capabilities?: ServerCapabilitiesResponse;
  readonly brandName?: string;
  readonly brandNameZh?: string;
  readonly brand?: BrandInfo;
  readonly latencyMs: number;
  readonly errorCode?: string;
  readonly error?: string;
}

// --- Multi-Server Storage & Manager ---

/**
 * On-disk server record. Notice that plaintext `apiToken` / `nodeToken` MUST NEVER exist here;
 * only `encryptedToken` and `encryptedNodeToken` prefixed with `enc:` may be persisted.
 */
interface PersistedServerProfile {
  id: string;
  name: string;
  alias?: string;
  envColor?: ServerEnvColor;
  trustLevel?: ServerTrustLevel;
  pinnedCertSpkiSha256?: string;
  companionTokenId?: string;
  url: string;
  encryptedToken?: string;
  nodeSlug?: string;
  encryptedNodeToken?: string;
  allowedRoots?: string[];
  localCapabilities?: LocalCapabilities;
  companionTargets?: string[];
  brandName?: string;
  serverVersion?: string;
  lastCheckedAt?: string;
  createdAt: string;
  updatedAt: string;
}

interface PersistedServerConfig {
  schemaVersion: 1;
  activeServerId: string | null;
  companionSyncMode?: CompanionSyncMode;
  lockedCompanionServerId?: string | null;
  preferences?: DesktopAppPreferences;
  servers: PersistedServerProfile[];
}

export interface ServerSummary {
  readonly id: string;
  readonly name: string;
  readonly alias?: string;
  readonly envColor?: ServerEnvColor;
  readonly trustLevel: ServerTrustLevel;
  readonly pinnedCertSpkiSha256?: string;
  readonly companionTokenId?: string;
  readonly url: string;
  readonly hasToken: boolean;
  readonly nodeSlug?: string;
  readonly hasNodeToken?: boolean;
  readonly allowedRoots?: readonly string[];
  readonly localCapabilities?: LocalCapabilities;
  readonly companionTargets?: readonly string[];
  readonly brandName?: string;
  readonly serverVersion?: string;
  readonly lastCheckedAt?: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface AddServerInput {
  id?: string;
  name: string;
  alias?: string;
  envColor?: ServerEnvColor;
  trustLevel?: ServerTrustLevel;
  pinnedCertSpkiSha256?: string;
  url: string;
  apiToken?: string;
  brandName?: string;
  serverVersion?: string;
  setActive?: boolean;
}

export interface UpdateServerInput {
  name?: string;
  alias?: string | null;
  envColor?: ServerEnvColor | null;
  trustLevel?: ServerTrustLevel;
  pinnedCertSpkiSha256?: string | null;
  companionTokenId?: string | null;
  url?: string;
  apiToken?: string | null;
}

export type FetchLike = typeof fetch;

export interface ServerManagerOptions {
  configPath: string;
  secretStore: SecretStore;
  fetchImpl?: FetchLike;
  probeTimeoutMs?: number;
  desktopVersion?: string;
  /**
   * Default is `false` (ADR-02 zero-hardcoding): first launch starts with an empty list
   * and opens the built-in `fdb-app://shell` launcher. Pass `true` only when explicitly
   * seeding a local dev server (e.g. in tests or dev fixtures).
   */
  seedDefaultLocalServer?: boolean;
}

export class ServerManager {
  private readonly configPath: string;
  private readonly secretStore: SecretStore;
  private readonly fetchImpl: FetchLike;
  private readonly probeTimeoutMs: number;
  private readonly desktopVersion: string;
  private activeServerId: string | null = null;
  private companionSyncMode: CompanionSyncMode = "follow_active";
  private lockedCompanionServerId: string | null = null;
  private preferences: DesktopAppPreferences = {
    launchAtLogin: false,
    minimizeToTray: true,
  };
  private servers: PersistedServerProfile[] = [];
  private readonly inflightProbes = new Map<string, Promise<ServerProbeResult>>();
  private readonly probeCache = new Map<
    string,
    { readonly result: ServerProbeResult; readonly cachedAtMs: number }
  >();
  private readonly lastProbeDiskSaveMs = new Map<string, number>();

  constructor(options: ServerManagerOptions) {
    this.configPath = options.configPath;
    this.secretStore = options.secretStore;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.probeTimeoutMs = options.probeTimeoutMs ?? 5000;
    this.desktopVersion = options.desktopVersion ?? DEFAULT_DESKTOP_CLIENT_VERSION;

    this.load();
    if (this.servers.length === 0 && options.seedDefaultLocalServer === true) {
      this.addServer({
        id: "local",
        name: "Local FDBase",
        url: DEFAULT_LOCAL_SERVER_URL,
        setActive: true,
      });
    }
  }

  load(): void {
    if (!fs.existsSync(this.configPath)) {
      this.servers = [];
      this.activeServerId = null;
      return;
    }
    const raw = fs.readFileSync(this.configPath, "utf8");
    const parsed = JSON.parse(raw) as Partial<PersistedServerConfig>;
    const list = Array.isArray(parsed.servers) ? parsed.servers : [];
    const cleaned: PersistedServerProfile[] = [];
    for (const item of list) {
      if (!item || typeof item.id !== "string" || typeof item.url !== "string") {
        continue;
      }
      if (item.encryptedToken && !item.encryptedToken.startsWith(ENCRYPTED_PREFIX)) {
        throw new Error(
          `Refusing to load unencrypted token for server "${item.id}"; all tokens must be encrypted`,
        );
      }
      if (item.encryptedNodeToken && !item.encryptedNodeToken.startsWith(ENCRYPTED_PREFIX)) {
        throw new Error(
          `Refusing to load unencrypted node token for server "${item.id}"; all tokens must be encrypted`,
        );
      }
      const allowedRoots = Array.isArray(item.allowedRoots)
        ? item.allowedRoots.filter((r): r is string => typeof r === "string" && r.trim().length > 0)
        : undefined;
      const companionTargets = Array.isArray(item.companionTargets)
        ? item.companionTargets.filter((t): t is string => typeof t === "string" && t.trim().length > 0)
        : undefined;
      const localCapabilities = sanitizePersistedToolGroups(item.localCapabilities);

      const trustLevel: ServerTrustLevel =
        item.trustLevel === "trusted" ? "trusted" : "standard";
      const envColor: ServerEnvColor | undefined =
        item.envColor === "prod" || item.envColor === "personal" || item.envColor === "dev"
          ? item.envColor
          : undefined;

      cleaned.push({
        id: item.id,
        name: typeof item.name === "string" && item.name.trim() ? item.name.trim() : item.id,
        ...(typeof item.alias === "string" && item.alias.trim() ? { alias: item.alias.trim() } : {}),
        ...(envColor ? { envColor } : {}),
        trustLevel,
        ...(typeof item.pinnedCertSpkiSha256 === "string" && item.pinnedCertSpkiSha256.trim()
          ? { pinnedCertSpkiSha256: normalizeSpkiFingerprint(item.pinnedCertSpkiSha256) }
          : {}),
        ...(typeof item.companionTokenId === "string" && item.companionTokenId.trim()
          ? { companionTokenId: item.companionTokenId.trim() }
          : {}),
        url: normalizeServerOrigin(item.url),
        ...(item.encryptedToken ? { encryptedToken: item.encryptedToken } : {}),
        ...(typeof item.nodeSlug === "string" && item.nodeSlug.trim()
          ? { nodeSlug: item.nodeSlug.trim() }
          : {}),
        ...(item.encryptedNodeToken ? { encryptedNodeToken: item.encryptedNodeToken } : {}),
        ...(allowedRoots && allowedRoots.length > 0 ? { allowedRoots } : {}),
        ...(localCapabilities ? { localCapabilities } : {}),
        ...(companionTargets && companionTargets.length > 0 ? { companionTargets } : {}),
        ...(item.brandName ? { brandName: item.brandName } : {}),
        ...(item.serverVersion ? { serverVersion: item.serverVersion } : {}),
        ...(item.lastCheckedAt ? { lastCheckedAt: item.lastCheckedAt } : {}),
        createdAt: item.createdAt ?? new Date().toISOString(),
        updatedAt: item.updatedAt ?? new Date().toISOString(),
      });
    }
    this.servers = cleaned;
    const requestedActive = typeof parsed.activeServerId === "string" ? parsed.activeServerId : null;
    if (requestedActive && this.servers.some((s) => s.id === requestedActive)) {
      this.activeServerId = requestedActive;
    } else {
      this.activeServerId = this.servers[0]?.id ?? null;
    }
    this.companionSyncMode = parsed.companionSyncMode === "locked" ? "locked" : "follow_active";
    const requestedLocked =
      typeof parsed.lockedCompanionServerId === "string" ? parsed.lockedCompanionServerId : null;
    this.lockedCompanionServerId =
      requestedLocked && this.servers.some((s) => s.id === requestedLocked) ? requestedLocked : null;
    if (isRecord(parsed.preferences)) {
      const loadedPrefs: Record<string, unknown> = {
        launchAtLogin: Boolean(parsed.preferences["launchAtLogin"]),
        minimizeToTray:
          parsed.preferences["minimizeToTray"] !== undefined
            ? Boolean(parsed.preferences["minimizeToTray"])
            : true,
      };
      if (
        parsed.preferences["themeSource"] === "system" ||
        parsed.preferences["themeSource"] === "light" ||
        parsed.preferences["themeSource"] === "dark"
      ) {
        loadedPrefs["themeSource"] = parsed.preferences["themeSource"];
      }
      if (typeof parsed.preferences["showTopChrome"] === "boolean") {
        loadedPrefs["showTopChrome"] = parsed.preferences["showTopChrome"];
      }
      if (typeof parsed.preferences["quickCaptureEnabled"] === "boolean") {
        loadedPrefs["quickCaptureEnabled"] = parsed.preferences["quickCaptureEnabled"];
      }
      for (const key of [
        "notificationsEnabled",
        "notifyOnlyWhenUnfocused",
        "notifyApprovals",
        "notifyAgentEvents",
        "notifyMeetings",
        "notifyWatchFolder",
      ] as const) {
        if (typeof parsed.preferences[key] === "boolean") {
          loadedPrefs[key] = parsed.preferences[key];
        }
      }
      this.preferences = loadedPrefs as unknown as DesktopAppPreferences;
    }
  }

  save(): void {
    for (const s of this.servers) {
      if (s.encryptedToken && !s.encryptedToken.startsWith(ENCRYPTED_PREFIX)) {
        throw new Error(`Refusing to persist unencrypted token for server "${s.id}"`);
      }
      if (s.encryptedNodeToken && !s.encryptedNodeToken.startsWith(ENCRYPTED_PREFIX)) {
        throw new Error(`Refusing to persist unencrypted node token for server "${s.id}"`);
      }
    }
    const payload: PersistedServerConfig = {
      schemaVersion: 1,
      activeServerId: this.activeServerId,
      companionSyncMode: this.companionSyncMode,
      lockedCompanionServerId: this.lockedCompanionServerId,
      preferences: { ...this.preferences },
      servers: this.servers,
    };
    fs.mkdirSync(path.dirname(this.configPath), { recursive: true, mode: 0o700 });
    const tmpPath = `${this.configPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + "\n", {
      mode: 0o600,
      encoding: "utf8",
    });
    fs.renameSync(tmpPath, this.configPath);
  }

  listServers(): ServerSummary[] {
    return this.servers.map((s) => toSummary(s));
  }

  getServer(id: string): ServerSummary | null {
    const found = this.servers.find((s) => s.id === id);
    return found ? toSummary(found) : null;
  }

  findServerByOrigin(originOrUrl: string): ServerSummary | null {
    let normalized: string;
    try {
      normalized = normalizeUserServerUrl(originOrUrl);
    } catch {
      return null;
    }
    const found = this.servers.find((s) => s.url === normalized);
    return found ? toSummary(found) : null;
  }

  getActiveServer(): ServerSummary | null {
    if (!this.activeServerId) {
      return null;
    }
    return this.getServer(this.activeServerId);
  }

  addServer(input: AddServerInput): ServerSummary {
    const name = input.name.trim();
    if (!name) {
      throw new Error("Server name is required");
    }
    const normalizedUrl = normalizeUserServerUrl(input.url);
    const id = (input.id?.trim() || generateServerId(name)).toLowerCase();
    if (this.servers.some((s) => s.id === id)) {
      throw new Error(`Server with id "${id}" already exists`);
    }

    const now = new Date().toISOString();
    const token = input.apiToken?.trim();
    const encryptedToken = token ? this.secretStore.encrypt(token) : undefined;

    const record: PersistedServerProfile = {
      id,
      name,
      ...(input.alias?.trim() ? { alias: input.alias.trim() } : {}),
      ...(input.envColor ? { envColor: input.envColor } : {}),
      trustLevel: input.trustLevel === "trusted" ? "trusted" : "standard",
      ...(input.pinnedCertSpkiSha256?.trim()
        ? { pinnedCertSpkiSha256: normalizeSpkiFingerprint(input.pinnedCertSpkiSha256) }
        : {}),
      url: normalizedUrl,
      ...(encryptedToken ? { encryptedToken } : {}),
      ...(input.brandName?.trim() ? { brandName: input.brandName.trim() } : {}),
      ...(input.serverVersion?.trim() ? { serverVersion: input.serverVersion.trim() } : {}),
      createdAt: now,
      updatedAt: now,
    };
    this.servers.push(record);

    if (input.setActive || !this.activeServerId) {
      this.activeServerId = record.id;
    }
    this.save();
    return toSummary(record);
  }

  updateServer(id: string, patch: UpdateServerInput): ServerSummary {
    const record = this.findRecordOrThrow(id);
    if (patch.name !== undefined) {
      const trimmed = patch.name.trim();
      if (!trimmed) {
        throw new Error("Server name cannot be empty");
      }
      record.name = trimmed;
    }
    if (patch.alias !== undefined) {
      if (patch.alias === null || patch.alias.trim() === "") {
        delete record.alias;
      } else {
        record.alias = patch.alias.trim();
      }
    }
    if (patch.envColor !== undefined) {
      if (patch.envColor === null) {
        delete record.envColor;
      } else if (
        patch.envColor === "prod" ||
        patch.envColor === "personal" ||
        patch.envColor === "dev"
      ) {
        record.envColor = patch.envColor;
      }
    }
    if (patch.trustLevel !== undefined) {
      record.trustLevel = patch.trustLevel === "trusted" ? "trusted" : "standard";
    }
    if (patch.pinnedCertSpkiSha256 !== undefined) {
      if (patch.pinnedCertSpkiSha256 === null || patch.pinnedCertSpkiSha256.trim() === "") {
        delete record.pinnedCertSpkiSha256;
      } else {
        record.pinnedCertSpkiSha256 = normalizeSpkiFingerprint(patch.pinnedCertSpkiSha256);
      }
    }
    if (patch.companionTokenId !== undefined) {
      if (patch.companionTokenId === null || patch.companionTokenId.trim() === "") {
        delete record.companionTokenId;
      } else {
        record.companionTokenId = patch.companionTokenId.trim();
      }
    }
    if (patch.url !== undefined) {
      record.url = normalizeUserServerUrl(patch.url);
    }
    if (patch.apiToken !== undefined) {
      if (patch.apiToken === null || patch.apiToken.trim() === "") {
        delete record.encryptedToken;
      } else {
        record.encryptedToken = this.secretStore.encrypt(patch.apiToken.trim());
      }
    }
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  removeServer(id: string): boolean {
    const idx = this.servers.findIndex((s) => s.id === id);
    if (idx < 0) {
      return false;
    }
    this.servers.splice(idx, 1);
    if (this.activeServerId === id) {
      this.activeServerId = this.servers[0]?.id ?? null;
    }
    if (this.lockedCompanionServerId === id) {
      this.lockedCompanionServerId = null;
      this.companionSyncMode = "follow_active";
    }
    this.save();
    return true;
  }

  getCompanionSyncPolicy(): {
    readonly mode: CompanionSyncMode;
    readonly lockedServerId: string | null;
  } {
    return {
      mode: this.companionSyncMode,
      lockedServerId: this.lockedCompanionServerId,
    };
  }

  setCompanionSyncPolicy(
    mode: CompanionSyncMode,
    lockedServerId?: string | null,
  ): {
    readonly mode: CompanionSyncMode;
    readonly lockedServerId: string | null;
  } {
    if (mode === "locked") {
      const targetId = lockedServerId?.trim() || this.activeServerId;
      if (!targetId || !this.servers.some((s) => s.id === targetId)) {
        throw new Error("Locked companion sync mode requires a valid serverId");
      }
      this.companionSyncMode = "locked";
      this.lockedCompanionServerId = targetId;
    } else {
      this.companionSyncMode = "follow_active";
      this.lockedCompanionServerId = null;
    }
    this.save();
    return this.getCompanionSyncPolicy();
  }

  getAppPreferences(): DesktopAppPreferences {
    return { ...this.preferences };
  }

  setAppPreferences(patch: DesktopAppPreferencesPatch): DesktopAppPreferences {
    const patchRec = patch as unknown as Record<string, unknown>;
    const nextRec: Record<string, unknown> = {
      ...(this.preferences as unknown as Record<string, unknown>),
      launchAtLogin:
        patch.launchAtLogin !== undefined
          ? Boolean(patch.launchAtLogin)
          : this.preferences.launchAtLogin,
      minimizeToTray:
        patch.minimizeToTray !== undefined
          ? Boolean(patch.minimizeToTray)
          : this.preferences.minimizeToTray,
    };
    if (
      patchRec["themeSource"] === "system" ||
      patchRec["themeSource"] === "light" ||
      patchRec["themeSource"] === "dark"
    ) {
      nextRec["themeSource"] = patchRec["themeSource"];
    }
    if (typeof patchRec["showTopChrome"] === "boolean") {
      nextRec["showTopChrome"] = patchRec["showTopChrome"];
    }
    if (typeof patchRec["quickCaptureEnabled"] === "boolean") {
      nextRec["quickCaptureEnabled"] = patchRec["quickCaptureEnabled"];
    }
    for (const key of [
      "notificationsEnabled",
      "notifyOnlyWhenUnfocused",
      "notifyApprovals",
      "notifyAgentEvents",
      "notifyMeetings",
      "notifyWatchFolder",
    ] as const) {
      if (typeof patchRec[key] === "boolean") {
        nextRec[key] = patchRec[key];
      }
    }
    this.preferences = nextRec as unknown as DesktopAppPreferences;
    this.save();
    return this.getAppPreferences();
  }

  setActiveServer(id: string): ServerSummary {
    const record = this.findRecordOrThrow(id);
    this.activeServerId = record.id;
    this.save();
    return toSummary(record);
  }

  setApiToken(id: string, apiToken: string | null): void {
    this.updateServer(id, { apiToken });
  }

  getApiToken(id: string): string | null {
    const record = this.findRecordOrThrow(id);
    if (!record.encryptedToken) {
      return null;
    }
    return this.secretStore.decrypt(record.encryptedToken);
  }

  // --- Per-server encrypted compute-node & local workspace isolation ---

  setNodeCredentials(
    id: string,
    input: { readonly nodeSlug: string; readonly nodeToken: string },
  ): ServerSummary {
    const record = this.findRecordOrThrow(id);
    const slug = input.nodeSlug.trim();
    const token = input.nodeToken.trim();
    if (!slug || !token) {
      throw new Error("nodeSlug and nodeToken must be non-empty strings");
    }
    record.nodeSlug = slug;
    record.encryptedNodeToken = this.secretStore.encrypt(token);
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  clearNodeCredentials(id: string): ServerSummary {
    const record = this.findRecordOrThrow(id);
    delete record.nodeSlug;
    delete record.encryptedNodeToken;
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  getNodeCredentials(id: string): { readonly nodeSlug: string; readonly nodeToken: string } | null {
    const record = this.findRecordOrThrow(id);
    if (!record.nodeSlug || !record.encryptedNodeToken) {
      return null;
    }
    return {
      nodeSlug: record.nodeSlug,
      nodeToken: this.secretStore.decrypt(record.encryptedNodeToken),
    };
  }

  setServerAllowedRoots(id: string, roots: readonly string[]): ServerSummary {
    const record = this.findRecordOrThrow(id);
    const unique = Array.from(
      new Set(roots.map((r) => r.trim()).filter((r) => r.length > 0)),
    );
    if (unique.length > 0) {
      record.allowedRoots = unique;
    } else {
      delete record.allowedRoots;
    }
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  getServerAllowedRoots(id: string): string[] {
    const record = this.findRecordOrThrow(id);
    return record.allowedRoots ? [...record.allowedRoots] : [];
  }

  setServerLocalCapabilities(id: string, groups: LocalCapabilities): ServerSummary {
    const record = this.findRecordOrThrow(id);
    record.localCapabilities = {
      localFiles: Boolean(groups.localFiles),
      browserAutomation: Boolean(groups.browserAutomation),
      localCliAgents: Boolean(groups.localCliAgents),
      localModelBridge: Boolean(groups.localModelBridge),
    };
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  getServerLocalCapabilities(id: string): LocalCapabilities | null {
    const record = this.findRecordOrThrow(id);
    return record.localCapabilities ? { ...record.localCapabilities } : null;
  }

  setServerCompanionTargets(id: string, targets: readonly string[]): ServerSummary {
    const record = this.findRecordOrThrow(id);
    const unique = Array.from(
      new Set(targets.map((t) => t.trim()).filter((t) => t.length > 0)),
    );
    if (unique.length > 0) {
      record.companionTargets = unique;
    } else {
      delete record.companionTargets;
    }
    record.updatedAt = new Date().toISOString();
    this.save();
    return toSummary(record);
  }

  getServerCompanionTargets(id: string): string[] {
    const record = this.findRecordOrThrow(id);
    return record.companionTargets ? [...record.companionTargets] : [];
  }

  /**
   * Returns the most recently cached probe result for a server ID or origin without network I/O.
   */
  getLastProbeResult(idOrUrl: string): ServerProbeResult | null {
    const record = this.servers.find((s) => s.id === idOrUrl);
    let targetOrigin: string;
    try {
      targetOrigin = record ? record.url : normalizeUserServerUrl(idOrUrl);
    } catch {
      return null;
    }
    const pin = record?.pinnedCertSpkiSha256 ?? "";
    const exact = this.probeCache.get(`${targetOrigin}|${pin}`);
    if (exact) {
      return exact.result;
    }
    for (const [key, entry] of this.probeCache.entries()) {
      if (key.startsWith(`${targetOrigin}|`)) {
        return entry.result;
      }
    }
    return null;
  }

  /**
   * Concurrently probes an FDBase server's liveness (`/api/v1/capabilities`, fallback
   * `/api/v1/healthz` -> `/healthz` + `/api/v1/health`) and white-label brand (`/api/v1/brand`).
   * Features:
   * - Single total timeout deadline (no stacked 3x5s hangs)
   * - Immediate short-circuit on transport/TLS/timeout failures
   * - Optional temporary SPKI pin (`pinnedCertSpkiSha256`) for self-signed pre-flight verification
   * - In-flight deduplication and short 8s read-only cache (`force: true` bypasses cache)
   * - Throttled disk writes when only `lastCheckedAt` changes
   */
  async probeServer(
    idOrUrl: string,
    options: ProbeServerOptions & {
      apiToken?: string;
      fetchImpl?: FetchLike;
      cacheTtlMs?: number;
    } = {},
  ): Promise<ServerProbeResult> {
    const record = this.servers.find((s) => s.id === idOrUrl);
    const targetOrigin = record ? record.url : normalizeUserServerUrl(idOrUrl);
    const effectivePin = options.pinnedCertSpkiSha256?.trim()
      ? normalizeSpkiFingerprint(options.pinnedCertSpkiSha256)
      : record?.pinnedCertSpkiSha256;
    const cacheKey = `${targetOrigin}|${effectivePin ?? ""}`;
    const cacheTtlMs = Math.max(0, Math.floor(options.cacheTtlMs ?? DEFAULT_PROBE_CACHE_TTL_MS));
    const useCache = !options.force && !options.fetchImpl && !options.apiToken;

    if (useCache) {
      const cached = this.probeCache.get(cacheKey);
      if (cached && Date.now() - cached.cachedAtMs < cacheTtlMs) {
        return cached.result;
      }
      const inflight = this.inflightProbes.get(cacheKey);
      if (inflight) {
        return inflight;
      }
    }

    const token =
      options.apiToken ??
      (record?.encryptedToken ? this.secretStore.decrypt(record.encryptedToken) : undefined);
    const timeoutMs = Math.max(50, Math.floor(options.timeoutMs ?? this.probeTimeoutMs));
    const activeFetch =
      options.fetchImpl ??
      (effectivePin && targetOrigin.startsWith("https://")
        ? createSpkiPinnedFetch(targetOrigin, effectivePin)
        : this.fetchImpl);

    const runProbe = async (): Promise<ServerProbeResult> => {
      const started = Date.now();
      const deadlineMs = started + timeoutMs;
      const remainingTimeout = () => Math.max(50, deadlineMs - Date.now());

      const headers: Record<string, string> = { Accept: "application/json" };
      if (token) {
        headers["Authorization"] = `Bearer ${token}`;
      }

      try {
        // Wave 1: probe /api/v1/capabilities and /api/v1/brand concurrently while preserving transport errors.
        const [capSettled, brandSettled] = await Promise.allSettled([
          fetchJsonWithTimeout(
            activeFetch,
            `${targetOrigin}/api/v1/capabilities`,
            headers,
            remainingTimeout(),
          ),
          fetchJsonWithTimeout(
            activeFetch,
            `${targetOrigin}/api/v1/brand`,
            headers,
            remainingTimeout(),
          ),
        ]);

        // Short-circuit immediately if BOTH requests failed at the transport/TLS/timeout layer
        // instead of burning another full timeout cycle on `/api/v1/healthz`.
        if (capSettled.status === "rejected" && brandSettled.status === "rejected") {
          throw capSettled.reason;
        }

        const capResp = capSettled.status === "fulfilled" ? capSettled.value : null;
        const brandResp = brandSettled.status === "fulfilled" ? brandSettled.value : null;

        let capabilities: ServerCapabilitiesResponse | undefined;
        if (capResp?.ok && isRecord(capResp.body) && isCapabilitiesPayload(capResp.body)) {
          capabilities = parseCapabilitiesPayload(capResp.body);
        }

        let healthy = Boolean(capabilities);
        let statusStr = capabilities ? "ok" : "";
        let version = capabilities?.server_version;
        let setupRequired = capabilities?.setup_required;
        let oidcEnabled = capabilities?.oidc_enabled;

        if (!capabilities) {
          const initialHealthResp = await fetchJsonWithTimeout(
            activeFetch,
            `${targetOrigin}/api/v1/healthz`,
            headers,
            remainingTimeout(),
          );

          let healthResp = initialHealthResp;
          if (healthResp.statusCode === 404 && Date.now() < deadlineMs) {
            healthResp = await fetchJsonWithTimeout(
              activeFetch,
              `${targetOrigin}/healthz`,
              headers,
              remainingTimeout(),
            );
          }

          const hasValidHealthJson =
            healthResp.ok &&
            isRecord(healthResp.body) &&
            (typeof healthResp.body["status"] === "string" ||
              typeof healthResp.body["ready"] === "boolean" ||
              typeof healthResp.body["ok"] === "boolean");
          healthy = hasValidHealthJson;
          statusStr =
            extractString(healthResp.body, "status") ??
            (healthy ? "ok" : healthResp.ok ? "not_fdbase" : `http_${healthResp.statusCode}`);
          version = extractString(healthResp.body, "version");

          if (healthy && Date.now() < deadlineMs) {
            const [infoResp, setupResp] = await Promise.all([
              !version
                ? fetchJsonWithTimeout(
                    activeFetch,
                    `${targetOrigin}/api/v1/health`,
                    headers,
                    remainingTimeout(),
                  ).catch(() => null)
                : Promise.resolve(null),
              fetchJsonWithTimeout(
                activeFetch,
                `${targetOrigin}/api/v1/setup/status`,
                headers,
                remainingTimeout(),
              ).catch(() => null),
            ]);
            if (infoResp?.ok && isRecord(infoResp.body)) {
              version = extractString(infoResp.body, "version") ?? version;
              if (!statusStr) {
                statusStr = extractString(infoResp.body, "status") ?? "ok";
              }
            }
            if (setupResp?.ok && isRecord(setupResp.body)) {
              if (typeof setupResp.body["initialized"] === "boolean") {
                setupRequired = !setupResp.body["initialized"];
              }
            }
          }
        }

        let brand: BrandInfo | undefined;
        if (brandResp?.ok && isRecord(brandResp.body)) {
          const brandName = extractString(brandResp.body, "brandName");
          if (brandName) {
            brand = brandResp.body as unknown as BrandInfo;
          }
        }

        const versionSkew = evaluateVersionSkew(this.desktopVersion, capabilities);
        const latencyMs = Date.now() - started;

        if (record) {
          let metaChanged = false;
          if (brand?.brandName && record.brandName !== brand.brandName) {
            record.brandName = brand.brandName;
            metaChanged = true;
          }
          if (version && record.serverVersion !== version) {
            record.serverVersion = version;
            metaChanged = true;
          }
          const nowMs = Date.now();
          const hadPriorCheck = Boolean(record.lastCheckedAt);
          record.lastCheckedAt = new Date(nowMs).toISOString();
          const lastSavedMs = this.lastProbeDiskSaveMs.get(record.id) ?? 0;
          if (metaChanged || !hadPriorCheck || nowMs - lastSavedMs >= PROBE_DISK_SAVE_THROTTLE_MS) {
            record.updatedAt = record.lastCheckedAt;
            this.lastProbeDiskSaveMs.set(record.id, nowMs);
            this.save();
          }
        }

        let unhealthyErrorCode: string | undefined;
        let unhealthyError: string | undefined;
        if (!healthy) {
          if (statusStr === "not_fdbase") {
            unhealthyErrorCode = "NOT_FDBASE";
            unhealthyError = "Server responded, but is not an FDBase instance";
          } else if (statusStr.startsWith("http_")) {
            const httpCode = statusStr.slice("http_".length);
            unhealthyErrorCode = `HTTP_${httpCode}`;
            unhealthyError = `Server returned HTTP ${httpCode}`;
          } else {
            unhealthyErrorCode = "UNHEALTHY";
            unhealthyError = `Server health check failed (${statusStr || "unknown"})`;
          }
        }

        return {
          reachable: true,
          healthy,
          url: targetOrigin,
          status: statusStr,
          ...(version ? { version } : {}),
          ...(capabilities?.min_desktop_version
            ? { minDesktopVersion: capabilities.min_desktop_version }
            : {}),
          ...(setupRequired !== undefined ? { setupRequired } : {}),
          ...(oidcEnabled !== undefined ? { oidcEnabled } : {}),
          ...(capabilities?.features ? { features: [...capabilities.features] } : {}),
          versionSkew,
          ...(capabilities ? { capabilities } : {}),
          ...(brand?.brandName ? { brandName: brand.brandName } : {}),
          ...(brand?.brandNameZh ? { brandNameZh: brand.brandNameZh } : {}),
          ...(brand ? { brand } : {}),
          latencyMs,
          ...(unhealthyErrorCode ? { errorCode: unhealthyErrorCode } : {}),
          ...(unhealthyError ? { error: unhealthyError } : {}),
        };
      } catch (err) {
        const details = extractNetworkErrorDetails(err);
        return {
          reachable: false,
          healthy: false,
          url: targetOrigin,
          status: "unreachable",
          latencyMs: Date.now() - started,
          ...(details.code ? { errorCode: details.code } : {}),
          error: details.message,
        };
      }
    };

    if (!useCache) {
      const res = await runProbe();
      this.probeCache.set(cacheKey, { result: res, cachedAtMs: Date.now() });
      return res;
    }

    const promise = runProbe();
    this.inflightProbes.set(cacheKey, promise);
    try {
      const res = await promise;
      this.probeCache.set(cacheKey, { result: res, cachedAtMs: Date.now() });
      return res;
    } finally {
      if (this.inflightProbes.get(cacheKey) === promise) {
        this.inflightProbes.delete(cacheKey);
      }
    }
  }

  /**
   * Silently probes local loopback dev ports (`127.0.0.1:8080` and `127.0.0.1:5173`)
   * so the launcher only surfaces a conditional shortcut when a genuine local FDBase instance is online.
   */
  async detectLocalDevServers(timeoutMs = 800): Promise<LocalDevServerCandidate[]> {
    const candidates = [
      { port: 8080, url: "http://127.0.0.1:8080" },
      { port: 5173, url: "http://127.0.0.1:5173" },
    ];
    const probes = await Promise.all(
      candidates.map(async (item): Promise<LocalDevServerCandidate | null> => {
        const result = await this.probeServer(item.url, { timeoutMs, force: true });
        if (!result.reachable || !result.healthy) {
          return null;
        }
        return {
          url: item.url,
          port: item.port,
          ...(result.brandName ? { brandName: result.brandName } : {}),
          ...(result.version ? { version: result.version } : {}),
          latencyMs: result.latencyMs,
        };
      }),
    );
    return probes.filter((item): item is LocalDevServerCandidate => item !== null);
  }

  private findRecordOrThrow(id: string): PersistedServerProfile {
    const found = this.servers.find((s) => s.id === id);
    if (!found) {
      throw new Error(`Server "${id}" not found`);
    }
    return found;
  }
}

function sanitizePersistedToolGroups(raw: unknown): LocalCapabilities | undefined {
  if (!isRecord(raw)) {
    return undefined;
  }
  return {
    localFiles: Boolean(raw["localFiles"]),
    browserAutomation: Boolean(raw["browserAutomation"]),
    localCliAgents: Boolean(raw["localCliAgents"]),
    localModelBridge: Boolean(raw["localModelBridge"]),
  };
}

function toSummary(record: PersistedServerProfile): ServerSummary {
  return {
    id: record.id,
    name: record.name,
    ...(record.alias ? { alias: record.alias } : {}),
    ...(record.envColor ? { envColor: record.envColor } : {}),
    trustLevel: record.trustLevel === "trusted" ? "trusted" : "standard",
    ...(record.pinnedCertSpkiSha256 ? { pinnedCertSpkiSha256: record.pinnedCertSpkiSha256 } : {}),
    ...(record.companionTokenId ? { companionTokenId: record.companionTokenId } : {}),
    url: record.url,
    hasToken: Boolean(record.encryptedToken),
    ...(record.nodeSlug ? { nodeSlug: record.nodeSlug } : {}),
    ...(record.encryptedNodeToken ? { hasNodeToken: true } : {}),
    ...(record.allowedRoots ? { allowedRoots: [...record.allowedRoots] } : {}),
    ...(record.localCapabilities ? { localCapabilities: { ...record.localCapabilities } } : {}),
    ...(record.companionTargets ? { companionTargets: [...record.companionTargets] } : {}),
    ...(record.brandName ? { brandName: record.brandName } : {}),
    ...(record.serverVersion ? { serverVersion: record.serverVersion } : {}),
    ...(record.lastCheckedAt ? { lastCheckedAt: record.lastCheckedAt } : {}),
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

function isCapabilitiesPayload(body: Record<string, unknown>): boolean {
  return (
    typeof body["server_version"] === "string" ||
    typeof body["api_version"] === "string" ||
    Array.isArray(body["features"])
  );
}

function parseCapabilitiesPayload(body: Record<string, unknown>): ServerCapabilitiesResponse {
  const features = Array.isArray(body["features"])
    ? body["features"].filter((f): f is string => typeof f === "string" && f.trim().length > 0)
    : undefined;
  return {
    ...(extractString(body, "server_version")
      ? { server_version: extractString(body, "server_version") }
      : {}),
    ...(extractString(body, "api_version") ? { api_version: extractString(body, "api_version") } : {}),
    ...(extractString(body, "min_desktop_version")
      ? { min_desktop_version: extractString(body, "min_desktop_version") }
      : {}),
    ...(typeof body["ws_protocol_version"] === "number"
      ? { ws_protocol_version: body["ws_protocol_version"] }
      : {}),
    ...(typeof body["setup_required"] === "boolean"
      ? { setup_required: body["setup_required"] }
      : {}),
    ...(typeof body["setup_token_required"] === "boolean"
      ? { setup_token_required: body["setup_token_required"] }
      : {}),
    ...(typeof body["password_login_enabled"] === "boolean"
      ? { password_login_enabled: body["password_login_enabled"] }
      : {}),
    ...(typeof body["oidc_enabled"] === "boolean" ? { oidc_enabled: body["oidc_enabled"] } : {}),
    ...(features ? { features } : {}),
  };
}

function generateServerId(name: string): string {
  const base = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24);
  const suffix = crypto.randomBytes(3).toString("hex");
  return base ? `${base}-${suffix}` : `srv-${suffix}`;
}

async function fetchJsonWithTimeout(
  fetchImpl: FetchLike,
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<{ ok: boolean; statusCode: number; body: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    let body: unknown = null;
    const text = await resp.text();
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    return { ok: resp.ok, statusCode: resp.status, body };
  } finally {
    clearTimeout(timer);
  }
}

function extractNetworkErrorDetails(err: unknown): { code?: string; message: string } {
  if (!err || typeof err !== "object") {
    return { message: String(err) };
  }
  const e = err as { name?: unknown; code?: unknown; message?: unknown; cause?: unknown };
  const cause =
    e.cause && typeof e.cause === "object"
      ? (e.cause as { name?: unknown; code?: unknown; message?: unknown })
      : null;

  const rawCode =
    (typeof cause?.code === "string" && cause.code.trim()) ||
    (typeof e.code === "string" && e.code.trim()) ||
    (e.name === "AbortError" || e.name === "TimeoutError" ? "TIMEOUT" : "");

  const causeMsg = typeof cause?.message === "string" ? cause.message.trim() : "";
  const topMsg = typeof e.message === "string" ? e.message.trim() : "";
  const combined = `${rawCode} ${causeMsg} ${topMsg}`;

  if (rawCode === "TIMEOUT" || e.name === "AbortError" || e.name === "TimeoutError") {
    return { code: "TIMEOUT", message: "Connection timed out" };
  }
  if (rawCode === "ECONNREFUSED" || /ECONNREFUSED/i.test(combined)) {
    return { code: "ECONNREFUSED", message: "Connection refused (service offline or wrong port)" };
  }
  if (rawCode === "ENOTFOUND" || rawCode === "EAI_AGAIN" || /ENOTFOUND|ERR_NAME_NOT_RESOLVED/i.test(combined)) {
    return { code: "ENOTFOUND", message: "Hostname could not be resolved (DNS error)" };
  }
  if (rawCode === "TLS_PIN_MISMATCH" || /TLS SPKI fingerprint mismatch/i.test(combined)) {
    return { code: "TLS_PIN_MISMATCH", message: "TLS certificate SPKI fingerprint does not match pinned value" };
  }
  if (
    rawCode === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    rawCode === "SELF_SIGNED_CERT_IN_CHAIN" ||
    rawCode === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    /SELF_SIGNED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|ERR_CERT_AUTHORITY_INVALID/i.test(combined)
  ) {
    return { code: "CERT_SELF_SIGNED", message: "Untrusted or self-signed TLS certificate" };
  }
  if (
    rawCode === "ERR_TLS_CERT_ALTNAME_INVALID" ||
    rawCode === "CERT_HAS_EXPIRED" ||
    rawCode === "ERR_SSL_WRONG_VERSION_NUMBER" ||
    /CERT_|TLS|SSL|ERR_CERT/i.test(combined)
  ) {
    return {
      code: rawCode || "CERT_ERROR",
      message: causeMsg || topMsg || "TLS certificate or handshake error",
    };
  }
  if (rawCode === "EHOSTUNREACH" || rawCode === "ENETUNREACH" || rawCode === "ECONNRESET") {
    return { code: rawCode, message: causeMsg || `Network error (${rawCode})` };
  }

  const bestMsg =
    causeMsg && topMsg.toLowerCase() === "fetch failed"
      ? causeMsg
      : rawCode && topMsg.toLowerCase() === "fetch failed"
        ? `Network error (${rawCode})`
        : topMsg || causeMsg || "Server unreachable";

  return {
    ...(rawCode ? { code: rawCode } : {}),
    message: bestMsg,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractString(obj: unknown, key: string): string | undefined {
  if (!isRecord(obj)) {
    return undefined;
  }
  const v = obj[key];
  return typeof v === "string" && v.trim() ? v.trim() : undefined;
}
