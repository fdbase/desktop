import { CONTROL_CHAR_RE, isAllowedNavigation } from "./security.js";

export interface UIManifestSlot { readonly id: string; readonly slot: string; readonly extension?: string; readonly path?: string; readonly nav_key?: string; readonly capability?: string; readonly entry_url?: string; readonly meta?: Readonly<Record<string, unknown>>; }
export interface UIManifestExtension { readonly slug: string; readonly enabled?: boolean; readonly status?: string; readonly capabilities?: readonly string[]; }
export interface UIManifest { readonly etag?: string; readonly profile?: string; readonly capabilities?: Readonly<Record<string, boolean>> | readonly string[]; readonly extensions?: readonly UIManifestExtension[]; readonly slots?: readonly UIManifestSlot[]; }
export type WorkspaceFeature = "meetings" | "agent" | "task" | "spaces";
export interface WorkspaceRouteResolution { readonly available: boolean; readonly routePath: string | null; readonly source: "plugin" | "builtin" | "pre_manifest" | "unavailable"; readonly pluginSlug?: string; }
export type MeetingsUploadTarget =
  | { readonly kind: "plugin_proxy_ticket"; readonly pluginSlug: string; readonly routePrefix: string; readonly directEndpoint?: string }
  | { readonly kind: "legacy_builtin"; readonly reason: "builtin" | "pre_manifest" }
  | { readonly kind: "unavailable"; readonly pluginSlug: string };

const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
const NAV_SLOTS = new Set(["nav.workspace", "view.route"]);

export function sanitizeRoutePath(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const t = raw.trim();
  if (!t || t.length > 256 || !t.startsWith("/") || t.startsWith("//") || CONTROL_CHAR_RE.test(t) || t.includes("\\") || t.split(/[/?#]/).some((s) => s === "..")) return null;
  return t;
}

export function appendRouteQuery(basePath: string, key: string, value: string): string {
  const hashIdx = basePath.indexOf("#"), head = hashIdx >= 0 ? basePath.slice(0, hashIdx) : basePath, tail = hashIdx >= 0 ? basePath.slice(hashIdx) : "";
  return `${head}${head.includes("?") ? "&" : "?"}${encodeURIComponent(key)}=${encodeURIComponent(value)}${tail}`;
}

export function sanitizeSameOriginStreamUrl(rawUrl: unknown, serverOrigin: string): string | null {
  if (typeof rawUrl !== "string") return null;
  const t = rawUrl.trim();
  if (!t || CONTROL_CHAR_RE.test(t)) return null;
  let parsed: URL;
  try { parsed = new URL(t, serverOrigin); } catch { return null; }
  if (!isAllowedNavigation(parsed.toString(), serverOrigin) || parsed.pathname.split("/").some((s) => s === "..")) return null;
  return parsed.pathname.startsWith("/api/v1/ext/vfs-stream/") || parsed.pathname.startsWith("/api/v1/spaces/") ? parsed.toString() : null;
}

export function parseUIManifest(raw: unknown): UIManifest | null {
  if (!isObj(raw)) return null;
  const hasSlots = Array.isArray(raw["slots"]), hasExts = Array.isArray(raw["extensions"]), hasCaps = isObj(raw["capabilities"]) || Array.isArray(raw["capabilities"]);
  if (!hasSlots && !hasExts && !hasCaps) return null;
  const extensions: UIManifestExtension[] = hasExts ? (raw["extensions"] as unknown[]).flatMap((e) => {
    if (!isObj(e) || typeof e["slug"] !== "string" || !e["slug"].trim()) return [];
    const caps = Array.isArray(e["capabilities"]) ? e["capabilities"].filter((c): c is string => typeof c === "string") : undefined;
    return [{ slug: e["slug"].trim(), ...(typeof e["enabled"] === "boolean" ? { enabled: e["enabled"] } : {}), ...(typeof e["status"] === "string" ? { status: e["status"] } : {}), ...(caps ? { capabilities: caps } : {}) }];
  }) : [];
  const slots: UIManifestSlot[] = hasSlots ? (raw["slots"] as unknown[]).flatMap((s) => {
    if (!isObj(s) || typeof s["id"] !== "string" || typeof s["slot"] !== "string") return [];
    return [{ id: s["id"], slot: s["slot"], ...(typeof s["extension"] === "string" ? { extension: s["extension"] } : {}), ...(typeof s["path"] === "string" ? { path: s["path"] } : {}), ...(typeof s["nav_key"] === "string" ? { nav_key: s["nav_key"] } : {}), ...(typeof s["capability"] === "string" ? { capability: s["capability"] } : {}), ...(typeof s["entry_url"] === "string" ? { entry_url: s["entry_url"] } : {}), ...(isObj(s["meta"]) ? { meta: s["meta"] } : {}) }];
  }) : [];
  return { ...(typeof raw["etag"] === "string" ? { etag: raw["etag"] } : {}), ...(typeof raw["profile"] === "string" ? { profile: raw["profile"] } : {}), ...(hasCaps ? { capabilities: raw["capabilities"] as UIManifest["capabilities"] } : {}), extensions, slots };
}

const isExtActive = (e: UIManifestExtension): boolean => e.enabled !== false && e.status !== "disabled" && e.status !== "stopped";
const findExt = (m: UIManifest, slugs: readonly string[], caps: readonly string[]) => m.extensions?.find((e) => isExtActive(e) && (slugs.includes(e.slug.toLowerCase()) || e.capabilities?.some((c) => caps.includes(c.toLowerCase()))));
const hasCapFlag = (m: UIManifest, names: readonly string[]): boolean => !m.capabilities ? false : Array.isArray(m.capabilities) ? m.capabilities.some((x) => typeof x === "string" && names.includes(x.toLowerCase())) : names.some((n) => (m.capabilities as Record<string, boolean>)[n] === true);
const findSlot = (m: UIManifest, exts: readonly string[], navKeys: readonly string[], paths: readonly string[]) => m.slots?.find((s) => NAV_SLOTS.has(s.slot) && (exts.includes(s.extension?.toLowerCase() ?? "") || navKeys.includes(s.nav_key?.toLowerCase() ?? "") || paths.includes(s.path?.toLowerCase() ?? "")));

const FEATURE_SPECS = {
  meetings: { extSlugs: ["workspace-meetings"], extCaps: ["cap.workspace.meetings/v1", "workspace-meetings"], extDefault: "/workspace/meetings", builtinSlugs: ["meetings", "mod-meetings"], builtinNav: ["meetings"], builtinPath: "/meetings" },
  agent: { extSlugs: ["workspace-hub-chat"], extCaps: ["cap.workspace.hub-chat/v1", "workspace-hub-chat"], extDefault: "/workspace/hub-chat", builtinSlugs: ["agentrooms", "conversations", "hub", "mod-agentrooms"], builtinNav: ["hub", "conversations"], builtinPath: "/hub" },
  task: { extSlugs: ["workspace-projects"], extCaps: ["cap.workspace.projects/v1", "workspace-projects"], extDefault: "/workspace/projects", builtinSlugs: ["projects", "mod-projects"], builtinNav: ["projects"], builtinPath: "/projects" },
} as const;

export function resolveWorkspaceRoute(manifest: UIManifest | null, feature: WorkspaceFeature): WorkspaceRouteResolution {
  if (feature === "spaces") {
    if (!manifest) return { available: true, routePath: "/spaces", source: "pre_manifest" };
    const slot = findSlot(manifest, ["kb", "spaces", "vfs"], ["spaces"], ["/spaces"]);
    return { available: true, routePath: sanitizeRoutePath(slot?.path) ?? (manifest.profile === "minimal" ? "/" : "/spaces"), source: "builtin" };
  }
  const spec = FEATURE_SPECS[feature];
  if (!manifest) return { available: true, routePath: spec.builtinPath, source: "pre_manifest" };
  const ext = findExt(manifest, spec.extSlugs, spec.extCaps), extSlot = findSlot(manifest, spec.extSlugs, spec.extSlugs, [spec.extDefault]);
  if (ext || extSlot) return { available: true, routePath: sanitizeRoutePath(extSlot?.path) ?? spec.extDefault, source: "plugin", pluginSlug: ext?.slug ?? extSlot?.extension ?? spec.extSlugs[0] };
  const bExt = findExt(manifest, spec.builtinSlugs, spec.builtinSlugs), bSlot = findSlot(manifest, spec.builtinSlugs, spec.builtinNav, [spec.builtinPath]);
  if (bExt || bSlot || hasCapFlag(manifest, spec.builtinSlugs)) return { available: true, routePath: sanitizeRoutePath(bSlot?.path) ?? spec.builtinPath, source: "builtin" };
  return { available: false, routePath: null, source: "unavailable", pluginSlug: spec.extSlugs[0] };
}

export function resolveMeetingsUploadTarget(manifest: UIManifest | null): MeetingsUploadTarget {
  const res = resolveWorkspaceRoute(manifest, "meetings");
  if (res.source === "plugin") {
    const slug = res.pluginSlug || "workspace-meetings";
    const slot = manifest?.slots?.find((s) => s.extension?.toLowerCase() === slug.toLowerCase() && (typeof s.meta?.["upload_endpoint"] === "string" || typeof s.meta?.["transcribe_endpoint"] === "string"));
    const ep = sanitizeRoutePath(slot?.meta?.["upload_endpoint"] ?? slot?.meta?.["transcribe_endpoint"]);
    const directEndpoint = ep && ep.startsWith("/api/v1/ext/routes/") ? ep : undefined;
    return { kind: "plugin_proxy_ticket", pluginSlug: slug, routePrefix: `/api/v1/ext/routes/${encodeURIComponent(slug)}`, ...(directEndpoint ? { directEndpoint } : {}) };
  }
  return res.source === "unavailable" ? { kind: "unavailable", pluginSlug: res.pluginSlug || "workspace-meetings" } : { kind: "legacy_builtin", reason: res.source };
}
