import {
  appendKvRow,
  createInstanceGlyph,
  createL2Disclosure,
  createSvgEl,
  createSvgIcon,
  el,
} from "./modules/disclosure.js";
import { describeOfflineReason, formatProbeDiagnostic, humanizeError } from "./modules/error-humanizer.js";
import {
  buildInstanceTooltip,
  deriveName,
  displayServerTitle,
  formatCleanHost,
  formatDateShort,
  formatDateWithYear,
  formatSpkiGroups,
  formatUpdateStatusText,
  getCurrentLocale,
  isHardBlockedSkew,
  isLoopbackUrl,
  isPairDeepLinkInput,
  isSoftSkew,
  localizeWsState,
  normalizeInputUrl,
  RE_PRIVATE_LAN_HOST,
  resolveFriendlyHostLabel,
  resolveLocalDisplayName,
  setLocalePrefState,
  tr,
} from "./modules/i18n.js";
import { createPrefsController } from "./modules/prefs-view.js";
import { mountPendingCrashBanner, openFeedbackDialog } from "./modules/diagnostics-ui.js";

const shellApi = window.fdbaseShell;
const $ = <T extends HTMLElement = HTMLElement>(id: string): T => document.getElementById(id) as T;

// --- DOM References ---

const shellMain = $("shell-main");
const stagePane = document.getElementById("stage-pane");
const brandPanelEl = document.getElementById("brand-panel");
const brandFdbaseMark = document.getElementById("brand-fdbase-mark");
const cardFdbaseMark = document.getElementById("card-fdbase-mark");
const brandStageLabelEl = document.getElementById("brand-stage-label");
const brandVersionBtn = document.getElementById("brand-version-btn");
const brandVersionEl = document.getElementById("brand-version");
const topbarTitle = $("topbar-title");
const topbarReturnBtn = $<HTMLButtonElement>("topbar-return-btn");
const topbarPrefsBtn = $<HTMLButtonElement>("topbar-prefs-btn");
const topbarLauncherBtn = $<HTMLButtonElement>("topbar-launcher-btn");
const topbarDoneBtn = $<HTMLButtonElement>("topbar-done-btn");

const viewLauncher = $("view-launcher");
const viewPair = $("view-pair");
const viewOffline = $("view-offline");
const viewPreferences = $("view-preferences");

const connectFormStage = document.getElementById("connect-form-stage");
const connectRitualEl = document.getElementById("connect-ritual");
const ritualTitleEl = document.getElementById("ritual-title");
const ritualHostEl = document.getElementById("ritual-host");
const ritualCancelBtn = document.getElementById("ritual-cancel-btn") as HTMLButtonElement | null;
const ritualStepsEl = document.getElementById("ritual-steps");

const modeSegEl = document.getElementById("launcher-mode-seg");
const modeThumbEl = document.getElementById("launcher-mode-thumb");
const modeUrlBtn = document.getElementById("mode-url-btn");
const modePersonalBtn = document.getElementById("mode-personal-btn");
const modePairBtn = document.getElementById("mode-pair-btn");
const personalPanelEl = document.getElementById("personal-panel");
const connectFieldLabel = document.getElementById("connect-field-label");
const connectInputShell = document.getElementById("connect-input-shell");
const connectInputIcon = document.getElementById("connect-input-icon");
const urlInput = $<HTMLInputElement>("server-url");
const urlClearBtn = document.getElementById("server-url-clear");
const connectForm = $<HTMLFormElement>("connect-form");
const connectBtn = $<HTMLButtonElement>("connect-btn");
const connectBtnIcon = document.getElementById("connect-btn-icon");
const connectBtnLabel = document.getElementById("connect-btn-label");
const probeStatus = $("probe-status");
const probeDot = $("probe-dot");
const probeText = $("probe-text");
const probeMeta = document.getElementById("probe-meta");
const probeDiagnostic = $("probe-diagnostic");
const localSection = $("local-section");
const localSectionLabel = $("local-section-label");
const localSectionHint = $("local-section-hint");
const localCandidatesEl = $("local-candidates");
const serversSection = $("servers-section");
const emptyGuideEl = $("empty-guide");
const toastHost = $("toast-host");

// --- State ---

let currentView = "launcher";
let launcherMode = "url";
let connectBtnStatus = "idle";
let ritualSeq = 0;
let probeTimer: ReturnType<typeof setTimeout> | null = null;
let probeSeq = 0;
let lastProbe: any = null;
let savedServers: any[] = [];
let activeServerId: string | null = null;
const serverLiveProbes = new Map();
let serverComputeMap = new Map();
let selectedServerIdx = -1;
let pendingDeleteServerId: string | null = null;

let currentThemeSource = "system";
let cachedAppInfo: any = null;
let cachedUpdateState: any = null;
let hardBlockedProbe: any = null;
let imeComposing = false;
let hasMountedView = false;

let pairCountdownTimer: ReturnType<typeof setInterval> | null = null;
let offlineCountdownTimer: ReturnType<typeof setInterval> | null = null;
let offlineCountdownSec = 3;
let offlinePaused = false;
let offlineProbeInFlight = false;
let personalPollTimer: ReturnType<typeof setInterval> | null = null;
let personalPollAttempts = 0;
let personalEnvState: any = null;
let personalEnvChecking = false;
let personalProbeTimedOut = false;
let toastTimer: ReturnType<typeof setTimeout> | null = null;

function isImeActive(e?: any): boolean {
  return Boolean(imeComposing || (e && (e.isComposing || e.keyCode === 229)));
}

const colorSchemeMql = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

function syncResolvedThemeAttr() {
  const isDark =
    currentThemeSource === "dark" ||
    (currentThemeSource === "system" && Boolean(colorSchemeMql && colorSchemeMql.matches));
  document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
  document.documentElement.classList.toggle("dark", isDark);
}

function applyTheme(source?: string): void {
  currentThemeSource = source === "light" || source === "dark" ? source : "system";
  try {
    window.localStorage?.setItem("fdbase_shell_theme", currentThemeSource);
  } catch {
    // Ignore storage errors.
  }
  syncResolvedThemeAttr();
}

syncResolvedThemeAttr();
if (colorSchemeMql && typeof colorSchemeMql.addEventListener === "function") {
  colorSchemeMql.addEventListener("change", () => {
    if (currentThemeSource === "system") syncResolvedThemeAttr();
  });
}

function setBrandStageState(state?: string, hostText?: string | null): void {
  const t = tr();
  const resolvedState = state || "idle";
  const markState =
    resolvedState === "probing" || resolvedState === "connecting"
      ? "thinking"
      : resolvedState === "success"
        ? "success"
        : "idle";
  if (brandPanelEl) brandPanelEl.setAttribute("data-state", resolvedState);
  if (brandFdbaseMark) brandFdbaseMark.setAttribute("data-state", markState);
  if (cardFdbaseMark) cardFdbaseMark.setAttribute("data-state", markState);
  if (brandStageLabelEl) {
    if (hostText) {
      brandStageLabelEl.textContent = hostText;
    } else if (resolvedState === "probing") {
      brandStageLabelEl.textContent = t.brandStageProbing;
    } else if (resolvedState === "connecting") {
      brandStageLabelEl.textContent = t.brandStageConnecting;
    } else if (resolvedState === "success") {
      brandStageLabelEl.textContent = t.brandStageSuccess;
    } else {
      brandStageLabelEl.textContent = t.brandStageIdle;
    }
  }
  if (brandVersionEl && cachedAppInfo && cachedAppInfo.version) {
    brandVersionEl.textContent = `v${cachedAppInfo.version}`;
  }
}

// --- Toast & Clipboard ---

function showToast(text: string, opts?: any): void {
  if (toastTimer !== null) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  toastHost.textContent = "";
  const toast = document.createElement("div");
  toast.className = "toast";

  if (opts && opts.kind) {
    const dot = document.createElement("span");
    dot.className = `dot ${opts.kind}`;
    toast.appendChild(dot);
  }

  const msg = document.createElement("span");
  msg.textContent = text;
  toast.appendChild(msg);

  if (opts && opts.actionLabel && typeof opts.onAction === "function") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ghost";
    btn.textContent = opts.actionLabel;
    btn.addEventListener("click", () => {
      if (toastTimer !== null) {
        clearTimeout(toastTimer);
        toastTimer = null;
      }
      toastHost.textContent = "";
      void opts.onAction();
    });
    toast.appendChild(btn);
  }

  toastHost.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add("visible"));

  const duration = (opts && opts.durationMs) || (opts && opts.actionLabel ? 4500 : 2400);
  toastTimer = setTimeout(() => {
    toast.classList.remove("visible");
    setTimeout(() => {
      if (toast.parentNode === toastHost) toastHost.removeChild(toast);
    }, 170);
    toastTimer = null;
  }, duration);
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      showToast(tr().copied, { kind: "ok" });
      return true;
    }
  } catch {
    // Fallback below.
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    showToast(tr().copied, { kind: "ok" });
    return true;
  } catch {
    return false;
  }
}

// --- Topbar & View Switching ---

function updateTopbar() {
  const t = tr();
  const hasActive = Boolean(activeServerId);
  const mod = !cachedAppInfo || !cachedAppInfo.platform || cachedAppInfo.platform === "darwin" ? "⌘" : "Ctrl+";

  topbarTitle.textContent = "";
  topbarTitle.classList.add("hidden");
  topbarReturnBtn.classList.add("hidden");
  topbarPrefsBtn.classList.add("hidden");
  topbarLauncherBtn.classList.add("hidden");
  topbarDoneBtn.classList.add("hidden");

  if (currentView === "launcher") {
    if (hasActive) {
      topbarReturnBtn.textContent = "";
      topbarReturnBtn.appendChild(document.createTextNode(t.returnToWorkspace));
      const k = document.createElement("kbd");
      k.textContent = "Esc";
      topbarReturnBtn.appendChild(k);
      topbarReturnBtn.classList.remove("hidden");
    }
    topbarPrefsBtn.textContent = "";
    topbarPrefsBtn.appendChild(document.createTextNode(t.preferences));
    const k2 = document.createElement("kbd");
    k2.textContent = `${mod},`;
    topbarPrefsBtn.appendChild(k2);
    topbarPrefsBtn.classList.remove("hidden");
  } else if (currentView === "preferences") {
    topbarDoneBtn.textContent = "";
    if (hasActive) {
      topbarDoneBtn.appendChild(document.createTextNode(t.returnToWorkspace));
      const k = document.createElement("kbd");
      k.textContent = "Esc";
      topbarDoneBtn.appendChild(k);
    } else {
      topbarDoneBtn.textContent = t.done;
    }
    topbarDoneBtn.classList.remove("hidden");
  }
}

function stopPersonalAutoPoll() {
  if (personalPollTimer !== null) {
    clearInterval(personalPollTimer);
    personalPollTimer = null;
  }
  personalPollAttempts = 0;
}

function clearActiveTimers() {
  stopPersonalAutoPoll();
  if (pairCountdownTimer !== null) {
    clearInterval(pairCountdownTimer);
    pairCountdownTimer = null;
  }
  if (offlineCountdownTimer !== null) {
    clearInterval(offlineCountdownTimer);
    offlineCountdownTimer = null;
  }
}

function showOnly(target: HTMLElement, name: string): void {
  clearActiveTimers();
  currentView = name;
  const animate = hasMountedView;
  hasMountedView = true;
  for (const el of [viewLauncher, viewPair, viewOffline, viewPreferences]) {
    const isTarget = el === target;
    el.classList.toggle("hidden", !isTarget);
    el.classList.remove("view-enter");
    if (isTarget && animate) {
      void el.offsetWidth;
      el.classList.add("view-enter");
    }
  }
  const isPrefs = target === viewPreferences;
  shellMain.classList.toggle("prefs-mode", isPrefs);
  document.body.classList.toggle("prefs-mode", isPrefs);
  document.body.classList.remove("has-scroll", "prefs-scrolled");
  shellMain.scrollTop = 0;
  if (stagePane) stagePane.scrollTop = 0;
  updateTopbar();
}

// --- Preferences Controller ---

const prefsCtrl = createPrefsController({
  shellApi,
  viewPreferences,
  showOnly,
  showToast,
  copyToClipboard,
  isImeActive,
  applyTheme,
  getThemeSource: () => currentThemeSource,
  setLocalePreference,
  updateTopbar,
  initLauncherView: () => initLauncherView(),
  getAppInfo: () => cachedAppInfo,
  setAppInfo: (info: any) => {
    cachedAppInfo = info;
  },
  getUpdateState: () => cachedUpdateState,
  setUpdateState: (st: any) => {
    cachedUpdateState = st;
  },
  setSavedServers: (servers: any[]) => {
    savedServers = servers;
  },
  getActiveServerId: () => activeServerId,
  setActiveServerId: (id: string | null) => {
    activeServerId = id;
  },
  getPendingDeleteServerId: () => pendingDeleteServerId,
  setPendingDeleteServerId: (id: string | null) => {
    pendingDeleteServerId = id;
  },
});

function syncClearBtnVisibility() {
  if (!urlClearBtn) return;
  urlClearBtn.classList.toggle("hidden", !urlInput.value);
}

function triggerShake(el: HTMLElement | null): void {
  if (!el) return;
  el.classList.remove("is-error-shake");
  void el.offsetWidth;
  el.classList.add("is-error-shake");
}

function syncSegmentedThumb() {
  if (!modeThumbEl || !modeUrlBtn || !modePairBtn || !modeSegEl) return;
  const activeBtn =
    launcherMode === "pair"
      ? modePairBtn
      : launcherMode === "personal" && modePersonalBtn
        ? modePersonalBtn
        : modeUrlBtn;
  const w = activeBtn.offsetWidth;
  if (!w) return;
  const offset = activeBtn.offsetLeft;
  modeThumbEl.style.width = `${w}px`;
  modeThumbEl.style.transform = `translateX(${offset}px)`;
  modeThumbEl.style.opacity = "1";
}

function setConnectBtnStatus(status?: string, opts?: { shake?: boolean }): void {
  const t = tr();
  connectBtnStatus = status || "idle";
  connectBtn.setAttribute("data-status", connectBtnStatus);
  connectBtn.disabled = connectBtnStatus === "loading" || connectBtnStatus === "success";
  const idleLabel = launcherMode === "pair" ? t.connectPairCta : t.connect;
  let nextLabel = idleLabel;
  let iconKind = launcherMode === "pair" ? "link" : "arrow-right";
  if (connectBtnStatus === "loading") {
    nextLabel = t.connecting;
    iconKind = "spinner";
  } else if (connectBtnStatus === "success") {
    nextLabel = t.connectedDone;
    iconKind = "check";
  } else if (connectBtnStatus === "error") {
    nextLabel = t.retryConnectCta;
    iconKind = "refresh";
    if (!opts || opts.shake !== false) {
      triggerShake(connectBtn);
      triggerShake(connectInputShell);
    }
  }
  if (connectBtnIcon) {
    connectBtnIcon.textContent = "";
    connectBtnIcon.appendChild(createSvgIcon(iconKind, "sm"));
  }
  if (connectBtnLabel) connectBtnLabel.textContent = nextLabel;
  else connectBtn.textContent = nextLabel;
}

function setRitualStepState(idx: number, state: string): void {
  if (!ritualStepsEl) return;
  const item = ritualStepsEl.querySelector(`.ritual-step[data-step="${idx}"]`);
  if (!item) return;
  item.setAttribute("data-state", state);
  const ind = item.querySelector(".ritual-step-indicator");
  if (!ind) return;
  ind.textContent = "";
  if (state === "active") {
    ind.appendChild(createSvgIcon("spinner", "sm"));
  } else if (state === "done") {
    ind.appendChild(createSvgIcon("check", "sm"));
  } else {
    const dot = document.createElement("span");
    dot.className = "dot";
    ind.appendChild(dot);
  }
}

function openConnectRitual(hostLabel?: string): number {
  const t = tr();
  if (!connectFormStage || !connectRitualEl) return ++ritualSeq;
  const seq = ++ritualSeq;
  connectFormStage.classList.add("hidden");
  connectRitualEl.classList.remove("hidden");
  connectRitualEl.setAttribute("data-state", "connecting");
  if (ritualTitleEl) ritualTitleEl.textContent = t.ritualTitle;
  if (ritualHostEl) ritualHostEl.textContent = hostLabel || "";
  const s0 = document.getElementById("ritual-step-0");
  const s1 = document.getElementById("ritual-step-1");
  const s2 = document.getElementById("ritual-step-2");
  if (s0) s0.textContent = t.ritualStep0;
  if (s1) s1.textContent = t.ritualStep1;
  if (s2) s2.textContent = t.ritualStep2;
  if (ritualCancelBtn) {
    ritualCancelBtn.textContent = t.cancel;
    ritualCancelBtn.disabled = false;
  }
  setRitualStepState(0, "active");
  setRitualStepState(1, "pending");
  setRitualStepState(2, "pending");
  setBrandStageState("connecting", hostLabel);
  return seq;
}

function updateConnectRitualStep(stepIdx: number, successAll?: boolean): void {
  const t = tr();
  for (let i = 0; i < 3; i++) {
    if (successAll || i < stepIdx) setRitualStepState(i, "done");
    else if (i === stepIdx) setRitualStepState(i, "active");
    else setRitualStepState(i, "pending");
  }
  if (successAll && connectRitualEl) {
    connectRitualEl.setAttribute("data-state", "success");
    if (ritualTitleEl) ritualTitleEl.textContent = t.ritualTitleSuccess;
    if (ritualCancelBtn) ritualCancelBtn.disabled = true;
    setBrandStageState("success", ritualHostEl ? ritualHostEl.textContent : "");
  }
}

function closeConnectRitual() {
  ritualSeq++;
  if (connectRitualEl) {
    connectRitualEl.classList.add("hidden");
    connectRitualEl.setAttribute("data-state", "idle");
  }
  if (connectFormStage) connectFormStage.classList.remove("hidden");
  setBrandStageState("idle");
  requestAnimationFrame(syncSegmentedThumb);
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function setLauncherMode(mode: string, opts?: { focus?: boolean }): void {
  const t = tr();
  launcherMode = mode === "pair" ? "pair" : mode === "personal" ? "personal" : "url";
  const isPair = launcherMode === "pair";
  const isPersonal = launcherMode === "personal";

  if (!isPersonal) stopPersonalAutoPoll();

  if (modeUrlBtn && modePairBtn) {
    modeUrlBtn.setAttribute("aria-checked", String(launcherMode === "url"));
    if (modePersonalBtn) modePersonalBtn.setAttribute("aria-checked", String(isPersonal));
    modePairBtn.setAttribute("aria-checked", String(isPair));
  }
  if (connectForm) connectForm.classList.toggle("hidden", isPersonal);
  if (personalPanelEl) personalPanelEl.classList.toggle("hidden", !isPersonal);

  if (connectFieldLabel) connectFieldLabel.textContent = isPair ? t.fieldPairLink : t.fieldServerUrl;
  if (connectInputIcon) {
    connectInputIcon.textContent = "";
    connectInputIcon.appendChild(createSvgIcon(isPair ? "link" : "globe"));
  }

  urlInput.placeholder = isPair ? t.pairLinkPlaceholder : t.urlPlaceholder;
  urlInput.classList.toggle("is-pair-mode", isPair);
  urlInput.removeAttribute("aria-invalid");
  if (connectBtnStatus !== "loading" && connectBtnStatus !== "success") {
    setConnectBtnStatus("idle", { shake: false });
  }

  if (isPersonal) {
    renderPersonalPanel();
    if (!personalEnvState && !personalEnvChecking) {
      void runPersonalEnvCheck();
    }
  }

  renderEmptyGuide();
  syncSegmentedThumb();
  requestAnimationFrame(syncSegmentedThumb);
  if (opts && opts.focus && !isPersonal) urlInput.focus();
}

function setSegButtonLabel(btn: HTMLElement | null, text: string): void {
  if (!btn) return;
  const sizer = btn.querySelector(".seg-label-sizer");
  const label = btn.querySelector(".seg-label-text");
  if (sizer && label) {
    sizer.textContent = text;
    label.textContent = text;
  } else {
    btn.textContent = text;
  }
}

function applyStaticLocale() {
  const t = tr();
  document.documentElement.lang = getCurrentLocale() === "zh" ? "zh-CN" : "en";
  $("launcher-title").textContent = t.launcherTitle;
  if (modeSegEl) modeSegEl.setAttribute("aria-label", t.launcherModeAria);
  setSegButtonLabel(modeUrlBtn, t.launcherModeServer);
  if (modePersonalBtn) setSegButtonLabel(modePersonalBtn, t.launcherModePersonal);
  setSegButtonLabel(modePairBtn, t.launcherModePair);
  if (urlClearBtn) urlClearBtn.setAttribute("aria-label", t.clearAddressAria);
  if (brandVersionBtn) {
    brandVersionBtn.setAttribute("aria-label", t.aboutFdbase);
    brandVersionBtn.title = t.aboutFdbase;
  }
  if (viewPreferences) viewPreferences.setAttribute("aria-label", t.prefsAria);
  setLauncherMode(launcherMode);
  $("pair-title").textContent = t.pairTitle;
  $("pair-subtitle").textContent = t.pairSubtitle;
  $("pair-cancel-btn").textContent = t.cancel;
  $("pair-confirm-btn").textContent = t.trustAndConnect;
  $("offline-title").textContent = t.offlineTitle;
  $("offline-subtitle").textContent = t.offlineSubtitle;
  $("offline-prefs-btn").textContent = t.preferences;
  $("offline-switch-btn").textContent = t.switchServer;
  $("offline-retry-btn").textContent = t.retry;
  const addSrvBtn = document.getElementById("prefs-add-server-btn");
  if (addSrvBtn) addSrvBtn.textContent = t.connectWorkspace;
  updateTopbar();
  prefsCtrl.buildPrefsNav();
  setBrandStageState(brandPanelEl ? brandPanelEl.getAttribute("data-state") || "idle" : "idle");
}

function setLocalePreference(nextPref: string): void {
  setLocalePrefState(nextPref);
  applyStaticLocale();
  if (currentView === "launcher") {
    renderServers(savedServers);
    renderPersonalPanel();
    renderEmptyGuide();
  } else if (currentView === "pair") {
    void initPairView();
  } else if (currentView === "offline") {
    void initOfflineView();
  } else if (currentView === "preferences") {
    prefsCtrl.switchPrefTab(prefsCtrl.getActivePrefTab());
  }
}

// --- Launcher View ---

function setProbeState(kind: string, text: string, metaText?: string): void {
  if (!text) {
    probeStatus.classList.add("hidden");
    probeStatus.classList.remove("is-verified", "is-warn");
    if (probeMeta) {
      probeMeta.textContent = "";
      probeMeta.classList.add("hidden");
    }
    if (connectRitualEl && connectRitualEl.classList.contains("hidden")) {
      setBrandStageState("idle");
    }
    return;
  }
  probeStatus.classList.remove("hidden", "is-verified", "is-warn");
  if (kind === "ok") probeStatus.classList.add("is-verified");
  else if (kind === "warn") probeStatus.classList.add("is-warn");
  probeDot.className = `dot${kind ? ` ${kind}` : ""}`;
  probeText.textContent = text;
  if (probeMeta) {
    if (metaText) {
      probeMeta.textContent = metaText;
      probeMeta.classList.remove("hidden");
    } else {
      probeMeta.textContent = "";
      probeMeta.classList.add("hidden");
    }
  }
  if (connectRitualEl && connectRitualEl.classList.contains("hidden")) {
    setBrandStageState(!kind ? "probing" : kind === "ok" ? "success" : "idle");
  }
}

function clearDiagnosticCard() {
  hardBlockedProbe = null;
  probeDiagnostic.textContent = "";
  probeDiagnostic.classList.add("hidden");
  urlInput.removeAttribute("aria-invalid");
  if (connectBtn) connectBtn.classList.remove("is-demoted");
}

function syncConnectBtnDemotion() {
  if (!connectBtn) return;
  const hasDiagPrimary = !probeDiagnostic.classList.contains("hidden") && Boolean(probeDiagnostic.querySelector(".primary"));
  connectBtn.classList.toggle("is-demoted", hasDiagPrimary);
}

function renderHardBlockedCard(probe: any): void {
  const t = tr();
  hardBlockedProbe = probe;
  probeDiagnostic.textContent = "";
  probeDiagnostic.classList.remove("hidden");

  const curVer = cachedAppInfo?.version ? `v${cachedAppInfo.version}` : "";
  const reqVer = probe.hardBlockBelow || probe.minDesktopVersion || "";
  const st = cachedUpdateState;
  const copy = el("div", { className: "tone-alert-copy" },
    el("div", { className: "tone-alert-title", text: t.hardBlockedTitle }),
    el("p", { className: "tone-alert-body", text: `${t.hardBlockedDesc}${curVer || reqVer ? ` (${curVer ? `${curVer} → ` : ""}>= v${String(reqVer).replace(/^v/i, "")})` : ""}` }),
  );
  if (st?.status && st.status !== "idle") copy.appendChild(el("p", { className: "tone-alert-body", text: formatUpdateStatusText(st) }));

  const bar = el("div", { className: "diag-actions" });
  if (shellApi && typeof shellApi.checkForUpdates === "function") {
    const ver = st?.availableVersion ? ` v${String(st.availableVersion).replace(/^v/i, "")}` : "";
    const ctaBtn = /** @type {HTMLButtonElement} */ (el("button", { type: "button", className: "compact primary" }));
    if (st?.status === "downloaded") {
      ctaBtn.textContent = `${t.installUpdateCta}${ver}`;
      ctaBtn.addEventListener("click", () => void shellApi.installUpdate());
    } else if (st?.status === "deferred_recording") {
      ctaBtn.textContent = `${t.installUpdateCta}${ver}`;
      ctaBtn.disabled = true;
    } else if (st?.status === "available") {
      ctaBtn.textContent = `${t.downloadUpdateCta}${ver}`;
      ctaBtn.addEventListener("click", () => void shellApi.downloadUpdate());
    } else if (st && (st.status === "checking" || st.status === "downloading" || st.status === "installing")) {
      ctaBtn.textContent = st.status === "downloading" ? `${t.updateStatusDownloading} (${Math.round(st.progressPercent || 0)}%)…` : t.updateStatusChecking;
      ctaBtn.disabled = true;
    } else {
      ctaBtn.textContent = t.updateNowCta;
      ctaBtn.addEventListener("click", async () => {
        const next = await shellApi.checkForUpdates(probe.desktopUpdateFeedUrl ? { feedUrl: probe.desktopUpdateFeedUrl } : undefined);
        if (next?.status === "available" && typeof shellApi.downloadUpdate === "function") await shellApi.downloadUpdate();
      });
    }
    bar.appendChild(ctaBtn);
  }
  if (shellApi && typeof shellApi.openExternal === "function") {
    const dlUrl = probe.desktopUpdateFeedUrl || "https://github.com/fdbase/desktop/releases";
    bar.appendChild(el("button", { type: "button", className: "compact", text: t.openDownloadPage, onClick: () => void shellApi.openExternal(dlUrl) }));
  }
  bar.appendChild(el("button", { type: "button", className: "compact", text: t.dismissNotice, onClick: () => clearDiagnosticCard() }));

  probeDiagnostic.appendChild(el("div", { className: "tone-inline-alert", attrs: { "data-tone": "destructive", role: "alert" } },
    el("div", { className: "tone-alert-main" }, el("div", { className: "tone-alert-lead" }, el("span", { className: "tone-alert-icon" }, createSvgIcon("alert-circle")), copy)),
    bar,
  ));
  syncConnectBtnDemotion();
}

function renderErrorDiagnosticCard(message: string, actions: Array<{ label: string; primary?: boolean; onClick: () => void }>): void {
  probeDiagnostic.textContent = "";
  probeDiagnostic.classList.remove("hidden");
  urlInput.setAttribute("aria-invalid", "true");

  const mkBtn = (act: { label: string; primary?: boolean; onClick: () => void }) => el("button", { type: "button", className: act.primary ? "compact primary" : "compact", text: act.label, onClick: act.onClick });
  const lead = el("div", { className: "tone-alert-lead" },
    el("span", { className: "tone-alert-icon" }, createSvgIcon("alert-circle")),
    el("div", { className: "tone-alert-copy" },
      el("div", { className: "tone-alert-title", text: tr().unreachable }),
      el("p", { className: "tone-alert-body", text: message }),
    ),
  );
  const main = el("div", { className: "tone-alert-main" }, lead);
  const card = el("div", { className: "tone-inline-alert", attrs: { "data-tone": "destructive", role: "alert" } }, main);
  if (actions && actions.length === 1) {
    main.appendChild(el("div", { className: "tone-alert-inline-actions" }, mkBtn(actions[0])));
  } else if (actions && actions.length > 1) {
    card.appendChild(el("div", { className: "diag-actions" }, ...actions.map(mkBtn)));
  }
  probeDiagnostic.appendChild(card);
  syncConnectBtnDemotion();
}

function renderCertTrustCard(origin: string, certInfo: any): void {
  const t = tr();
  probeDiagnostic.textContent = "";
  probeDiagnostic.classList.remove("hidden");

  const title = el("div", { className: "tone-alert-title", text: t.certCardTitle });
  if (certInfo.selfSigned) { title.appendChild(document.createTextNode(" ")); title.appendChild(el("span", { className: "badge warn", text: t.certSelfSignedTag })); }
  const card = el("div", { className: "tone-inline-alert", attrs: { "data-tone": "warning", role: "alert" } },
    el("div", { className: "tone-alert-main" },
      el("div", { className: "tone-alert-lead" },
        el("span", { className: "tone-alert-icon" }, createSvgIcon("shield")),
        el("div", { className: "tone-alert-copy" }, title, el("p", { className: "tone-alert-body", text: certInfo.hostnameMatch === false ? t.certHostnameMismatch : t.certCardDesc })),
      ),
    ),
    createL2Disclosure(t.l2CertDetails, (body) => {
      const kv = el("div", { className: "diag-kv" });
      const addRow = (kText: string, vText?: string) => { if (vText) kv.appendChild(el("div", { className: "diag-kv-row" }, el("span", { className: "diag-kv-key", text: kText }), el("span", { className: "diag-kv-val tabular", text: vText }))); };
      addRow(t.certHost, `${certInfo.hostname}:${certInfo.port}`);
      addRow(t.certSubject, certInfo.subject);
      addRow(t.certIssuer, certInfo.issuer);
      if (certInfo.validFrom || certInfo.validTo) addRow(t.certValidity, `${formatDateWithYear(certInfo.validFrom)} – ${formatDateWithYear(certInfo.validTo)}`);
      const fpWrap = el("div", { className: "fp-block" },
        el("span", { className: "fp-code", text: formatSpkiGroups(certInfo.spkiSha256) }),
        el("button", { type: "button", className: "compact", onClick: () => void copyToClipboard(`sha256:${certInfo.spkiSha256}`) }, createSvgIcon("copy", "sm"), t.copy),
      );
      fpWrap.style.marginTop = "8px";
      body.appendChild(kv);
      body.appendChild(fpWrap);
    }),
  );

  const trustBtn = /** @type {HTMLButtonElement} */ (el("button", { type: "button", className: "compact primary", text: t.trustAndPin }));
  trustBtn.addEventListener("click", async () => {
    if (!shellApi) return;
    trustBtn.disabled = true;
    trustBtn.textContent = tr().trustingPin;
    try {
      const pinnedProbe = await shellApi.probeServer(origin, { pinnedCertSpkiSha256: certInfo.spkiSha256, force: true });
      if (!pinnedProbe || !pinnedProbe.reachable || !pinnedProbe.healthy) {
        trustBtn.disabled = false;
        trustBtn.textContent = tr().trustAndPin;
        setProbeState("err", formatProbeDiagnostic(pinnedProbe));
        return;
      }
      if (isHardBlockedSkew(pinnedProbe.versionSkew)) {
        trustBtn.disabled = false;
        trustBtn.textContent = tr().trustAndPin;
        setProbeState("", "");
        renderHardBlockedCard(pinnedProbe);
        return;
      }
      const existing = savedServers.find((s) => s.url === pinnedProbe.url);
      if (existing) {
        await shellApi.updateServer(existing.id, { pinnedCertSpkiSha256: certInfo.spkiSha256 });
        await shellApi.switchServer(existing.id);
      } else {
        await shellApi.addServer({
          name: deriveName(pinnedProbe.url, pinnedProbe), url: pinnedProbe.url, pinnedCertSpkiSha256: certInfo.spkiSha256,
          brandName: pinnedProbe.brandName, serverVersion: pinnedProbe.version, setActive: true,
        });
      }
    } catch (err) {
      trustBtn.disabled = false;
      trustBtn.textContent = tr().trustAndPin;
      setProbeState("err", humanizeError(err, tr().unreachable));
    }
  });
  card.appendChild(el("div", { className: "diag-actions" },
    el("button", { type: "button", className: "compact", text: t.cancel, onClick: () => { clearDiagnosticCard(); setProbeState("", ""); } }),
    trustBtn,
  ));
  probeDiagnostic.appendChild(card);
  syncConnectBtnDemotion();
}

async function runPersonalEnvCheck() {
  if (!shellApi || personalEnvChecking) return;
  personalEnvChecking = true;
  personalProbeTimedOut = false;
  renderPersonalPanel();
  try {
    personalEnvState = typeof shellApi.detectLocalRuntime === "function"
      ? await shellApi.detectLocalRuntime()
      : { containerRuntime: null, fdbaseCliFound: false, localServers: await shellApi.detectLocalDevServers().catch(() => []) };
  } catch {
    personalEnvState = { containerRuntime: null, fdbaseCliFound: false, localServers: [] };
  } finally {
    personalEnvChecking = false;
    renderPersonalPanel();
  }
}

async function pollLocalPersonalOnce() {
  if (!shellApi || currentView !== "launcher" || launcherMode !== "personal") { stopPersonalAutoPoll(); return false; }
  const found = await shellApi.detectLocalDevServers().catch(() => []);
  if (!Array.isArray(found) || !found[0]) return false;
  stopPersonalAutoPoll();
  personalEnvState = { containerRuntime: personalEnvState?.containerRuntime || null, fdbaseCliFound: Boolean(personalEnvState?.fdbaseCliFound), localServers: found };
  renderPersonalPanel();
  const c = found[0];
  void connectTarget(c.url, { reachable: true, healthy: true, url: c.url, brandName: c.brandName, version: c.version, latencyMs: c.latencyMs });
  return true;
}

function startPersonalAutoPoll() {
  if (personalPollTimer !== null) return;
  personalProbeTimedOut = false;
  personalPollAttempts = 0;
  renderPersonalPanel();
  void pollLocalPersonalOnce().then((matched) => {
    if (matched) return;
    personalPollTimer = setInterval(() => {
      if (++personalPollAttempts >= 15) { stopPersonalAutoPoll(); personalProbeTimedOut = true; renderPersonalPanel(); return; }
      void pollLocalPersonalOnce();
    }, 2000);
  });
}

function renderPersonalPanel() {
  if (!personalPanelEl) return;
  const t = tr();
  personalPanelEl.textContent = "";
  personalPanelEl.appendChild(el("p", { className: "personal-desc", text: t.personalPanelDesc }));

  const running = personalEnvState?.localServers?.[0] || null;
  if (running) {
    personalPanelEl.appendChild(el("div", { className: "personal-ready-card" },
      el("div", { className: "personal-env-row" }, el("span", { className: "personal-env-status" }, el("span", { className: "dot ok" }), t.personalRunningTitle)),
      el("button", { type: "button", className: "primary tone-stateful-btn", text: t.personalConnectNow, onClick: () => void connectTarget(running.url, { reachable: true, healthy: true, url: running.url, brandName: running.brandName, version: running.version, latencyMs: running.latencyMs }) }),
    ));
  } else {
    const rt = personalEnvState?.containerRuntime || null;
    const rtLabel = rt === "orbstack" ? "OrbStack" : rt === "docker" ? "Docker" : rt === "podman" ? "Podman" : "";
    const statusText = personalEnvChecking ? t.personalDetecting : rt ? `${t.personalEnvReady} (${rtLabel})` : t.personalEnvMissing;
    const strip = el("div", { className: "personal-env-strip" },
      el("div", { className: "personal-env-row" },
        el("span", { className: "personal-env-status" }, el("span", { className: personalEnvChecking ? "dot" : rt ? "dot ok" : "dot warn" }), statusText),
        el("button", { type: "button", className: "ghost", disabled: personalEnvChecking, text: t.personalDetectBtn, onClick: () => void runPersonalEnvCheck() }),
      ),
    );
    if (!personalEnvChecking && personalEnvState) {
      const meta = el("div", { className: "personal-env-meta" }, el("span", { className: personalEnvState.fdbaseCliFound ? "badge ok" : "badge", text: personalEnvState.fdbaseCliFound ? t.personalCliReady : t.personalCliMissing }));
      if (!rt && shellApi && typeof shellApi.openExternal === "function") {
        meta.appendChild(el("button", { type: "button", className: "ghost", text: t.personalOpenGuide, onClick: () => void shellApi.openExternal("https://fdbase.com/docs/personal") }));
      }
      strip.appendChild(meta);
      if (!rt) strip.appendChild(el("p", { className: "personal-hint-text", text: t.personalEnvMissingHint }));
    }
    personalPanelEl.appendChild(strip);
    personalPanelEl.appendChild(el("div", { className: "personal-cmd-wrap" },
      el("div", { className: "field-label", text: t.personalCmdLabel }),
      el("div", { className: "personal-cmd-box" },
        el("code", { className: "personal-cmd-code mono", text: "fdbase local up" }),
        el("button", { type: "button", className: "compact personal-copy-btn", onClick: () => void copyToClipboard("fdbase local up") }, createSvgIcon("copy", "sm"), t.personalCopyCmd),
      ),
    ));
    if (personalProbeTimedOut) personalPanelEl.appendChild(el("div", { className: "personal-probe-note", text: t.personalProbeTimeout }));
    const polling = personalPollTimer !== null;
    const probeBtn = el("button", {
      type: "button",
      className: polling ? "tone-stateful-btn is-demoted" : "primary tone-stateful-btn",
      attrs: { id: "personal-auto-probe-btn" },
      onClick: () => { if (polling) { stopPersonalAutoPoll(); renderPersonalPanel(); } else startPersonalAutoPoll(); },
    }, ...(polling ? [createSvgIcon("spinner", "sm"), t.personalAutoProbing] : [t.personalAutoProbeBtn, createSvgIcon("arrow-right", "sm")]));
    personalPanelEl.appendChild(el("div", { className: "personal-actions" }, probeBtn));
  }

  personalPanelEl.appendChild(el("div", { className: "personal-cloud-slot", attrs: { "aria-disabled": "true" } },
    el("div", { className: "personal-cloud-copy" },
      el("span", { className: "personal-cloud-title", text: t.personalCloudTitle }),
      el("span", { className: "personal-cloud-desc", text: t.personalCloudDesc }),
    ),
    el("span", { className: "badge", text: t.personalCloudBadge }),
  ));
}

function renderEmptyGuide() {
  const t = tr();
  emptyGuideEl.textContent = "";
  if (launcherMode === "personal" || savedServers.length > 0 || !localSection.classList.contains("hidden")) {
    emptyGuideEl.classList.add("hidden");
    return;
  }
  emptyGuideEl.classList.remove("hidden");
  if (launcherMode === "pair") {
    emptyGuideEl.appendChild(el("p", { className: "pair-foot-hint" }, createSvgIcon("shield", "sm"), el("span", { text: t.pairFootHint })));
    return;
  }
  emptyGuideEl.appendChild(el("button", { type: "button", className: "quick-local-btn", onClick: () => setLauncherMode("personal") },
    el("span", { className: "quick-local-left" }, createSvgIcon("terminal", "sm"), el("span", { text: t.quickLocalLabel })),
    el("span", { className: "quick-local-right" }, createSvgIcon("arrow-right", "sm quick-local-arrow")),
  ));
}

function resolveLocalRunningCopy(index: number, total: number): string {
  const t = tr();
  const isMac = !cachedAppInfo || !cachedAppInfo.platform || cachedAppInfo.platform === "darwin";
  const base = !isMac && (t as Record<string, string>).localRunningSubGeneric ? (t as Record<string, string>).localRunningSubGeneric : t.localRunningSub;
  return total > 1 ? `${base} #${index + 1}` : base;
}

function renderServers(servers: any[]): void {
  const t = tr();
  savedServers = Array.isArray(servers) ? servers : [];
  serversSection.textContent = "";

  if (savedServers.length === 0) {
    serversSection.classList.add("hidden");
    renderEmptyGuide();
    return;
  }

  serversSection.classList.remove("hidden");
  renderEmptyGuide();

  const header = document.createElement("div");
  header.className = "section-header";
  const label = document.createElement("span");
  label.className = "section-label tabular";
  label.textContent = savedServers.length > 1 ? `${t.savedWorkspaces} (${savedServers.length})` : t.savedWorkspaces;
  header.appendChild(label);
  if (savedServers.length > 1) {
    const hint = document.createElement("span");
    hint.className = "section-hint";
    hint.textContent = t.shortcutSwitchHint;
    header.appendChild(hint);
  }
  serversSection.appendChild(header);

  const surface = document.createElement("div");
  surface.className = "list-surface";

  savedServers.forEach((srv, idx) => {
    const isActive = srv.id === activeServerId;
    const live = serverLiveProbes.get(srv.id);
    const comp = serverComputeMap.get(srv.id);

    const item = document.createElement("div");
    item.className = idx === selectedServerIdx ? "server-item is-selected" : "server-item";
    item.style.setProperty("--item-idx", String(Math.min(idx, 5)));

    const row = document.createElement("div");
    row.className = "server-row";

    const isLocalSrv = isLoopbackUrl(srv.url);
    const rawTitle = displayServerTitle(srv);
    const friendlyTitle =
      isLocalSrv && !srv.alias && (/^(127\.0\.0\.1|localhost)/i.test(rawTitle) || /^local\s+fdbase$/i.test(rawTitle))
        ? t.localDefaultName
        : rawTitle;

    const mainBtn = document.createElement("button");
    mainBtn.type = "button";
    mainBtn.className = "server-main-btn";
    mainBtn.addEventListener("click", async () => {
      if (!shellApi) return;
      mainBtn.disabled = true;
      const seq = openConnectRitual(friendlyTitle);
      try {
        updateConnectRitualStep(1, false);
        await sleepMs(180);
        if (seq !== ritualSeq) return;
        updateConnectRitualStep(2, true);
        await sleepMs(220);
        if (seq !== ritualSeq) return;
        await shellApi.switchServer(srv.id);
      } catch (err) {
        closeConnectRitual();
        setProbeState("err", humanizeError(err, t.unreachable));
      } finally {
        mainBtn.disabled = false;
      }
    });

    const ver = (live && live.version) || srv.serverVersion;
    const liveStatus = live ? (live.reachable && live.healthy ? "ok" : "err") : "idle";
    mainBtn.title = buildInstanceTooltip(
      srv.url,
      ver,
      live && live.reachable && live.healthy ? live.latencyMs : undefined,
    );
    mainBtn.appendChild(createInstanceGlyph(liveStatus));

    const copyCol = document.createElement("span");
    copyCol.className = "instance-copy";

    const titleLine = document.createElement("span");
    titleLine.className = "row-title-line";

    const title = document.createElement("span");
    title.className = "row-title";
    title.textContent = friendlyTitle;
    titleLine.appendChild(title);

    if (isActive) {
      const badge = document.createElement("span");
      badge.className = "badge active";
      badge.textContent = t.activeBadge;
      titleLine.appendChild(badge);
    }

    if (comp && comp.computeEnabled && (comp.wsState === "connecting" || comp.wsState === "backoff")) {
      const cBadge = document.createElement("span");
      const wsLoc = localizeWsState(comp.wsState, comp.bound);
      cBadge.className = wsLoc.kind ? `badge ${wsLoc.kind}` : "badge";
      cBadge.title = t.computeConnectingTip;
      cBadge.textContent = wsLoc.label;
      titleLine.appendChild(cBadge);
    }

    const subLine = document.createElement("span");
    const isOffline = Boolean(live && !live.reachable);
    subLine.className = isOffline ? "instance-sub is-offline" : "instance-sub";
    subLine.textContent = isLocalSrv
      ? isOffline
        ? t.localSavedOfflineSub
        : t.localSavedRunningSub
      : isOffline
        ? t.remoteOfflineSub
        : formatCleanHost(srv.url);

    copyCol.appendChild(titleLine);
    copyCol.appendChild(subLine);
    mainBtn.appendChild(copyCol);

    const actions = document.createElement("div");
    actions.className = "row-actions";

    if (idx < 9) {
      const mod = !cachedAppInfo || !cachedAppInfo.platform || cachedAppInfo.platform === "darwin" ? "⌘" : "Ctrl+";
      const k = document.createElement("kbd");
      k.textContent = `${mod}${idx + 1}`;
      actions.appendChild(k);
    }

    const hoverTools = document.createElement("div");
    hoverTools.className = "server-hover-actions";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "icon-btn";
    editBtn.setAttribute("aria-label", t.editAria);
    editBtn.title = t.editAria;
    editBtn.appendChild(createSvgIcon("edit", "sm"));
    editBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      prefsCtrl.setExpandedPrefServerId(srv.id);
      void prefsCtrl.initPreferencesView("servers");
    });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "icon-btn danger-icon";
    delBtn.setAttribute("aria-label", t.removeAria);
    delBtn.title = t.removeAria;
    delBtn.appendChild(createSvgIcon("trash", "sm"));
    delBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      pendingDeleteServerId = pendingDeleteServerId === srv.id ? null : srv.id;
      renderServers(savedServers);
    });

    hoverTools.appendChild(editBtn);
    hoverTools.appendChild(delBtn);
    actions.appendChild(hoverTools);

    row.appendChild(mainBtn);
    row.appendChild(actions);
    item.appendChild(row);

    if (pendingDeleteServerId === srv.id) {
      const confirmBar = document.createElement("div");
      confirmBar.className = "inline-confirm";

      const note = document.createElement("span");
      note.className = "inline-confirm-text";
      note.textContent = t.removeConsequence;

      const btnRow = document.createElement("div");
      btnRow.className = "row-actions";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "compact";
      cancelBtn.textContent = t.cancel;
      cancelBtn.addEventListener("click", () => {
        pendingDeleteServerId = null;
        renderServers(savedServers);
      });

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "compact danger";
      confirmBtn.textContent = t.confirmRemove;
      confirmBtn.addEventListener("click", async () => {
        if (!shellApi) return;
        confirmBtn.disabled = true;
        try {
          pendingDeleteServerId = null;
          await shellApi.removeServer(srv.id);
          await refreshLauncherData();
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        }
      });

      btnRow.appendChild(cancelBtn);
      btnRow.appendChild(confirmBtn);
      confirmBar.appendChild(note);
      confirmBar.appendChild(btnRow);
      item.appendChild(confirmBar);
    }

    surface.appendChild(item);
  });

  serversSection.appendChild(surface);
}

async function probeSavedServersSilently(servers: any[]): Promise<void> {
  if (!shellApi || !Array.isArray(servers) || servers.length === 0) return;
  await Promise.all(
    servers.slice(0, 9).map(async (srv) => {
      try {
        const res = await shellApi.probeServer(srv.id);
        if (res) {
          serverLiveProbes.set(srv.id, res);
          if (currentView === "launcher") renderServers(savedServers);
        }
      } catch {
        // Non-fatal background check.
      }
    }),
  );
}

async function runProbe(rawUrl: string, options?: any): Promise<any> {
  const t = tr();
  if (!shellApi) return null;
  const trimmed = String(rawUrl || "").trim();
  clearDiagnosticCard();

  if (!trimmed) {
    lastProbe = null;
    setProbeState("", "");
    return null;
  }
  if (launcherMode === "pair" && !isPairDeepLinkInput(trimmed)) {
    renderErrorDiagnosticCard(t.errInvalidPairLink, []);
    return null;
  }
  if (isPairDeepLinkInput(trimmed)) {
    lastProbe = null;
    setProbeState("ok", t.pairSubtitle);
    return null;
  }

  const normalized = normalizeInputUrl(trimmed);
  if (!normalized) {
    lastProbe = null;
    setProbeState("", "");
    return null;
  }

  const seq = ++probeSeq;
  setProbeState("", t.probing);
  try {
    const res = await shellApi.probeServer(normalized, options);
    if (seq !== probeSeq) return res;
    lastProbe = res;
    if (res && res.reachable && res.healthy) {
      if (isHardBlockedSkew(res.versionSkew)) {
        setProbeState("", "");
        renderHardBlockedCard(res);
        return res;
      }
      const labelText = resolveFriendlyHostLabel(res.url, res.brandName || deriveName(res.url, res));
      probeStatus.title = buildInstanceTooltip(res.url, res.serverVersion || res.version, res.latencyMs);
      if (isSoftSkew(res.versionSkew)) {
        setProbeState("warn", `${labelText} — ${t.upgradeRecommended}`, "");
      } else {
        setProbeState("ok", labelText, "");
      }
      if (connectBtnStatus === "error") setConnectBtnStatus("idle", { shake: false });
      return res;
    }

    const errCode = (res && res.errorCode) || "";
    const isTlsErr =
      normalized.startsWith("https://") &&
      (errCode === "CERT_SELF_SIGNED" ||
        errCode.startsWith("CERT_") ||
        errCode.startsWith("ERR_TLS") ||
        errCode.startsWith("ERR_SSL"));

    if (isTlsErr && typeof shellApi.inspectServerCert === "function") {
      setProbeState("warn", t.checkingCert);
      try {
        const certInfo = await shellApi.inspectServerCert(normalized);
        if (seq !== probeSeq) return res;
        setProbeState("", "");
        if (certInfo && certInfo.spkiSha256) {
          renderCertTrustCard(normalized, certInfo);
          return res;
        }
      } catch {
        // Fall through to standard diagnostic card.
      }
    }

    if (seq !== probeSeq) return res;
    setProbeState("", "");
    const hadNoScheme = !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const canSuggestHttp = hadNoScheme && RE_PRIVATE_LAN_HOST.test(trimmed) && normalized.startsWith("https://");
    const diagActions = [];
    if (canSuggestHttp) {
      diagActions.push({
        label: t.tryHttp,
        primary: true,
        onClick: () => {
          urlInput.value = `http://${trimmed}`;
          void runProbe(urlInput.value, { force: true });
        },
      });
    }
    diagActions.push({
      label: t.retryAction,
      onClick: () => void runProbe(trimmed, { force: true }),
    });
    renderErrorDiagnosticCard(formatProbeDiagnostic(res), diagActions);
    return res;
  } catch (err) {
    if (seq === probeSeq) {
      lastProbe = null;
      setProbeState("", "");
      renderErrorDiagnosticCard(humanizeError(err, t.unreachable), [
        { label: t.retryAction, onClick: () => void runProbe(trimmed, { force: true }) },
      ]);
    }
    return null;
  }
}

async function connectTarget(rawUrl: string, knownProbe?: any): Promise<void> {
  const t = tr();
  if (!shellApi) return;
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) return;

  if (launcherMode === "pair" && !isPairDeepLinkInput(trimmed)) {
    renderErrorDiagnosticCard(t.errInvalidPairLink, []);
    setConnectBtnStatus("error");
    return;
  }

  if (isPairDeepLinkInput(trimmed)) {
    if (typeof shellApi.openPairLink === "function") {
      setConnectBtnStatus("loading");
      try {
        const ok = await shellApi.openPairLink(trimmed);
        if (ok) {
          setConnectBtnStatus("success");
          await sleepMs(220);
          urlInput.value = "";
          syncClearBtnVisibility();
          setConnectBtnStatus("idle", { shake: false });
          await initPairView();
        } else {
          renderErrorDiagnosticCard(t.unreachable, []);
          setConnectBtnStatus("error");
        }
      } catch (err) {
        renderErrorDiagnosticCard(humanizeError(err, t.unreachable), []);
        setConnectBtnStatus("error");
      }
    }
    return;
  }

  const normalized = normalizeInputUrl(trimmed);
  if (!normalized) {
    renderErrorDiagnosticCard(t.errInvalidUrl, []);
    setConnectBtnStatus("error");
    return;
  }

  const existingMatch = savedServers.find((s) => s.url === normalized);
  const displayHost = resolveFriendlyHostLabel(
    normalized,
    (existingMatch && displayServerTitle(existingMatch)) || (knownProbe && knownProbe.brandName) || "",
  );

  const seq = openConnectRitual(displayHost);
  setConnectBtnStatus("loading");
  try {
    const probe =
      knownProbe && knownProbe.url === normalized && knownProbe.healthy
        ? knownProbe
        : await runProbe(trimmed);
    if (seq !== ritualSeq) return;
    if (!probe || !probe.reachable || !probe.healthy) {
      closeConnectRitual();
      setConnectBtnStatus("error");
      return;
    }
    if (isHardBlockedSkew(probe.versionSkew)) {
      closeConnectRitual();
      renderHardBlockedCard(probe);
      setConnectBtnStatus("error", { shake: false });
      return;
    }

    updateConnectRitualStep(1, false);
    await sleepMs(200);
    if (seq !== ritualSeq) return;

    updateConnectRitualStep(2, true);
    setConnectBtnStatus("success");
    await sleepMs(280);
    if (seq !== ritualSeq) return;

    const existing = savedServers.find((s) => s.url === probe.url);
    if (existing) {
      await shellApi.switchServer(existing.id);
    } else {
      await shellApi.addServer({
        name: deriveName(probe.url, probe),
        url: probe.url,
        brandName: probe.brandName,
        serverVersion: probe.version,
        setActive: true,
      });
    }
  } catch (err) {
    if (seq === ritualSeq) {
      closeConnectRitual();
      renderErrorDiagnosticCard(humanizeError(err, tr().unreachable), []);
      setConnectBtnStatus("error");
    }
  }
}

async function refreshLauncherData() {
  const t = tr();
  if (!shellApi) return;

  const [servers, active, localCandidates, computeSummaries] = await Promise.all([
    shellApi.listServers().catch(() => []),
    shellApi.getActiveServer().catch(() => null),
    shellApi.detectLocalDevServers().catch(() => []),
    typeof shellApi.getServersComputeSummary === "function"
      ? shellApi.getServersComputeSummary().catch(() => [])
      : Promise.resolve([]),
  ]);

  activeServerId = active && active.id ? active.id : null;
  serverComputeMap = new Map();
  if (Array.isArray(computeSummaries)) {
    for (const item of computeSummaries) {
      if (item && item.serverId) serverComputeMap.set(item.serverId, item);
    }
  }

  updateTopbar();

  localCandidatesEl.textContent = "";
  const unsavedLocals = (Array.isArray(localCandidates) ? localCandidates : []).filter(
    (cand: any) => cand && !servers.some((s: any) => s.url === cand.url),
  );
  if (unsavedLocals.length > 0) {
    localSection.classList.remove("hidden");
    localSectionLabel.textContent = t.localDiscovered;
    localSectionHint.textContent = unsavedLocals.length > 1 ? String(unsavedLocals.length) : "";

    unsavedLocals.forEach((cand, idx) => {
      const cardBtn = document.createElement("button");
      cardBtn.type = "button";
      cardBtn.className = "local-instance-card";
      cardBtn.title = buildInstanceTooltip(cand.url, cand.version, cand.latencyMs);
      cardBtn.style.setProperty("--item-idx", String(Math.min(idx, 5)));
      cardBtn.addEventListener("click", () => {
        void connectTarget(cand.url, {
          reachable: true,
          healthy: true,
          url: cand.url,
          brandName: cand.brandName,
          version: cand.version,
          latencyMs: cand.latencyMs,
        });
      });

      cardBtn.appendChild(createInstanceGlyph("ok"));

      const copyCol = document.createElement("span");
      copyCol.className = "instance-copy";
      const title = document.createElement("span");
      title.className = "row-title";
      title.textContent = resolveLocalDisplayName(cand.brandName);
      const sub = document.createElement("span");
      sub.className = "instance-sub";
      sub.textContent = resolveLocalRunningCopy(idx, unsavedLocals.length);
      copyCol.appendChild(title);
      copyCol.appendChild(sub);
      cardBtn.appendChild(copyCol);

      const arrowSvg = createSvgEl("svg", {
        class: "instance-enter-arrow",
        viewBox: "0 0 16 16",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "1.5",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      });
      arrowSvg.appendChild(createSvgEl("path", { d: "M3.25 8h9.5" }));
      arrowSvg.appendChild(createSvgEl("path", { d: "M8.75 4L12.75 8l-4 4" }));
      cardBtn.appendChild(arrowSvg);

      localCandidatesEl.appendChild(cardBtn);
    });
  } else {
    localSection.classList.add("hidden");
  }

  renderServers(servers);
  void probeSavedServersSilently(servers);
}

// --- Confirm Pair View ---

async function initPairView() {
  const t = tr();
  showOnly(viewPair, "pair");
  if (!shellApi) return;

  const pending = await shellApi.getPendingPair().catch(() => null);
  const kv = $("pair-kv");
  const fpWrap = $("pair-fp-wrap");
  const statusEl = $("pair-status");
  const dotEl = $("pair-dot");
  const textEl = $("pair-text");
  const confirmBtn = $<HTMLButtonElement>("pair-confirm-btn");

  kv.textContent = "";
  fpWrap.textContent = "";
  fpWrap.classList.add("hidden");
  statusEl.classList.add("hidden");
  confirmBtn.disabled = false;

  if (!pending) {
    await initLauncherView();
    return;
  }

  if (pending.preview && pending.preview.orgName) appendKvRow(kv, t.pairOrg, pending.preview.orgName);
  if (pending.preview && pending.preview.username) {
    const userText = pending.preview.displayName
      ? `${pending.preview.displayName} (@${pending.preview.username})`
      : `@${pending.preview.username}`;
    appendKvRow(kv, t.pairUser, userText);
  }

  let expiresValEl: HTMLSpanElement | null = null;
  if (pending.preview && pending.preview.expiresAt) {
    expiresValEl = appendKvRow(kv, t.pairExpires, formatDateShort(pending.preview.expiresAt));
  }

  fpWrap.classList.remove("hidden");
  fpWrap.appendChild(
    createL2Disclosure(t.l2PairDetails, (body) => {
      const techKv = document.createElement("div");
      techKv.className = "diag-kv";
      appendKvRow(techKv, t.pairOrigin, pending.origin, { mono: true });
      if (pending.code) appendKvRow(techKv, t.pairCode, pending.code, { mono: true });
      body.appendChild(techKv);

      if (pending.fingerprint) {
        const label = document.createElement("div");
        label.className = "field-label";
        label.style.margin = "8px 0 6px";
        label.textContent = t.pairFp;

        const block = document.createElement("div");
        block.className = "fp-block";
        block.style.marginTop = "0";
        const code = document.createElement("span");
        code.className = "fp-code";
        code.textContent = formatSpkiGroups(pending.fingerprint);
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "compact";
        copyBtn.appendChild(createSvgIcon("copy", "sm"));
        copyBtn.appendChild(document.createTextNode(t.copy));
        copyBtn.addEventListener("click", () => void copyToClipboard(pending.fingerprint));
        block.appendChild(code);
        block.appendChild(copyBtn);
        body.appendChild(label);
        body.appendChild(block);
      }
    }),
  );

  if (pending.previewError) {
    statusEl.classList.remove("hidden");
    dotEl.className = "dot warn";
    textEl.textContent = humanizeError(pending.previewError, t.unreachable);
  }

  if (pending.preview && pending.preview.expiresAt && expiresValEl) {
    const expMs = Date.parse(pending.preview.expiresAt);
    if (!Number.isNaN(expMs)) {
      const updateCountdown = () => {
        const diffSec = Math.floor((expMs - Date.now()) / 1000);
        if (diffSec <= 0) {
          expiresValEl.textContent = "00:00";
          expiresValEl.style.color = "var(--tone-danger-ink)";
          confirmBtn.disabled = true;
          statusEl.classList.remove("hidden");
          dotEl.className = "dot err";
          textEl.textContent = tr().pairExpired;
          if (pairCountdownTimer !== null) {
            clearInterval(pairCountdownTimer);
            pairCountdownTimer = null;
          }
          return;
        }
        const mins = String(Math.floor(diffSec / 60)).padStart(2, "0");
        const secs = String(diffSec % 60).padStart(2, "0");
        expiresValEl.textContent = `${tr().pairRemaining} ${mins}:${secs}`;
        expiresValEl.style.color = diffSec < 60 ? "var(--tone-warning-ink)" : "";
      };
      updateCountdown();
      pairCountdownTimer = setInterval(updateCountdown, 1000);
    }
  }

  $("pair-cancel-btn").onclick = async () => {
    try {
      await shellApi.cancelPair();
    } catch {
      // Ignore cancel failure.
    }
    await initLauncherView();
  };

  confirmBtn.onclick = async () => {
    confirmBtn.disabled = true;
    statusEl.classList.remove("hidden");
    dotEl.className = "dot";
    textEl.textContent = tr().pairConnecting;
    try {
      await shellApi.confirmPair();
    } catch (err) {
      dotEl.className = "dot err";
      textEl.textContent = humanizeError(err, tr().actionFailed);
      confirmBtn.disabled = false;
    }
  };
}

// --- Offline & Diagnostics View ---

async function initOfflineView() {
  const t = tr();
  showOnly(viewOffline, "offline");
  if (!shellApi) return;

  const state = await shellApi.getOfflineState().catch(() => null);
  const kv = $("offline-kv");
  const reasonWrap = $("offline-reason-wrap");
  const extraActions = $("offline-extra-actions");
  const offlineDot = $("offline-dot");
  const offlineText = $("offline-text");
  const pauseBtn = $<HTMLButtonElement>("offline-pause-btn");
  const retryBtn = $<HTMLButtonElement>("offline-retry-btn");

  kv.textContent = "";
  reasonWrap.textContent = "";
  reasonWrap.classList.add("hidden");
  extraActions.textContent = "";

  if (!state) {
    await initLauncherView();
    return;
  }

  const friendlyOfflineName = resolveFriendlyHostLabel(state.serverUrl, state.serverName);
  appendKvRow(kv, t.offlineServer, friendlyOfflineName);
  if (state.failedAt) appendKvRow(kv, t.offlineFailedAt, formatDateShort(state.failedAt));

  const reason = describeOfflineReason(state.errorDescription);
  if (reason.human) {
    reasonWrap.classList.remove("hidden");
    const label = document.createElement("div");
    label.className = "field-label";
    label.style.marginBottom = "6px";
    label.textContent = t.offlineErrorLabel;

    const box = document.createElement("div");
    box.className = "offline-reason-box";
    const mainP = document.createElement("div");
    mainP.textContent = reason.human;
    box.appendChild(mainP);

    reasonWrap.appendChild(label);
    reasonWrap.appendChild(box);

    if (state.serverUrl || reason.code || typeof state.errorCode === "number") {
      reasonWrap.appendChild(
        createL2Disclosure(t.l2OfflineDetails, (body) => {
          const diagKv = document.createElement("div");
          diagKv.className = "diag-kv";
          if (state.serverUrl) appendKvRow(diagKv, t.pairOrigin, state.serverUrl, { mono: true });
          if (reason.code || typeof state.errorCode === "number") {
            const codeText =
              typeof state.errorCode === "number" && reason.code
                ? `${reason.code} (${state.errorCode})`
                : reason.code || String(state.errorCode);
            appendKvRow(diagKv, t.offlineErrorLabel, codeText, { mono: true });
          }
          body.appendChild(diagKv);
        }),
      );
    }
  }

  if (reason.isCert && state.serverId) {
    const clearPinRetryBtn = document.createElement("button");
    clearPinRetryBtn.type = "button";
    clearPinRetryBtn.className = "compact";
    clearPinRetryBtn.textContent = t.clearPinAndRetry;
    clearPinRetryBtn.addEventListener("click", async () => {
      clearPinRetryBtn.disabled = true;
      try {
        await shellApi.updateServer(state.serverId, { pinnedCertSpkiSha256: null });
        await shellApi.retryActiveServer();
      } catch (err) {
        showToast(humanizeError(err), { kind: "err" });
      } finally {
        clearPinRetryBtn.disabled = false;
      }
    });
    extraActions.appendChild(clearPinRetryBtn);
  }

  const copyDiagBtn = document.createElement("button");
  copyDiagBtn.type = "button";
  copyDiagBtn.className = "compact";
  copyDiagBtn.appendChild(createSvgIcon("copy", "sm"));
  copyDiagBtn.appendChild(document.createTextNode(t.copyDiagnostics));
  copyDiagBtn.addEventListener("click", () => {
    const summary = [
      `Server: ${state.serverName || ""} (${state.serverUrl})`,
      `Error: ${state.errorDescription || "unknown"} (code: ${state.errorCode ?? "n/a"})`,
      `FailedAt: ${state.failedAt || ""}`,
    ].join("\n");
    void copyToClipboard(summary);
  });
  extraActions.appendChild(copyDiagBtn);

  if (typeof shellApi.openDataDir === "function") {
    const dataBtn = document.createElement("button");
    dataBtn.type = "button";
    dataBtn.className = "compact";
    dataBtn.appendChild(createSvgIcon("folder", "sm"));
    dataBtn.appendChild(document.createTextNode(t.openDataDir));
    dataBtn.addEventListener("click", () => void shellApi.openDataDir().catch(() => {}));
    extraActions.appendChild(dataBtn);
  }

  offlinePaused = false;
  offlineCountdownSec = 3;

  const renderCountdownText = () => {
    const tt = tr();
    if (offlineProbeInFlight) {
      offlineDot.className = "dot warn";
      offlineText.textContent = tt.offlineRetryingNow;
    } else if (offlinePaused) {
      offlineDot.className = "dot";
      offlineText.textContent = tt.offlinePaused;
    } else {
      offlineDot.className = "dot err";
      offlineText.textContent = `${offlineCountdownSec}${tt.offlineCountdown}`;
    }
    pauseBtn.textContent = offlinePaused ? tt.offlineResumeBtn : tt.offlinePauseBtn;
  };

  const runAutoProbe = async () => {
    if (offlineProbeInFlight || currentView !== "offline") return;
    offlineProbeInFlight = true;
    renderCountdownText();
    try {
      const probeTarget = state.serverId || state.serverUrl;
      const probe = await shellApi.probeServer(probeTarget, { force: true }).catch(() => null);
      if (currentView !== "offline") return;
      if (probe && probe.reachable && probe.healthy) {
        offlineDot.className = "dot ok";
        offlineText.textContent = tr().offlineRecovered;
        clearActiveTimers();
        await shellApi.retryActiveServer();
        return;
      }
    } finally {
      offlineProbeInFlight = false;
      offlineCountdownSec = 3;
      if (currentView === "offline") renderCountdownText();
    }
  };

  pauseBtn.onclick = () => {
    offlinePaused = !offlinePaused;
    if (!offlinePaused) offlineCountdownSec = 3;
    renderCountdownText();
  };

  retryBtn.onclick = async () => {
    if (offlineProbeInFlight) return;
    offlineProbeInFlight = true;
    offlineCountdownSec = 3;
    retryBtn.disabled = true;
    renderCountdownText();
    try {
      const ok = await shellApi.retryActiveServer();
      if (!ok && currentView === "offline") {
        offlineDot.className = "dot err";
        offlineText.textContent = tr().unreachable;
      }
    } catch (err) {
      if (currentView === "offline") {
        offlineDot.className = "dot err";
        offlineText.textContent = humanizeError(err, tr().unreachable);
      }
    } finally {
      offlineProbeInFlight = false;
      retryBtn.disabled = false;
      if (currentView === "offline") renderCountdownText();
    }
  };

  $("offline-switch-btn").onclick = () => void initLauncherView();
  $("offline-prefs-btn").onclick = () => void prefsCtrl.initPreferencesView("servers");

  renderCountdownText();
  offlineCountdownTimer = setInterval(() => {
    if (currentView !== "offline" || offlinePaused || offlineProbeInFlight) return;
    offlineCountdownSec -= 1;
    if (offlineCountdownSec <= 0) void runAutoProbe();
    else renderCountdownText();
  }, 1000);
}

async function initLauncherView() {
  showOnly(viewLauncher, "launcher");
  pendingDeleteServerId = null;
  selectedServerIdx = -1;
  closeConnectRitual();
  clearDiagnosticCard();
  setProbeState("", "");
  setConnectBtnStatus("idle", { shake: false });
  syncClearBtnVisibility();
  await refreshLauncherData();
  requestAnimationFrame(syncSegmentedThumb);
  urlInput.focus();
}

// --- Global Event Wiring ---

topbarReturnBtn.addEventListener("click", () => {
  if (shellApi) void shellApi.returnToServer();
});
topbarPrefsBtn.addEventListener("click", () => void prefsCtrl.initPreferencesView());
if (brandVersionBtn) {
  brandVersionBtn.addEventListener("click", () => void prefsCtrl.initPreferencesView("general"));
}
if (urlInput && brandPanelEl) {
  urlInput.addEventListener("focus", () => brandPanelEl.setAttribute("data-focus", "true"));
  urlInput.addEventListener("blur", () => brandPanelEl.removeAttribute("data-focus"));
}
async function exitPreferencesView() {
  if (!shellApi) return;
  const returned = await shellApi.returnToServer().catch(() => false);
  if (!returned) await initLauncherView();
}

topbarLauncherBtn.addEventListener("click", () => void initLauncherView());
topbarDoneBtn.addEventListener("click", () => void exitPreferencesView());
document.getElementById("prefs-add-server-btn")?.addEventListener("click", () => void initLauncherView());

const prefsContentEl = document.getElementById("prefs-content");
if (prefsContentEl) {
  prefsContentEl.addEventListener("scroll", () => {
    if (currentView === "preferences") {
      const scrolled = prefsContentEl.scrollTop > 4;
      document.body.classList.toggle("prefs-scrolled", scrolled);
      document.body.classList.toggle("has-scroll", scrolled);
    }
  });
}

if (stagePane) {
  stagePane.addEventListener("scroll", () => {
    if (currentView !== "preferences") {
      document.body.classList.toggle("has-scroll", stagePane.scrollTop > 4);
    }
  });
}

if (modeUrlBtn) {
  modeUrlBtn.addEventListener("click", () => {
    if (launcherMode === "url") return;
    clearDiagnosticCard();
    setProbeState("", "");
    setLauncherMode("url", { focus: true });
  });
}
if (modePersonalBtn) {
  modePersonalBtn.addEventListener("click", () => {
    if (launcherMode === "personal") return;
    clearDiagnosticCard();
    setProbeState("", "");
    setLauncherMode("personal");
  });
}
if (modePairBtn) {
  modePairBtn.addEventListener("click", () => {
    if (launcherMode === "pair") return;
    clearDiagnosticCard();
    setProbeState("", "");
    setLauncherMode("pair", { focus: true });
  });
}
if (ritualCancelBtn) {
  ritualCancelBtn.addEventListener("click", () => {
    closeConnectRitual();
    setConnectBtnStatus("idle", { shake: false });
    urlInput.focus();
  });
}

window.addEventListener("resize", () => {
  if (currentView === "launcher") requestAnimationFrame(syncSegmentedThumb);
});

if (urlClearBtn) {
  urlClearBtn.addEventListener("click", () => {
    if (probeTimer !== null) clearTimeout(probeTimer);
    urlInput.value = "";
    lastProbe = null;
    syncClearBtnVisibility();
    setProbeState("", "");
    clearDiagnosticCard();
    setConnectBtnStatus("idle", { shake: false });
    urlInput.focus();
  });
}

document.addEventListener("compositionstart", () => {
  imeComposing = true;
});
document.addEventListener("compositionend", () => {
  imeComposing = false;
});

document.addEventListener("keydown", (e) => {
  if (isImeActive(e)) return;
  const meta = e.metaKey || e.ctrlKey;

  if (e.key === "Escape") {
    if (currentView === "preferences") {
      if (prefsCtrl.handleEscape()) return;
      void exitPreferencesView();
      return;
    }
    const openDisclosures = Array.from(document.querySelectorAll("details")).filter(
      (d) => d.getAttribute("open") !== null || /** @type {any} */ (d).open === true,
    );
    if (openDisclosures.length > 0) {
      for (const d of openDisclosures) {
        d.removeAttribute("open");
        /** @type {any} */ (d).open = false;
      }
      return;
    }
    if (connectRitualEl && !connectRitualEl.classList.contains("hidden")) {
      closeConnectRitual();
      setConnectBtnStatus("idle", { shake: false });
      urlInput.focus();
      return;
    }
    if (pendingDeleteServerId) {
      pendingDeleteServerId = null;
      if (currentView === "launcher") renderServers(savedServers);
      return;
    }
    if (currentView === "launcher" && !probeDiagnostic.classList.contains("hidden")) {
      clearDiagnosticCard();
      setProbeState("", "");
      urlInput.focus();
      return;
    }
    if (currentView === "pair" && shellApi) {
      void shellApi.cancelPair().then(() => initLauncherView());
      return;
    }
    if (currentView === "offline") {
      void initLauncherView();
      return;
    }
    if (shellApi && currentView === "launcher") {
      void shellApi.returnToServer();
    }
    return;
  }

  if (meta && e.key === ",") {
    e.preventDefault();
    if (currentView === "preferences") void exitPreferencesView();
    else void prefsCtrl.initPreferencesView();
    return;
  }

  if (currentView === "preferences") {
    const activeTag = document.activeElement ? document.activeElement.tagName : "";
    const inField = activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT";
    if ((meta && e.key.toLowerCase() === "k") || (e.key === "/" && !inField)) {
      e.preventDefault();
      prefsCtrl.focusSearch();
      return;
    }
  }

  if (currentView === "launcher") {
    if (meta && e.key >= "1" && e.key <= "9") {
      const idx = Number(e.key) - 1;
      if (savedServers[idx] && shellApi) {
        e.preventDefault();
        void shellApi.switchServer(savedServers[idx].id);
      }
      return;
    }
    if (
      (meta && (e.key.toLowerCase() === "l" || e.key.toLowerCase() === "k")) ||
      (e.key === "/" && document.activeElement !== urlInput)
    ) {
      e.preventDefault();
      urlInput.focus();
      urlInput.select();
      return;
    }
    if (savedServers.length > 0 && document.activeElement !== urlInput) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        selectedServerIdx = (selectedServerIdx + 1) % savedServers.length;
        renderServers(savedServers);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        selectedServerIdx = (selectedServerIdx - 1 + savedServers.length) % savedServers.length;
        renderServers(savedServers);
        return;
      }
      if (e.key === "Enter" && selectedServerIdx >= 0 && savedServers[selectedServerIdx] && shellApi) {
        e.preventDefault();
        void shellApi.switchServer(savedServers[selectedServerIdx].id);
        return;
      }
    }
  }
});

urlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && isImeActive(e)) {
    e.preventDefault();
    return;
  }
  if (e.key === "ArrowDown" && savedServers.length > 0) {
    e.preventDefault();
    urlInput.blur();
    selectedServerIdx = 0;
    renderServers(savedServers);
  }
});

urlInput.addEventListener("input", () => {
  if (probeTimer !== null) clearTimeout(probeTimer);
  syncClearBtnVisibility();
  if (connectBtnStatus === "error") setConnectBtnStatus("idle", { shake: false });
  urlInput.removeAttribute("aria-invalid");
  const val = urlInput.value.trim();
  if (!val) {
    lastProbe = null;
    setProbeState("", "");
    clearDiagnosticCard();
    return;
  }
  if (isPairDeepLinkInput(val)) {
    if (launcherMode !== "pair") setLauncherMode("pair");
    clearDiagnosticCard();
    setProbeState("ok", tr().pairSubtitle);
    return;
  }
  if (launcherMode === "pair") {
    clearDiagnosticCard();
    setProbeState("", "");
    return;
  }
  probeTimer = setTimeout(() => void runProbe(val), 360);
});

connectForm.addEventListener("submit", (e) => {
  e.preventDefault();
  if (isImeActive(e)) return;
  void connectTarget(urlInput.value, lastProbe);
});

if (shellApi && typeof shellApi.onUpdateState === "function") {
  shellApi.onUpdateState((nextState: any) => {
    cachedUpdateState = nextState;
    prefsCtrl.syncUpdateRowDom();
    if (hardBlockedProbe && currentView === "launcher") {
      renderHardBlockedCard(hardBlockedProbe);
    }
  });
}

if (shellApi && typeof shellApi.onShellRoute === "function") {
  shellApi.onShellRoute((route: any) => {
    if (!route || typeof route.path !== "string") return;
    if (route.modal === "feedback") {
      openFeedbackDialog(shellApi, getCurrentLocale() === "zh", showToast);
      return;
    }
    if (route.path.includes("confirm-pair")) void initPairView();
    else if (route.path.includes("offline")) void initOfflineView();
    else if (route.path.includes("preferences")) {
      if (route.toggle && currentView === "preferences" && !route.tab) void exitPreferencesView();
      else void prefsCtrl.initPreferencesView(route.tab);
    }
    else void initLauncherView();
  });
}

window.addEventListener("fdbase:open-feedback", () => {
  openFeedbackDialog(shellApi, getCurrentLocale() === "zh", showToast);
});

async function bootstrap() {
  applyStaticLocale();
  if (shellApi) {
    const [prefs, appInfo] = await Promise.all([
      shellApi.getAppPreferences().catch(() => null),
      shellApi.getAppInfo().catch(() => null),
    ]);
    if (prefs && prefs.themeSource) applyTheme(prefs.themeSource);
    if (appInfo) {
      cachedAppInfo = appInfo;
      if (appInfo.platform && appInfo.platform !== "darwin") {
        document.body.classList.add("platform-nonmac");
      }
      setBrandStageState("idle");
    }
  }

  const routePath = window.location.pathname || "/";
  if (routePath.includes("confirm-pair")) await initPairView();
  else if (routePath.includes("offline")) await initOfflineView();
  else if (routePath.includes("preferences")) await prefsCtrl.initPreferencesView();
  else await initLauncherView();

  void mountPendingCrashBanner(shellApi, getCurrentLocale() === "zh", showToast);
}

void bootstrap();
