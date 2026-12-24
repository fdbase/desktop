(() => {
  const shellApi = window.fdbaseShell;

  const backBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById("chrome-back-btn"));
  const fwdBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById("chrome-fwd-btn"));
  const reloadBtn = document.getElementById("chrome-reload-btn");
  const serverBtn = document.getElementById("chrome-server-btn");
  const envDot = document.getElementById("chrome-env-dot");
  const serverTitleEl = document.getElementById("chrome-server-title");
  const lockIcon = document.getElementById("chrome-lock-icon");
  const computeBtn = document.getElementById("chrome-compute-btn");
  const computeDot = document.getElementById("chrome-compute-dot");
  const computeLabel = document.getElementById("chrome-compute-label");
  const prefsBtn = document.getElementById("chrome-prefs-btn");

  let imeComposing = false;

  function isImeActive(e) {
    return Boolean(imeComposing || (e && (e.isComposing || e.keyCode === 229)));
  }

  function applyTheme(themeSource, shouldUseDark) {
    if (themeSource === "light" || themeSource === "dark") {
      document.documentElement.setAttribute("data-theme", themeSource);
      document.documentElement.classList.toggle("dark", themeSource === "dark");
    } else if (typeof shouldUseDark === "boolean") {
      document.documentElement.setAttribute("data-theme", shouldUseDark ? "dark" : "light");
      document.documentElement.classList.toggle("dark", shouldUseDark);
    } else {
      document.documentElement.removeAttribute("data-theme");
      document.documentElement.classList.remove("dark");
    }
  }

  function resolveServerTitle(rawTitle, isZh) {
    const trimmed = String(rawTitle || "").trim();
    if (!trimmed) return "FDBase";
    if (/^(local fdbase|127\.0\.0\.1|localhost)/i.test(trimmed)) {
      return isZh ? "本机工作台" : "Local Workspace";
    }
    return trimmed;
  }

  function renderState(state) {
    if (!state) return;
    const isZh = typeof state.locale === "string" && state.locale.toLowerCase().startsWith("zh");
    const isMac = !state.platform || state.platform === "darwin";
    document.body.classList.toggle("platform-nonmac", !isMac);
    document.documentElement.lang = isZh ? "zh-CN" : "en";
    applyTheme(state.themeSource, state.shouldUseDarkColors);

    const mod = isMac ? "⌘" : "Ctrl+";
    const backLabel = isZh ? "后退" : "Back";
    const fwdLabel = isZh ? "前进" : "Forward";
    const reloadLabel = isZh ? "刷新工作台" : "Reload workspace";
    const prefsLabel = isZh ? "偏好设置" : "Preferences";
    const switchLabel = isZh ? "切换工作台" : "Switch workspace";
    const computeAria = isZh ? "管理本机协作设置" : "Manage local collaboration settings";

    backBtn.disabled = !state.canGoBack;
    fwdBtn.disabled = !state.canGoForward;
    backBtn.setAttribute("aria-label", backLabel);
    fwdBtn.setAttribute("aria-label", fwdLabel);
    reloadBtn.setAttribute("aria-label", reloadLabel);
    prefsBtn.setAttribute("aria-label", prefsLabel);
    serverBtn.setAttribute("aria-label", switchLabel);
    computeBtn.setAttribute("aria-label", computeAria);

    backBtn.title = `${backLabel} (${mod}[)`;
    fwdBtn.title = `${fwdLabel} (${mod}])`;
    reloadBtn.title = `${reloadLabel} (${mod}R)`;
    prefsBtn.title = `${prefsLabel} (${mod},)`;

    serverTitleEl.textContent = resolveServerTitle(state.serverTitle, isZh);
    serverBtn.title = `${switchLabel} (${mod}⇧S)`;

    if (state.envColor) {
      envDot.className = `dot ${state.envColor}`;
    } else {
      envDot.className = "dot hidden";
    }
    lockIcon.classList.toggle("hidden", !state.hasPinnedCert);

    // Silent when healthy & idle; only surface when actively executing or reconnecting.
    if (state.computeEnabled && state.wsState === "connected" && state.activeSlots > 0) {
      computeBtn.classList.remove("hidden");
      computeDot.className = "dot ok";
      computeLabel.textContent = isZh ? "本机协作中" : "Running locally";
      computeBtn.title = computeAria;
    } else if (state.computeEnabled && (state.wsState === "connecting" || state.wsState === "backoff")) {
      computeBtn.classList.remove("hidden");
      computeDot.className = "dot warn";
      computeLabel.textContent = isZh ? "本机协作重连中" : "Reconnecting";
      computeBtn.title = computeAria;
    } else {
      computeBtn.classList.add("hidden");
    }
  }

  function sendAction(action) {
    if (shellApi && typeof shellApi.sendChromeAction === "function") {
      void shellApi.sendChromeAction({ action }).catch(() => {});
    }
  }

  backBtn.addEventListener("click", () => sendAction("back"));
  fwdBtn.addEventListener("click", () => sendAction("forward"));
  reloadBtn.addEventListener("click", (e) => {
    reloadBtn.classList.remove("is-reloading");
    void reloadBtn.offsetWidth;
    reloadBtn.classList.add("is-reloading");
    window.setTimeout(() => reloadBtn.classList.remove("is-reloading"), 250);
    sendAction(e.shiftKey ? "force-reload" : "reload");
  });
  serverBtn.addEventListener("click", () => sendAction("open-launcher"));
  computeBtn.addEventListener("click", () => sendAction("open-prefs"));
  prefsBtn.addEventListener("click", () => sendAction("open-prefs"));

  document.addEventListener("compositionstart", () => {
    imeComposing = true;
  });
  document.addEventListener("compositionend", () => {
    imeComposing = false;
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && isImeActive(e)) {
      e.preventDefault();
      return;
    }
    if (isImeActive(e)) return;
    if (e.key === "Escape" && document.activeElement instanceof HTMLElement) {
      document.activeElement.blur();
    }
  });

  if (shellApi) {
    if (typeof shellApi.onChromeState === "function") {
      shellApi.onChromeState((state) => renderState(state));
    }
    if (typeof shellApi.getChromeState === "function") {
      void shellApi.getChromeState().then(renderState).catch(() => {});
    }
  }
})();
