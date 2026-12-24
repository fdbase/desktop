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
    backBtn.disabled = !state.canGoBack;
    fwdBtn.disabled = !state.canGoForward;
    backBtn.title = isZh ? `后退 (${mod}[)` : `Back (${mod}[)`;
    fwdBtn.title = isZh ? `前进 (${mod}])` : `Forward (${mod}])`;
    reloadBtn.title = isZh ? `刷新 (${mod}R)` : `Reload (${mod}R)`;
    prefsBtn.title = isZh ? `偏好设置 (${mod},)` : `Preferences (${mod},)`;

    serverTitleEl.textContent = resolveServerTitle(state.serverTitle, isZh);
    serverBtn.title = isZh ? `切换工作台 (${mod}⇧S)` : `Switch workspace (${mod}⇧S)`;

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
      computeBtn.title = isZh ? "查看本机协作设置" : "Manage local assistant settings";
    } else if (state.computeEnabled && (state.wsState === "connecting" || state.wsState === "backoff")) {
      computeBtn.classList.remove("hidden");
      computeDot.className = "dot warn is-pulsing";
      computeLabel.textContent = isZh ? "本机协作重连中" : "Reconnecting";
      computeBtn.title = isZh ? "查看本机协作设置" : "Manage local assistant settings";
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
    window.setTimeout(() => reloadBtn.classList.remove("is-reloading"), 380);
    sendAction(e.shiftKey ? "force-reload" : "reload");
  });
  serverBtn.addEventListener("click", () => sendAction("open-launcher"));
  computeBtn.addEventListener("click", () => sendAction("open-prefs"));
  prefsBtn.addEventListener("click", () => sendAction("open-prefs"));

  if (shellApi) {
    if (typeof shellApi.onChromeState === "function") {
      shellApi.onChromeState((state) => renderState(state));
    }
    if (typeof shellApi.getChromeState === "function") {
      void shellApi.getChromeState().then(renderState).catch(() => {});
    }
  }
})();
