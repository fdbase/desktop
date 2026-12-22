(() => {
  const shellApi = window.fdbaseShell;

  const backBtn = document.getElementById("chrome-back-btn");
  const fwdBtn = document.getElementById("chrome-fwd-btn");
  const reloadBtn = document.getElementById("chrome-reload-btn");
  const serverBtn = document.getElementById("chrome-server-btn");
  const envDot = document.getElementById("chrome-env-dot");
  const serverTitleEl = document.getElementById("chrome-server-title");
  const lockIcon = document.getElementById("chrome-lock-icon");
  const computeBtn = document.getElementById("chrome-compute-btn");
  const computeDot = document.getElementById("chrome-compute-dot");
  const computeLabel = document.getElementById("chrome-compute-label");
  const findBtn = document.getElementById("chrome-find-btn");
  const prefsBtn = document.getElementById("chrome-prefs-btn");

  function applyTheme(themeSource, shouldUseDark) {
    if (themeSource === "light" || themeSource === "dark") {
      document.documentElement.setAttribute("data-theme", themeSource);
    } else if (typeof shouldUseDark === "boolean") {
      document.documentElement.setAttribute("data-theme", shouldUseDark ? "dark" : "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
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
    findBtn.title = isZh ? `页内查找 (${mod}F)` : `Find in page (${mod}F)`;
    prefsBtn.title = isZh ? `偏好设置 (${mod},)` : `Preferences (${mod},)`;

    serverTitleEl.textContent = state.serverTitle || "FDBase";
    serverBtn.title = state.serverOrigin
      ? `${state.serverOrigin} · ${isZh ? `切换工作台 (${mod}⇧S)` : `Switch workspace (${mod}⇧S)`}`
      : isZh
        ? `切换工作台 (${mod}⇧S)`
        : `Switch workspace (${mod}⇧S)`;

    if (state.envColor) {
      envDot.className = `dot ${state.envColor}`;
    } else {
      envDot.className = "dot hidden";
    }
    lockIcon.classList.toggle("hidden", !state.hasPinnedCert);

    if (state.computeEnabled) {
      computeBtn.classList.remove("hidden");
      if (state.wsState === "connected") {
        computeDot.className = "dot ok";
        computeLabel.textContent =
          state.activeSlots > 0
            ? isZh
              ? `算力运行中 (${state.activeSlots})`
              : `Compute (${state.activeSlots})`
            : isZh
              ? "算力已连"
              : "Compute";
      } else if (state.wsState === "connecting" || state.wsState === "backoff") {
        computeDot.className = "dot warn";
        computeLabel.textContent = isZh ? "算力重连中" : "Reconnecting";
      } else {
        computeDot.className = "dot";
        computeLabel.textContent = isZh ? "算力待命" : "Compute";
      }
      computeBtn.title = isZh ? "管理本地算力设置" : "Manage local compute settings";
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
  reloadBtn.addEventListener("click", (e) => sendAction(e.shiftKey ? "force-reload" : "reload"));
  serverBtn.addEventListener("click", () => sendAction("open-launcher"));
  computeBtn.addEventListener("click", () => sendAction("open-prefs"));
  findBtn.addEventListener("click", () => sendAction("open-find"));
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
