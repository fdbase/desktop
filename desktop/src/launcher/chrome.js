(() => {
  const shellApi = window.fdbaseShell;

  // Inject Tone UI snappy/pressRelease micro-motion styles without altering chrome.html
  if (!document.getElementById("chrome-motion-style")) {
    const motionStyle = document.createElement("style");
    motionStyle.id = "chrome-motion-style";
    motionStyle.textContent = `
      :root {
        --spring-snappy: linear(0, 0.0251, 0.0873, 0.1709, 0.2645, 0.3605, 0.4533, 0.5399, 0.6182, 0.6874, 0.7475, 0.7987, 0.8417, 0.8773, 0.9065, 0.9299, 0.9486, 0.9633, 0.9746, 0.9832, 0.9896, 0.9944, 0.9977, 1, 1);
        --spring-press: linear(0, 0.0673, 0.2155, 0.3875, 0.551, 0.6902, 0.8, 0.8812, 0.9377, 0.9746, 0.9967, 1.0086, 1.0138, 1.0147, 1.0135, 1.0112, 1.0086, 1.0063, 1);
      }
      .chrome-icon-btn,
      .chrome-pill,
      .chrome-status-pill {
        transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 230ms var(--spring-press);
      }
      .chrome-icon-btn:active:not(:disabled),
      .chrome-pill:active:not(:disabled),
      .chrome-status-pill:active:not(:disabled) {
        transform: scale(0.975);
      }
      .dot {
        transition: background-color 160ms ease, opacity 160ms ease;
      }
      @keyframes chrome-pulse-calm {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.4; }
      }
      .dot.is-pulsing {
        animation: chrome-pulse-calm 2.2s ease-in-out infinite;
      }
      @keyframes chrome-reload-spin {
        from { transform: rotate(0deg); }
        to { transform: rotate(360deg); }
      }
      .chrome-icon-btn.is-reloading svg {
        animation: chrome-reload-spin 360ms var(--spring-snappy);
      }
      @media (prefers-reduced-motion: reduce) {
        .chrome-icon-btn,
        .chrome-pill,
        .chrome-status-pill,
        .dot {
          transition-duration: 0.01ms !important;
          animation: none !important;
        }
        .chrome-icon-btn:active:not(:disabled),
        .chrome-pill:active:not(:disabled),
        .chrome-status-pill:active:not(:disabled) {
          transform: none !important;
        }
        .chrome-icon-btn.is-reloading svg {
          animation: none !important;
        }
      }
    `;
    document.head.appendChild(motionStyle);
  }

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
        computeDot.className = "dot warn is-pulsing";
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
