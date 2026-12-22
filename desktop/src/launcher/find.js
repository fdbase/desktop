(() => {
  const shellApi = window.fdbaseShell;
  const input = document.getElementById("find-input");
  const countEl = document.getElementById("find-count");
  const prevBtn = document.getElementById("find-prev-btn");
  const nextBtn = document.getElementById("find-next-btn");
  const closeBtn = document.getElementById("find-close-btn");

  let imeComposing = false;
  let lastSubmitted = "";
  let isZh = (navigator.language || "").toLowerCase().startsWith("zh");

  function applyLocale() {
    document.documentElement.lang = isZh ? "zh-CN" : "en";
    input.placeholder = isZh ? "在页面中查找…" : "Find in page…";
    input.setAttribute("aria-label", isZh ? "在页面中查找" : "Find in page");
    prevBtn.setAttribute("aria-label", isZh ? "上一个匹配项" : "Previous match");
    nextBtn.setAttribute("aria-label", isZh ? "下一个匹配项" : "Next match");
    closeBtn.setAttribute("aria-label", isZh ? "关闭查找栏" : "Close find bar");
  }

  function applyTheme(themeSource, shouldUseDark) {
    if (themeSource === "light" || themeSource === "dark") {
      document.documentElement.setAttribute("data-theme", themeSource);
    } else if (typeof shouldUseDark === "boolean") {
      document.documentElement.setAttribute("data-theme", shouldUseDark ? "dark" : "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
  }

  function updateCount(active, total) {
    const q = input.value;
    if (!q) {
      countEl.textContent = "";
      countEl.classList.remove("no-match");
      prevBtn.disabled = true;
      nextBtn.disabled = true;
      return;
    }
    prevBtn.disabled = total <= 0;
    nextBtn.disabled = total <= 0;
    if (total <= 0) {
      countEl.textContent = "0 / 0";
      countEl.classList.add("no-match");
    } else {
      countEl.textContent = `${active} / ${total}`;
      countEl.classList.remove("no-match");
    }
  }

  function triggerFind(forward, findNext) {
    if (!shellApi || typeof shellApi.findInPage !== "function") return;
    const text = input.value;
    if (!text) {
      lastSubmitted = "";
      updateCount(0, 0);
      void shellApi.findInPage("");
      return;
    }
    const isNext = Boolean(findNext && text === lastSubmitted);
    lastSubmitted = text;
    void shellApi.findInPage(text, { forward, findNext: isNext });
  }

  function closeFind() {
    if (shellApi && typeof shellApi.stopFindInPage === "function") {
      void shellApi.stopFindInPage();
    }
  }

  input.addEventListener("compositionstart", () => {
    imeComposing = true;
  });
  input.addEventListener("compositionend", () => {
    imeComposing = false;
    triggerFind(true, false);
  });

  input.addEventListener("input", () => {
    if (imeComposing) return;
    triggerFind(true, false);
  });

  input.addEventListener("keydown", (e) => {
    if (imeComposing || e.isComposing || e.keyCode === 229) return;
    if (e.key === "Enter") {
      e.preventDefault();
      triggerFind(!e.shiftKey, true);
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeFind();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (imeComposing || e.isComposing || e.keyCode === 229) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeFind();
    } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "f") {
      e.preventDefault();
      input.focus();
      input.select();
    }
  });

  prevBtn.addEventListener("click", () => triggerFind(false, true));
  nextBtn.addEventListener("click", () => triggerFind(true, true));
  closeBtn.addEventListener("click", () => closeFind());

  if (shellApi) {
    if (typeof shellApi.onFindResult === "function") {
      shellApi.onFindResult((res) => {
        if (!res) return;
        updateCount(res.activeMatchOrdinal || 0, res.matches || 0);
      });
    }
    if (typeof shellApi.onFindFocus === "function") {
      shellApi.onFindFocus((payload) => {
        if (!payload) return;
        applyTheme(payload.themeSource, payload.shouldUseDarkColors);
        if (typeof payload.locale === "string" && payload.locale) {
          isZh = payload.locale.toLowerCase().startsWith("zh");
          applyLocale();
        }
        if (typeof payload.lastQuery === "string" && payload.lastQuery && !input.value) {
          input.value = payload.lastQuery;
        }
        input.focus();
        input.select();
        if (input.value) {
          triggerFind(true, false);
        }
      });
    }
  }

  applyLocale();
  updateCount(0, 0);
  input.focus();
})();
