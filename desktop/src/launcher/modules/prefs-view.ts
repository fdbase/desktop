import {
  appendKvRow,
  createL2Disclosure,
  createPaneHeader,
  createSegmentedControl,
  createSettingsToggleRow,
  createSvgIcon,
  createToneSwitch,
  el,
} from "./disclosure.js";
import { formatProbeDiagnostic, humanizeError } from "./error-humanizer.js";
import {
  displayServerTitle,
  formatDateShort,
  formatFileCacheStatsText,
  formatModelEngineName,
  formatUpdateStatusText,
  formatWatchFolderSyncToast,
  getCurrentLocale,
  getLocalePref,
  localizeWsState,
  resolveFriendlyHostLabel,
  tr,
} from "./i18n.js";

const PREF_NAV_GROUPS = [
  {
    groupKey: "navGroupDaily",
    items: [
      { id: "servers", icon: "servers", key: "navServers" },
      { id: "general", icon: "sliders", key: "navGeneral" },
    ],
  },
  {
    groupKey: "navGroupAdvanced",
    items: [
      { id: "capabilities", icon: "cpu", key: "navCapabilities" },
      { id: "engines", icon: "terminal", key: "navEngines" },
      { id: "companion", icon: "link", key: "navCompanion" },
    ],
  },
];

const PREF_NAV_ITEMS = PREF_NAV_GROUPS.flatMap((g) => g.items);

const PREF_SEARCH_INDEX = [
  { id: "section-workspaces", tab: "servers", titleKey: "searchItemWorkspaces", tabKey: "navServers", kw: "工作台 服务器 地址 别名 证书 信任 连接 指纹 扩展 域名 wopi workspace server url alias cert trust fingerprint" },
  { id: "section-appearance", tab: "general", titleKey: "searchItemAppearance", tabKey: "navGeneral", kw: "外观 主题 浅色 深色 跟随系统 暗黑 appearance theme light dark system" },
  { id: "section-language", tab: "general", titleKey: "searchItemLanguage", tabKey: "navGeneral", kw: "语言 中文 英文 界面语言 language locale chinese english" },
  { id: "section-behavior", tab: "general", titleKey: "searchItemStartup", tabKey: "navGeneral", kw: "启动 开机 托盘 菜单栏 导航条 速记 startup login tray chrome quick capture" },
  { id: "section-notifications", tab: "general", titleKey: "searchItemNotifications", tabKey: "navGeneral", kw: "通知 提醒 审批 会议 失焦 测试通知 notifications alerts approvals meetings" },
  { id: "section-updates", tab: "general", titleKey: "searchItemUpdates", tabKey: "navGeneral", kw: "更新 离线 内网 自动更新 版本 updates version offline intranet" },
  { id: "section-health", tab: "general", titleKey: "searchItemHealth", tabKey: "navGeneral", kw: "状态 健康 缓存 清理缓存 数据目录 诊断 设备 日志 health cache clear diagnostics folder device" },
  { id: "section-shortcuts", tab: "general", titleKey: "searchItemShortcuts", tabKey: "navGeneral", kw: "快捷键 键盘 热键 shortcuts keyboard hotkeys" },
  { id: "section-compute", tab: "capabilities", titleKey: "searchItemCompute", tabKey: "navCapabilities", kw: "本机协作 权限 浏览器 本地工具 模型 local collaboration capabilities browser" },
  { id: "section-roots", tab: "capabilities", titleKey: "searchItemRoots", tabKey: "navCapabilities", kw: "授权文件夹 目录 只读 allowed folders directories files" },
  { id: "section-watch-folders", tab: "capabilities", titleKey: "searchItemWatchFolders", tabKey: "navCapabilities", kw: "同步文件夹 自动同步 资料库 sync folders auto-sync library" },
  { id: "section-harnesses", tab: "engines", titleKey: "searchItemHarnesses", tabKey: "navEngines", kw: "编程助手 claude code codex pi opencode assistants cli" },
  { id: "section-models", tab: "engines", titleKey: "searchItemModels", tabKey: "navEngines", kw: "本地模型 ollama lm studio vllm mlx local models" },
  { id: "section-companion", tab: "companion", titleKey: "searchItemCompanion", tabKey: "navCompanion", kw: "外部工具同步 cursor claude code codex companion sync" },
];

function formatCompactBytes(bytes: number): string {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function focusElement(node: HTMLElement | null): void {
  const target = /** @type {any} */ (node);
  if (target && typeof target.focus === "function") target.focus();
}

function buildMiniWindow(themeAttr: string): HTMLDivElement {
  return el(
    "div",
    { className: "theme-preview-window", attrs: { "data-theme": themeAttr } },
    el(
      "div",
      { className: "tp-sidebar" },
      el("div", { className: "tp-dots" }, el("span", { className: "tp-dot" }), el("span", { className: "tp-dot" }), el("span", { className: "tp-dot" })),
      el("div", { className: "tp-nav-bar is-active" }),
      el("div", { className: "tp-nav-bar" }),
      el("div", { className: "tp-nav-bar" }),
    ),
    el(
      "div",
      { className: "tp-canvas" },
      el("div", { className: "tp-head-bar" }),
      el("div", { className: "tp-card" }, el("span", { className: "tp-line" }), el("span", { className: "tp-pill" })),
      el("div", { className: "tp-card" }, el("span", { className: "tp-line" })),
    ),
  );
}

function buildThemePreview(kind: string): HTMLDivElement {
  if (kind === "system") {
    return el(
      "div",
      { className: "theme-preview", attrs: { "aria-hidden": "true" } },
      el(
        "div",
        { className: "theme-preview-split" },
        el("div", { className: "theme-preview-half", attrs: { "data-theme": "light" } }, buildMiniWindow("light")),
        el("div", { className: "theme-preview-half", attrs: { "data-theme": "dark" } }, buildMiniWindow("dark")),
      ),
    );
  }
  return el("div", { className: "theme-preview", attrs: { "aria-hidden": "true" } }, buildMiniWindow(kind));
}

export function createPrefsController(deps: Record<string, any>) {
  const {
    shellApi, viewPreferences, showOnly, showToast, copyToClipboard, isImeActive,
    applyTheme, getThemeSource, setLocalePreference, updateTopbar, initLauncherView,
    getAppInfo, setAppInfo, getUpdateState, setUpdateState, setSavedServers,
    getActiveServerId, setActiveServerId, getPendingDeleteServerId, setPendingDeleteServerId,
  } = deps;

  let activePrefTab = "servers";
  let selectedCapServerId: string | null = null;
  let expandedPrefServerId: string | null = null;
  let editingServerId: string | null = null;
  let watchFolderAddOpen = false;
  let updateStatusSubEl: HTMLElement | null = null;
  let updateActionBtnEl: HTMLButtonElement | null = null;
  let searchBound = false;
  let searchMatches: Array<{ id: string; tab: string; titleKey: string; tabKey: string; kw: string }> = [];
  let searchSelectedIdx = 0;
  let highlightTimer: ReturnType<typeof setTimeout> | null = null;
  const renderSeq = { servers: 0, capabilities: 0, engines: 0, companion: 0, general: 0 };

  function isMacPlatform() {
    const info = getAppInfo();
    return !(info && info.platform && info.platform !== "darwin");
  }

  function syncSearchLocale() {
    const t = tr();
    const input = document.getElementById("prefs-search-input") as HTMLInputElement | null;
    const kbd = document.getElementById("prefs-search-kbd");
    const clearBtn = document.getElementById("prefs-search-clear");
    const results = document.getElementById("prefs-search-results");
    if (input) {
      input.placeholder = t.prefsSearchPlaceholder;
      input.setAttribute("aria-label", t.prefsSearchAria);
    }
    if (kbd) kbd.textContent = isMacPlatform() ? "⌘K" : "Ctrl K";
    if (clearBtn) clearBtn.setAttribute("aria-label", t.prefsSearchClearAria);
    if (results) results.setAttribute("aria-label", t.prefsSearchResultsAria);
  }

  function clearPrefsSearch() {
    const input = document.getElementById("prefs-search-input") as HTMLInputElement | null;
    const kbd = document.getElementById("prefs-search-kbd");
    const clearBtn = document.getElementById("prefs-search-clear");
    const results = document.getElementById("prefs-search-results");
    const nav = document.getElementById("prefs-nav");
    if (input) input.value = "";
    searchMatches = [];
    searchSelectedIdx = 0;
    if (results) {
      results.textContent = "";
      results.classList.add("hidden");
    }
    if (nav) nav.classList.remove("hidden");
    if (kbd) kbd.classList.remove("hidden");
    if (clearBtn) clearBtn.classList.add("hidden");
  }

  function renderSearchResults(query: string): void {
    const t = tr();
    const q = query.trim().toLowerCase();
    const kbd = document.getElementById("prefs-search-kbd");
    const clearBtn = document.getElementById("prefs-search-clear");
    const results = document.getElementById("prefs-search-results");
    const nav = document.getElementById("prefs-nav");
    if (!results || !nav) return;
    if (!q) {
      clearPrefsSearch();
      return;
    }

    if (kbd) kbd.classList.add("hidden");
    if (clearBtn) clearBtn.classList.remove("hidden");
    nav.classList.add("hidden");
    results.classList.remove("hidden");
    results.textContent = "";

    searchMatches = PREF_SEARCH_INDEX.filter((entry) => {
      const td = t as Record<string, string>;
      const title = (td[entry.titleKey] || "").toLowerCase();
      const tabLabel = (td[entry.tabKey] || "").toLowerCase();
      return title.includes(q) || tabLabel.includes(q) || entry.kw.toLowerCase().includes(q);
    });
    if (searchSelectedIdx >= searchMatches.length) searchSelectedIdx = 0;

    if (searchMatches.length === 0) {
      results.appendChild(el("div", { className: "prefs-search-empty", text: t.prefsSearchEmpty }));
      return;
    }

    searchMatches.forEach((entry, idx) => {
      results.appendChild(
        el(
          "button",
          {
            type: "button",
            className: "prefs-search-hit",
            attrs: { role: "option", "aria-selected": String(idx === searchSelectedIdx), "data-search-target": entry.id },
            onClick: () => void jumpToPrefSection(entry.tab, entry.id),
          },
          el("span", { className: "prefs-search-hit-title", text: (t as Record<string, string>)[entry.titleKey] }),
          el("span", { className: "prefs-search-hit-tab", text: (t as Record<string, string>)[entry.tabKey] }),
        ),
      );
    });
  }

  async function jumpToPrefSection(tab: string, sectionId: string): Promise<void> {
    clearPrefsSearch();
    const input = document.getElementById("prefs-search-input");
    if (input && typeof input.blur === "function") input.blur();
    await switchPrefTab(tab);
    const panel = document.getElementById(`prefs-panel-${tab}`);
    const target = panel ? panel.querySelector(`.pref-section[data-pref-section="${sectionId}"]`) : null;
    if (!target) return;
    if (target.tagName === "DETAILS") {
      target.setAttribute("open", "");
      (target as HTMLDetailsElement).open = true;
    }
    if (typeof target.scrollIntoView === "function") target.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (highlightTimer !== null) clearTimeout(highlightTimer);
    target.classList.remove("pref-section-highlight");
    target.classList.add("pref-section-highlight");
    highlightTimer = setTimeout(() => {
      target.classList.remove("pref-section-highlight");
      highlightTimer = null;
    }, 1000);
  }

  function bindPrefsSearch() {
    if (searchBound) return;
    const input = document.getElementById("prefs-search-input") as HTMLInputElement | null;
    const clearBtn = document.getElementById("prefs-search-clear");
    if (!input) return;
    searchBound = true;

    input.addEventListener("input", () => {
      searchSelectedIdx = 0;
      renderSearchResults(input.value);
    });
    input.addEventListener("keydown", (e) => {
      if (isImeActive(e)) return;
      if (e.key === "ArrowDown" && searchMatches.length > 0) {
        e.preventDefault();
        searchSelectedIdx = (searchSelectedIdx + 1) % searchMatches.length;
        renderSearchResults(input.value);
      } else if (e.key === "ArrowUp" && searchMatches.length > 0) {
        e.preventDefault();
        searchSelectedIdx = (searchSelectedIdx - 1 + searchMatches.length) % searchMatches.length;
        renderSearchResults(input.value);
      } else if (e.key === "Enter" && searchMatches.length > 0) {
        e.preventDefault();
        const picked = searchMatches[searchSelectedIdx] || searchMatches[0];
        if (picked) void jumpToPrefSection(picked.tab, picked.id);
      } else if (e.key === "Escape" && input.value.trim()) {
        e.preventDefault();
        e.stopPropagation();
        clearPrefsSearch();
        input.blur();
      }
    });
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        clearPrefsSearch();
        input.focus();
      });
    }
  }

  function focusSearch() {
    const input = document.getElementById("prefs-search-input") as HTMLInputElement | null;
    if (!input) return;
    input.focus();
    if (typeof input.select === "function") input.select();
  }

  function hasActiveSearch() {
    const input = document.getElementById("prefs-search-input") as HTMLInputElement | null;
    return Boolean(input && input.value.trim().length > 0);
  }

  function syncUpdateRowDom() {
    const st = getUpdateState();
    if (!updateStatusSubEl || !updateActionBtnEl || !st) return;
    const t = tr();
    updateStatusSubEl.textContent = formatUpdateStatusText(st);
    const ver = st.availableVersion ? ` v${String(st.availableVersion).replace(/^v/i, "")}` : "";
    if (st.status === "downloaded") {
      updateActionBtnEl.textContent = `${t.installUpdateCta}${ver}`;
      updateActionBtnEl.className = "compact primary";
      updateActionBtnEl.disabled = false;
    } else if (st.status === "deferred_recording") {
      updateActionBtnEl.textContent = `${t.installUpdateCta}${ver}`;
      updateActionBtnEl.className = "compact";
      updateActionBtnEl.disabled = true;
    } else if (st.status === "available") {
      updateActionBtnEl.textContent = `${t.downloadUpdateCta}${ver}`;
      updateActionBtnEl.className = "compact primary";
      updateActionBtnEl.disabled = false;
    } else if (st.status === "checking" || st.status === "downloading" || st.status === "installing") {
      updateActionBtnEl.textContent = st.status === "downloading" ? `${Math.round(st.progressPercent || 0)}%` : t.updateStatusChecking;
      updateActionBtnEl.className = "compact";
      updateActionBtnEl.disabled = true;
    } else {
      updateActionBtnEl.textContent = t.checkForUpdatesBtn;
      updateActionBtnEl.className = "compact";
      updateActionBtnEl.disabled = st.status === "disabled";
    }
  }

  function buildPrefsNav() {
    const t = tr();
    const nav = document.getElementById("prefs-nav");
    if (!nav) return;
    syncSearchLocale();
    bindPrefsSearch();
    nav.textContent = "";

    let flatIdx = 0;
    for (const group of PREF_NAV_GROUPS) {
      nav.appendChild(el("div", { className: "prefs-nav-group-label", text: (t as Record<string, string>)[group.groupKey] }));
      for (const item of group.items) {
        const idx = flatIdx++;
        const btn = el(
          "button",
          {
            type: "button",
            className: "prefs-nav-btn",
            attrs: { role: "tab", "data-tab": item.id, "aria-selected": String(item.id === activePrefTab) },
            onClick: () => void switchPrefTab(item.id),
          },
          createSvgIcon(item.icon),
          el("span", { text: (t as Record<string, string>)[item.key] }),
        );
        btn.addEventListener("keydown", (e) => {
          if (isImeActive(e)) return;
          let nextIdx = -1;
          if (e.key === "ArrowDown" || e.key === "ArrowRight") nextIdx = (idx + 1) % PREF_NAV_ITEMS.length;
          else if (e.key === "ArrowUp" || e.key === "ArrowLeft") nextIdx = (idx - 1 + PREF_NAV_ITEMS.length) % PREF_NAV_ITEMS.length;
          else if (e.key === "Home") nextIdx = 0;
          else if (e.key === "End") nextIdx = PREF_NAV_ITEMS.length - 1;
          if (nextIdx >= 0) {
            e.preventDefault();
            const targetItem = PREF_NAV_ITEMS[nextIdx];
            void switchPrefTab(targetItem.id);
            focusElement(nav.querySelector(`.prefs-nav-btn[data-tab="${targetItem.id}"]`));
          }
        });
        nav.appendChild(btn);
      }
    }
  }

  async function renderPrefsServersPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-servers");
    if (!panel || !shellApi) return;
    const seq = ++renderSeq.servers;

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    if (seq !== renderSeq.servers) return;

    panel.textContent = "";
    const addBtn = el("button", { type: "button", className: "compact primary", onClick: () => void initLauncherView() }, createSvgIcon("plus", "sm"), t.connectWorkspace);
    panel.appendChild(createPaneHeader(t.paneServersTitle, "", addBtn));
    setSavedServers(servers);
    setActiveServerId(active && active.id ? active.id : null);
    updateTopbar();

    const focusTargetId = expandedPrefServerId;
    if (focusTargetId && servers.some((s: any) => s.id === focusTargetId)) {
      editingServerId = focusTargetId;
      expandedPrefServerId = null;
    } else if (editingServerId && !servers.some((s: any) => s.id === editingServerId)) {
      editingServerId = null;
    }

    const listGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-workspaces" } });
    if (servers.length === 0) {
      listGrp.appendChild(el("div", { className: "empty-inline", text: t.noServers }));
      panel.appendChild(listGrp);
      return;
    }

    const activeServerId = getActiveServerId();
    const pendingDeleteServerId = getPendingDeleteServerId();

    servers.forEach((srv: any, idx: number) => {
      const isActive = srv.id === activeServerId;
      const isEditing = srv.id === editingServerId;
      const item = el("div", { className: "workspace-item", attrs: { "data-server-id": srv.id } });
      const envDot = el("span", { className: srv.envColor ? `dot ${srv.envColor}` : "dot hidden" });
      const nameSpan = el("span", { className: "row-title", text: resolveFriendlyHostLabel(srv.url, displayServerTitle(srv)) });
      const titleLine = el(
        "div",
        { className: "row-title-line" },
        envDot,
        nameSpan,
        isActive ? el("span", { className: "badge active", text: t.activeBadge }) : null,
        idx < 9 ? el("kbd", { text: `${isMacPlatform() ? "⌘" : "Ctrl+"}${idx + 1}` }) : null,
      );

      const openBtn = el("button", {
        type: "button",
        className: "compact",
        text: isActive ? t.returnShort : t.openShort,
        onClick: async () => {
          openBtn.disabled = true;
          try {
            if (isActive) await shellApi.returnToServer();
            else await shellApi.switchServer(srv.id);
          } catch (err) {
            showToast(humanizeError(err, tr().unreachable), { kind: "err" });
          } finally {
            openBtn.disabled = false;
          }
        },
      });
      const editBtn = el(
        "button",
        {
          type: "button",
          className: "compact workspace-edit-btn",
          attrs: { "aria-expanded": String(isEditing), "data-edit-server": srv.id },
          onClick: () => {
            editingServerId = isEditing ? null : srv.id;
            void renderPrefsServersPanel();
          },
        },
        el("span", { text: isEditing ? t.collapseLabel : t.editLabel }),
        createSvgIcon("chevron-down", "sm"),
      );
      const delBtn = el(
        "button",
        {
          type: "button",
          className: "icon-btn danger-icon",
          title: t.removeAria,
          attrs: { "aria-label": t.removeAria },
          onClick: () => {
            setPendingDeleteServerId(getPendingDeleteServerId() === srv.id ? null : srv.id);
            void renderPrefsServersPanel();
          },
        },
        createSvgIcon("trash", "sm"),
      );

      item.appendChild(el("div", { className: "workspace-row" }, titleLine, el("div", { className: "row-actions" }, openBtn, editBtn, delBtn)));

      if (pendingDeleteServerId === srv.id) {
        const confirmBtn = el("button", {
          type: "button",
          className: "compact danger",
          text: t.confirmRemove,
          onClick: async () => {
            confirmBtn.disabled = true;
            try {
              setPendingDeleteServerId(null);
              if (editingServerId === srv.id) editingServerId = null;
              await shellApi.removeServer(srv.id);
              await renderPrefsServersPanel();
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
            }
          },
        });
        item.appendChild(
          el(
            "div",
            { className: "inline-confirm" },
            el("span", { className: "inline-confirm-text", text: t.removeConsequence }),
            el("div", { className: "row-actions" }, el("button", { type: "button", className: "compact", text: t.cancel, onClick: () => { setPendingDeleteServerId(null); void renderPrefsServersPanel(); } }), confirmBtn),
          ),
        );
      }

      if (isEditing) {
        const aliasInput = /** @type {HTMLInputElement} */ (el("input", { type: "text", placeholder: t.aliasPlaceholder, value: srv.alias || "", attrs: { "data-field": "alias" } }));
        aliasInput.addEventListener("keydown", (e) => { if (e.key === "Enter" && !isImeActive(e)) aliasInput.blur(); });
        aliasInput.addEventListener("change", async () => {
          try {
            const updated = await shellApi.updateServer(srv.id, { alias: aliasInput.value.trim() || null });
            nameSpan.textContent = resolveFriendlyHostLabel(updated.url || srv.url, displayServerTitle(updated));
            showToast(tr().saved, { kind: "ok" });
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          }
        });

        const urlEdit = /** @type {HTMLInputElement} */ (el("input", { type: "url", placeholder: t.urlEditPlaceholder, value: srv.url, attrs: { "data-field": "url" } }));
        urlEdit.addEventListener("keydown", (e) => { if (e.key === "Enter" && !isImeActive(e)) urlEdit.blur(); });
        urlEdit.addEventListener("change", async () => {
          const nextUrl = urlEdit.value.trim();
          if (!nextUrl || nextUrl === srv.url) return;
          try {
            const updated = await shellApi.updateServer(srv.id, { url: nextUrl });
            srv.url = updated.url || nextUrl;
            urlEdit.value = srv.url;
            showToast(tr().saved, { kind: "ok" });
          } catch (err) {
            urlEdit.value = srv.url;
            showToast(humanizeError(err), { kind: "err" });
          }
        });

        const envSeg = createSegmentedControl(
          [
            { value: "", label: t.envNone },
            { value: "prod", label: t.envProd, dotClass: "prod" },
            { value: "personal", label: t.envPersonal, dotClass: "personal" },
            { value: "dev", label: t.envDev, dotClass: "dev" },
          ],
          srv.envColor || "",
          async (val) => {
            const nextEnv = val || null;
            await shellApi.updateServer(srv.id, { envColor: nextEnv });
            envDot.className = nextEnv ? `dot ${nextEnv}` : "dot hidden";
            showToast(tr().saved, { kind: "ok" });
          },
          showToast,
        );

        const trustGrid = el("div", { className: "trust-grid" });
        const currentTrust = srv.trustLevel || "standard";
        for (const td of [
          { val: "standard", title: t.trustStandardTitle, desc: t.trustStandardDesc },
          { val: "trusted", title: t.trustTrustedTitle, desc: t.trustTrustedDesc },
        ]) {
          const optBtn = el(
            "button",
            {
              type: "button",
              className: "trust-option",
              attrs: { "aria-pressed": String(currentTrust === td.val) },
              onClick: async () => {
                if (optBtn.getAttribute("aria-pressed") === "true") return;
                try {
                  await shellApi.updateServer(srv.id, { trustLevel: td.val });
                  for (const c of trustGrid.querySelectorAll(".trust-option")) c.setAttribute("aria-pressed", String(c === optBtn));
                  showToast(tr().saved, { kind: "ok" });
                } catch (err) {
                  showToast(humanizeError(err), { kind: "err" });
                }
              },
            },
            el("span", { className: "trust-option-title", text: td.title }),
            el("span", { className: "trust-option-desc", text: td.desc }),
          );
          trustGrid.appendChild(optBtn);
        }

        const testBtn = el("button", {
          type: "button",
          className: "compact",
          text: t.testConnection,
          onClick: async () => {
            testBtn.disabled = true;
            testBtn.textContent = tr().testingConnection;
            try {
              const res = await shellApi.probeServer(srv.id, { force: true });
              if (res && res.reachable && res.healthy) showToast(`${resolveFriendlyHostLabel(srv.url, displayServerTitle(srv))} — ${tr().testConnectedOk}`, { kind: "ok" });
              else showToast(formatProbeDiagnostic(res), { kind: "err" });
            } catch (err) {
              showToast(humanizeError(err, tr().unreachable), { kind: "err" });
            } finally {
              testBtn.disabled = false;
              testBtn.textContent = tr().testConnection;
            }
          },
        });

        const editor = el("div", { className: "workspace-editor" },
          el("div", { className: "field-grid" },
            el("div", { className: "field-group" }, el("label", { className: "field-label", text: t.fieldAlias }), aliasInput),
            el("div", { className: "field-group" }, el("label", { className: "field-label", text: t.fieldUrl }), urlEdit),
            el("div", { className: "field-group full" }, el("span", { className: "field-label", text: t.fieldEnv }), envSeg),
            el("div", { className: "field-group full" }, el("span", { className: "field-label", text: t.fieldTrust }), trustGrid)),
          el("div", { className: "workspace-editor-foot" }, testBtn));

        if (srv.pinnedCertSpkiSha256) {
          const rawFp = srv.pinnedCertSpkiSha256;
          const clearPinBtn = el("button", { type: "button", className: "compact", text: t.clearPin, onClick: async () => {
            clearPinBtn.disabled = true;
            try { await shellApi.updateServer(srv.id, { pinnedCertSpkiSha256: null }); showToast(tr().pinCleared, { kind: "ok" }); await renderPrefsServersPanel(); }
            catch (err) { showToast(humanizeError(err), { kind: "err" }); } finally { clearPinBtn.disabled = false; }
          } });
          editor.appendChild(el("div", { className: "workspace-cert-bar" },
            el("div", { className: "row-copy" }, el("div", { className: "row-label" }, createSvgIcon("lock", "sm"), t.pinnedCert), el("div", { className: "row-sub mono", text: `${rawFp.slice(0, 16)}…${rawFp.slice(-12)}` })),
            el("div", { className: "row-actions" }, el("button", { type: "button", className: "compact", text: t.copy, onClick: () => void copyToClipboard(`sha256:${rawFp}`) }), clearPinBtn)));
        }

        const extraPins = Array.isArray(srv.extraPinnedOrigins) ? srv.extraPinnedOrigins : [];
        const normHttps = (v: string) => { const s = v.trim(); return !s ? "" : /^https?:\/\//i.test(s) ? s : `https://${s}`; };
        editor.appendChild(createL2Disclosure(extraPins.length ? `${t.extraCertsTitle} (${extraPins.length})` : t.extraCertsTitle, (body) => {
          body.appendChild(el("div", { className: "row-sub", text: t.extraCertsDesc }));
          for (const pin of extraPins) {
            const rmBtn = el("button", { type: "button", className: "compact", text: t.clearPin, onClick: async () => {
              rmBtn.disabled = true;
              try { const rest = extraPins.filter((x: any) => x.origin !== pin.origin); await shellApi.updateServer(srv.id, { extraPinnedOrigins: rest.length ? rest : null }); showToast(tr().pinCleared, { kind: "ok" }); await renderPrefsServersPanel(); }
              catch (err) { showToast(humanizeError(err), { kind: "err" }); rmBtn.disabled = false; }
            } });
            body.appendChild(el("div", { className: "workspace-cert-bar" },
              el("div", { className: "row-copy" }, el("div", { className: "row-label mono", text: pin.origin }), el("div", { className: "row-sub mono", text: `${pin.spkiSha256.slice(0, 16)}…${pin.spkiSha256.slice(-12)}` })),
              el("div", { className: "row-actions" }, el("button", { type: "button", className: "compact", text: t.copy, onClick: () => void copyToClipboard(`sha256:${pin.spkiSha256}`) }), rmBtn)));
          }
          const originIn = /** @type {HTMLInputElement} */ (el("input", { type: "url", placeholder: t.extraCertOriginPh, attrs: { "data-field": "extra-pin-origin" } }));
          const fpIn = /** @type {HTMLInputElement} */ (el("input", { type: "text", placeholder: t.extraCertFpPh, attrs: { "data-field": "extra-pin-fp" } }));
          const addPin = async () => {
            const origin = normHttps(originIn.value), spkiSha256 = fpIn.value.trim();
            if (!origin || !spkiSha256) { showToast(tr().errInvalidInput, { kind: "err" }); return; }
            addPinBtn.disabled = true;
            try { await shellApi.updateServer(srv.id, { extraPinnedOrigins: [...extraPins.filter((x: any) => x.origin !== origin), { origin, spkiSha256 }] }); showToast(tr().saved, { kind: "ok" }); await renderPrefsServersPanel(); }
            catch (err) { showToast(humanizeError(err), { kind: "err" }); addPinBtn.disabled = false; }
          };
          const addPinBtn = el("button", { type: "button", className: "compact primary", text: t.extraCertAdd, onClick: () => void addPin() });
          const inspectBtn = typeof shellApi.inspectServerCert === "function" ? el("button", { type: "button", className: "compact", text: t.extraCertInspect, onClick: async () => {
            const origin = normHttps(originIn.value);
            if (!origin) { showToast(tr().errInvalidUrl, { kind: "err" }); return; }
            if (inspectBtn) inspectBtn.disabled = true;
            try { const info = await shellApi.inspectServerCert(origin); originIn.value = info.origin || origin; fpIn.value = info.spkiSha256 || ""; }
            catch (err) { showToast(humanizeError(err), { kind: "err" }); } finally { if (inspectBtn) inspectBtn.disabled = false; }
          } }) : null;
          for (const inp of [originIn, fpIn]) inp.addEventListener("keydown", (e) => { if (e.key === "Enter" && !isImeActive(e)) void addPin(); });
          body.appendChild(el("div", { className: "extra-pin-form" }, originIn, fpIn, el("div", { className: "row-actions" }, inspectBtn, addPinBtn)));
        }));

        item.appendChild(editor);
        if (focusTargetId && focusTargetId === srv.id) {
          requestAnimationFrame(() => {
            if (typeof item.scrollIntoView === "function") item.scrollIntoView({ behavior: "smooth", block: "nearest" });
            aliasInput.focus();
          });
        }
      }

      listGrp.appendChild(item);
    });

    panel.appendChild(listGrp);
  }

  async function renderPrefsCapabilitiesPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-capabilities");
    if (!panel || !shellApi) return;
    const seq = ++renderSeq.capabilities;

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    if (seq !== renderSeq.capabilities) return;
    if (servers.length === 0) {
      panel.textContent = "";
      panel.appendChild(createPaneHeader(t.paneCapTitle, ""));
      panel.appendChild(el("div", { className: "settings-group" }, el("div", { className: "empty-inline", text: t.noServers })));
      return;
    }

    if (!selectedCapServerId || !servers.some((s: any) => s.id === selectedCapServerId)) {
      selectedCapServerId = (active && active.id) || servers[0].id;
    }

    const [cfg, watchFolders] = await Promise.all([
      shellApi.getServerCapabilities(selectedCapServerId).catch(() => null),
      typeof shellApi.listWatchFolders === "function" ? shellApi.listWatchFolders(selectedCapServerId).catch(() => []) : Promise.resolve(null),
    ]);
    if (seq !== renderSeq.capabilities) return;

    panel.textContent = "";
    panel.appendChild(createPaneHeader(t.paneCapTitle, ""));
    if (servers.length > 1) {
      const srvSelect = /** @type {HTMLSelectElement} */ (el("select", { attrs: { "aria-label": t.targetServer } }));
      srvSelect.style.maxWidth = "320px";
      for (const srv of servers) {
        const opt = /** @type {HTMLOptionElement} */ (el("option", { value: srv.id, text: resolveFriendlyHostLabel(srv.url, displayServerTitle(srv)) }));
        opt.selected = srv.id === selectedCapServerId;
        srvSelect.appendChild(opt);
      }
      srvSelect.addEventListener("change", () => {
        selectedCapServerId = srvSelect.value;
        watchFolderAddOpen = false;
        void renderPrefsCapabilitiesPanel();
      });
      panel.appendChild(el("div", { className: "settings-group", attrs: { "data-cap-server-selector": "true" } }, el("div", { className: "settings-row" }, el("span", { className: "row-label", text: t.targetServer }), srvSelect)));
    }
    if (!cfg) return;

    if (cfg.computeError === "NODE_UNBOUND" || cfg.computeError === "INSECURE_ORIGIN" || cfg.secureOrigin === false) {
      const isUnbound = cfg.computeError === "NODE_UNBOUND";
      const signInBtn = isUnbound
        ? el("button", {
            type: "button",
            className: "compact notice-action-btn",
            text: t.signInToWorkspace,
            onClick: async () => {
              if (signInBtn) signInBtn.disabled = true;
              try {
                await shellApi.switchServer(selectedCapServerId);
              } catch (err) {
                showToast(humanizeError(err, tr().unreachable), { kind: "err" });
                if (signInBtn) signInBtn.disabled = false;
              }
            },
          })
        : null;
      panel.appendChild(
        el(
          "div",
          { className: isUnbound ? "notice-bar has-action" : "notice-bar", attrs: { role: "status" } },
          el("span", { className: "notice-bar-copy", text: isUnbound ? t.computeUnbound : t.computeInsecure }),
          signInBtn,
        ),
      );
    }

    panel.appendChild(el("div", { className: "group-title", text: t.reverseWsSection }));
    const wsLoc = localizeWsState(cfg.wsState, cfg.bound);
    const wsBadge = el("span", { className: wsLoc.kind ? `badge ${wsLoc.kind}` : "badge", text: wsLoc.label });
    const { row: wsRow } = createSettingsToggleRow(
      t.reverseWsToggle,
      t.reverseWsDesc,
      Boolean(cfg.computeEnabled),
      async (enabled, sw) => {
        const nextCfg = await shellApi.setServerComputeEnabled(selectedCapServerId, enabled);
        sw.setAttribute("aria-checked", String(Boolean(nextCfg.computeEnabled)));
        if (nextCfg.computeError === "NODE_UNBOUND") showToast(tr().computeUnbound, { kind: "warn", durationMs: 4000 });
        else if (nextCfg.computeError === "INSECURE_ORIGIN") showToast(tr().computeInsecure, { kind: "warn", durationMs: 4000 });
        await renderPrefsCapabilitiesPanel();
      },
      showToast,
      wsBadge,
    );
    panel.appendChild(el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-compute" } }, wsRow));

    panel.appendChild(el("div", { className: "group-title", text: t.capabilitiesSection }));
    const capGrp = el("div", { className: "settings-group" });
    const groups = Object.assign({}, cfg.localCapabilities || {});
    for (const [key, label, desc, requiresSecure] of [
      ["localFiles", t.groupFiles, t.groupFilesDesc, false],
      ["browserAutomation", t.groupBrowser, t.groupBrowserDesc, false],
      ["localCliAgents", t.groupCli, t.groupCliDesc, true],
      ["localModelBridge", t.groupModel, t.groupModelDesc, true],
    ] as Array<[string, string, string, boolean]>) {
      const { row, sw } = createSettingsToggleRow(
        label,
        desc,
        Boolean(groups[key]),
        async (nextVal) => {
          try {
            const updated = await shellApi.setServerLocalCapabilities(selectedCapServerId, { [key]: nextVal });
            groups[key] = Boolean(updated[key]);
            sw.setAttribute("aria-checked", String(Boolean(updated[key])));
            showToast(tr().saved, { kind: "ok" });
          } catch (err) {
            sw.setAttribute("aria-checked", String(Boolean(groups[key])));
            showToast(humanizeError(err), { kind: "err", durationMs: 4000 });
          }
        },
        showToast,
      );
      if (requiresSecure && cfg.secureOrigin === false && !groups[key]) {
        sw.disabled = true;
        sw.title = t.capHttpsRequired;
      }
      capGrp.appendChild(row);
    }
    panel.appendChild(capGrp);

    panel.appendChild(
      el(
        "div",
        { className: "group-title" },
        el("span", { text: t.allowedRoots }),
        el("button", {
          type: "button",
          className: "compact",
          onClick: async () => {
            try {
              const res = await shellApi.selectServerAllowedRoot(selectedCapServerId);
              if (res && !res.canceled) {
                showToast(tr().saved, { kind: "ok" });
                await renderPrefsCapabilitiesPanel();
              }
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
            }
          },
        }, createSvgIcon("plus", "sm"), t.addDirectory),
      ),
    );

    const rootsGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-roots" } });
    const roots = Array.isArray(cfg.allowedRoots) ? cfg.allowedRoots : [];
    if (roots.length === 0) {
      rootsGrp.appendChild(el("div", { className: "empty-inline", text: t.noRoots }));
    } else {
      for (const rootPath of roots) {
        const reveal = () => { if (typeof shellApi.revealPath === "function") void shellApi.revealPath(rootPath).catch(() => {}); };
        rootsGrp.appendChild(
          el(
            "div",
            { className: "settings-row" },
            el("button", { type: "button", className: "path-btn mono-path", title: t.revealInFinder, text: rootPath, onClick: reveal }),
            el(
              "div",
              { className: "row-actions" },
              typeof shellApi.revealPath === "function"
                ? el("button", { type: "button", className: "icon-btn", title: t.revealInFinder, attrs: { "aria-label": t.revealInFinder }, onClick: reveal }, createSvgIcon("folder", "sm"))
                : null,
              el("button", {
                type: "button",
                className: "icon-btn danger-icon",
                title: t.removeRootAria,
                attrs: { "aria-label": t.removeRootAria },
                onClick: async () => {
                  try {
                    await shellApi.removeServerAllowedRoot(selectedCapServerId, rootPath);
                    showToast(tr().rootRemoved, {
                      kind: "ok",
                      actionLabel: tr().reAddDirectory,
                      onAction: async () => {
                        const res = await shellApi.selectServerAllowedRoot(selectedCapServerId).catch(() => null);
                        if (res && !res.canceled) await renderPrefsCapabilitiesPanel();
                      },
                    });
                    await renderPrefsCapabilitiesPanel();
                  } catch (err) {
                    showToast(humanizeError(err), { kind: "err" });
                  }
                },
              }, createSvgIcon("trash", "sm")),
            ),
          ),
        );
      }
    }
    panel.appendChild(rootsGrp);

    if (typeof shellApi.listWatchFolders === "function") {
      const toggleWfBtn = el("button", {
        type: "button",
        className: "compact watch-folder-toggle-btn",
        attrs: { "aria-expanded": String(watchFolderAddOpen) },
        onClick: () => {
          watchFolderAddOpen = !watchFolderAddOpen;
          void renderPrefsCapabilitiesPanel();
        },
      }, createSvgIcon(watchFolderAddOpen ? "x" : "plus", "sm"), watchFolderAddOpen ? t.cancel : t.addWatchFolder);
      panel.appendChild(el("div", { className: "group-title" }, el("span", { text: t.watchFoldersSection }), toggleWfBtn));

      const wfGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-watch-folders" } });

      if (watchFolderAddOpen) {
        const spaceInput = /** @type {HTMLInputElement} */ (el("input", { type: "text", value: "personal", placeholder: t.watchFolderSpacePlaceholder, attrs: { "aria-label": t.watchFolderSpacePlaceholder } }));
        const prefixInput = /** @type {HTMLInputElement} */ (el("input", { type: "text", value: "", placeholder: t.watchFolderPrefixPlaceholder, attrs: { "aria-label": t.watchFolderPrefixPlaceholder } }));
        for (const inp of [spaceInput, prefixInput]) inp.addEventListener("keydown", (e) => { if (e.key === "Enter" && !isImeActive(e)) inp.blur(); });
        const confirmWfBtn = el("button", {
          type: "button",
          className: "compact primary",
          onClick: async () => {
            confirmWfBtn.disabled = true;
            try {
              const spaceSlug = spaceInput.value.trim() || "personal";
              const remotePrefix = prefixInput.value.trim();
              const res = await shellApi.addWatchFolder({ serverId: selectedCapServerId, spaceSlug, ...(remotePrefix ? { remotePrefix } : {}) });
              if (res && !res.canceled) {
                watchFolderAddOpen = false;
                showToast(tr().saved, { kind: "ok" });
                await renderPrefsCapabilitiesPanel();
              }
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
            } finally {
              confirmWfBtn.disabled = false;
            }
          },
        }, createSvgIcon("plus", "sm"), t.watchFolderChooseAdd);
        const presetTmBtn = typeof shellApi.getTencentMeetingWatchPreset === "function" ? el("button", {
          type: "button",
          className: "compact",
          onClick: async () => {
            if (presetTmBtn) presetTmBtn.disabled = true;
            try {
              const preset = await shellApi.getTencentMeetingWatchPreset();
              const spaceSlug = spaceInput.value.trim() || "personal";
              if (preset && preset.exists) {
                const res = await shellApi.addWatchFolder({
                  serverId: selectedCapServerId,
                  spaceSlug,
                  remotePrefix: prefixInput.value.trim() || preset.defaultRemotePrefix,
                  localDir: preset.localDir,
                  syncMode: "audio_import",
                  stabilityWindowMs: preset.stabilityWindowMs,
                });
                if (res && !res.canceled) {
                  watchFolderAddOpen = false;
                  showToast(tr().saved, { kind: "ok" });
                  await renderPrefsCapabilitiesPanel();
                }
              } else {
                showToast(tr().tencentMeetingPresetMissing, { kind: "warn" });
              }
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
            } finally {
              if (presetTmBtn) presetTmBtn.disabled = false;
            }
          },
        }, t.tencentMeetingWatchPreset) : null;
        wfGrp.appendChild(
          el(
            "div",
            { className: "watch-folder-drawer" },
            el("div", { className: "row-sub", text: t.watchFoldersDesc }),
            el("div", { className: "watch-folder-inputs" }, spaceInput, prefixInput),
            el("div", { className: "watch-folder-drawer-foot" }, el("button", { type: "button", className: "compact", text: t.cancel, onClick: () => { watchFolderAddOpen = false; void renderPrefsCapabilitiesPanel(); } }), ...(presetTmBtn ? [presetTmBtn] : []), confirmWfBtn),
          ),
        );
      }

      if (!Array.isArray(watchFolders) || watchFolders.length === 0) {
        wfGrp.appendChild(el("div", { className: "empty-inline", text: t.noWatchFolders }));
      } else {
        for (const wf of watchFolders) {
          const dirBtn = el("button", { type: "button", className: "path-btn mono-path", title: t.revealInFinder, text: wf.localDir, onClick: () => { if (typeof shellApi.revealPath === "function") void shellApi.revealPath(wf.localDir).catch(() => {}); } });
          dirBtn.style.paddingLeft = "0";
          const topLine = el("div", { className: "row-label" }, dirBtn, el("span", { className: "badge mono", text: wf.remotePrefix ? `${wf.spaceSlug}/${wf.remotePrefix}` : wf.spaceSlug }), el("span", { className: wf.lastError ? "badge err" : "badge", text: wf.enabled ? t.watchFolderWatching : t.watchFolderPaused }));
          topLine.style.flexWrap = "wrap";

          const metaParts = [`${t.watchFolderSyncedCount} ${wf.syncedCount || 0} ${t.watchFolderFilesUnit}`];
          if (wf.lastSyncedAt) metaParts.push(formatDateShort(wf.lastSyncedAt));
          if (wf.lastError) metaParts.push(humanizeError(wf.lastError));

          const syncNowBtn = el("button", {
            type: "button",
            className: "compact",
            text: t.watchFolderSyncNow,
            onClick: async () => {
              syncNowBtn.disabled = true;
              syncNowBtn.textContent = tr().watchFolderSyncing;
              try {
                const syncRes = await shellApi.syncWatchFolderNow(wf.id);
                showToast(formatWatchFolderSyncToast(syncRes), { kind: syncRes && syncRes.failed > 0 ? "warn" : "ok" });
                await renderPrefsCapabilitiesPanel();
              } catch (err) {
                showToast(humanizeError(err), { kind: "err" });
                syncNowBtn.disabled = false;
                syncNowBtn.textContent = tr().watchFolderSyncNow;
              }
            },
          });
          const rmWfBtn = el("button", {
            type: "button",
            className: "icon-btn danger-icon",
            title: t.removeWatchFolderAria,
            attrs: { "aria-label": t.removeWatchFolderAria },
            onClick: async () => {
              rmWfBtn.disabled = true;
              try {
                await shellApi.removeWatchFolder(wf.id);
                showToast(tr().watchFolderRemoved, { kind: "ok" });
                await renderPrefsCapabilitiesPanel();
              } catch (err) {
                showToast(humanizeError(err), { kind: "err" });
                rmWfBtn.disabled = false;
              }
            },
          }, createSvgIcon("trash", "sm"));

          wfGrp.appendChild(
            el(
              "div",
              { className: "settings-row" },
              el("div", { className: "row-copy" }, topLine, el("div", { className: "row-sub tabular", text: metaParts.join(" — ") })),
              el(
                "div",
                { className: "row-actions" },
                syncNowBtn,
                createToneSwitch(Boolean(wf.enabled), wf.localDir, async (nextEnabled) => {
                  await shellApi.toggleWatchFolder(wf.id, nextEnabled);
                  showToast(tr().saved, { kind: "ok" });
                  await renderPrefsCapabilitiesPanel();
                }, showToast),
                rmWfBtn,
              ),
            ),
          );
        }
      }
      panel.appendChild(wfGrp);
    }

    if (typeof shellApi.copyComplianceNotice === "function") {
      const copyNoticeBtn = el("button", {
        type: "button",
        className: "compact",
        text: t.copyComplianceNoticeBtn,
        onClick: async () => {
          try {
            await shellApi.copyComplianceNotice(getCurrentLocale());
            showToast(tr().complianceNoticeCopied, { kind: "ok" });
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          }
        },
      });
      panel.appendChild(el("div", { className: "group-title" }, el("span", { text: t.complianceNoticeSection })));
      panel.appendChild(
        el(
          "div",
          { className: "settings-group pref-section", attrs: { "data-pref-section": "section-meeting-compliance" } },
          el(
            "div",
            { className: "settings-row" },
            el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.copyComplianceNoticeBtn }), el("div", { className: "row-sub", text: t.complianceNoticeDesc })),
            el("div", { className: "row-actions" }, copyNoticeBtn),
          ),
        ),
      );
    }
  }

  async function renderPrefsEnginesPanel(forceScan?: boolean): Promise<void> {
    const t = tr();
    const panel = document.getElementById("prefs-panel-engines");
    if (!panel || !shellApi) return;
    const seq = ++renderSeq.engines;

    const discovery = await shellApi.discoverLocalIntelligence(forceScan ? { force: true } : undefined).catch(() => null);
    if (seq !== renderSeq.engines) return;

    panel.textContent = "";
    const rescanBtn = el("button", {
      type: "button",
      className: "compact",
      onClick: async () => {
        rescanBtn.disabled = true;
        rescanBtn.textContent = tr().scanning;
        await renderPrefsEnginesPanel(true);
      },
    }, createSvgIcon("refresh", "sm"), t.rescan);
    panel.appendChild(createPaneHeader(t.paneEnginesTitle, "", rescanBtn));
    panel.appendChild(
      el("div", { className: "group-title" }, el("span", { text: t.detectedHarnesses }), discovery && discovery.discovered_at ? el("span", { className: "section-hint tabular", text: `${t.lastScanned}: ${formatDateShort(discovery.discovered_at)}` }) : null),
    );

    const allAgents = discovery && Array.isArray(discovery.installed_agents) ? discovery.installed_agents : [];
    const installedAgents = allAgents.filter((a: any) => a && a.available);
    const missingAgents = allAgents.filter((a: any) => a && !a.available);

    const cliGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-harnesses" } });
    if (installedAgents.length === 0) {
      cliGrp.appendChild(el("div", { className: "empty-inline", text: t.noHarnesses }));
    } else {
      for (const agent of installedAgents) {
        cliGrp.appendChild(
          el(
            "div",
            { className: "settings-row" },
            el("div", { className: "row-copy" }, el("div", { className: "row-label", text: agent.display_name || agent.id }), agent.version ? el("div", { className: "row-sub tabular", text: agent.version, title: agent.resolved_path || "" }) : null),
            el("span", { className: "badge", text: agent.auth_ready ? t.ready : t.available }),
          ),
        );
      }
    }
    panel.appendChild(cliGrp);

    if (missingAgents.length > 0) {
      panel.appendChild(
        createL2Disclosure(`${t.notInstalledHarnesses} (${missingAgents.length})`, (body) => {
          const chips = el("div", { className: "chips-wrap" });
          for (const m of missingAgents) chips.appendChild(el("span", { className: "chip", text: m.display_name || m.id }));
          body.appendChild(chips);
        }),
      );
    }

    panel.appendChild(el("div", { className: "group-title", text: t.localModels }));
    const models = discovery && Array.isArray(discovery.local_models) ? discovery.local_models : [];
    const modelGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-models" } });
    if (models.length === 0) {
      modelGrp.appendChild(el("div", { className: "empty-inline", text: t.noLocalModels }));
    } else {
      for (const srv of models) {
        const count = Array.isArray(srv.models) ? srv.models.length : 0;
        const badgeText = srv.status === "online" ? (count > 0 ? `${count} ${t.modelCount}` : t.modelOnline) : t.modelOffline;
        const top = el("div", { className: "engine-row-head" }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: formatModelEngineName(srv.engine) })), el("span", { className: "badge tabular", text: badgeText, title: srv.base_url || "" }));

        const row = el("div", { className: "settings-row stack" }, top);
        if (srv.status === "online") {
          const detailsList = Array.isArray(srv.model_details) && srv.model_details.length > 0 ? srv.model_details : Array.isArray(srv.models) ? srv.models.map((nameStr: string) => ({ name: nameStr })) : [];
          if (detailsList.length > 0) {
            const chips = el("div", { className: "chips-wrap" });
            for (const m of detailsList.slice(0, 12)) chips.appendChild(el("span", { className: "chip mono", text: m.name }));
            if (detailsList.length > 12) chips.appendChild(el("span", { className: "chip tabular", text: `+${detailsList.length - 12}` }));
            row.appendChild(chips);
          }
        }
        modelGrp.appendChild(row);
      }
    }
    panel.appendChild(modelGrp);
  }

  async function renderPrefsCompanionPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-companion");
    if (!panel || !shellApi) return;
    const seq = ++renderSeq.companion;

    const [servers, active, companionCfg] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
      shellApi.getCompanionConfig().catch(() => null),
    ]);
    if (seq !== renderSeq.companion) return;

    panel.textContent = "";
    panel.appendChild(createPaneHeader(t.paneCompanionTitle, ""));
    if (!companionCfg) return;

    if (companionCfg.status && companionCfg.status.fdbaseBinaryFound === false) {
      panel.appendChild(el("div", { className: "notice-bar", text: t.companionBinaryMissing }));
    }

    panel.appendChild(el("div", { className: "group-title", text: t.companionPolicyGroup }));
    const polGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-companion" } });
    const modeSeg = createSegmentedControl(
      [{ value: "follow_active", label: t.followActive }, { value: "locked", label: t.lockedServer }],
      companionCfg.mode,
      async (nextMode) => {
        const lockId = nextMode === "locked" ? companionCfg.lockedServerId || (servers[0] && servers[0].id) || null : null;
        if (nextMode === "locked" && !lockId) return;
        await shellApi.setCompanionPolicy(nextMode, lockId);
        showToast(tr().saved, { kind: "ok" });
        await renderPrefsCompanionPanel();
      },
      showToast,
    );
    polGrp.appendChild(el("div", { className: "settings-row" }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.companionMode }), el("div", { className: "row-sub", text: t.companionModeDesc })), modeSeg));

    if (companionCfg.mode === "locked" && servers.length > 0) {
      const lockSelect = /** @type {HTMLSelectElement} */ (el("select", { attrs: { "aria-label": t.targetServer } }));
      lockSelect.style.maxWidth = "320px";
      for (const srv of servers) {
        const opt = /** @type {HTMLOptionElement} */ (el("option", { value: srv.id, text: resolveFriendlyHostLabel(srv.url, displayServerTitle(srv)) }));
        opt.selected = srv.id === companionCfg.lockedServerId;
        lockSelect.appendChild(opt);
      }
      lockSelect.addEventListener("change", async () => {
        try {
          await shellApi.setCompanionPolicy("locked", lockSelect.value);
          showToast(tr().saved, { kind: "ok" });
          await renderPrefsCompanionPanel();
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        }
      });
      polGrp.appendChild(el("div", { className: "settings-row" }, el("span", { className: "row-label", text: t.targetServer }), lockSelect));
    }

    const activeServerId = getActiveServerId();
    const activeTargetUrl = (companionCfg.status && companionCfg.status.activeServerUrl) || "";
    const resolvedTargetSrv =
      companionCfg.mode === "locked"
        ? servers.find((s: any) => s.id === companionCfg.lockedServerId) || servers[0] || null
        : active || servers.find((s: any) => s.id === activeServerId) || servers[0] || null;
    const actText = activeTargetUrl && resolvedTargetSrv
      ? resolveFriendlyHostLabel(activeTargetUrl, displayServerTitle(resolvedTargetSrv))
      : activeTargetUrl
        ? resolveFriendlyHostLabel(activeTargetUrl, "")
        : resolvedTargetSrv || servers.length > 0
          ? t.companionNotSynced
          : t.noServers;

    const unsyncBtn = el("button", {
      type: "button",
      className: "compact",
      text: t.unsync,
      onClick: async () => {
        unsyncBtn.disabled = true;
        unsyncBtn.textContent = tr().unsyncing;
        try {
          const res = await shellApi.unsyncCompanion();
          if (res && res.ok === false) showToast(humanizeError(res.errorCode ? res : res.errors && res.errors[0]), { kind: "err", durationMs: 4500 });
          else showToast(tr().unsyncDone, { kind: "ok" });
          await renderPrefsCompanionPanel();
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
          unsyncBtn.disabled = false;
          unsyncBtn.textContent = tr().unsync;
        }
      },
    });
    const syncBtn = el("button", {
      type: "button",
      className: "compact primary",
      text: t.syncNow,
      onClick: async () => {
        syncBtn.disabled = true;
        syncBtn.textContent = tr().syncing;
        try {
          const res = await shellApi.syncCompanion(companionCfg.mode === "locked" ? companionCfg.lockedServerId || undefined : undefined);
          if (res && res.ok === false) showToast(humanizeError(res.errorCode ? res : res.errors && res.errors[0]), { kind: "err", durationMs: 4500 });
          else showToast(tr().syncDone, { kind: "ok" });
          await renderPrefsCompanionPanel();
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
          syncBtn.disabled = false;
          syncBtn.textContent = tr().syncNow;
        }
      },
    });
    polGrp.appendChild(el("div", { className: "settings-row" }, el("div", { className: "row-copy" }, el("div", { className: "row-sub", text: actText, title: activeTargetUrl || "" })), el("div", { className: "row-actions" }, unsyncBtn, syncBtn)));
    panel.appendChild(polGrp);

    const targets = companionCfg.status && Array.isArray(companionCfg.status.targets) ? companionCfg.status.targets : [];
    if (targets.length > 0) {
      panel.appendChild(el("div", { className: "group-title", text: t.companionTargets }));
      const tgtGrp = el("div", { className: "settings-group" });
      for (const target of targets) {
        const pathBtn = target.configPath
          ? el("button", { type: "button", className: "path-btn mono companion-path-btn", title: t.revealInFinder, text: target.configPath, onClick: () => { if (typeof shellApi.revealPath === "function") void shellApi.revealPath(target.configPath).catch(() => {}); } })
          : null;
        tgtGrp.appendChild(
          el(
            "div",
            { className: "settings-row" },
            el("div", { className: "row-copy" }, el("div", { className: "row-label", text: target.displayName || target.id }), pathBtn),
            el("div", { className: "row-actions" }, el("span", { className: "badge", text: target.synced ? t.targetSynced : target.detected ? t.targetDetected : t.targetNotDetected }), target.hasBackup ? el("span", { className: "badge", text: t.targetBackup }) : null),
          ),
        );
      }
      panel.appendChild(tgtGrp);
    }
  }

  async function renderPrefsGeneralPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-general");
    if (!panel || !shellApi) return;
    const seq = ++renderSeq.general;

    const hasUpdater = typeof shellApi.getUpdateState === "function";
    const [prefs, appInfo, activeSrv, computeSummary, cacheStats, diagSnap, updState] = await Promise.all([
      shellApi.getAppPreferences().catch(() => ({ launchAtLogin: false, minimizeToTray: true, themeSource: "system", showTopChrome: true })),
      shellApi.getAppInfo().catch(() => null),
      shellApi.getActiveServer().catch(() => null),
      typeof shellApi.getServersComputeSummary === "function" ? shellApi.getServersComputeSummary().catch(() => []) : Promise.resolve([]),
      typeof shellApi.getFileCacheStats === "function" ? shellApi.getFileCacheStats().catch(() => null) : Promise.resolve(null),
      typeof shellApi.getDiagnostics === "function" ? shellApi.getDiagnostics().catch(() => null) : Promise.resolve(null),
      hasUpdater ? shellApi.getUpdateState().catch(() => getUpdateState()) : Promise.resolve(null),
    ]);
    if (seq !== renderSeq.general) return;

    panel.textContent = "";
    panel.appendChild(createPaneHeader(t.paneGeneralTitle, ""));
    if (appInfo) setAppInfo(appInfo);
    const resolvedAppInfo = appInfo || getAppInfo();
    if (prefs.themeSource) applyTheme(prefs.themeSource);

    // 1. Appearance & Language (Tactile Miniature Theme Cards)
    panel.appendChild(el("div", { className: "group-title", text: t.sectionAppearance }));
    const appGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-appearance" } });
    let activeThemeVal = prefs.themeSource || getThemeSource();
    const themeOptions = [
      { value: "system", label: t.themeSystem },
      { value: "light", label: t.themeLight },
      { value: "dark", label: t.themeDark },
    ];
    const themeGrid = el("div", { className: "theme-cards-grid", attrs: { role: "radiogroup", "aria-label": t.themeLabel } });
    const syncThemeCards = (val: string) => {
      for (const c of themeGrid.querySelectorAll(".theme-card")) {
        c.setAttribute("aria-checked", String(c.getAttribute("data-theme-value") === val));
      }
    };
    const selectTheme = async (nextTheme: string) => {
      if (nextTheme === activeThemeVal) return;
      const prevTheme = activeThemeVal;
      activeThemeVal = nextTheme;
      syncThemeCards(nextTheme);
      applyTheme(nextTheme);
      try {
        await shellApi.setAppPreferences({ themeSource: nextTheme });
        showToast(tr().saved, { kind: "ok" });
      } catch (err) {
        activeThemeVal = prevTheme;
        syncThemeCards(prevTheme);
        applyTheme(prevTheme);
        showToast(humanizeError(err), { kind: "err" });
      }
    };
    themeOptions.forEach((opt, idx) => {
      const card = el(
        "button",
        {
          type: "button",
          className: "theme-card",
          attrs: { role: "radio", "aria-checked": String(activeThemeVal === opt.value), "data-theme-value": opt.value },
          onClick: () => void selectTheme(opt.value),
        },
        buildThemePreview(opt.value),
        el("div", { className: "theme-card-foot" }, el("span", { className: "theme-card-label", text: opt.label }), el("span", { className: "theme-card-check", attrs: { "aria-hidden": "true" } }, createSvgIcon("check", "sm"))),
      );
      card.addEventListener("keydown", (e) => {
        if (isImeActive(e)) return;
        let nextIdx = -1;
        if (e.key === "ArrowRight" || e.key === "ArrowDown") nextIdx = (idx + 1) % themeOptions.length;
        else if (e.key === "ArrowLeft" || e.key === "ArrowUp") nextIdx = (idx - 1 + themeOptions.length) % themeOptions.length;
        if (nextIdx >= 0) {
          e.preventDefault();
          const targetCard = themeGrid.querySelectorAll(".theme-card")[nextIdx];
          if (targetCard) {
            focusElement(targetCard as HTMLElement);
            void selectTheme(themeOptions[nextIdx].value);
          }
        }
      });
      themeGrid.appendChild(card);
    });
    appGrp.appendChild(el("div", { className: "settings-row stack" }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.themeLabel })), themeGrid));

    const langSeg = createSegmentedControl(
      [{ value: "auto", label: t.langAuto }, { value: "zh", label: t.langZh }, { value: "en", label: t.langEn }],
      getLocalePref(),
      async (nextLang) => { setLocalePreference(nextLang); },
      showToast,
    );
    appGrp.appendChild(el("div", { className: "settings-row pref-section", attrs: { "data-pref-section": "section-language" } }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.langLabel }), el("div", { className: "row-sub", text: t.langDesc })), langSeg));
    panel.appendChild(appGrp);

    // 2. Startup & Window
    panel.appendChild(el("div", { className: "group-title", text: t.sectionBehavior }));
    const behGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-behavior" } });
    for (const [title, desc, checked, key] of [
      [t.launchAtLogin, t.launchAtLoginDesc, Boolean(prefs.launchAtLogin), "launchAtLogin"],
      [t.minimizeToTray, t.minimizeToTrayDesc, prefs.minimizeToTray !== false, "minimizeToTray"],
      [t.showTopChrome, t.showTopChromeDesc, prefs.showTopChrome !== false, "showTopChrome"],
      [t.quickCaptureToggle, t.quickCaptureDesc, prefs.quickCaptureEnabled !== false, "quickCaptureEnabled"],
    ] as Array<[string, string, boolean, string]>) {
      behGrp.appendChild(createSettingsToggleRow(title, desc, checked, async (nextVal) => { await shellApi.setAppPreferences({ [key]: nextVal }); showToast(tr().saved, { kind: "ok" }); }, showToast).row);
    }
    panel.appendChild(behGrp);

    // 3. Desktop Notifications (Master-Switch Progressive Disclosure)
    panel.appendChild(el("div", { className: "group-title", text: t.sectionNotifications }));
    const notifGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-notifications" } });
    const notifEnabled = prefs.notificationsEnabled !== false;
    const notifChildren = el("div", { className: notifEnabled ? "notif-children" : "notif-children hidden" });

    notifGrp.appendChild(
      createSettingsToggleRow(t.notifEnableTitle, t.notifEnableDesc, notifEnabled, async (nextVal) => {
        await shellApi.setAppPreferences({ notificationsEnabled: nextVal });
        notifChildren.classList.toggle("hidden", !nextVal);
        showToast(tr().saved, { kind: "ok" });
      }, showToast).row,
    );
    for (const [title, desc, checked, key] of [
      [t.notifUnfocusedTitle, t.notifUnfocusedDesc, prefs.notifyOnlyWhenUnfocused !== false, "notifyOnlyWhenUnfocused"],
      [t.notifApprovalsTitle, t.notifApprovalsDesc, prefs.notifyApprovals !== false, "notifyApprovals"],
      [t.notifAgentTitle, t.notifAgentDesc, prefs.notifyAgentEvents !== false, "notifyAgentEvents"],
      [t.notifMeetingsTitle, t.notifMeetingsDesc, prefs.notifyMeetings !== false, "notifyMeetings"],
      [t.notifWatchFolderTitle, t.notifWatchFolderDesc, prefs.notifyWatchFolder !== false, "notifyWatchFolder"],
    ] as Array<[string, string, boolean, string]>) {
      notifChildren.appendChild(createSettingsToggleRow(title, desc, checked, async (nextVal) => { await shellApi.setAppPreferences({ [key]: nextVal }); showToast(tr().saved, { kind: "ok" }); }, showToast).row);
    }
    if (typeof shellApi.sendTestNotification === "function") {
      const testBtn = el("button", {
        type: "button",
        className: "compact",
        text: t.notifTestBtn,
        onClick: async () => {
          testBtn.disabled = true;
          try {
            const ok = await shellApi.sendTestNotification();
            showToast(ok ? tr().notifTestSent : tr().notifTestUnavailable, { kind: ok ? "ok" : "err" });
          } finally {
            testBtn.disabled = false;
          }
        },
      });
      notifChildren.appendChild(el("div", { className: "settings-row" }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.notifTestTitle }), el("div", { className: "row-sub", text: t.notifTestDesc })), testBtn));
    }
    notifGrp.appendChild(notifChildren);
    panel.appendChild(notifGrp);

    // 4. Desktop Updates (Single Authoritative Version Display)
    if (hasUpdater) {
      panel.appendChild(el("div", { className: "group-title", text: t.sectionUpdates }));
      const updGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-updates" } });
      for (const [title, desc, checked, key] of [
        [t.autoUpdateToggle, t.autoUpdateDesc, prefs.autoUpdateEnabled !== false, "autoUpdateEnabled"],
        [t.offlineModeToggle, t.offlineModeDesc, Boolean(prefs.offlineMode), "offlineMode"],
        [
          getCurrentLocale() === "zh" ? "自动发送脱敏崩溃报告" : "Automatic redacted crash reports",
          getCurrentLocale() === "zh" ? "发生意外退出时生成脱敏报告并引导发送（离线模式自动禁用）" : "Record redacted crash summaries on unexpected exits (disabled in offline mode)",
          prefs.crashReportingEnabled !== false,
          "crashReportingEnabled",
        ],
        [
          getCurrentLocale() === "zh" ? "发送匿名产品遥测" : "Anonymous product telemetry",
          getCurrentLocale() === "zh" ? "仅发送随机 ID、版本与系统架构，不含任何业务内容或密钥，可随时关闭" : "Sends anonymous random ID, version, and OS/arch only; zero user data or secrets",
          prefs.telemetryEnabled !== false,
          "telemetryEnabled",
        ],
      ] as Array<[string, string, boolean, string]>) {
        updGrp.appendChild(createSettingsToggleRow(title, desc, checked, async (nextVal) => {
          await shellApi.setAppPreferences({ [key]: nextVal });
          if ((key === "crashReportingEnabled" || key === "telemetryEnabled" || key === "offlineMode") && typeof shellApi.updateDiagnosticsPreferences === "function") {
            await shellApi.updateDiagnosticsPreferences({ [key]: nextVal }).catch(() => {});
          }
          setUpdateState(await shellApi.getUpdateState().catch(() => getUpdateState()));
          syncUpdateRowDom();
          showToast(tr().saved, { kind: "ok" });
        }, showToast).row);
      }

      if (updState) setUpdateState(updState);
      const updSub = el("div", { className: "row-sub tabular" });
      updateStatusSubEl = updSub;
      const updBtn = el("button", {
        type: "button",
        className: "compact",
        onClick: async () => {
          const st = getUpdateState();
          try {
            if (st && st.status === "downloaded") {
              const res = await shellApi.installUpdate();
              if (res && res.deferred) showToast(tr().updateStatusDeferredRecording, { kind: "warn" });
            } else if (st && st.status === "available") await shellApi.downloadUpdate();
            else await shellApi.checkForUpdates();
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          }
        },
      });
      updateActionBtnEl = updBtn;
      syncUpdateRowDom();
      updGrp.appendChild(el("div", { className: "settings-row" }, el("div", { className: "row-copy" }, el("div", { className: "row-label tabular", text: `${t.version}${resolvedAppInfo ? ` v${resolvedAppInfo.version}` : ""}` }), updSub), updBtn));
      panel.appendChild(updGrp);
    }

    // 5. Calm System Health & Maintenance (Silent monochrome defaults, zero green self-praise banners)
    panel.appendChild(el("div", { className: "group-title", text: t.sectionHealth }));
    const healthGrp = el("div", { className: "settings-group pref-section", attrs: { "data-pref-section": "section-health" } });

    const activeSummary = activeSrv && Array.isArray(computeSummary) ? computeSummary.find((c) => c.serverId === activeSrv.id) : null;
    const wsNeedsAttention = Boolean(activeSummary && activeSummary.computeEnabled && activeSummary.wsState === "backoff");
    const wsLabel = activeSrv ? resolveFriendlyHostLabel(activeSrv.url, displayServerTitle(activeSrv)) : t.healthNotConnected;
    const engineVer = (diagSnap && diagSnap.sidecarVersion) || (resolvedAppInfo && resolvedAppInfo.edgeSidecarVersion) || "";
    const engineStatusText = engineVer ? `${t.healthReady} · v${String(engineVer).replace(/^v/i, "")}` : t.healthStandby;
    const cacheMetricVal = el("div", { className: "health-v", text: cacheStats && cacheStats.fileCount > 0 ? `${cacheStats.fileCount} · ${formatCompactBytes(cacheStats.totalBytes)}` : t.healthCacheEmpty });

    healthGrp.appendChild(
      el(
        "div",
        { className: "health-strip" },
        el("div", { className: "health-cell" }, el("span", { className: "health-k", text: t.healthWorkspaceLabel }), el("div", { className: "health-v", title: wsNeedsAttention ? t.healthAttention : wsLabel }, wsNeedsAttention ? el("span", { className: "dot warn" }) : null, el("span", { text: wsLabel }))),
        el("div", { className: "health-cell" }, el("span", { className: "health-k", text: t.healthEngineLabel }), el("div", { className: "health-v", text: engineStatusText })),
        el("div", { className: "health-cell" }, el("span", { className: "health-k", text: t.healthCacheLabel }), cacheMetricVal),
      ),
    );

    if (cacheStats) {
      const cacheSub = el("div", { className: "row-sub tabular", text: formatFileCacheStatsText(cacheStats) });
      const clearBtn = typeof shellApi.clearFileCache === "function"
        ? el("button", {
            type: "button",
            className: "compact",
            text: t.localFileCacheClear,
            disabled: cacheStats.fileCount === 0,
            onClick: async () => {
              if (clearBtn) clearBtn.disabled = true;
              try {
                await shellApi.clearFileCache();
                const nextStats = await shellApi.getFileCacheStats().catch(() => ({ fileCount: 0, totalBytes: 0, maxBytes: cacheStats.maxBytes }));
                cacheSub.textContent = formatFileCacheStatsText(nextStats);
                cacheMetricVal.textContent = nextStats.fileCount > 0 ? `${nextStats.fileCount} · ${formatCompactBytes(nextStats.totalBytes)}` : t.healthCacheEmpty;
                showToast(tr().localFileCacheCleared, { kind: "ok" });
              } catch (err) {
                if (clearBtn) clearBtn.disabled = false;
                showToast(humanizeError(err), { kind: "err" });
              }
            },
          })
        : null;
      healthGrp.appendChild(el("div", { className: "settings-row" }, el("div", { className: "row-copy" }, el("div", { className: "row-label", text: t.localFileCache }), cacheSub), clearBtn));
    }

    const diagBtns = el("div", { className: "row-actions" });
    diagBtns.style.width = "100%";
    diagBtns.style.justifyContent = "flex-end";
    if (typeof shellApi.openDataDir === "function") {
      diagBtns.appendChild(el("button", { type: "button", className: "compact", onClick: async () => { try { await shellApi.openDataDir(); } catch (err) { showToast(humanizeError(err), { kind: "err" }); } } }, createSvgIcon("folder", "sm"), t.openDataDir));
    }
    if (typeof shellApi.submitFeedback === "function") {
      diagBtns.appendChild(el("button", {
        type: "button",
        className: "compact",
        text: getCurrentLocale() === "zh" ? "帮助与问题反馈…" : "Help & Feedback…",
        onClick: () => {
          window.dispatchEvent(new CustomEvent("fdbase:open-feedback"));
        },
      }));
    }
    if (typeof shellApi.exportDiagnostics === "function") {
      const expBtn = el("button", {
        type: "button",
        className: "compact",
        text: t.exportDiagnostics,
        onClick: async () => {
          expBtn.disabled = true;
          try {
            const res = await shellApi.exportDiagnostics();
            if (res && !res.canceled) showToast(tr().exportSuccess, { kind: "ok" });
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          } finally {
            expBtn.disabled = false;
          }
        },
      });
      diagBtns.appendChild(expBtn);
    }
    if (diagBtns.childNodes.length > 0) healthGrp.appendChild(el("div", { className: "settings-row" }, diagBtns));
    panel.appendChild(healthGrp);

    // 6. Keyboard Shortcuts Reference Drawer (Borderless 2-col inside ToneL2Disclosure)
    const mod = isMacPlatform() ? "⌘" : "Ctrl+";
    const shortcuts = [
      [t.scSearchPrefs, `${mod}K`],
      [t.scQuickCapture, isMacPlatform() ? "⌥Space" : "Alt+Space"],
      [t.scPrefs, `${mod},`],
      [t.scSwitcher, `${mod}⇧S`],
      [t.scQuick, `${mod}1–9`],
      [t.scFind, `${mod}F`],
      [t.scNav, `${mod}[ / ]`],
      [t.scReload, `${mod}R / ⇧R`],
      [t.scZoom, `${mod}+ / - / 0`],
      [t.scBack, "Esc"],
    ];
    panel.appendChild(
      createL2Disclosure(t.sectionShortcuts, (body) => {
        const list = el("div", { className: "shortcut-list" });
        for (const [desc, keyStr] of shortcuts) list.appendChild(el("div", { className: "shortcut-item" }, el("span", { text: desc }), el("kbd", { text: keyStr })));
        body.appendChild(list);
      }, { sectionId: "section-shortcuts" }),
    );

    if (resolvedAppInfo && (resolvedAppInfo.hostname || resolvedAppInfo.deviceId || resolvedAppInfo.platform)) {
      panel.appendChild(
        createL2Disclosure(t.l2DeviceDetails, (body) => {
          const techKv = el("div", { className: "diag-kv" });
          appendKvRow(techKv, t.version, `v${resolvedAppInfo.version} (${resolvedAppInfo.platform}/${resolvedAppInfo.arch})`, { mono: true });
          if (engineVer) appendKvRow(techKv, t.engineVersion, `v${String(engineVer).replace(/^v/i, "")}`, { mono: true });
          if (resolvedAppInfo.hostname) appendKvRow(techKv, t.hostname, resolvedAppInfo.hostname, { mono: true });
          if (resolvedAppInfo.deviceId) appendKvRow(techKv, t.deviceId, resolvedAppInfo.deviceId, { mono: true });
          body.appendChild(techKv);
        }),
      );
    }

    const events = diagSnap && Array.isArray(diagSnap.recentEvents) ? diagSnap.recentEvents : [];
    if (events.length > 0) {
      panel.appendChild(
        createL2Disclosure(`${t.recentEventsLabel} (${events.length})`, (body) => {
          const list = el("div", { className: "diag-events-list" });
          for (const ev of events.slice(-8).reverse()) {
            list.appendChild(el("div", { className: "diag-event-row" }, el("span", { className: ev.level === "error" ? "dot err" : ev.level === "warn" ? "dot warn" : "dot dev" }), el("span", { className: "diag-event-time mono", text: formatDateShort(ev.timestamp) }), el("span", { className: "diag-event-msg", text: `[${ev.category}] ${ev.message}` })));
          }
          body.appendChild(list);
        }),
      );
    }
  }

  function switchPrefTab(tabName: string): Promise<void> {
    if (highlightTimer !== null) {
      clearTimeout(highlightTimer);
      highlightTimer = null;
    }
    const valid = PREF_NAV_ITEMS.some((i) => i.id === tabName) ? tabName : "servers";
    activePrefTab = valid;
    const nav = document.getElementById("prefs-nav");
    if (nav) {
      for (const btn of nav.querySelectorAll(".prefs-nav-btn")) btn.setAttribute("aria-selected", String(btn.getAttribute("data-tab") === valid));
    }
    for (const item of PREF_NAV_ITEMS) {
      const pane = document.getElementById(`prefs-panel-${item.id}`);
      if (pane) pane.classList.toggle("hidden", item.id !== valid);
    }
    const contentEl = document.getElementById("prefs-content");
    if (contentEl) contentEl.scrollTop = 0;
    document.body.classList.remove("prefs-scrolled", "has-scroll");

    if (valid === "servers") return renderPrefsServersPanel();
    if (valid === "capabilities") return renderPrefsCapabilitiesPanel();
    if (valid === "engines") return renderPrefsEnginesPanel(false);
    if (valid === "companion") return renderPrefsCompanionPanel();
    return renderPrefsGeneralPanel();
  }

  async function initPreferencesView(initialTab?: string): Promise<void> {
    showOnly(viewPreferences, "preferences");
    setPendingDeleteServerId(null);
    watchFolderAddOpen = false;
    clearPrefsSearch();
    if (initialTab && PREF_NAV_ITEMS.some((i) => i.id === initialTab)) activePrefTab = initialTab;
    buildPrefsNav();

    const verEl = document.getElementById("prefs-sidebar-ver");
    const cachedAppInfo = getAppInfo();
    if (cachedAppInfo && verEl) {
      verEl.textContent = `v${cachedAppInfo.version}`;
    } else if (shellApi && verEl) {
      void shellApi.getAppInfo().then((info: any) => {
        setAppInfo(info);
        if (info && info.platform && info.platform !== "darwin") document.body.classList.add("platform-nonmac");
        syncSearchLocale();
        verEl.textContent = info ? `v${info.version}` : "";
      }).catch(() => {});
    }

    await switchPrefTab(activePrefTab);
  }

  function handleEscape() {
    if (hasActiveSearch()) {
      clearPrefsSearch();
      return true;
    }
    if (getPendingDeleteServerId()) {
      setPendingDeleteServerId(null);
      if (activePrefTab === "servers") void renderPrefsServersPanel();
      return true;
    }
    const activePanel = document.getElementById(`prefs-panel-${activePrefTab}`);
    const openDisclosures = activePanel
      ? Array.from(activePanel.querySelectorAll("details")).filter(
          (d) => d.getAttribute("open") !== null || /** @type {any} */ (d).open === true,
        )
      : [];
    if (openDisclosures.length > 0) {
      for (const d of openDisclosures) {
        d.removeAttribute("open");
        /** @type {any} */ (d).open = false;
      }
      return true;
    }
    if (activePrefTab === "servers" && editingServerId) {
      editingServerId = null;
      void renderPrefsServersPanel();
      return true;
    }
    if (activePrefTab === "capabilities" && watchFolderAddOpen) {
      watchFolderAddOpen = false;
      void renderPrefsCapabilitiesPanel();
      return true;
    }
    return false;
  }

  return {
    buildPrefsNav,
    switchPrefTab,
    initPreferencesView,
    renderPrefsServersPanel,
    syncUpdateRowDom,
    focusSearch,
    clearPrefsSearch,
    handleEscape,
    getActivePrefTab: () => activePrefTab,
    setExpandedPrefServerId: (id: string | null) => { expandedPrefServerId = id; },
  };
}
