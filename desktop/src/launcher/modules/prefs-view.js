import {
  appendKvRow,
  createL2Disclosure,
  createPaneHeader,
  createSegmentedControl,
  createSettingsToggleRow,
  createSvgIcon,
  createToneSwitch,
} from "./disclosure.js";
import { formatProbeDiagnostic, humanizeError } from "./error-humanizer.js";
import {
  displayServerTitle,
  formatDateShort,
  formatFileCacheStatsText,
  formatModelEngineName,
  formatUpdateStatusText,
  formatWatchFolderSyncToast,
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

export function createPrefsController(deps) {
  const {
    shellApi,
    viewPreferences,
    showOnly,
    showToast,
    copyToClipboard,
    isImeActive,
    applyTheme,
    getThemeSource,
    setLocalePreference,
    updateTopbar,
    initLauncherView,
    getAppInfo,
    setAppInfo,
    getUpdateState,
    setUpdateState,
    setSavedServers,
    getActiveServerId,
    setActiveServerId,
    getPendingDeleteServerId,
    setPendingDeleteServerId,
  } = deps;

  let activePrefTab = "servers";
  let selectedCapServerId = null;
  let expandedPrefServerId = null;
  let updateStatusSubEl = null;
  let updateActionBtnEl = null;

  function syncUpdateRowDom() {
    const cachedUpdateState = getUpdateState();
    if (!updateStatusSubEl || !updateActionBtnEl || !cachedUpdateState) return;
    const t = tr();
    const st = cachedUpdateState;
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
      updateActionBtnEl.textContent =
        st.status === "downloading" ? `${Math.round(st.progressPercent || 0)}%` : t.updateStatusChecking;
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
    nav.textContent = "";

    let flatIdx = 0;
    for (const group of PREF_NAV_GROUPS) {
      const groupLbl = document.createElement("div");
      groupLbl.className = "prefs-nav-group-label";
      groupLbl.textContent = t[group.groupKey];
      nav.appendChild(groupLbl);

      for (const item of group.items) {
        const idx = flatIdx++;
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "prefs-nav-btn";
        btn.setAttribute("role", "tab");
        btn.setAttribute("data-tab", item.id);
        btn.setAttribute("aria-selected", String(item.id === activePrefTab));
        btn.appendChild(createSvgIcon(item.icon));
        const span = document.createElement("span");
        span.textContent = t[item.key];
        btn.appendChild(span);

        btn.addEventListener("click", () => switchPrefTab(item.id));
        btn.addEventListener("keydown", (e) => {
          if (isImeActive(e)) return;
          let nextIdx = -1;
          if (e.key === "ArrowDown" || e.key === "ArrowRight") nextIdx = (idx + 1) % PREF_NAV_ITEMS.length;
          else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
            nextIdx = (idx - 1 + PREF_NAV_ITEMS.length) % PREF_NAV_ITEMS.length;
          } else if (e.key === "Home") nextIdx = 0;
          else if (e.key === "End") nextIdx = PREF_NAV_ITEMS.length - 1;
          if (nextIdx >= 0) {
            e.preventDefault();
            const targetItem = PREF_NAV_ITEMS[nextIdx];
            switchPrefTab(targetItem.id);
            const nextBtn = nav.querySelector(`[data-tab="${targetItem.id}"]`);
            if (nextBtn instanceof HTMLElement) nextBtn.focus();
          }
        });

        nav.appendChild(btn);
      }
    }
  }

  async function renderPrefsServersPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-servers");
    panel.textContent = "";
    if (!shellApi) return;

    const addBtn = document.createElement("button");
    addBtn.type = "button";
    addBtn.className = "compact";
    addBtn.appendChild(createSvgIcon("plus", "sm"));
    addBtn.appendChild(document.createTextNode(t.connectWorkspace));
    addBtn.addEventListener("click", () => void initLauncherView());
    panel.appendChild(createPaneHeader(t.paneServersTitle, t.paneServersDesc, addBtn));

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    setSavedServers(servers);
    setActiveServerId(active && active.id ? active.id : null);
    updateTopbar();

    if (servers.length === 0) {
      const grp = document.createElement("div");
      grp.className = "settings-group";
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = t.noServers;
      grp.appendChild(empty);
      panel.appendChild(grp);
      return;
    }

    const activeServerId = getActiveServerId();
    const pendingDeleteServerId = getPendingDeleteServerId();

    servers.forEach((srv, idx) => {
      const isActive = srv.id === activeServerId;
      const grp = document.createElement("div");
      grp.className = "settings-group";
      if (idx > 0) grp.style.marginTop = "14px";

      const headRow = document.createElement("div");
      headRow.className = "settings-row";

      const titleLine = document.createElement("div");
      titleLine.className = "row-title-line";
      const envDot = document.createElement("span");
      envDot.className = srv.envColor ? `dot ${srv.envColor}` : "dot hidden";
      titleLine.appendChild(envDot);
      const nameSpan = document.createElement("span");
      nameSpan.className = "row-title";
      nameSpan.textContent = resolveFriendlyHostLabel(srv.url, displayServerTitle(srv));
      titleLine.appendChild(nameSpan);
      if (isActive) {
        const badge = document.createElement("span");
        badge.className = "badge active";
        badge.textContent = t.activeBadge;
        titleLine.appendChild(badge);
      }
      if (idx < 9) {
        const k = document.createElement("kbd");
        k.textContent = `⌘${idx + 1}`;
        titleLine.appendChild(k);
      }

      const headActions = document.createElement("div");
      headActions.className = "row-actions";

      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "compact";
      testBtn.textContent = t.testConnection;
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        testBtn.textContent = tr().testingConnection;
        try {
          const res = await shellApi.probeServer(srv.id, { force: true });
          if (res && res.reachable && res.healthy) {
            showToast(`${resolveFriendlyHostLabel(srv.url, displayServerTitle(srv))} — ${tr().testConnectedOk}`, {
              kind: "ok",
            });
          } else {
            showToast(formatProbeDiagnostic(res), { kind: "err" });
          }
        } catch (err) {
          showToast(humanizeError(err, tr().unreachable), { kind: "err" });
        } finally {
          testBtn.disabled = false;
          testBtn.textContent = tr().testConnection;
        }
      });

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "compact";
      openBtn.textContent = t.openServer;
      openBtn.addEventListener("click", async () => {
        openBtn.disabled = true;
        try {
          await shellApi.switchServer(srv.id);
        } catch (err) {
          showToast(humanizeError(err, tr().unreachable), { kind: "err" });
        } finally {
          openBtn.disabled = false;
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "icon-btn danger-icon";
      delBtn.setAttribute("aria-label", t.removeAria);
      delBtn.title = t.removeAria;
      delBtn.appendChild(createSvgIcon("trash", "sm"));
      delBtn.addEventListener("click", () => {
        setPendingDeleteServerId(getPendingDeleteServerId() === srv.id ? null : srv.id);
        void renderPrefsServersPanel();
      });

      headActions.appendChild(testBtn);
      headActions.appendChild(openBtn);
      headActions.appendChild(delBtn);

      headRow.appendChild(titleLine);
      headRow.appendChild(headActions);
      grp.appendChild(headRow);

      if (pendingDeleteServerId === srv.id) {
        const confirmRow = document.createElement("div");
        confirmRow.className = "inline-confirm";
        const msg = document.createElement("span");
        msg.className = "inline-confirm-text";
        msg.textContent = t.removeConsequence;
        const acts = document.createElement("div");
        acts.className = "row-actions";
        const cBtn = document.createElement("button");
        cBtn.type = "button";
        cBtn.className = "compact";
        cBtn.textContent = t.cancel;
        cBtn.addEventListener("click", () => {
          setPendingDeleteServerId(null);
          void renderPrefsServersPanel();
        });
        const okBtn = document.createElement("button");
        okBtn.type = "button";
        okBtn.className = "compact danger";
        okBtn.textContent = t.confirmRemove;
        okBtn.addEventListener("click", async () => {
          okBtn.disabled = true;
          try {
            setPendingDeleteServerId(null);
            await shellApi.removeServer(srv.id);
            await renderPrefsServersPanel();
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          }
        });
        acts.appendChild(cBtn);
        acts.appendChild(okBtn);
        confirmRow.appendChild(msg);
        confirmRow.appendChild(acts);
        grp.appendChild(confirmRow);
      }

      const formRow = document.createElement("div");
      formRow.className = "settings-row stack";
      const grid = document.createElement("div");
      grid.className = "field-grid";

      const aliasGroup = document.createElement("div");
      aliasGroup.className = "field-group";
      const aliasLabel = document.createElement("label");
      aliasLabel.className = "field-label";
      aliasLabel.textContent = t.fieldAlias;
      const aliasInput = document.createElement("input");
      aliasInput.type = "text";
      aliasInput.placeholder = t.aliasPlaceholder;
      aliasInput.value = srv.alias || "";
      aliasInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) aliasInput.blur();
      });
      aliasInput.addEventListener("change", async () => {
        try {
          const updated = await shellApi.updateServer(srv.id, {
            alias: aliasInput.value.trim() || null,
          });
          nameSpan.textContent = resolveFriendlyHostLabel(updated.url, displayServerTitle(updated));
          showToast(tr().saved, { kind: "ok" });
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        }
      });
      aliasGroup.appendChild(aliasLabel);
      aliasGroup.appendChild(aliasInput);

      const urlGroup = document.createElement("div");
      urlGroup.className = "field-group";
      const urlLabel = document.createElement("label");
      urlLabel.className = "field-label";
      urlLabel.textContent = t.fieldUrl;
      const urlEdit = document.createElement("input");
      urlEdit.type = "url";
      urlEdit.placeholder = t.urlEditPlaceholder;
      urlEdit.value = srv.url;
      urlEdit.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) urlEdit.blur();
      });
      urlEdit.addEventListener("change", async () => {
        const nextUrl = urlEdit.value.trim();
        if (!nextUrl || nextUrl === srv.url) return;
        try {
          const updated = await shellApi.updateServer(srv.id, { url: nextUrl });
          srv.url = updated.url;
          urlEdit.value = updated.url;
          showToast(tr().saved, { kind: "ok" });
        } catch (err) {
          urlEdit.value = srv.url;
          showToast(humanizeError(err), { kind: "err" });
        }
      });
      urlGroup.appendChild(urlLabel);
      urlGroup.appendChild(urlEdit);

      const envGroup = document.createElement("div");
      envGroup.className = "field-group full";
      const envLabel = document.createElement("span");
      envLabel.className = "field-label";
      envLabel.textContent = t.fieldEnv;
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
      envGroup.appendChild(envLabel);
      envGroup.appendChild(envSeg);

      const trustGroup = document.createElement("div");
      trustGroup.className = "field-group full";
      const trustLabel = document.createElement("span");
      trustLabel.className = "field-label";
      trustLabel.textContent = t.fieldTrust;
      const trustGrid = document.createElement("div");
      trustGrid.className = "trust-grid";

      const currentTrust = srv.trustLevel || "standard";
      const trustDefs = [
        { val: "standard", title: t.trustStandardTitle, desc: t.trustStandardDesc },
        { val: "trusted", title: t.trustTrustedTitle, desc: t.trustTrustedDesc },
      ];
      for (const td of trustDefs) {
        const optBtn = document.createElement("button");
        optBtn.type = "button";
        optBtn.className = "trust-option";
        optBtn.setAttribute("aria-pressed", String(currentTrust === td.val));
        const tt = document.createElement("span");
        tt.className = "trust-option-title";
        tt.textContent = td.title;
        const dd = document.createElement("span");
        dd.className = "trust-option-desc";
        dd.textContent = td.desc;
        optBtn.appendChild(tt);
        optBtn.appendChild(dd);
        optBtn.addEventListener("click", async () => {
          if (optBtn.getAttribute("aria-pressed") === "true") return;
          try {
            await shellApi.updateServer(srv.id, { trustLevel: td.val });
            for (const c of trustGrid.querySelectorAll(".trust-option")) {
              c.setAttribute("aria-pressed", String(c === optBtn));
            }
            showToast(tr().saved, { kind: "ok" });
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          }
        });
        trustGrid.appendChild(optBtn);
      }
      trustGroup.appendChild(trustLabel);
      trustGroup.appendChild(trustGrid);

      grid.appendChild(aliasGroup);
      grid.appendChild(urlGroup);
      grid.appendChild(envGroup);
      grid.appendChild(trustGroup);
      formRow.appendChild(grid);
      grp.appendChild(formRow);

      if (srv.pinnedCertSpkiSha256) {
        const pinRow = document.createElement("div");
        pinRow.className = "settings-row";

        const copy = document.createElement("div");
        copy.className = "row-copy";
        const lbl = document.createElement("div");
        lbl.className = "row-label";
        lbl.appendChild(createSvgIcon("lock", "sm"));
        lbl.appendChild(document.createTextNode(t.pinnedCert));
        const fp = document.createElement("div");
        fp.className = "row-sub mono";
        const rawFp = srv.pinnedCertSpkiSha256;
        fp.textContent = `${rawFp.slice(0, 16)}…${rawFp.slice(-12)}`;
        copy.appendChild(lbl);
        copy.appendChild(fp);

        const acts = document.createElement("div");
        acts.className = "row-actions";
        const cpBtn = document.createElement("button");
        cpBtn.type = "button";
        cpBtn.className = "compact";
        cpBtn.textContent = t.copy;
        cpBtn.addEventListener("click", () => void copyToClipboard(`sha256:${rawFp}`));

        const clearPinBtn = document.createElement("button");
        clearPinBtn.type = "button";
        clearPinBtn.className = "compact";
        clearPinBtn.textContent = t.clearPin;
        clearPinBtn.addEventListener("click", async () => {
          clearPinBtn.disabled = true;
          try {
            await shellApi.updateServer(srv.id, { pinnedCertSpkiSha256: null });
            showToast(tr().pinCleared, { kind: "ok" });
            await renderPrefsServersPanel();
          } catch (err) {
            showToast(humanizeError(err), { kind: "err" });
          } finally {
            clearPinBtn.disabled = false;
          }
        });

        acts.appendChild(cpBtn);
        acts.appendChild(clearPinBtn);
        pinRow.appendChild(copy);
        pinRow.appendChild(acts);
        grp.appendChild(pinRow);
      }

      panel.appendChild(grp);
      if (expandedPrefServerId && expandedPrefServerId === srv.id) {
        expandedPrefServerId = null;
        requestAnimationFrame(() => {
          grp.scrollIntoView({ behavior: "smooth", block: "nearest" });
          aliasInput.focus();
        });
      }
    });
  }

  async function renderPrefsCapabilitiesPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-capabilities");
    panel.textContent = "";
    if (!shellApi) return;

    panel.appendChild(createPaneHeader(t.paneCapTitle, t.paneCapDesc));

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    if (servers.length === 0) {
      const grp = document.createElement("div");
      grp.className = "settings-group";
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = t.noServers;
      grp.appendChild(empty);
      panel.appendChild(grp);
      return;
    }

    if (!selectedCapServerId || !servers.some((s) => s.id === selectedCapServerId)) {
      selectedCapServerId = (active && active.id) || servers[0].id;
    }

    const selGrp = document.createElement("div");
    selGrp.className = "settings-group";
    const selRow = document.createElement("div");
    selRow.className = "settings-row";
    const selLabel = document.createElement("span");
    selLabel.className = "row-label";
    selLabel.textContent = t.targetServer;
    const srvSelect = document.createElement("select");
    srvSelect.style.maxWidth = "340px";
    for (const srv of servers) {
      const opt = document.createElement("option");
      opt.value = srv.id;
      opt.textContent = resolveFriendlyHostLabel(srv.url, displayServerTitle(srv));
      opt.selected = srv.id === selectedCapServerId;
      srvSelect.appendChild(opt);
    }
    srvSelect.addEventListener("change", () => {
      selectedCapServerId = srvSelect.value;
      void renderPrefsCapabilitiesPanel();
    });
    selRow.appendChild(selLabel);
    selRow.appendChild(srvSelect);
    selGrp.appendChild(selRow);
    panel.appendChild(selGrp);

    const cfg = await shellApi.getServerCapabilities(selectedCapServerId).catch(() => null);
    if (!cfg) return;

    if (cfg.computeError === "NODE_UNBOUND") {
      const notice = document.createElement("div");
      notice.className = "notice-bar";
      notice.style.marginTop = "14px";
      notice.textContent = t.computeUnbound;
      panel.appendChild(notice);
    } else if (cfg.computeError === "INSECURE_ORIGIN" || cfg.secureOrigin === false) {
      const notice = document.createElement("div");
      notice.className = "notice-bar";
      notice.style.marginTop = "14px";
      notice.textContent = t.computeInsecure;
      panel.appendChild(notice);
    }

    const wsTitle = document.createElement("div");
    wsTitle.className = "group-title";
    wsTitle.textContent = t.reverseWsSection;
    panel.appendChild(wsTitle);

    const wsGrp = document.createElement("div");
    wsGrp.className = "settings-group";

    const wsLoc = localizeWsState(cfg.wsState, cfg.bound);
    const wsBadge = document.createElement("span");
    wsBadge.className = wsLoc.kind ? `badge ${wsLoc.kind}` : "badge";
    wsBadge.textContent = wsLoc.label;

    const { row: wsRow } = createSettingsToggleRow(
      t.reverseWsToggle,
      t.reverseWsDesc,
      Boolean(cfg.computeEnabled),
      async (enabled, sw) => {
        const nextCfg = await shellApi.setServerComputeEnabled(selectedCapServerId, enabled);
        sw.setAttribute("aria-checked", String(Boolean(nextCfg.computeEnabled)));
        if (nextCfg.computeError === "NODE_UNBOUND") {
          showToast(tr().computeUnbound, { kind: "warn", durationMs: 4000 });
        } else if (nextCfg.computeError === "INSECURE_ORIGIN") {
          showToast(tr().computeInsecure, { kind: "warn", durationMs: 4000 });
        }
        await renderPrefsCapabilitiesPanel();
      },
      showToast,
      wsBadge,
    );
    wsGrp.appendChild(wsRow);
    panel.appendChild(wsGrp);

    const capTitle = document.createElement("div");
    capTitle.className = "group-title";
    capTitle.textContent = t.capabilitiesSection;
    panel.appendChild(capTitle);

    const capGrp = document.createElement("div");
    capGrp.className = "settings-group";
    const groups = Object.assign({}, cfg.localCapabilities || {});
    const groupDefs = [
      ["localFiles", t.groupFiles, t.groupFilesDesc, false],
      ["browserAutomation", t.groupBrowser, t.groupBrowserDesc, false],
      ["localCliAgents", t.groupCli, t.groupCliDesc, true],
      ["localModelBridge", t.groupModel, t.groupModelDesc, true],
    ];

    for (const [key, label, desc, requiresSecure] of groupDefs) {
      const { row, sw } = createSettingsToggleRow(
        label,
        desc,
        Boolean(groups[key]),
        async (nextVal) => {
          try {
            const updated = await shellApi.setServerLocalCapabilities(selectedCapServerId, {
              [key]: nextVal,
            });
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

    const rootsHeader = document.createElement("div");
    rootsHeader.className = "group-title";
    const rootsLabel = document.createElement("span");
    rootsLabel.textContent = t.allowedRoots;
    const addRootBtn = document.createElement("button");
    addRootBtn.type = "button";
    addRootBtn.className = "compact";
    addRootBtn.appendChild(createSvgIcon("plus", "sm"));
    addRootBtn.appendChild(document.createTextNode(t.addDirectory));
    addRootBtn.addEventListener("click", async () => {
      try {
        const res = await shellApi.selectServerAllowedRoot(selectedCapServerId);
        if (res && !res.canceled) {
          showToast(tr().saved, { kind: "ok" });
          await renderPrefsCapabilitiesPanel();
        }
      } catch (err) {
        showToast(humanizeError(err), { kind: "err" });
      }
    });
    rootsHeader.appendChild(rootsLabel);
    rootsHeader.appendChild(addRootBtn);
    panel.appendChild(rootsHeader);

    const rootsGrp = document.createElement("div");
    rootsGrp.className = "settings-group";
    const roots = Array.isArray(cfg.allowedRoots) ? cfg.allowedRoots : [];
    if (roots.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = t.noRoots;
      rootsGrp.appendChild(empty);
    } else {
      for (const rootPath of roots) {
        const row = document.createElement("div");
        row.className = "settings-row";

        const pathBtn = document.createElement("button");
        pathBtn.type = "button";
        pathBtn.className = "path-btn mono-path";
        pathBtn.title = t.revealInFinder;
        pathBtn.textContent = rootPath;
        pathBtn.addEventListener("click", () => {
          if (typeof shellApi.revealPath === "function") {
            void shellApi.revealPath(rootPath).catch(() => {});
          }
        });

        const acts = document.createElement("div");
        acts.className = "row-actions";

        if (typeof shellApi.revealPath === "function") {
          const revealBtn = document.createElement("button");
          revealBtn.type = "button";
          revealBtn.className = "icon-btn";
          revealBtn.setAttribute("aria-label", t.revealInFinder);
          revealBtn.title = t.revealInFinder;
          revealBtn.appendChild(createSvgIcon("folder", "sm"));
          revealBtn.addEventListener("click", () => {
            void shellApi.revealPath(rootPath).catch(() => {});
          });
          acts.appendChild(revealBtn);
        }

        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "icon-btn danger-icon";
        rmBtn.setAttribute("aria-label", t.removeRootAria);
        rmBtn.title = t.removeRootAria;
        rmBtn.appendChild(createSvgIcon("trash", "sm"));
        rmBtn.addEventListener("click", async () => {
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
        });
        acts.appendChild(rmBtn);

        row.appendChild(pathBtn);
        row.appendChild(acts);
        rootsGrp.appendChild(row);
      }
    }
    panel.appendChild(rootsGrp);

    if (typeof shellApi.listWatchFolders === "function") {
      const wfHeader = document.createElement("div");
      wfHeader.className = "group-title";
      const wfLabel = document.createElement("span");
      wfLabel.textContent = t.watchFoldersSection;
      wfHeader.appendChild(wfLabel);
      panel.appendChild(wfHeader);

      const wfGrp = document.createElement("div");
      wfGrp.className = "settings-group";

      const addRow = document.createElement("div");
      addRow.className = "settings-row stack";
      const addDesc = document.createElement("div");
      addDesc.className = "row-sub";
      addDesc.style.marginTop = "0";
      addDesc.textContent = t.watchFoldersDesc;
      addRow.appendChild(addDesc);

      const addControls = document.createElement("div");
      addControls.style.display = "flex";
      addControls.style.flexWrap = "wrap";
      addControls.style.gap = "8px";
      addControls.style.alignItems = "center";

      const spaceInput = document.createElement("input");
      spaceInput.type = "text";
      spaceInput.value = "personal";
      spaceInput.placeholder = t.watchFolderSpacePlaceholder;
      spaceInput.setAttribute("aria-label", t.watchFolderSpacePlaceholder);
      spaceInput.style.flex = "1 1 150px";
      spaceInput.style.minWidth = "130px";
      spaceInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) spaceInput.blur();
      });

      const prefixInput = document.createElement("input");
      prefixInput.type = "text";
      prefixInput.value = "";
      prefixInput.placeholder = t.watchFolderPrefixPlaceholder;
      prefixInput.setAttribute("aria-label", t.watchFolderPrefixPlaceholder);
      prefixInput.style.flex = "1 1 150px";
      prefixInput.style.minWidth = "130px";
      prefixInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) prefixInput.blur();
      });

      const addWfBtn = document.createElement("button");
      addWfBtn.type = "button";
      addWfBtn.className = "compact primary";
      addWfBtn.appendChild(createSvgIcon("plus", "sm"));
      addWfBtn.appendChild(document.createTextNode(t.addWatchFolder));
      addWfBtn.addEventListener("click", async () => {
        const spaceSlug = spaceInput.value.trim() || "personal";
        const remotePrefix = prefixInput.value.trim();
        addWfBtn.disabled = true;
        try {
          const res = await shellApi.addWatchFolder({
            serverId: selectedCapServerId,
            spaceSlug,
            ...(remotePrefix ? { remotePrefix } : {}),
          });
          if (res && !res.canceled) {
            showToast(tr().saved, { kind: "ok" });
            await renderPrefsCapabilitiesPanel();
          }
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        } finally {
          addWfBtn.disabled = false;
        }
      });

      addControls.appendChild(spaceInput);
      addControls.appendChild(prefixInput);
      addControls.appendChild(addWfBtn);
      addRow.appendChild(addControls);
      wfGrp.appendChild(addRow);

      const watchFolders = await shellApi.listWatchFolders(selectedCapServerId).catch(() => []);
      if (!Array.isArray(watchFolders) || watchFolders.length === 0) {
        const emptyWf = document.createElement("div");
        emptyWf.className = "empty-inline";
        emptyWf.textContent = t.noWatchFolders;
        wfGrp.appendChild(emptyWf);
      } else {
        for (const wf of watchFolders) {
          const wfRow = document.createElement("div");
          wfRow.className = "settings-row";

          const copy = document.createElement("div");
          copy.className = "row-copy";

          const topLine = document.createElement("div");
          topLine.className = "row-label";
          topLine.style.flexWrap = "wrap";

          const dirBtn = document.createElement("button");
          dirBtn.type = "button";
          dirBtn.className = "path-btn mono-path";
          dirBtn.style.paddingLeft = "0";
          dirBtn.title = t.revealInFinder;
          dirBtn.textContent = wf.localDir;
          dirBtn.addEventListener("click", () => {
            if (typeof shellApi.revealPath === "function") {
              void shellApi.revealPath(wf.localDir).catch(() => {});
            }
          });
          topLine.appendChild(dirBtn);

          const spaceBadge = document.createElement("span");
          spaceBadge.className = "badge mono";
          spaceBadge.textContent = wf.remotePrefix ? `${wf.spaceSlug}/${wf.remotePrefix}` : wf.spaceSlug;
          topLine.appendChild(spaceBadge);

          const statusBadge = document.createElement("span");
          statusBadge.className = wf.lastError ? "badge err" : wf.enabled ? "badge ok" : "badge";
          statusBadge.textContent = wf.enabled ? t.watchFolderWatching : t.watchFolderPaused;
          topLine.appendChild(statusBadge);
          copy.appendChild(topLine);

          const metaLine = document.createElement("div");
          metaLine.className = "row-sub tabular";
          const metaParts = [`${t.watchFolderSyncedCount} ${wf.syncedCount || 0} ${t.watchFolderFilesUnit}`];
          if (wf.lastSyncedAt) metaParts.push(formatDateShort(wf.lastSyncedAt));
          if (wf.lastError) metaParts.push(humanizeError(wf.lastError));
          metaLine.textContent = metaParts.join(" — ");
          copy.appendChild(metaLine);

          const acts = document.createElement("div");
          acts.className = "row-actions";

          const syncNowBtn = document.createElement("button");
          syncNowBtn.type = "button";
          syncNowBtn.className = "compact";
          syncNowBtn.textContent = t.watchFolderSyncNow;
          syncNowBtn.addEventListener("click", async () => {
            syncNowBtn.disabled = true;
            syncNowBtn.textContent = tr().watchFolderSyncing;
            try {
              const syncRes = await shellApi.syncWatchFolderNow(wf.id);
              showToast(formatWatchFolderSyncToast(syncRes), {
                kind: syncRes && syncRes.failed > 0 ? "warn" : "ok",
              });
              await renderPrefsCapabilitiesPanel();
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
              syncNowBtn.disabled = false;
              syncNowBtn.textContent = tr().watchFolderSyncNow;
            }
          });
          acts.appendChild(syncNowBtn);

          const sw = createToneSwitch(
            Boolean(wf.enabled),
            wf.localDir,
            async (nextEnabled) => {
              await shellApi.toggleWatchFolder(wf.id, nextEnabled);
              showToast(tr().saved, { kind: "ok" });
              await renderPrefsCapabilitiesPanel();
            },
            showToast,
          );
          acts.appendChild(sw);

          const rmWfBtn = document.createElement("button");
          rmWfBtn.type = "button";
          rmWfBtn.className = "icon-btn danger-icon";
          rmWfBtn.setAttribute("aria-label", t.removeWatchFolderAria);
          rmWfBtn.title = t.removeWatchFolderAria;
          rmWfBtn.appendChild(createSvgIcon("trash", "sm"));
          rmWfBtn.addEventListener("click", async () => {
            rmWfBtn.disabled = true;
            try {
              await shellApi.removeWatchFolder(wf.id);
              showToast(tr().watchFolderRemoved, { kind: "ok" });
              await renderPrefsCapabilitiesPanel();
            } catch (err) {
              showToast(humanizeError(err), { kind: "err" });
              rmWfBtn.disabled = false;
            }
          });
          acts.appendChild(rmWfBtn);

          wfRow.appendChild(copy);
          wfRow.appendChild(acts);
          wfGrp.appendChild(wfRow);
        }
      }
      panel.appendChild(wfGrp);
    }
  }

  async function renderPrefsEnginesPanel(forceScan) {
    const t = tr();
    const panel = document.getElementById("prefs-panel-engines");
    panel.textContent = "";
    if (!shellApi) return;

    const rescanBtn = document.createElement("button");
    rescanBtn.type = "button";
    rescanBtn.className = "compact";
    rescanBtn.appendChild(createSvgIcon("refresh", "sm"));
    rescanBtn.appendChild(document.createTextNode(t.rescan));
    rescanBtn.addEventListener("click", async () => {
      rescanBtn.disabled = true;
      rescanBtn.textContent = tr().scanning;
      await renderPrefsEnginesPanel(true);
    });

    panel.appendChild(createPaneHeader(t.paneEnginesTitle, t.paneEnginesDesc, rescanBtn));

    const discovery = await shellApi
      .discoverLocalIntelligence(forceScan ? { force: true } : undefined)
      .catch(() => null);

    const cliHeader = document.createElement("div");
    cliHeader.className = "group-title";
    const cliTitle = document.createElement("span");
    cliTitle.textContent = t.detectedHarnesses;
    cliHeader.appendChild(cliTitle);
    if (discovery && discovery.discovered_at) {
      const scanTime = document.createElement("span");
      scanTime.className = "section-hint";
      scanTime.textContent = `${t.lastScanned}: ${formatDateShort(discovery.discovered_at)}`;
      cliHeader.appendChild(scanTime);
    }
    panel.appendChild(cliHeader);

    const allAgents =
      discovery && Array.isArray(discovery.installed_agents) ? discovery.installed_agents : [];
    const installedAgents = allAgents.filter((a) => a && a.available);
    const missingAgents = allAgents.filter((a) => a && !a.available);

    const cliGrp = document.createElement("div");
    cliGrp.className = "settings-group";
    if (installedAgents.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = t.noHarnesses;
      cliGrp.appendChild(empty);
    } else {
      for (const agent of installedAgents) {
        const row = document.createElement("div");
        row.className = "settings-row";

        const copy = document.createElement("div");
        copy.className = "row-copy";
        const lbl = document.createElement("div");
        lbl.className = "row-label";
        const name = document.createElement("span");
        name.textContent = agent.display_name || agent.id;
        lbl.appendChild(name);
        copy.appendChild(lbl);

        if (agent.version) {
          const sub = document.createElement("div");
          sub.className = "row-sub tabular";
          sub.textContent = agent.version;
          if (agent.resolved_path) sub.title = agent.resolved_path;
          copy.appendChild(sub);
        }

        const badge = document.createElement("span");
        badge.className = agent.auth_ready ? "badge ok" : "badge";
        badge.textContent = agent.auth_ready ? t.ready : t.available;

        row.appendChild(copy);
        row.appendChild(badge);
        cliGrp.appendChild(row);
      }
    }
    panel.appendChild(cliGrp);

    if (missingAgents.length > 0) {
      const details = document.createElement("details");
      details.className = "fold-section";
      const summary = document.createElement("summary");
      summary.className = "tabular";
      summary.appendChild(createSvgIcon("chevron-down", "sm"));
      summary.appendChild(document.createTextNode(`${t.notInstalledHarnesses} (${missingAgents.length})`));
      details.appendChild(summary);

      const chips = document.createElement("div");
      chips.className = "chips-wrap";
      for (const m of missingAgents) {
        const chip = document.createElement("span");
        chip.className = "chip";
        chip.textContent = m.display_name || m.id;
        chips.appendChild(chip);
      }
      details.appendChild(chips);
      panel.appendChild(details);
    }

    const modelHeader = document.createElement("div");
    modelHeader.className = "group-title";
    modelHeader.textContent = t.localModels;
    panel.appendChild(modelHeader);

    const models = discovery && Array.isArray(discovery.local_models) ? discovery.local_models : [];
    const modelGrp = document.createElement("div");
    modelGrp.className = "settings-group";

    if (models.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = t.noLocalModels;
      modelGrp.appendChild(empty);
    } else {
      for (const srv of models) {
        const row = document.createElement("div");
        row.className = "settings-row stack";

        const top = document.createElement("div");
        top.style.display = "flex";
        top.style.alignItems = "center";
        top.style.justifyContent = "space-between";
        top.style.gap = "12px";

        const copy = document.createElement("div");
        copy.className = "row-copy";
        const lbl = document.createElement("div");
        lbl.className = "row-label";
        const name = document.createElement("span");
        name.textContent = formatModelEngineName(srv.engine);
        lbl.appendChild(name);
        copy.appendChild(lbl);

        const badge = document.createElement("span");
        if (srv.status === "online") {
          const count = Array.isArray(srv.models) ? srv.models.length : 0;
          badge.className = "badge ok tabular";
          badge.textContent = count > 0 ? `${count} ${t.modelCount}` : t.modelOnline;
          if (srv.base_url) badge.title = srv.base_url;
        } else {
          badge.className = "badge";
          badge.textContent = t.modelOffline;
        }

        top.appendChild(copy);
        top.appendChild(badge);
        row.appendChild(top);

        if (srv.status === "online") {
          const detailsList =
            Array.isArray(srv.model_details) && srv.model_details.length > 0
              ? srv.model_details
              : Array.isArray(srv.models)
                ? srv.models.map((nameStr) => ({ name: nameStr }))
                : [];
          if (detailsList.length > 0) {
            const chips = document.createElement("div");
            chips.className = "chips-wrap";
            for (const m of detailsList.slice(0, 12)) {
              const chip = document.createElement("span");
              chip.className = "chip mono";
              chip.textContent = m.name;
              chips.appendChild(chip);
            }
            if (detailsList.length > 12) {
              const more = document.createElement("span");
              more.className = "chip tabular";
              more.textContent = `+${detailsList.length - 12}`;
              chips.appendChild(more);
            }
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
    panel.textContent = "";
    if (!shellApi) return;

    panel.appendChild(createPaneHeader(t.paneCompanionTitle, t.paneCompanionDesc));

    const [servers, active, companionCfg] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
      shellApi.getCompanionConfig().catch(() => null),
    ]);
    if (!companionCfg) return;

    if (companionCfg.status && companionCfg.status.fdbaseBinaryFound === false) {
      const warnBar = document.createElement("div");
      warnBar.className = "notice-bar";
      warnBar.textContent = t.companionBinaryMissing;
      panel.appendChild(warnBar);
    }

    const polTitle = document.createElement("div");
    polTitle.className = "group-title";
    polTitle.textContent = t.companionPolicyGroup;
    panel.appendChild(polTitle);

    const polGrp = document.createElement("div");
    polGrp.className = "settings-group";

    const modeRow = document.createElement("div");
    modeRow.className = "settings-row";
    const modeCopy = document.createElement("div");
    modeCopy.className = "row-copy";
    const modeLbl = document.createElement("div");
    modeLbl.className = "row-label";
    modeLbl.textContent = t.companionMode;
    const modeSub = document.createElement("div");
    modeSub.className = "row-sub";
    modeSub.textContent = t.companionModeDesc;
    modeCopy.appendChild(modeLbl);
    modeCopy.appendChild(modeSub);

    const modeSeg = createSegmentedControl(
      [
        { value: "follow_active", label: t.followActive },
        { value: "locked", label: t.lockedServer },
      ],
      companionCfg.mode,
      async (nextMode) => {
        const lockId =
          nextMode === "locked"
            ? companionCfg.lockedServerId || (servers[0] && servers[0].id) || null
            : null;
        if (nextMode === "locked" && !lockId) return;
        await shellApi.setCompanionPolicy(nextMode, lockId);
        showToast(tr().saved, { kind: "ok" });
        await renderPrefsCompanionPanel();
      },
      showToast,
    );

    modeRow.appendChild(modeCopy);
    modeRow.appendChild(modeSeg);
    polGrp.appendChild(modeRow);

    if (companionCfg.mode === "locked" && servers.length > 0) {
      const lockRow = document.createElement("div");
      lockRow.className = "settings-row";
      const lockLbl = document.createElement("span");
      lockLbl.className = "row-label";
      lockLbl.textContent = t.targetServer;
      const lockSelect = document.createElement("select");
      lockSelect.style.maxWidth = "320px";
      for (const srv of servers) {
        const opt = document.createElement("option");
        opt.value = srv.id;
        opt.textContent = resolveFriendlyHostLabel(srv.url, displayServerTitle(srv));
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
      lockRow.appendChild(lockLbl);
      lockRow.appendChild(lockSelect);
      polGrp.appendChild(lockRow);
    }

    const activeServerId = getActiveServerId();
    const actRow = document.createElement("div");
    actRow.className = "settings-row";
    const actCopy = document.createElement("div");
    actCopy.className = "row-copy";
    const activeTargetUrl = (companionCfg.status && companionCfg.status.activeServerUrl) || "";
    const resolvedTargetSrv =
      companionCfg.mode === "locked"
        ? servers.find((s) => s.id === companionCfg.lockedServerId) || servers[0] || null
        : active || servers.find((s) => s.id === activeServerId) || servers[0] || null;
    const actSub = document.createElement("div");
    actSub.className = "row-sub";
    if (activeTargetUrl && resolvedTargetSrv) {
      actSub.textContent = resolveFriendlyHostLabel(activeTargetUrl, displayServerTitle(resolvedTargetSrv));
      actSub.title = activeTargetUrl;
    } else if (activeTargetUrl) {
      actSub.textContent = resolveFriendlyHostLabel(activeTargetUrl, "");
      actSub.title = activeTargetUrl;
    } else if (resolvedTargetSrv) {
      actSub.textContent = t.companionNotSynced;
    } else {
      actSub.textContent = servers.length > 0 ? t.companionNotSynced : t.noServers;
    }
    actCopy.appendChild(actSub);

    const actBtns = document.createElement("div");
    actBtns.className = "row-actions";

    const unsyncBtn = document.createElement("button");
    unsyncBtn.type = "button";
    unsyncBtn.className = "compact";
    unsyncBtn.textContent = t.unsync;
    unsyncBtn.addEventListener("click", async () => {
      unsyncBtn.disabled = true;
      unsyncBtn.textContent = tr().unsyncing;
      try {
        const res = await shellApi.unsyncCompanion();
        if (res && res.ok === false) {
          showToast(humanizeError(res.errorCode ? res : res.errors && res.errors[0]), {
            kind: "err",
            durationMs: 4500,
          });
        } else {
          showToast(tr().unsyncDone, { kind: "ok" });
        }
        await renderPrefsCompanionPanel();
      } catch (err) {
        showToast(humanizeError(err), { kind: "err" });
        unsyncBtn.disabled = false;
        unsyncBtn.textContent = tr().unsync;
      }
    });

    const syncBtn = document.createElement("button");
    syncBtn.type = "button";
    syncBtn.className = "compact primary";
    syncBtn.textContent = t.syncNow;
    syncBtn.addEventListener("click", async () => {
      syncBtn.disabled = true;
      syncBtn.textContent = tr().syncing;
      try {
        const res = await shellApi.syncCompanion(
          companionCfg.mode === "locked" ? companionCfg.lockedServerId || undefined : undefined,
        );
        if (res && res.ok === false) {
          showToast(humanizeError(res.errorCode ? res : res.errors && res.errors[0]), {
            kind: "err",
            durationMs: 4500,
          });
        } else {
          showToast(tr().syncDone, { kind: "ok" });
        }
        await renderPrefsCompanionPanel();
      } catch (err) {
        showToast(humanizeError(err), { kind: "err" });
        syncBtn.disabled = false;
        syncBtn.textContent = tr().syncNow;
      }
    });

    actBtns.appendChild(unsyncBtn);
    actBtns.appendChild(syncBtn);
    actRow.appendChild(actCopy);
    actRow.appendChild(actBtns);
    polGrp.appendChild(actRow);
    panel.appendChild(polGrp);

    const targets =
      companionCfg.status && Array.isArray(companionCfg.status.targets) ? companionCfg.status.targets : [];
    if (targets.length > 0) {
      const tgtTitle = document.createElement("div");
      tgtTitle.className = "group-title";
      tgtTitle.textContent = t.companionTargets;
      panel.appendChild(tgtTitle);

      const tgtGrp = document.createElement("div");
      tgtGrp.className = "settings-group";

      for (const target of targets) {
        const row = document.createElement("div");
        row.className = "settings-row";

        const copy = document.createElement("div");
        copy.className = "row-copy";
        const lbl = document.createElement("div");
        lbl.className = "row-label";
        lbl.textContent = target.displayName || target.id;
        copy.appendChild(lbl);

        if (target.configPath) {
          const pathBtn = document.createElement("button");
          pathBtn.type = "button";
          pathBtn.className = "path-btn mono";
          pathBtn.style.fontSize = "12px";
          pathBtn.style.color = "var(--ink-muted)";
          pathBtn.style.paddingLeft = "0";
          pathBtn.title = t.revealInFinder;
          pathBtn.textContent = target.configPath;
          pathBtn.addEventListener("click", () => {
            if (typeof shellApi.revealPath === "function") {
              void shellApi.revealPath(target.configPath).catch(() => {});
            }
          });
          copy.appendChild(pathBtn);
        }

        const right = document.createElement("div");
        right.className = "row-actions";
        const stBadge = document.createElement("span");
        stBadge.className = target.synced ? "badge ok" : "badge";
        stBadge.textContent = target.synced
          ? t.targetSynced
          : target.detected
            ? t.targetDetected
            : t.targetNotDetected;
        right.appendChild(stBadge);

        if (target.hasBackup) {
          const bak = document.createElement("span");
          bak.className = "badge";
          bak.textContent = t.targetBackup;
          right.appendChild(bak);
        }

        row.appendChild(copy);
        row.appendChild(right);
        tgtGrp.appendChild(row);
      }
      panel.appendChild(tgtGrp);
    }
  }

  async function renderPrefsGeneralPanel() {
    const t = tr();
    const panel = document.getElementById("prefs-panel-general");
    panel.textContent = "";
    if (!shellApi) return;

    panel.appendChild(createPaneHeader(t.paneGeneralTitle, t.paneGeneralDesc));

    const [prefs, appInfo] = await Promise.all([
      shellApi
        .getAppPreferences()
        .catch(() => ({ launchAtLogin: false, minimizeToTray: true, themeSource: "system", showTopChrome: true })),
      shellApi.getAppInfo().catch(() => null),
    ]);
    if (appInfo) setAppInfo(appInfo);
    const resolvedAppInfo = appInfo || getAppInfo();
    if (prefs.themeSource) applyTheme(prefs.themeSource);

    // 1. Startup & Window
    const behTitle = document.createElement("div");
    behTitle.className = "group-title";
    behTitle.textContent = t.sectionBehavior;
    panel.appendChild(behTitle);

    const behGrp = document.createElement("div");
    behGrp.className = "settings-group";
    const addPrefToggle = (title, desc, checked, key) => {
      behGrp.appendChild(
        createSettingsToggleRow(
          title,
          desc,
          checked,
          async (nextVal) => {
            await shellApi.setAppPreferences({ [key]: nextVal });
            showToast(tr().saved, { kind: "ok" });
          },
          showToast,
        ).row,
      );
    };
    addPrefToggle(t.launchAtLogin, t.launchAtLoginDesc, Boolean(prefs.launchAtLogin), "launchAtLogin");
    addPrefToggle(t.minimizeToTray, t.minimizeToTrayDesc, prefs.minimizeToTray !== false, "minimizeToTray");
    addPrefToggle(t.showTopChrome, t.showTopChromeDesc, prefs.showTopChrome !== false, "showTopChrome");
    addPrefToggle(t.quickCaptureToggle, t.quickCaptureDesc, prefs.quickCaptureEnabled !== false, "quickCaptureEnabled");
    panel.appendChild(behGrp);

    // 1b. Desktop Notifications
    const notifTitle = document.createElement("div");
    notifTitle.className = "group-title";
    notifTitle.textContent = t.sectionNotifications;
    panel.appendChild(notifTitle);

    const notifGrp = document.createElement("div");
    notifGrp.className = "settings-group";
    const addNotifToggle = (title, desc, checked, key) => {
      notifGrp.appendChild(
        createSettingsToggleRow(
          title,
          desc,
          checked,
          async (nextVal) => {
            await shellApi.setAppPreferences({ [key]: nextVal });
            showToast(tr().saved, { kind: "ok" });
          },
          showToast,
        ).row,
      );
    };
    addNotifToggle(t.notifEnableTitle, t.notifEnableDesc, prefs.notificationsEnabled !== false, "notificationsEnabled");
    addNotifToggle(
      t.notifUnfocusedTitle,
      t.notifUnfocusedDesc,
      prefs.notifyOnlyWhenUnfocused !== false,
      "notifyOnlyWhenUnfocused",
    );
    addNotifToggle(t.notifApprovalsTitle, t.notifApprovalsDesc, prefs.notifyApprovals !== false, "notifyApprovals");
    addNotifToggle(t.notifAgentTitle, t.notifAgentDesc, prefs.notifyAgentEvents !== false, "notifyAgentEvents");
    addNotifToggle(t.notifMeetingsTitle, t.notifMeetingsDesc, prefs.notifyMeetings !== false, "notifyMeetings");
    addNotifToggle(
      t.notifWatchFolderTitle,
      t.notifWatchFolderDesc,
      prefs.notifyWatchFolder !== false,
      "notifyWatchFolder",
    );

    if (typeof shellApi.sendTestNotification === "function") {
      const testRow = document.createElement("div");
      testRow.className = "settings-row";
      const testCopy = document.createElement("div");
      testCopy.className = "row-copy";
      const testLbl = document.createElement("div");
      testLbl.className = "row-label";
      testLbl.textContent = t.notifTestTitle;
      const testSub = document.createElement("div");
      testSub.className = "row-sub";
      testSub.textContent = t.notifTestDesc;
      testCopy.appendChild(testLbl);
      testCopy.appendChild(testSub);
      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "compact";
      testBtn.textContent = t.notifTestBtn;
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        try {
          const ok = await shellApi.sendTestNotification();
          showToast(ok ? tr().notifTestSent : tr().notifTestUnavailable, { kind: ok ? "ok" : "err" });
        } finally {
          testBtn.disabled = false;
        }
      });
      testRow.appendChild(testCopy);
      testRow.appendChild(testBtn);
      notifGrp.appendChild(testRow);
    }
    panel.appendChild(notifGrp);

    // 2. Appearance & Language
    const appTitle = document.createElement("div");
    appTitle.className = "group-title";
    appTitle.textContent = t.sectionAppearance;
    panel.appendChild(appTitle);

    const appGrp = document.createElement("div");
    appGrp.className = "settings-group";

    const themeRow = document.createElement("div");
    themeRow.className = "settings-row";
    const themeCopy = document.createElement("div");
    themeCopy.className = "row-copy";
    const themeLbl = document.createElement("div");
    themeLbl.className = "row-label";
    themeLbl.textContent = t.themeLabel;
    const themeSub = document.createElement("div");
    themeSub.className = "row-sub";
    themeSub.textContent = t.themeDesc;
    themeCopy.appendChild(themeLbl);
    themeCopy.appendChild(themeSub);

    const themeSeg = createSegmentedControl(
      [
        { value: "system", label: t.themeSystem },
        { value: "light", label: t.themeLight },
        { value: "dark", label: t.themeDark },
      ],
      prefs.themeSource || getThemeSource(),
      async (nextTheme) => {
        applyTheme(nextTheme);
        await shellApi.setAppPreferences({ themeSource: nextTheme });
        showToast(tr().saved, { kind: "ok" });
      },
      showToast,
    );
    themeRow.appendChild(themeCopy);
    themeRow.appendChild(themeSeg);
    appGrp.appendChild(themeRow);

    const langRow = document.createElement("div");
    langRow.className = "settings-row";
    const langCopy = document.createElement("div");
    langCopy.className = "row-copy";
    const langLbl = document.createElement("div");
    langLbl.className = "row-label";
    langLbl.textContent = t.langLabel;
    const langSub = document.createElement("div");
    langSub.className = "row-sub";
    langSub.textContent = t.langDesc;
    langCopy.appendChild(langLbl);
    langCopy.appendChild(langSub);

    const langSeg = createSegmentedControl(
      [
        { value: "auto", label: t.langAuto },
        { value: "zh", label: t.langZh },
        { value: "en", label: t.langEn },
      ],
      getLocalePref(),
      async (nextLang) => {
        setLocalePreference(nextLang);
      },
      showToast,
    );
    langRow.appendChild(langCopy);
    langRow.appendChild(langSeg);
    appGrp.appendChild(langRow);
    panel.appendChild(appGrp);

    // 3. Keyboard Shortcuts Reference
    const scTitle = document.createElement("div");
    scTitle.className = "group-title";
    scTitle.textContent = t.sectionShortcuts;
    panel.appendChild(scTitle);

    const scGrp = document.createElement("div");
    scGrp.className = "settings-group";
    const scGrid = document.createElement("div");
    scGrid.className = "shortcut-grid";
    const isMac = !(resolvedAppInfo && resolvedAppInfo.platform && resolvedAppInfo.platform !== "darwin");
    const mod = isMac ? "⌘" : "Ctrl+";
    const shortcuts = [
      [t.scQuickCapture, isMac ? "⌥Space" : "Alt+Space"],
      [t.scPrefs, `${mod},`],
      [t.scSwitcher, `${mod}⇧S`],
      [t.scQuick, `${mod}1–9`],
      [t.scFind, `${mod}F`],
      [t.scNav, `${mod}[ / ]`],
      [t.scReload, `${mod}R / ⇧R`],
      [t.scZoom, `${mod}+ / - / 0`],
      [t.scBack, "Esc"],
    ];
    for (const [desc, keyStr] of shortcuts) {
      const cell = document.createElement("div");
      cell.className = "shortcut-cell";
      const lbl = document.createElement("span");
      lbl.textContent = desc;
      const k = document.createElement("kbd");
      k.textContent = keyStr;
      cell.appendChild(lbl);
      cell.appendChild(k);
      scGrid.appendChild(cell);
    }
    scGrp.appendChild(scGrid);
    panel.appendChild(scGrp);

    // 3b. Desktop Updates
    if (typeof shellApi.getUpdateState === "function") {
      const updTitle = document.createElement("div");
      updTitle.className = "group-title";
      updTitle.textContent = t.sectionUpdates;
      panel.appendChild(updTitle);

      const updGrp = document.createElement("div");
      updGrp.className = "settings-group";

      updGrp.appendChild(
        createSettingsToggleRow(
          t.autoUpdateToggle,
          t.autoUpdateDesc,
          prefs.autoUpdateEnabled !== false,
          async (nextVal) => {
            await shellApi.setAppPreferences({ autoUpdateEnabled: nextVal });
            setUpdateState(await shellApi.getUpdateState().catch(() => getUpdateState()));
            syncUpdateRowDom();
            showToast(tr().saved, { kind: "ok" });
          },
          showToast,
        ).row,
      );
      updGrp.appendChild(
        createSettingsToggleRow(
          t.offlineModeToggle,
          t.offlineModeDesc,
          Boolean(prefs.offlineMode),
          async (nextVal) => {
            await shellApi.setAppPreferences({ offlineMode: nextVal });
            setUpdateState(await shellApi.getUpdateState().catch(() => getUpdateState()));
            syncUpdateRowDom();
            showToast(tr().saved, { kind: "ok" });
          },
          showToast,
        ).row,
      );

      setUpdateState(await shellApi.getUpdateState().catch(() => getUpdateState()));
      const updRow = document.createElement("div");
      updRow.className = "settings-row";
      const updCopy = document.createElement("div");
      updCopy.className = "row-copy";
      const updLbl = document.createElement("div");
      updLbl.className = "row-label tabular";
      updLbl.textContent = `${t.version}${resolvedAppInfo ? ` v${resolvedAppInfo.version}` : ""}`;
      const updSub = document.createElement("div");
      updSub.className = "row-sub tabular";
      updateStatusSubEl = updSub;
      updCopy.appendChild(updLbl);
      updCopy.appendChild(updSub);

      const updBtn = document.createElement("button");
      updBtn.type = "button";
      updBtn.className = "compact";
      updateActionBtnEl = updBtn;
      updBtn.addEventListener("click", async () => {
        const st = getUpdateState();
        try {
          if (st && st.status === "downloaded") {
            const res = await shellApi.installUpdate();
            if (res && res.deferred) showToast(tr().updateStatusDeferredRecording, { kind: "warn" });
          } else if (st && st.status === "available") {
            await shellApi.downloadUpdate();
          } else {
            await shellApi.checkForUpdates();
          }
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        }
      });
      syncUpdateRowDom();

      updRow.appendChild(updCopy);
      updRow.appendChild(updBtn);
      updGrp.appendChild(updRow);
      panel.appendChild(updGrp);
    }

    // 4. About & Maintenance
    const aboutTitle = document.createElement("div");
    aboutTitle.className = "group-title";
    aboutTitle.textContent = t.sectionAbout;
    panel.appendChild(aboutTitle);

    const aboutGrp = document.createElement("div");
    aboutGrp.className = "settings-group";

    if (resolvedAppInfo) {
      const verRow = document.createElement("div");
      verRow.className = "settings-row";
      const verKey = document.createElement("span");
      verKey.className = "row-label";
      verKey.textContent = t.version;
      const verVal = document.createElement("span");
      verVal.className = "row-sub tabular";
      verVal.style.marginTop = "0";
      verVal.textContent = `v${resolvedAppInfo.version}`;
      verRow.appendChild(verKey);
      verRow.appendChild(verVal);
      aboutGrp.appendChild(verRow);
    }

    if (typeof shellApi.getFileCacheStats === "function") {
      const cacheStats = await shellApi.getFileCacheStats().catch(() => null);
      if (cacheStats) {
        const cacheRow = document.createElement("div");
        cacheRow.className = "settings-row";
        const cacheCopy = document.createElement("div");
        cacheCopy.className = "row-copy";
        const cacheLbl = document.createElement("div");
        cacheLbl.className = "row-label";
        cacheLbl.textContent = t.localFileCache;
        const cacheSub = document.createElement("div");
        cacheSub.className = "row-sub tabular";
        cacheSub.textContent = formatFileCacheStatsText(cacheStats);
        cacheCopy.appendChild(cacheLbl);
        cacheCopy.appendChild(cacheSub);
        cacheRow.appendChild(cacheCopy);

        if (typeof shellApi.clearFileCache === "function") {
          const clearBtn = document.createElement("button");
          clearBtn.type = "button";
          clearBtn.className = "compact";
          clearBtn.textContent = t.localFileCacheClear;
          clearBtn.disabled = cacheStats.fileCount === 0;
          clearBtn.addEventListener("click", async () => {
            clearBtn.disabled = true;
            try {
              await shellApi.clearFileCache();
              const nextStats = await shellApi.getFileCacheStats().catch(() => ({
                fileCount: 0,
                totalBytes: 0,
                maxBytes: cacheStats.maxBytes,
              }));
              cacheSub.textContent = formatFileCacheStatsText(nextStats);
              showToast(tr().localFileCacheCleared, { kind: "ok" });
            } catch (err) {
              clearBtn.disabled = false;
              showToast(humanizeError(err), { kind: "err" });
            }
          });
          cacheRow.appendChild(clearBtn);
        }
        aboutGrp.appendChild(cacheRow);
      }
    }

    const diagRow = document.createElement("div");
    diagRow.className = "settings-row";
    const diagBtns = document.createElement("div");
    diagBtns.className = "row-actions";
    diagBtns.style.width = "100%";
    diagBtns.style.justifyContent = "flex-end";

    if (typeof shellApi.openDataDir === "function") {
      const openDirBtn = document.createElement("button");
      openDirBtn.type = "button";
      openDirBtn.className = "compact";
      openDirBtn.appendChild(createSvgIcon("folder", "sm"));
      openDirBtn.appendChild(document.createTextNode(t.openDataDir));
      openDirBtn.addEventListener("click", async () => {
        try {
          await shellApi.openDataDir();
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        }
      });
      diagBtns.appendChild(openDirBtn);
    }

    if (typeof shellApi.exportDiagnostics === "function") {
      const expBtn = document.createElement("button");
      expBtn.type = "button";
      expBtn.className = "compact";
      expBtn.textContent = t.exportDiagnostics;
      expBtn.addEventListener("click", async () => {
        expBtn.disabled = true;
        try {
          const res = await shellApi.exportDiagnostics();
          if (res && !res.canceled) showToast(tr().exportSuccess, { kind: "ok" });
        } catch (err) {
          showToast(humanizeError(err), { kind: "err" });
        } finally {
          expBtn.disabled = false;
        }
      });
      diagBtns.appendChild(expBtn);
    }

    diagRow.appendChild(diagBtns);
    aboutGrp.appendChild(diagRow);
    panel.appendChild(aboutGrp);

    if (resolvedAppInfo && (resolvedAppInfo.hostname || resolvedAppInfo.deviceId || resolvedAppInfo.platform)) {
      panel.appendChild(
        createL2Disclosure(t.l2DeviceDetails, (body) => {
          const techKv = document.createElement("div");
          techKv.className = "diag-kv";
          appendKvRow(techKv, t.version, `v${resolvedAppInfo.version} (${resolvedAppInfo.platform}/${resolvedAppInfo.arch})`, {
            mono: true,
          });
          if (resolvedAppInfo.hostname) appendKvRow(techKv, t.hostname, resolvedAppInfo.hostname, { mono: true });
          if (resolvedAppInfo.deviceId) appendKvRow(techKv, t.deviceId, resolvedAppInfo.deviceId, { mono: true });
          body.appendChild(techKv);
        }),
      );
    }

    if (typeof shellApi.getDiagnostics === "function") {
      const diagSnap = await shellApi.getDiagnostics().catch(() => null);
      const events = diagSnap && Array.isArray(diagSnap.recentEvents) ? diagSnap.recentEvents : [];
      if (events.length > 0) {
        const details = document.createElement("details");
        details.className = "fold-section";
        const summary = document.createElement("summary");
        summary.className = "tabular";
        summary.appendChild(createSvgIcon("chevron-down", "sm"));
        summary.appendChild(document.createTextNode(`${t.recentEventsLabel} (${events.length})`));
        details.appendChild(summary);

        const list = document.createElement("div");
        list.className = "diag-events-list";
        for (const ev of events.slice(-8).reverse()) {
          const r = document.createElement("div");
          r.className = "diag-event-row";
          const dot = document.createElement("span");
          dot.className = ev.level === "error" ? "dot err" : ev.level === "warn" ? "dot warn" : "dot dev";
          const tm = document.createElement("span");
          tm.className = "diag-event-time mono";
          tm.textContent = formatDateShort(ev.timestamp);
          const msg = document.createElement("span");
          msg.className = "diag-event-msg";
          msg.textContent = `[${ev.category}] ${ev.message}`;
          r.appendChild(dot);
          r.appendChild(tm);
          r.appendChild(msg);
          list.appendChild(r);
        }
        details.appendChild(list);
        panel.appendChild(details);
      }
    }
  }

  function switchPrefTab(tabName) {
    const valid = PREF_NAV_ITEMS.some((i) => i.id === tabName) ? tabName : "servers";
    activePrefTab = valid;
    for (const btn of document.querySelectorAll("#prefs-nav .prefs-nav-btn")) {
      const isSel = btn.getAttribute("data-tab") === valid;
      btn.setAttribute("aria-selected", String(isSel));
    }
    for (const item of PREF_NAV_ITEMS) {
      const el = document.getElementById(`prefs-panel-${item.id}`);
      if (el) el.classList.toggle("hidden", item.id !== valid);
    }
    const contentEl = document.getElementById("prefs-content");
    if (contentEl) contentEl.scrollTop = 0;

    if (valid === "servers") void renderPrefsServersPanel();
    else if (valid === "capabilities") void renderPrefsCapabilitiesPanel();
    else if (valid === "engines") void renderPrefsEnginesPanel(false);
    else if (valid === "companion") void renderPrefsCompanionPanel();
    else if (valid === "general") void renderPrefsGeneralPanel();
  }

  async function initPreferencesView(initialTab) {
    showOnly(viewPreferences, "preferences");
    setPendingDeleteServerId(null);
    if (initialTab && PREF_NAV_ITEMS.some((i) => i.id === initialTab)) {
      activePrefTab = initialTab;
    }
    buildPrefsNav();

    const verEl = document.getElementById("prefs-sidebar-ver");
    const cachedAppInfo = getAppInfo();
    if (cachedAppInfo && verEl) {
      verEl.textContent = `FDBase v${cachedAppInfo.version}`;
    } else if (shellApi && verEl) {
      void shellApi
        .getAppInfo()
        .then((info) => {
          setAppInfo(info);
          if (info && info.platform && info.platform !== "darwin") {
            document.body.classList.add("platform-nonmac");
          }
          verEl.textContent = info ? `FDBase v${info.version}` : "";
        })
        .catch(() => {});
    }

    switchPrefTab(activePrefTab);
  }

  return {
    buildPrefsNav,
    switchPrefTab,
    initPreferencesView,
    renderPrefsServersPanel,
    syncUpdateRowDom,
    getActivePrefTab: () => activePrefTab,
    setExpandedPrefServerId: (id) => {
      expandedPrefServerId = id;
    },
  };
}
