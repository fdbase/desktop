(() => {
  const shellApi = window.fdbaseShell;
  const isZh = (navigator.language || "").toLowerCase().startsWith("zh");

  const t = isZh
    ? {
        launcherTitle: "连接工作台",
        connect: "连接",
        connecting: "连接中…",
        probing: "正在探活…",
        unreachable: "无法连接服务器",
        upgradeRequired: "桌面端版本过低，需升级后连接",
        openLocal: "直接进入",
        deleteAria: "移除服务器",
        confirmRemove: "确认移除",
        preferences: "偏好设置",
        pairTitle: "确认配对服务器",
        pairOrg: "组织",
        pairUser: "账号",
        pairOrigin: "服务器地址",
        pairCode: "配对码",
        pairFp: "证书指纹",
        pairConnecting: "正在完成配对…",
        cancel: "取消",
        trustAndConnect: "信任并连接",
        offlineTitle: "连接已断开",
        offlineServer: "目标服务器",
        offlineError: "错误原因",
        offlineRetrying: "每 3 秒自动重连…",
        offlineRecovered: "服务已恢复，正在进入…",
        switchServer: "切换服务器",
        retry: "立即重试",
        prefsTitle: "桌面偏好设置",
        done: "完成",
        connectServer: "连接服务器",
        tabServers: "服务器",
        tabCapabilities: "本机能力",
        tabCompanion: "本机引擎与伴侣",
        tabApp: "应用",
        aliasPlaceholder: "别名",
        envNone: "默认",
        envProd: "生产",
        envPersonal: "个人",
        envDev: "开发",
        trustStandard: "Standard（原生确认）",
        trustTrusted: "Trusted",
        noServers: "尚未连接服务器",
        reverseWsToggle: "本机算力连接（Reverse WS）",
        groupFiles: "本机文件只读",
        groupBrowser: "浏览器自动化",
        groupCli: "本机 CLI 引擎",
        groupModel: "本机模型桥接",
        allowedRoots: "授权工作目录",
        addDirectory: "添加目录…",
        noRoots: "未授权目录",
        detectedHarnesses: "已探测本机引擎",
        companionMode: "Companion 绑定模式",
        followActive: "跟随当前激活服务器",
        lockedServer: "固定绑定服务器",
        syncNow: "立即同步",
        unsync: "取消同步",
        launchAtLogin: "开机自动启动",
        minimizeToTray: "关闭窗口时最小化到托盘",
        version: "版本",
        hostname: "主机名",
        deviceId: "设备 ID",
        ready: "就绪",
        available: "已安装",
      }
    : {
        launcherTitle: "Connect FDBase",
        connect: "Connect",
        connecting: "Connecting…",
        probing: "Probing…",
        unreachable: "Server unreachable",
        upgradeRequired: "Desktop upgrade required by server",
        openLocal: "Open",
        deleteAria: "Remove server",
        confirmRemove: "Confirm Remove",
        preferences: "Preferences",
        pairTitle: "Confirm Server Pairing",
        pairOrg: "Organization",
        pairUser: "Account",
        pairOrigin: "Origin",
        pairCode: "Code",
        pairFp: "Fingerprint",
        pairConnecting: "Completing pairing…",
        cancel: "Cancel",
        trustAndConnect: "Trust & Connect",
        offlineTitle: "Server Unreachable",
        offlineServer: "Server",
        offlineError: "Reason",
        offlineRetrying: "Retrying every 3s…",
        offlineRecovered: "Reconnected, opening…",
        switchServer: "Switch Server",
        retry: "Retry",
        prefsTitle: "Desktop Preferences",
        done: "Done",
        connectServer: "Connect",
        tabServers: "Servers",
        tabCapabilities: "Local Capabilities",
        tabCompanion: "Harnesses & Companion",
        tabApp: "App",
        aliasPlaceholder: "Alias",
        envNone: "Default",
        envProd: "Prod",
        envPersonal: "Personal",
        envDev: "Dev",
        trustStandard: "Standard (Native HITL)",
        trustTrusted: "Trusted",
        noServers: "No servers configured",
        reverseWsToggle: "Local Compute Connection (Reverse WS)",
        groupFiles: "Local Files (Read-Only)",
        groupBrowser: "Browser Automation",
        groupCli: "Local CLI Agents",
        groupModel: "Local Model Bridge",
        allowedRoots: "Allowed Directories",
        addDirectory: "Add Directory…",
        noRoots: "No allowed directories",
        detectedHarnesses: "Detected Local Harnesses",
        companionMode: "Companion Sync Mode",
        followActive: "Follow active server",
        lockedServer: "Lock to server",
        syncNow: "Sync Now",
        unsync: "Unsync",
        launchAtLogin: "Launch at login",
        minimizeToTray: "Minimize to tray on close",
        version: "Version",
        hostname: "Hostname",
        deviceId: "Device ID",
        ready: "Ready",
        available: "Installed",
      };

  const shellMain = document.getElementById("shell-main");
  const viewLauncher = document.getElementById("view-launcher");
  const viewPair = document.getElementById("view-pair");
  const viewOffline = document.getElementById("view-offline");
  const viewPreferences = document.getElementById("view-preferences");

  const urlInput = document.getElementById("server-url");
  const connectForm = document.getElementById("connect-form");
  const connectBtn = document.getElementById("connect-btn");
  const probeStatus = document.getElementById("probe-status");
  const probeDot = document.getElementById("probe-dot");
  const probeText = document.getElementById("probe-text");
  const localShortcut = document.getElementById("local-shortcut");
  const localShortcutLabel = document.getElementById("local-shortcut-label");
  const localShortcutBtn = document.getElementById("local-shortcut-btn");
  const serversSection = document.getElementById("servers-section");

  let probeTimer = null;
  let probeSeq = 0;
  let lastProbe = null;
  let savedServers = [];
  let offlineTimer = null;
  let pendingDeleteServerId = null;
  let activePrefTab = "servers";
  let selectedCapServerId = null;

  function applyLocale() {
    document.getElementById("launcher-title").textContent = t.launcherTitle;
    document.getElementById("open-prefs-btn").textContent = t.preferences;
    connectBtn.textContent = t.connect;
    localShortcutBtn.textContent = t.openLocal;
    document.getElementById("pair-title").textContent = t.pairTitle;
    document.getElementById("pair-cancel-btn").textContent = t.cancel;
    document.getElementById("pair-confirm-btn").textContent = t.trustAndConnect;
    document.getElementById("offline-title").textContent = t.offlineTitle;
    document.getElementById("offline-prefs-btn").textContent = t.preferences;
    document.getElementById("offline-switch-btn").textContent = t.switchServer;
    document.getElementById("offline-retry-btn").textContent = t.retry;
    document.getElementById("prefs-title").textContent = t.prefsTitle;
    document.getElementById("prefs-back-btn").textContent = t.done;
    document.getElementById("prefs-launcher-btn").textContent = t.connectServer;

    const tabLabels = {
      servers: t.tabServers,
      capabilities: t.tabCapabilities,
      companion: t.tabCompanion,
      app: t.tabApp,
    };
    for (const btn of document.querySelectorAll("#prefs-tabs .tab-btn")) {
      const key = btn.getAttribute("data-tab");
      if (key && tabLabels[key]) {
        btn.textContent = tabLabels[key];
      }
    }
  }

  function showOnly(target) {
    for (const el of [viewLauncher, viewPair, viewOffline, viewPreferences]) {
      el.classList.toggle("hidden", el !== target);
    }
    shellMain.classList.toggle("prefs-mode", target === viewPreferences);
    if (target !== viewOffline && offlineTimer !== null) {
      clearInterval(offlineTimer);
      offlineTimer = null;
    }
  }

  function normalizeInputUrl(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return "";
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return trimmed;
    const lower = trimmed.toLowerCase();
    const isLoopback =
      lower.startsWith("127.0.0.1") ||
      lower.startsWith("localhost") ||
      lower.startsWith("[::1]");
    return `${isLoopback ? "http" : "https"}://${trimmed}`;
  }

  function setProbeState(kind, text) {
    if (!text) {
      probeStatus.classList.add("hidden");
      return;
    }
    probeStatus.classList.remove("hidden");
    probeDot.className = `dot${kind ? ` ${kind}` : ""}`;
    probeText.textContent = text;
  }

  function deriveName(url, probe) {
    if (probe && probe.brandName && probe.brandName !== "FDBase") return probe.brandName;
    try {
      return new URL(url).host;
    } catch {
      return url;
    }
  }

  function displayServerTitle(srv) {
    return srv.alias || (srv.brandName && srv.brandName !== "FDBase" ? srv.brandName : srv.name);
  }

  function renderServers(servers) {
    savedServers = Array.isArray(servers) ? servers : [];
    serversSection.textContent = "";
    if (savedServers.length === 0) {
      serversSection.classList.add("hidden");
      return;
    }
    serversSection.classList.remove("hidden");

    for (const srv of savedServers) {
      const row = document.createElement("div");
      row.className = "list-row";

      const mainBtn = document.createElement("button");
      mainBtn.type = "button";
      mainBtn.className = "row-main";
      mainBtn.addEventListener("click", () => {
        if (!shellApi) return;
        void shellApi.switchServer(srv.id);
      });

      const titleLine = document.createElement("span");
      titleLine.className = "row-title-line";
      if (srv.envColor) {
        const dot = document.createElement("span");
        dot.className = `dot ${srv.envColor}`;
        titleLine.appendChild(dot);
      }
      const title = document.createElement("span");
      title.className = "row-title";
      title.textContent = displayServerTitle(srv);
      titleLine.appendChild(title);

      const meta = document.createElement("span");
      meta.className = "row-meta";
      meta.textContent = srv.serverVersion ? `${srv.url} · ${srv.serverVersion}` : srv.url;

      mainBtn.appendChild(titleLine);
      mainBtn.appendChild(meta);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      if (pendingDeleteServerId === srv.id) {
        delBtn.className = "compact danger";
        delBtn.textContent = t.confirmRemove;
        delBtn.addEventListener("click", async () => {
          if (!shellApi) return;
          pendingDeleteServerId = null;
          await shellApi.removeServer(srv.id);
          await refreshLauncherData();
        });
      } else {
        delBtn.className = "icon-btn";
        delBtn.setAttribute("aria-label", t.deleteAria);
        delBtn.textContent = "×";
        delBtn.addEventListener("click", () => {
          pendingDeleteServerId = srv.id;
          renderServers(savedServers);
        });
      }

      row.appendChild(mainBtn);
      row.appendChild(delBtn);
      serversSection.appendChild(row);
    }
  }

  async function runProbe(rawUrl) {
    if (!shellApi) return null;
    const normalized = normalizeInputUrl(rawUrl);
    if (!normalized) {
      lastProbe = null;
      setProbeState("", "");
      return null;
    }

    const seq = ++probeSeq;
    setProbeState("", t.probing);
    try {
      const res = await shellApi.probeServer(normalized);
      if (seq !== probeSeq) return res;
      lastProbe = res;
      if (res && res.reachable && res.healthy) {
        if (res.versionSkew === "upgrade_required") {
          setProbeState("err", `${t.upgradeRequired}${res.minDesktopVersion ? ` (>= ${res.minDesktopVersion})` : ""}`);
          return res;
        }
        const parts = [res.brandName || deriveName(res.url, res)];
        if (res.version) parts.push(res.version);
        parts.push(`${res.latencyMs}ms`);
        setProbeState(res.versionSkew === "upgrade_recommended" ? "warn" : "ok", parts.join(" · "));
      } else {
        setProbeState("err", (res && res.error) || t.unreachable);
      }
      return res;
    } catch (err) {
      if (seq === probeSeq) {
        lastProbe = null;
        setProbeState("err", err instanceof Error ? err.message : t.unreachable);
      }
      return null;
    }
  }

  async function connectTarget(rawUrl, knownProbe) {
    if (!shellApi) return;
    const normalized = normalizeInputUrl(rawUrl);
    if (!normalized) return;

    connectBtn.disabled = true;
    connectBtn.textContent = t.connecting;
    try {
      const probe =
        knownProbe && knownProbe.url === normalized && knownProbe.healthy
          ? knownProbe
          : await runProbe(normalized);
      if (!probe || !probe.reachable || !probe.healthy) {
        return;
      }
      if (probe.versionSkew === "upgrade_required") {
        return;
      }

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
    } finally {
      connectBtn.disabled = false;
      connectBtn.textContent = t.connect;
    }
  }

  async function refreshLauncherData() {
    if (!shellApi) return;
    const [servers, localCandidates] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.detectLocalDevServers().catch(() => []),
    ]);
    renderServers(servers);

    const firstLocal = Array.isArray(localCandidates) ? localCandidates[0] : null;
    if (firstLocal && !servers.some((s) => s.url === firstLocal.url)) {
      localShortcut.classList.remove("hidden");
      const label = [firstLocal.brandName || "Local FDBase", firstLocal.url];
      if (firstLocal.version) label.push(firstLocal.version);
      localShortcutLabel.textContent = label.join(" · ");
      localShortcutBtn.onclick = () => {
        void connectTarget(firstLocal.url, {
          reachable: true,
          healthy: true,
          url: firstLocal.url,
          brandName: firstLocal.brandName,
          version: firstLocal.version,
          latencyMs: firstLocal.latencyMs,
        });
      };
    } else {
      localShortcut.classList.add("hidden");
    }
  }

  function appendKvRow(container, key, value) {
    const row = document.createElement("div");
    row.className = "kv-row";
    const k = document.createElement("span");
    k.className = "kv-key";
    k.textContent = key;
    const v = document.createElement("span");
    v.className = "kv-val";
    v.textContent = value;
    row.appendChild(k);
    row.appendChild(v);
    container.appendChild(row);
  }

  async function initPairView() {
    showOnly(viewPair);
    if (!shellApi) return;
    const pending = await shellApi.getPendingPair();
    const kv = document.getElementById("pair-kv");
    const statusEl = document.getElementById("pair-status");
    const dotEl = document.getElementById("pair-dot");
    const textEl = document.getElementById("pair-text");
    kv.textContent = "";
    statusEl.classList.add("hidden");

    if (!pending) {
      await initLauncherView();
      return;
    }

    if (pending.preview && pending.preview.orgName) {
      appendKvRow(kv, t.pairOrg, pending.preview.orgName);
    }
    if (pending.preview && pending.preview.username) {
      const userText = pending.preview.displayName
        ? `${pending.preview.displayName} (@${pending.preview.username})`
        : `@${pending.preview.username}`;
      appendKvRow(kv, t.pairUser, userText);
    }
    appendKvRow(kv, t.pairOrigin, pending.origin);
    if (pending.code) appendKvRow(kv, t.pairCode, pending.code);
    if (pending.fingerprint) appendKvRow(kv, t.pairFp, pending.fingerprint);

    if (pending.previewError) {
      statusEl.classList.remove("hidden");
      dotEl.className = "dot warn";
      textEl.textContent = pending.previewError;
    }

    const confirmBtn = document.getElementById("pair-confirm-btn");
    document.getElementById("pair-cancel-btn").onclick = async () => {
      await shellApi.cancelPair();
      await initLauncherView();
    };
    confirmBtn.onclick = async () => {
      confirmBtn.disabled = true;
      statusEl.classList.remove("hidden");
      dotEl.className = "dot";
      textEl.textContent = t.pairConnecting;
      try {
        await shellApi.confirmPair();
      } catch (err) {
        dotEl.className = "dot err";
        textEl.textContent = err instanceof Error ? err.message : String(err);
      } finally {
        confirmBtn.disabled = false;
      }
    };
  }

  async function initOfflineView() {
    showOnly(viewOffline);
    if (!shellApi) return;
    const state = await shellApi.getOfflineState();
    const kv = document.getElementById("offline-kv");
    const offlineDot = document.getElementById("offline-dot");
    const offlineText = document.getElementById("offline-text");
    kv.textContent = "";

    if (!state) {
      await initLauncherView();
      return;
    }

    appendKvRow(kv, t.offlineServer, state.serverUrl);
    if (state.errorDescription) {
      appendKvRow(kv, t.offlineError, state.errorDescription);
    }
    offlineDot.className = "dot err";
    offlineText.textContent = t.offlineRetrying;

    const tryReconnect = async () => {
      const probe = await shellApi.probeServer(state.serverUrl).catch(() => null);
      if (probe && probe.reachable && probe.healthy) {
        offlineDot.className = "dot ok";
        offlineText.textContent = t.offlineRecovered;
        if (offlineTimer !== null) {
          clearInterval(offlineTimer);
          offlineTimer = null;
        }
        await shellApi.retryActiveServer();
      }
    };

    document.getElementById("offline-retry-btn").onclick = () => {
      void tryReconnect();
    };
    document.getElementById("offline-switch-btn").onclick = () => {
      void initLauncherView();
    };
    document.getElementById("offline-prefs-btn").onclick = () => {
      void initPreferencesView();
    };

    offlineTimer = setInterval(() => {
      void tryReconnect();
    }, 3000);
  }

  // --- Domain A: Offline-Accessible Desktop Preferences ---

  function createToggleRow(labelText, checked, onChange) {
    const row = document.createElement("div");
    row.className = "toggle-row";
    const label = document.createElement("label");
    label.textContent = labelText;
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = Boolean(checked);
    checkbox.addEventListener("change", () => {
      void onChange(checkbox.checked, checkbox);
    });
    row.appendChild(label);
    row.appendChild(checkbox);
    return row;
  }

  async function renderPrefsServersPanel() {
    const panel = document.getElementById("prefs-panel-servers");
    panel.textContent = "";
    if (!shellApi) return;

    const servers = await shellApi.listServers().catch(() => []);
    savedServers = servers;
    if (servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-line";
      empty.textContent = t.noServers;
      panel.appendChild(empty);
      return;
    }

    for (const srv of servers) {
      const row = document.createElement("div");
      row.className = "list-row";

      const left = document.createElement("div");
      left.style.minWidth = "0";
      left.style.flex = "1";

      const titleLine = document.createElement("div");
      titleLine.className = "row-title-line";
      if (srv.envColor) {
        const dot = document.createElement("span");
        dot.className = `dot ${srv.envColor}`;
        titleLine.appendChild(dot);
      }
      const nameSpan = document.createElement("span");
      nameSpan.className = "row-title";
      nameSpan.textContent = displayServerTitle(srv);
      titleLine.appendChild(nameSpan);

      const urlSpan = document.createElement("div");
      urlSpan.className = "row-meta";
      urlSpan.textContent = srv.url;
      left.appendChild(titleLine);
      left.appendChild(urlSpan);

      const controls = document.createElement("div");
      controls.className = "pref-controls";

      const aliasInput = document.createElement("input");
      aliasInput.type = "text";
      aliasInput.className = "inline-field";
      aliasInput.placeholder = t.aliasPlaceholder;
      aliasInput.value = srv.alias || "";
      aliasInput.addEventListener("change", async () => {
        await shellApi.updateServer(srv.id, { alias: aliasInput.value.trim() || null });
        await renderPrefsServersPanel();
      });

      const envSelect = document.createElement("select");
      envSelect.className = "inline-select";
      for (const [val, label] of [
        ["", t.envNone],
        ["prod", t.envProd],
        ["personal", t.envPersonal],
        ["dev", t.envDev],
      ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = label;
        opt.selected = (srv.envColor || "") === val;
        envSelect.appendChild(opt);
      }
      envSelect.addEventListener("change", async () => {
        await shellApi.updateServer(srv.id, {
          envColor: envSelect.value ? envSelect.value : null,
        });
        await renderPrefsServersPanel();
      });

      const trustSelect = document.createElement("select");
      trustSelect.className = "inline-select";
      for (const [val, label] of [
        ["standard", t.trustStandard],
        ["trusted", t.trustTrusted],
      ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = label;
        opt.selected = (srv.trustLevel || "standard") === val;
        trustSelect.appendChild(opt);
      }
      trustSelect.addEventListener("change", async () => {
        await shellApi.updateServer(srv.id, { trustLevel: trustSelect.value });
        await renderPrefsServersPanel();
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      if (pendingDeleteServerId === srv.id) {
        delBtn.className = "compact danger";
        delBtn.textContent = t.confirmRemove;
        delBtn.addEventListener("click", async () => {
          pendingDeleteServerId = null;
          await shellApi.removeServer(srv.id);
          await renderPrefsServersPanel();
        });
      } else {
        delBtn.className = "icon-btn";
        delBtn.textContent = "×";
        delBtn.setAttribute("aria-label", t.deleteAria);
        delBtn.addEventListener("click", () => {
          pendingDeleteServerId = srv.id;
          void renderPrefsServersPanel();
        });
      }

      controls.appendChild(aliasInput);
      controls.appendChild(envSelect);
      controls.appendChild(trustSelect);
      controls.appendChild(delBtn);

      row.appendChild(left);
      row.appendChild(controls);
      panel.appendChild(row);
    }
  }

  async function renderPrefsCapabilitiesPanel() {
    const panel = document.getElementById("prefs-panel-capabilities");
    panel.textContent = "";
    if (!shellApi) return;

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    if (servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-line";
      empty.textContent = t.noServers;
      panel.appendChild(empty);
      return;
    }

    if (!selectedCapServerId || !servers.some((s) => s.id === selectedCapServerId)) {
      selectedCapServerId = (active && active.id) || servers[0].id;
    }

    const selectRow = document.createElement("div");
    selectRow.className = "form-row";
    selectRow.style.marginBottom = "12px";
    const srvSelect = document.createElement("select");
    for (const srv of servers) {
      const opt = document.createElement("option");
      opt.value = srv.id;
      opt.textContent = `${displayServerTitle(srv)} (${srv.url})`;
      opt.selected = srv.id === selectedCapServerId;
      srvSelect.appendChild(opt);
    }
    srvSelect.addEventListener("change", () => {
      selectedCapServerId = srvSelect.value;
      void renderPrefsCapabilitiesPanel();
    });
    selectRow.appendChild(srvSelect);
    panel.appendChild(selectRow);

    const cfg = await shellApi.getServerCapabilities(selectedCapServerId).catch(() => null);
    if (!cfg) return;

    panel.appendChild(
      createToggleRow(
        `${t.reverseWsToggle} (${cfg.wsState})`,
        cfg.computeEnabled,
        async (enabled) => {
          await shellApi.setServerComputeEnabled(selectedCapServerId, enabled);
          await renderPrefsCapabilitiesPanel();
        },
      ),
    );

    const groups = cfg.localCapabilities || {};
    const groupItems = [
      ["localFiles", t.groupFiles],
      ["browserAutomation", t.groupBrowser],
      ["localCliAgents", t.groupCli],
      ["localModelBridge", t.groupModel],
    ];
    for (const [key, label] of groupItems) {
      panel.appendChild(
        createToggleRow(label, Boolean(groups[key]), async (nextVal, inputEl) => {
          try {
            const updated = await shellApi.setServerLocalCapabilities(selectedCapServerId, {
              [key]: nextVal,
            });
            inputEl.checked = Boolean(updated[key]);
          } catch {
            inputEl.checked = Boolean(groups[key]);
          }
        }),
      );
    }

    const rootsHeader = document.createElement("div");
    rootsHeader.className = "list-row";
    rootsHeader.style.marginTop = "12px";
    const rootsTitle = document.createElement("span");
    rootsTitle.className = "row-title";
    rootsTitle.textContent = t.allowedRoots;
    const addRootBtn = document.createElement("button");
    addRootBtn.type = "button";
    addRootBtn.className = "compact";
    addRootBtn.textContent = t.addDirectory;
    addRootBtn.addEventListener("click", async () => {
      await shellApi.selectServerAllowedRoot(selectedCapServerId);
      await renderPrefsCapabilitiesPanel();
    });
    rootsHeader.appendChild(rootsTitle);
    rootsHeader.appendChild(addRootBtn);
    panel.appendChild(rootsHeader);

    const roots = Array.isArray(cfg.allowedRoots) ? cfg.allowedRoots : [];
    if (roots.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-line";
      empty.textContent = t.noRoots;
      panel.appendChild(empty);
    } else {
      for (const rootPath of roots) {
        const row = document.createElement("div");
        row.className = "list-row";
        const span = document.createElement("span");
        span.className = "mono-path";
        span.textContent = rootPath;
        const rmBtn = document.createElement("button");
        rmBtn.type = "button";
        rmBtn.className = "icon-btn";
        rmBtn.textContent = "×";
        rmBtn.addEventListener("click", async () => {
          await shellApi.removeServerAllowedRoot(selectedCapServerId, rootPath);
          await renderPrefsCapabilitiesPanel();
        });
        row.appendChild(span);
        row.appendChild(rmBtn);
        panel.appendChild(row);
      }
    }
  }

  async function renderPrefsCompanionPanel() {
    const panel = document.getElementById("prefs-panel-companion");
    panel.textContent = "";
    if (!shellApi) return;

    const [servers, companionCfg, discovery] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getCompanionConfig().catch(() => null),
      shellApi.discoverLocalIntelligence().catch(() => null),
    ]);

    if (companionCfg) {
      const modeRow = document.createElement("div");
      modeRow.className = "kv-row";
      const k = document.createElement("span");
      k.className = "kv-key";
      k.textContent = t.companionMode;

      const controls = document.createElement("div");
      controls.className = "pref-controls";
      const modeSelect = document.createElement("select");
      modeSelect.className = "inline-select";
      for (const [val, label] of [
        ["follow_active", t.followActive],
        ["locked", t.lockedServer],
      ]) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = label;
        opt.selected = companionCfg.mode === val;
        modeSelect.appendChild(opt);
      }

      const lockSelect = document.createElement("select");
      lockSelect.className = "inline-select";
      lockSelect.classList.toggle("hidden", companionCfg.mode !== "locked");
      for (const srv of servers) {
        const opt = document.createElement("option");
        opt.value = srv.id;
        opt.textContent = displayServerTitle(srv);
        opt.selected = srv.id === companionCfg.lockedServerId;
        lockSelect.appendChild(opt);
      }

      modeSelect.addEventListener("change", async () => {
        const nextMode = modeSelect.value;
        const lockId = nextMode === "locked" ? lockSelect.value || (servers[0] && servers[0].id) : null;
        if (nextMode === "locked" && !lockId) return;
        await shellApi.setCompanionPolicy(nextMode, lockId);
        await renderPrefsCompanionPanel();
      });
      lockSelect.addEventListener("change", async () => {
        await shellApi.setCompanionPolicy("locked", lockSelect.value);
        await renderPrefsCompanionPanel();
      });

      const syncBtn = document.createElement("button");
      syncBtn.type = "button";
      syncBtn.className = "compact primary";
      syncBtn.textContent = t.syncNow;
      syncBtn.addEventListener("click", async () => {
        await shellApi.syncCompanion(
          companionCfg.mode === "locked" ? companionCfg.lockedServerId || undefined : undefined,
        );
        await renderPrefsCompanionPanel();
      });

      const unsyncBtn = document.createElement("button");
      unsyncBtn.type = "button";
      unsyncBtn.className = "compact";
      unsyncBtn.textContent = t.unsync;
      unsyncBtn.addEventListener("click", async () => {
        await shellApi.unsyncCompanion();
        await renderPrefsCompanionPanel();
      });

      controls.appendChild(modeSelect);
      controls.appendChild(lockSelect);
      controls.appendChild(syncBtn);
      controls.appendChild(unsyncBtn);

      modeRow.appendChild(k);
      modeRow.appendChild(controls);
      panel.appendChild(modeRow);
    }

    const agents =
      discovery && Array.isArray(discovery.installed_agents)
        ? discovery.installed_agents.filter((a) => a.available)
        : [];
    if (agents.length > 0) {
      const hdr = document.createElement("div");
      hdr.className = "status-line";
      hdr.style.marginTop = "14px";
      hdr.textContent = t.detectedHarnesses;
      panel.appendChild(hdr);
      for (const agent of agents) {
        const row = document.createElement("div");
        row.className = "kv-row";
        const name = document.createElement("span");
        name.textContent = agent.display_name || agent.id;
        const val = document.createElement("span");
        val.className = "kv-val";
        const statusLabel = agent.auth_ready ? t.ready : t.available;
        val.textContent = agent.version ? `${agent.version} · ${statusLabel}` : statusLabel;
        row.appendChild(name);
        row.appendChild(val);
        panel.appendChild(row);
      }
    }
  }

  async function renderPrefsAppPanel() {
    const panel = document.getElementById("prefs-panel-app");
    panel.textContent = "";
    if (!shellApi) return;

    const [prefs, appInfo] = await Promise.all([
      shellApi.getAppPreferences().catch(() => ({ launchAtLogin: false, minimizeToTray: true })),
      shellApi.getAppInfo().catch(() => null),
    ]);

    panel.appendChild(
      createToggleRow(t.launchAtLogin, prefs.launchAtLogin, async (nextVal) => {
        await shellApi.setAppPreferences({ launchAtLogin: nextVal });
      }),
    );
    panel.appendChild(
      createToggleRow(t.minimizeToTray, prefs.minimizeToTray, async (nextVal) => {
        await shellApi.setAppPreferences({ minimizeToTray: nextVal });
      }),
    );

    if (appInfo) {
      const kv = document.createElement("div");
      kv.className = "kv-list";
      appendKvRow(kv, t.version, `v${appInfo.version} (${appInfo.platform}/${appInfo.arch})`);
      if (appInfo.hostname) appendKvRow(kv, t.hostname, appInfo.hostname);
      if (appInfo.deviceId) appendKvRow(kv, t.deviceId, appInfo.deviceId);
      panel.appendChild(kv);
    }
  }

  function switchPrefTab(tabName) {
    activePrefTab = tabName;
    for (const btn of document.querySelectorAll("#prefs-tabs .tab-btn")) {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    }
    for (const key of ["servers", "capabilities", "companion", "app"]) {
      const el = document.getElementById(`prefs-panel-${key}`);
      if (el) el.classList.toggle("hidden", key !== tabName);
    }
    if (tabName === "servers") void renderPrefsServersPanel();
    else if (tabName === "capabilities") void renderPrefsCapabilitiesPanel();
    else if (tabName === "companion") void renderPrefsCompanionPanel();
    else if (tabName === "app") void renderPrefsAppPanel();
  }

  async function initPreferencesView() {
    showOnly(viewPreferences);
    pendingDeleteServerId = null;
    for (const btn of document.querySelectorAll("#prefs-tabs .tab-btn")) {
      btn.onclick = () => {
        const nextTab = btn.getAttribute("data-tab");
        if (nextTab) switchPrefTab(nextTab);
      };
    }
    document.getElementById("prefs-launcher-btn").onclick = () => {
      void initLauncherView();
    };
    document.getElementById("prefs-back-btn").onclick = async () => {
      if (!shellApi) return;
      const returned = await shellApi.returnToServer().catch(() => false);
      if (!returned) {
        await initLauncherView();
      }
    };
    switchPrefTab(activePrefTab);
  }

  async function initLauncherView() {
    showOnly(viewLauncher);
    pendingDeleteServerId = null;
    await refreshLauncherData();
    urlInput.focus();
  }

  document.getElementById("open-prefs-btn").addEventListener("click", () => {
    void initPreferencesView();
  });

  urlInput.addEventListener("input", () => {
    if (probeTimer !== null) clearTimeout(probeTimer);
    const val = urlInput.value.trim();
    if (!val) {
      lastProbe = null;
      setProbeState("", "");
      return;
    }
    probeTimer = setTimeout(() => {
      void runProbe(val);
    }, 350);
  });

  connectForm.addEventListener("submit", (e) => {
    e.preventDefault();
    void connectTarget(urlInput.value, lastProbe);
  });

  applyLocale();
  const routePath = window.location.pathname || "/";
  if (routePath.includes("confirm-pair")) {
    void initPairView();
  } else if (routePath.includes("offline")) {
    void initOfflineView();
  } else if (routePath.includes("preferences")) {
    void initPreferencesView();
  } else {
    void initLauncherView();
  }
})();
