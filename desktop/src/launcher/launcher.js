(() => {
  const shellApi = window.fdbaseShell;
  const LOCALE_STORAGE_KEY = "fdbase_shell_locale";
  const RE_LOOPBACK_INPUT = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;
  const RE_PRIVATE_LAN_HOST =
    /^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.local)(?::\d+)?(?:\/|$)/i;

  function detectInitialLocale() {
    try {
      const saved = window.localStorage?.getItem(LOCALE_STORAGE_KEY);
      if (saved === "zh" || saved === "en") return saved;
    } catch {
      // Ephemeral partition may disallow storage.
    }
    return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
  }

  let currentLocale = detectInitialLocale();

  const DICT = {
    zh: {
      localeToggle: "EN",
      localeToggleAria: "切换到英文",
      launcherTitle: "连接工作台",
      urlPlaceholder: "https://fdbase.example.com 或 127.0.0.1:8080",
      connect: "连接",
      connecting: "连接中…",
      switching: "正在切换服务器…",
      probing: "正在探活…",
      unreachable: "无法连接服务器",
      errRefused: "连接被拒绝，请确认服务已启动且端口正确",
      errDns: "域名无法解析，请检查网络或拼写",
      errTimeout: "连接超时，请检查网络连通性或防火墙",
      errCertSelfSigned: "服务器使用自签证书，请通过管理员配对链接（fdb://pair）信任证书",
      errCert: "TLS 证书校验失败，请检查域名与证书配置",
      errNotFdbase: "目标地址可达，但不是有效的 FDBase 服务",
      errHttpPrefix: "服务器返回异常状态码",
      tryHttp: "改用 HTTP 重试",
      upgradeRequired: "桌面端版本过低，需升级后连接",
      openLocal: "直接进入",
      openServer: "进入",
      activeBadge: "当前",
      deleteAria: "移除服务器",
      removeRootAria: "移除授权目录",
      confirmRemove: "确认移除",
      cancel: "取消",
      preferences: "偏好设置",
      pairTitle: "确认配对服务器",
      pairOrg: "组织",
      pairUser: "账号",
      pairOrigin: "服务器地址",
      pairCode: "配对码",
      pairFp: "证书指纹",
      pairExpires: "有效期至",
      pairConnecting: "正在完成配对…",
      trustAndConnect: "信任并连接",
      offlineTitle: "连接已断开",
      offlineServer: "目标服务器",
      offlineError: "错误原因",
      offlineRetrying: "每 3 秒自动重连…",
      offlineRetryingNow: "正在尝试重新连接…",
      offlineRecovered: "服务已恢复，正在进入…",
      offlineCertHint: "检测到证书异常，可先在偏好设置查看或清除钉扎指纹，或联系管理员重新配对。",
      switchServer: "切换服务器",
      retry: "立即重试",
      prefsTitle: "桌面偏好设置",
      done: "完成",
      connectServer: "连接服务器",
      tabServers: "服务器",
      tabCapabilities: "本机能力",
      tabCompanion: "本机引擎与伴侣",
      tabApp: "应用",
      aliasPlaceholder: "别名（选填）",
      urlEditPlaceholder: "服务器地址",
      saveUrl: "保存地址",
      saved: "已保存",
      pinnedCert: "已钉扎证书指纹",
      clearPin: "清除钉扎",
      envNone: "默认",
      envProd: "生产",
      envPersonal: "个人",
      envDev: "开发",
      trustStandard: "Standard（原生确认）",
      trustTrusted: "Trusted",
      noServers: "尚未连接服务器",
      reverseWsToggle: "本机算力连接（Reverse WS）",
      computeUnbound: "尚未绑定本机算力凭据，请先登录该工作台完成自动注册后再开启。",
      computeInsecure: "出于安全限制，非本机 HTTP 地址不支持开启本机算力隧道，请使用 HTTPS 或 localhost。",
      groupFiles: "本机文件只读",
      groupBrowser: "浏览器自动化",
      groupCli: "本机 CLI 引擎",
      groupModel: "本机模型桥接",
      capHttpsRequired: "开启本机 CLI 引擎或模型桥接需要 HTTPS / tsnet 或本机回环地址。",
      allowedRoots: "授权工作目录",
      addDirectory: "添加目录…",
      noRoots: "未授权目录",
      rescan: "重新探测",
      scanning: "探测中…",
      companionMode: "Companion 绑定模式",
      followActive: "跟随当前激活服务器",
      lockedServer: "固定绑定服务器",
      syncNow: "立即同步",
      syncing: "同步中…",
      unsync: "取消同步",
      unsyncing: "取消中…",
      syncDone: "同步已完成",
      unsyncDone: "已取消同步并恢复备份",
      companionTargets: "Companion 工具同步状态",
      targetSynced: "已同步",
      targetDetected: "已检测到",
      targetNotDetected: "未安装",
      targetBackup: "含备份",
      detectedHarnesses: "已探测本机 CLI 引擎",
      noHarnesses: "未检测到已安装的本机 CLI 引擎（可在 PATH 中安装 pi / codex / claude / opencode / agy 等）",
      localModels: "本机模型推理服务",
      modelOnline: "在线",
      modelOffline: "未启动",
      modelCount: "个模型",
      launchAtLogin: "开机自动启动",
      minimizeToTray: "关闭窗口时最小化到托盘",
      version: "版本",
      hostname: "主机名",
      deviceId: "设备 ID",
      ready: "就绪",
      available: "已安装",
    },
    en: {
      localeToggle: "中",
      localeToggleAria: "Switch to Chinese",
      launcherTitle: "Connect FDBase",
      urlPlaceholder: "https://fdbase.example.com or 127.0.0.1:8080",
      connect: "Connect",
      connecting: "Connecting…",
      switching: "Switching server…",
      probing: "Probing…",
      unreachable: "Server unreachable",
      errRefused: "Connection refused — check that the server is running and port is correct",
      errDns: "Hostname not found — check DNS or URL spelling",
      errTimeout: "Connection timed out — check network reachability or firewall",
      errCertSelfSigned: "Self-signed TLS certificate — trust it via an admin pairing link (fdb://pair)",
      errCert: "TLS certificate verification failed — verify hostname and certificate",
      errNotFdbase: "Server responded, but does not appear to be an FDBase instance",
      errHttpPrefix: "Server returned HTTP error",
      tryHttp: "Retry with HTTP",
      upgradeRequired: "Desktop upgrade required by server",
      openLocal: "Open",
      openServer: "Open",
      activeBadge: "Active",
      deleteAria: "Remove server",
      removeRootAria: "Remove allowed directory",
      confirmRemove: "Confirm Remove",
      cancel: "Cancel",
      preferences: "Preferences",
      pairTitle: "Confirm Server Pairing",
      pairOrg: "Organization",
      pairUser: "Account",
      pairOrigin: "Origin",
      pairCode: "Code",
      pairFp: "Fingerprint",
      pairExpires: "Expires",
      pairConnecting: "Completing pairing…",
      trustAndConnect: "Trust & Connect",
      offlineTitle: "Server Unreachable",
      offlineServer: "Server",
      offlineError: "Reason",
      offlineRetrying: "Retrying every 3s…",
      offlineRetryingNow: "Reconnecting now…",
      offlineRecovered: "Reconnected, opening…",
      offlineCertHint: "TLS certificate error detected. Inspect or clear the pinned fingerprint in Preferences, or re-pair.",
      switchServer: "Switch Server",
      retry: "Retry",
      prefsTitle: "Desktop Preferences",
      done: "Done",
      connectServer: "Connect",
      tabServers: "Servers",
      tabCapabilities: "Local Capabilities",
      tabCompanion: "Harnesses & Companion",
      tabApp: "App",
      aliasPlaceholder: "Alias (optional)",
      urlEditPlaceholder: "Server URL",
      saveUrl: "Save URL",
      saved: "Saved",
      pinnedCert: "Pinned SPKI fingerprint",
      clearPin: "Clear Pin",
      envNone: "Default",
      envProd: "Prod",
      envPersonal: "Personal",
      envDev: "Dev",
      trustStandard: "Standard (Native HITL)",
      trustTrusted: "Trusted",
      noServers: "No servers configured",
      reverseWsToggle: "Local Compute Connection (Reverse WS)",
      computeUnbound: "Node credentials not bound yet. Sign in to this workspace first to enroll automatically.",
      computeInsecure: "Reverse WS compute tunnel requires HTTPS/tsnet or localhost.",
      groupFiles: "Local Files (Read-Only)",
      groupBrowser: "Browser Automation",
      groupCli: "Local CLI Agents",
      groupModel: "Local Model Bridge",
      capHttpsRequired: "Enabling Local CLI Agents or Local Model Bridge requires HTTPS/tsnet or loopback.",
      allowedRoots: "Allowed Directories",
      addDirectory: "Add Directory…",
      noRoots: "No allowed directories",
      rescan: "Re-scan",
      scanning: "Scanning…",
      companionMode: "Companion Sync Mode",
      followActive: "Follow active server",
      lockedServer: "Lock to server",
      syncNow: "Sync Now",
      syncing: "Syncing…",
      unsync: "Unsync",
      unsyncing: "Unsyncing…",
      syncDone: "Companion sync completed",
      unsyncDone: "Companion unsynced and backup restored",
      companionTargets: "Companion Targets",
      targetSynced: "Synced",
      targetDetected: "Detected",
      targetNotDetected: "Not installed",
      targetBackup: "Backup",
      detectedHarnesses: "Detected Local CLI Harnesses",
      noHarnesses: "No local CLI harnesses detected on PATH (e.g. pi, codex, claude, opencode, agy).",
      localModels: "Local Model Inference Servers",
      modelOnline: "Online",
      modelOffline: "Offline",
      modelCount: "models",
      launchAtLogin: "Launch at login",
      minimizeToTray: "Minimize to tray on close",
      version: "Version",
      hostname: "Hostname",
      deviceId: "Device ID",
      ready: "Ready",
      available: "Installed",
    },
  };

  function tr() {
    return DICT[currentLocale] || DICT.en;
  }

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
  const probeHttpBtn = document.getElementById("probe-http-btn");
  const localCandidatesEl = document.getElementById("local-candidates");
  const serversSection = document.getElementById("servers-section");

  let currentView = "launcher";
  let probeTimer = null;
  let probeSeq = 0;
  let lastProbe = null;
  let savedServers = [];
  let activeServerId = null;
  let offlineTimer = null;
  let offlineProbeInFlight = false;
  let pendingDeleteServerId = null;
  let activePrefTab = "servers";
  let selectedCapServerId = null;
  let toggleSeq = 0;
  let imeComposing = false;

  function isImeActive(e) {
    return Boolean(imeComposing || (e && (e.isComposing || e.keyCode === 229)));
  }

  function applyLocale() {
    const t = tr();
    document.documentElement.lang = currentLocale === "zh" ? "zh-CN" : "en";
    document.getElementById("launcher-title").textContent = t.launcherTitle;
    urlInput.placeholder = t.urlPlaceholder;
    document.getElementById("open-prefs-btn").textContent = t.preferences;
    connectBtn.textContent = t.connect;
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

    for (const id of ["locale-toggle-btn", "prefs-locale-btn"]) {
      const btn = document.getElementById(id);
      if (btn) {
        btn.textContent = t.localeToggle;
        btn.setAttribute("aria-label", t.localeToggleAria);
      }
    }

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

  function toggleLocale() {
    currentLocale = currentLocale === "zh" ? "en" : "zh";
    try {
      window.localStorage?.setItem(LOCALE_STORAGE_KEY, currentLocale);
    } catch {
      // Ignore storage failures.
    }
    applyLocale();
    if (currentView === "launcher") {
      void refreshLauncherData();
    } else if (currentView === "pair") {
      void initPairView();
    } else if (currentView === "offline") {
      void initOfflineView();
    } else if (currentView === "preferences") {
      switchPrefTab(activePrefTab);
    }
  }

  function showOnly(target, name) {
    currentView = name;
    for (const el of [viewLauncher, viewPair, viewOffline, viewPreferences]) {
      el.classList.toggle("hidden", el !== target);
    }
    shellMain.classList.toggle("prefs-mode", target === viewPreferences);
    document.body.classList.toggle("prefs-scroll", target === viewPreferences);
    if (target !== viewOffline && offlineTimer !== null) {
      clearInterval(offlineTimer);
      offlineTimer = null;
    }
  }

  function normalizeInputUrl(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return "";
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return trimmed;
    const isLoopback = RE_LOOPBACK_INPUT.test(trimmed);
    return `${isLoopback ? "http" : "https"}://${trimmed}`;
  }

  function formatProbeDiagnostic(res) {
    const t = tr();
    if (!res) return t.unreachable;
    const code = res.errorCode || "";
    if (code === "ECONNREFUSED") return t.errRefused;
    if (code === "ENOTFOUND" || code === "EAI_AGAIN") return t.errDns;
    if (code === "TIMEOUT") return t.errTimeout;
    if (code === "CERT_SELF_SIGNED") return t.errCertSelfSigned;
    if (code.startsWith("CERT_") || code.startsWith("ERR_TLS") || code.startsWith("ERR_SSL")) {
      return t.errCert;
    }
    if (code === "NOT_FDBASE" || res.status === "not_fdbase") return t.errNotFdbase;
    if (code.startsWith("HTTP_")) {
      return `${t.errHttpPrefix} (${code.slice(5)})`;
    }
    return res.error || t.unreachable;
  }

  function formatOfflineDescription(desc) {
    const t = tr();
    const raw = String(desc || "");
    if (/ERR_CERT_|CERT_|SSL/i.test(raw)) {
      return `${raw} · ${t.offlineCertHint}`;
    }
    if (/ERR_CONNECTION_REFUSED/i.test(raw)) {
      return `${raw} · ${t.errRefused}`;
    }
    if (/ERR_NAME_NOT_RESOLVED/i.test(raw)) {
      return `${raw} · ${t.errDns}`;
    }
    if (/ERR_TIMED_OUT|ERR_CONNECTION_TIMED_OUT/i.test(raw)) {
      return `${raw} · ${t.errTimeout}`;
    }
    return raw;
  }

  function setProbeState(kind, text, httpFallbackUrl) {
    if (!text) {
      probeStatus.classList.add("hidden");
      probeHttpBtn.classList.add("hidden");
      return;
    }
    probeStatus.classList.remove("hidden");
    probeDot.className = `dot${kind ? ` ${kind}` : ""}`;
    probeText.textContent = text;
    if (httpFallbackUrl) {
      probeHttpBtn.textContent = tr().tryHttp;
      probeHttpBtn.classList.remove("hidden");
      probeHttpBtn.onclick = () => {
        urlInput.value = httpFallbackUrl;
        void runProbe(httpFallbackUrl);
      };
    } else {
      probeHttpBtn.classList.add("hidden");
      probeHttpBtn.onclick = null;
    }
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

  function formatDateShort(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    try {
      return d.toLocaleString(currentLocale === "zh" ? "zh-CN" : "en-US", {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return iso;
    }
  }

  function renderServers(servers) {
    const t = tr();
    savedServers = Array.isArray(servers) ? servers : [];
    serversSection.textContent = "";
    if (savedServers.length === 0) {
      serversSection.classList.add("hidden");
      return;
    }
    serversSection.classList.remove("hidden");

    for (const srv of savedServers) {
      const isActive = srv.id === activeServerId;
      const row = document.createElement("div");
      row.className = "list-row";

      const mainBtn = document.createElement("button");
      mainBtn.type = "button";
      mainBtn.className = "row-main";
      mainBtn.addEventListener("click", async () => {
        if (!shellApi) return;
        mainBtn.disabled = true;
        setProbeState("", t.switching);
        try {
          await shellApi.switchServer(srv.id);
        } catch (err) {
          setProbeState("err", err instanceof Error ? err.message : t.unreachable);
        } finally {
          mainBtn.disabled = false;
        }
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
      if (isActive) {
        const badge = document.createElement("span");
        badge.className = "badge active";
        badge.textContent = t.activeBadge;
        titleLine.appendChild(badge);
      }

      const meta = document.createElement("span");
      meta.className = "row-meta";
      meta.textContent = srv.serverVersion ? `${srv.url} · ${srv.serverVersion}` : srv.url;

      mainBtn.appendChild(titleLine);
      mainBtn.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "row-actions";

      if (pendingDeleteServerId === srv.id) {
        const cancelDelBtn = document.createElement("button");
        cancelDelBtn.type = "button";
        cancelDelBtn.className = "compact";
        cancelDelBtn.textContent = t.cancel;
        cancelDelBtn.addEventListener("click", () => {
          pendingDeleteServerId = null;
          renderServers(savedServers);
        });

        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "compact danger";
        delBtn.textContent = t.confirmRemove;
        delBtn.addEventListener("click", async () => {
          if (!shellApi) return;
          pendingDeleteServerId = null;
          await shellApi.removeServer(srv.id);
          await refreshLauncherData();
        });
        actions.appendChild(cancelDelBtn);
        actions.appendChild(delBtn);
      } else {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "icon-btn";
        delBtn.setAttribute("aria-label", t.deleteAria);
        delBtn.textContent = "×";
        delBtn.addEventListener("click", () => {
          pendingDeleteServerId = srv.id;
          renderServers(savedServers);
        });
        actions.appendChild(delBtn);
      }

      row.appendChild(mainBtn);
      row.appendChild(actions);
      serversSection.appendChild(row);
    }
  }

  async function runProbe(rawUrl) {
    const t = tr();
    if (!shellApi) return null;
    const trimmed = String(rawUrl || "").trim();
    const normalized = normalizeInputUrl(trimmed);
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
          setProbeState(
            "err",
            `${t.upgradeRequired}${res.minDesktopVersion ? ` (>= ${res.minDesktopVersion})` : ""}`,
          );
          return res;
        }
        const parts = [res.brandName || deriveName(res.url, res)];
        if (res.version) parts.push(res.version);
        parts.push(`${res.latencyMs}ms`);
        setProbeState(res.versionSkew === "upgrade_recommended" ? "warn" : "ok", parts.join(" · "));
      } else {
        const hadNoScheme = !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
        const canSuggestHttp =
          hadNoScheme &&
          RE_PRIVATE_LAN_HOST.test(trimmed) &&
          normalized.startsWith("https://");
        const httpFallback = canSuggestHttp ? `http://${trimmed}` : "";
        setProbeState("err", formatProbeDiagnostic(res), httpFallback);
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
    const t = tr();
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
      connectBtn.textContent = tr().connect;
    }
  }

  async function refreshLauncherData() {
    const t = tr();
    if (!shellApi) return;
    const [servers, active, localCandidates] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
      shellApi.detectLocalDevServers().catch(() => []),
    ]);
    activeServerId = active && active.id ? active.id : null;
    renderServers(servers);

    localCandidatesEl.textContent = "";
    const unsavedLocals = (Array.isArray(localCandidates) ? localCandidates : []).filter(
      (cand) => cand && !servers.some((s) => s.url === cand.url),
    );
    if (unsavedLocals.length > 0) {
      localCandidatesEl.classList.remove("hidden");
      for (const cand of unsavedLocals) {
        const row = document.createElement("div");
        row.className = "local-row";

        const info = document.createElement("div");
        info.className = "local-row-info";
        const dot = document.createElement("span");
        dot.className = "dot ok";
        const label = document.createElement("span");
        const parts = [cand.brandName || "Local FDBase", cand.url];
        if (cand.version) parts.push(cand.version);
        if (typeof cand.latencyMs === "number") parts.push(`${cand.latencyMs}ms`);
        label.textContent = parts.join(" · ");
        info.appendChild(dot);
        info.appendChild(label);

        const openBtn = document.createElement("button");
        openBtn.type = "button";
        openBtn.textContent = t.openLocal;
        openBtn.addEventListener("click", () => {
          void connectTarget(cand.url, {
            reachable: true,
            healthy: true,
            url: cand.url,
            brandName: cand.brandName,
            version: cand.version,
            latencyMs: cand.latencyMs,
          });
        });

        row.appendChild(info);
        row.appendChild(openBtn);
        localCandidatesEl.appendChild(row);
      }
    } else {
      localCandidatesEl.classList.add("hidden");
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
    const t = tr();
    showOnly(viewPair, "pair");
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
    if (pending.preview && pending.preview.expiresAt) {
      appendKvRow(kv, t.pairExpires, formatDateShort(pending.preview.expiresAt));
    }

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
      textEl.textContent = tr().pairConnecting;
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
    const t = tr();
    showOnly(viewOffline, "offline");
    if (!shellApi) return;
    const state = await shellApi.getOfflineState();
    const kv = document.getElementById("offline-kv");
    const offlineDot = document.getElementById("offline-dot");
    const offlineText = document.getElementById("offline-text");
    const retryBtn = document.getElementById("offline-retry-btn");
    kv.textContent = "";

    if (!state) {
      await initLauncherView();
      return;
    }

    appendKvRow(kv, t.offlineServer, state.serverUrl);
    if (state.errorDescription) {
      appendKvRow(kv, t.offlineError, formatOfflineDescription(state.errorDescription));
    }
    offlineDot.className = "dot err";
    offlineText.textContent = t.offlineRetrying;

    const autoProbeReconnect = async () => {
      if (offlineProbeInFlight || currentView !== "offline") return;
      offlineProbeInFlight = true;
      try {
        const probeTarget = state.serverId || state.serverUrl;
        const probe = await shellApi.probeServer(probeTarget).catch(() => null);
        if (currentView !== "offline") return;
        if (probe && probe.reachable && probe.healthy) {
          offlineDot.className = "dot ok";
          offlineText.textContent = tr().offlineRecovered;
          if (offlineTimer !== null) {
            clearInterval(offlineTimer);
            offlineTimer = null;
          }
          await shellApi.retryActiveServer();
        }
      } finally {
        offlineProbeInFlight = false;
      }
    };

    retryBtn.onclick = async () => {
      retryBtn.disabled = true;
      offlineDot.className = "dot";
      offlineText.textContent = tr().offlineRetryingNow;
      try {
        const ok = await shellApi.retryActiveServer();
        if (!ok) {
          offlineDot.className = "dot err";
          offlineText.textContent = tr().unreachable;
        }
      } catch (err) {
        offlineDot.className = "dot err";
        offlineText.textContent = err instanceof Error ? err.message : tr().unreachable;
      } finally {
        retryBtn.disabled = false;
      }
    };
    document.getElementById("offline-switch-btn").onclick = () => {
      void initLauncherView();
    };
    document.getElementById("offline-prefs-btn").onclick = () => {
      void initPreferencesView();
    };

    offlineTimer = setInterval(() => {
      void autoProbeReconnect();
    }, 3000);
  }

  // --- Domain A: Offline-Accessible Desktop Preferences ---

  function createToggleRow(labelText, checked, onChange) {
    const id = `toggle-${++toggleSeq}`;
    const row = document.createElement("div");
    row.className = "toggle-row";
    const label = document.createElement("label");
    label.htmlFor = id;
    label.textContent = labelText;
    const checkbox = document.createElement("input");
    checkbox.id = id;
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
    const t = tr();
    const panel = document.getElementById("prefs-panel-servers");
    panel.textContent = "";
    if (!shellApi) return;

    const [servers, active] = await Promise.all([
      shellApi.listServers().catch(() => []),
      shellApi.getActiveServer().catch(() => null),
    ]);
    savedServers = servers;
    activeServerId = active && active.id ? active.id : null;

    const statusBar = document.createElement("div");
    statusBar.className = "status-line hidden";
    const statusDot = document.createElement("span");
    statusDot.className = "dot";
    const statusText = document.createElement("span");
    statusBar.appendChild(statusDot);
    statusBar.appendChild(statusText);
    panel.appendChild(statusBar);

    const setPanelStatus = (kind, msg) => {
      if (!msg) {
        statusBar.classList.add("hidden");
        return;
      }
      statusBar.classList.remove("hidden");
      statusDot.className = `dot${kind ? ` ${kind}` : ""}`;
      statusText.textContent = msg;
    };

    if (servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-line";
      empty.textContent = t.noServers;
      panel.appendChild(empty);
      return;
    }

    for (const srv of servers) {
      const isActive = srv.id === activeServerId;
      const row = document.createElement("div");
      row.className = "list-row stack";

      const head = document.createElement("div");
      head.className = "server-card-head";

      const titleLine = document.createElement("div");
      titleLine.className = "row-title-line";
      const envDot = document.createElement("span");
      envDot.className = srv.envColor ? `dot ${srv.envColor}` : "dot hidden";
      titleLine.appendChild(envDot);
      const nameSpan = document.createElement("span");
      nameSpan.className = "row-title";
      nameSpan.textContent = displayServerTitle(srv);
      titleLine.appendChild(nameSpan);
      if (isActive) {
        const badge = document.createElement("span");
        badge.className = "badge active";
        badge.textContent = t.activeBadge;
        titleLine.appendChild(badge);
      }

      const headActions = document.createElement("div");
      headActions.className = "row-actions";

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "compact";
      openBtn.textContent = t.openServer;
      openBtn.addEventListener("click", async () => {
        openBtn.disabled = true;
        try {
          await shellApi.switchServer(srv.id);
        } catch (err) {
          setPanelStatus("err", err instanceof Error ? err.message : t.unreachable);
        } finally {
          openBtn.disabled = false;
        }
      });
      headActions.appendChild(openBtn);

      if (pendingDeleteServerId === srv.id) {
        const cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "compact";
        cancelBtn.textContent = t.cancel;
        cancelBtn.addEventListener("click", () => {
          pendingDeleteServerId = null;
          void renderPrefsServersPanel();
        });
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "compact danger";
        delBtn.textContent = t.confirmRemove;
        delBtn.addEventListener("click", async () => {
          pendingDeleteServerId = null;
          await shellApi.removeServer(srv.id);
          await renderPrefsServersPanel();
        });
        headActions.appendChild(cancelBtn);
        headActions.appendChild(delBtn);
      } else {
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "icon-btn";
        delBtn.textContent = "×";
        delBtn.setAttribute("aria-label", t.deleteAria);
        delBtn.addEventListener("click", () => {
          pendingDeleteServerId = srv.id;
          void renderPrefsServersPanel();
        });
        headActions.appendChild(delBtn);
      }

      head.appendChild(titleLine);
      head.appendChild(headActions);

      const controls = document.createElement("div");
      controls.className = "pref-controls";

      const aliasInput = document.createElement("input");
      aliasInput.type = "text";
      aliasInput.className = "inline-field";
      aliasInput.placeholder = t.aliasPlaceholder;
      aliasInput.setAttribute("aria-label", t.aliasPlaceholder);
      aliasInput.value = srv.alias || "";
      aliasInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) {
          aliasInput.blur();
        }
      });
      aliasInput.addEventListener("change", async () => {
        try {
          const updated = await shellApi.updateServer(srv.id, {
            alias: aliasInput.value.trim() || null,
          });
          nameSpan.textContent = displayServerTitle(updated);
          setPanelStatus("ok", tr().saved);
        } catch (err) {
          setPanelStatus("err", err instanceof Error ? err.message : String(err));
        }
      });

      const urlEdit = document.createElement("input");
      urlEdit.type = "url";
      urlEdit.className = "inline-url-field";
      urlEdit.placeholder = t.urlEditPlaceholder;
      urlEdit.setAttribute("aria-label", t.urlEditPlaceholder);
      urlEdit.value = srv.url;
      urlEdit.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !isImeActive(e)) {
          urlEdit.blur();
        }
      });
      urlEdit.addEventListener("change", async () => {
        const nextUrl = urlEdit.value.trim();
        if (!nextUrl || nextUrl === srv.url) return;
        try {
          const updated = await shellApi.updateServer(srv.id, { url: nextUrl });
          srv.url = updated.url;
          urlEdit.value = updated.url;
          setPanelStatus("ok", tr().saved);
        } catch (err) {
          urlEdit.value = srv.url;
          setPanelStatus("err", err instanceof Error ? err.message : String(err));
        }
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
        const nextEnv = envSelect.value || null;
        await shellApi.updateServer(srv.id, { envColor: nextEnv });
        envDot.className = nextEnv ? `dot ${nextEnv}` : "dot hidden";
        setPanelStatus("ok", tr().saved);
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
        setPanelStatus("ok", tr().saved);
      });

      controls.appendChild(aliasInput);
      controls.appendChild(urlEdit);
      controls.appendChild(envSelect);
      controls.appendChild(trustSelect);

      row.appendChild(head);
      row.appendChild(controls);

      if (srv.pinnedCertSpkiSha256) {
        const pinRow = document.createElement("div");
        pinRow.className = "pin-row";
        const fpText = document.createElement("span");
        fpText.className = "mono-path";
        const shortFp = `${srv.pinnedCertSpkiSha256.slice(0, 16)}…${srv.pinnedCertSpkiSha256.slice(-8)}`;
        fpText.textContent = `${t.pinnedCert}: sha256:${shortFp}`;
        const clearPinBtn = document.createElement("button");
        clearPinBtn.type = "button";
        clearPinBtn.className = "compact";
        clearPinBtn.textContent = t.clearPin;
        clearPinBtn.addEventListener("click", async () => {
          await shellApi.updateServer(srv.id, { pinnedCertSpkiSha256: null });
          await renderPrefsServersPanel();
        });
        pinRow.appendChild(fpText);
        pinRow.appendChild(clearPinBtn);
        row.appendChild(pinRow);
      }

      panel.appendChild(row);
    }
  }

  async function renderPrefsCapabilitiesPanel() {
    const t = tr();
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

    const statusBar = document.createElement("div");
    statusBar.className = "status-line hidden";
    const statusDot = document.createElement("span");
    statusDot.className = "dot";
    const statusText = document.createElement("span");
    statusBar.appendChild(statusDot);
    statusBar.appendChild(statusText);
    panel.appendChild(statusBar);

    const showCapStatus = (kind, msg) => {
      if (!msg) {
        statusBar.classList.add("hidden");
        return;
      }
      statusBar.classList.remove("hidden");
      statusDot.className = `dot${kind ? ` ${kind}` : ""}`;
      statusText.textContent = msg;
    };

    const cfg = await shellApi.getServerCapabilities(selectedCapServerId).catch(() => null);
    if (!cfg) return;

    if (cfg.computeError === "NODE_UNBOUND") {
      showCapStatus("warn", t.computeUnbound);
    } else if (cfg.computeError === "INSECURE_ORIGIN" || cfg.secureOrigin === false) {
      showCapStatus("warn", t.computeInsecure);
    }

    panel.appendChild(
      createToggleRow(
        `${t.reverseWsToggle} (${cfg.wsState})`,
        cfg.computeEnabled,
        async (enabled, inputEl) => {
          try {
            const nextCfg = await shellApi.setServerComputeEnabled(selectedCapServerId, enabled);
            inputEl.checked = Boolean(nextCfg.computeEnabled);
            if (nextCfg.computeError === "NODE_UNBOUND") {
              showCapStatus("warn", tr().computeUnbound);
            } else if (nextCfg.computeError === "INSECURE_ORIGIN") {
              showCapStatus("warn", tr().computeInsecure);
            } else {
              await renderPrefsCapabilitiesPanel();
            }
          } catch (err) {
            inputEl.checked = Boolean(cfg.computeEnabled);
            showCapStatus("err", err instanceof Error ? err.message : String(err));
          }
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
            groups[key] = Boolean(updated[key]);
            inputEl.checked = Boolean(updated[key]);
            showCapStatus("", "");
          } catch (err) {
            inputEl.checked = Boolean(groups[key]);
            const msg = err instanceof Error ? err.message : String(err);
            showCapStatus(
              "err",
              /HTTPS\/tsnet/i.test(msg) ? tr().capHttpsRequired : msg,
            );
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
        rmBtn.setAttribute("aria-label", t.removeRootAria);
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

  async function renderPrefsCompanionPanel(statusMessage) {
    const t = tr();
    const panel = document.getElementById("prefs-panel-companion");
    panel.textContent = "";
    if (!shellApi) return;

    const statusBar = document.createElement("div");
    statusBar.className = statusMessage ? "status-line" : "status-line hidden";
    const statusDot = document.createElement("span");
    statusDot.className = statusMessage ? `dot ${statusMessage.kind || ""}` : "dot";
    const statusText = document.createElement("span");
    statusText.textContent = statusMessage ? statusMessage.text : "";
    statusBar.appendChild(statusDot);
    statusBar.appendChild(statusText);
    panel.appendChild(statusBar);

    const setCompStatus = (kind, text) => {
      if (!text) {
        statusBar.classList.add("hidden");
        return;
      }
      statusBar.classList.remove("hidden");
      statusDot.className = `dot${kind ? ` ${kind}` : ""}`;
      statusText.textContent = text;
    };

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
        const lockId =
          nextMode === "locked" ? lockSelect.value || (servers[0] && servers[0].id) : null;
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
        syncBtn.disabled = true;
        syncBtn.textContent = tr().syncing;
        try {
          const res = await shellApi.syncCompanion(
            companionCfg.mode === "locked" ? companionCfg.lockedServerId || undefined : undefined,
          );
          if (res && res.ok === false && Array.isArray(res.errors) && res.errors.length > 0) {
            await renderPrefsCompanionPanel({ kind: "err", text: res.errors.join("; ") });
          } else {
            await renderPrefsCompanionPanel({ kind: "ok", text: tr().syncDone });
          }
        } catch (err) {
          syncBtn.disabled = false;
          syncBtn.textContent = tr().syncNow;
          setCompStatus("err", err instanceof Error ? err.message : String(err));
        }
      });

      const unsyncBtn = document.createElement("button");
      unsyncBtn.type = "button";
      unsyncBtn.className = "compact";
      unsyncBtn.textContent = t.unsync;
      unsyncBtn.addEventListener("click", async () => {
        unsyncBtn.disabled = true;
        unsyncBtn.textContent = tr().unsyncing;
        try {
          const res = await shellApi.unsyncCompanion();
          if (res && res.ok === false && Array.isArray(res.errors) && res.errors.length > 0) {
            await renderPrefsCompanionPanel({ kind: "err", text: res.errors.join("; ") });
          } else {
            await renderPrefsCompanionPanel({ kind: "ok", text: tr().unsyncDone });
          }
        } catch (err) {
          unsyncBtn.disabled = false;
          unsyncBtn.textContent = tr().unsync;
          setCompStatus("err", err instanceof Error ? err.message : String(err));
        }
      });

      controls.appendChild(modeSelect);
      controls.appendChild(lockSelect);
      controls.appendChild(syncBtn);
      controls.appendChild(unsyncBtn);

      modeRow.appendChild(k);
      modeRow.appendChild(controls);
      panel.appendChild(modeRow);

      // Per-target Companion sync status breakdown.
      const targets =
        companionCfg.status && Array.isArray(companionCfg.status.targets)
          ? companionCfg.status.targets
          : [];
      if (targets.length > 0) {
        const compHdr = document.createElement("div");
        compHdr.className = "section-heading";
        const compTitle = document.createElement("span");
        compTitle.textContent = t.companionTargets;
        compHdr.appendChild(compTitle);
        panel.appendChild(compHdr);

        for (const target of targets) {
          const row = document.createElement("div");
          row.className = "kv-row";
          const name = document.createElement("span");
          name.textContent = target.displayName || target.id;
          const right = document.createElement("div");
          right.className = "row-actions";
          const stBadge = document.createElement("span");
          stBadge.className = target.synced
            ? "badge ok"
            : target.detected
              ? "badge"
              : "badge";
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
          row.appendChild(name);
          row.appendChild(right);
          panel.appendChild(row);
        }
      }
    }

    // Detected Local CLI Harnesses + Re-scan action
    const hdr = document.createElement("div");
    hdr.className = "section-heading";
    const hdrTitle = document.createElement("span");
    hdrTitle.textContent = t.detectedHarnesses;
    const rescanBtn = document.createElement("button");
    rescanBtn.type = "button";
    rescanBtn.className = "compact";
    rescanBtn.textContent = t.rescan;
    rescanBtn.addEventListener("click", async () => {
      rescanBtn.disabled = true;
      rescanBtn.textContent = tr().scanning;
      await renderPrefsCompanionPanel();
    });
    hdr.appendChild(hdrTitle);
    hdr.appendChild(rescanBtn);
    panel.appendChild(hdr);

    const agents =
      discovery && Array.isArray(discovery.installed_agents)
        ? discovery.installed_agents.filter((a) => a.available)
        : [];
    if (agents.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-line";
      empty.textContent = t.noHarnesses;
      panel.appendChild(empty);
    } else {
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

    // Local Model Inference Servers (Ollama / LM Studio / vLLM / MLX)
    const models =
      discovery && Array.isArray(discovery.local_models) ? discovery.local_models : [];
    if (models.length > 0) {
      const mHdr = document.createElement("div");
      mHdr.className = "section-heading";
      const mTitle = document.createElement("span");
      mTitle.textContent = t.localModels;
      mHdr.appendChild(mTitle);
      panel.appendChild(mHdr);

      for (const srv of models) {
        const row = document.createElement("div");
        row.className = "kv-row";
        const left = document.createElement("div");
        left.className = "row-title-line";
        const dot = document.createElement("span");
        dot.className = srv.status === "online" ? "dot ok" : "dot dev";
        const name = document.createElement("span");
        name.textContent = `${String(srv.engine || "").toUpperCase()} (${srv.base_url})`;
        left.appendChild(dot);
        left.appendChild(name);

        const val = document.createElement("span");
        val.className = "kv-val";
        if (srv.status === "online") {
          const count = Array.isArray(srv.models) ? srv.models.length : 0;
          const parts = [t.modelOnline, `${count} ${t.modelCount}`];
          if (typeof srv.latency_ms === "number") parts.push(`${srv.latency_ms}ms`);
          val.textContent = parts.join(" · ");
        } else {
          val.textContent = t.modelOffline;
        }
        row.appendChild(left);
        row.appendChild(val);
        panel.appendChild(row);
      }
    }
  }

  async function renderPrefsAppPanel() {
    const t = tr();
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
      const isSelected = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", isSelected);
      btn.setAttribute("aria-selected", String(isSelected));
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
    showOnly(viewPreferences, "preferences");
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
    showOnly(viewLauncher, "launcher");
    pendingDeleteServerId = null;
    await refreshLauncherData();
    urlInput.focus();
  }

  document.getElementById("open-prefs-btn").addEventListener("click", () => {
    void initPreferencesView();
  });
  document.getElementById("locale-toggle-btn").addEventListener("click", toggleLocale);
  document.getElementById("prefs-locale-btn").addEventListener("click", toggleLocale);

  document.addEventListener("compositionstart", () => {
    imeComposing = true;
  });
  document.addEventListener("compositionend", () => {
    imeComposing = false;
  });

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || isImeActive(e)) return;
    if (pendingDeleteServerId) {
      pendingDeleteServerId = null;
      if (currentView === "launcher") renderServers(savedServers);
      else if (currentView === "preferences" && activePrefTab === "servers") {
        void renderPrefsServersPanel();
      }
      return;
    }
    if (shellApi && (currentView === "preferences" || currentView === "launcher")) {
      void shellApi.returnToServer();
    }
  });

  urlInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && isImeActive(e)) {
      e.preventDefault();
    }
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
    if (imeComposing) return;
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
