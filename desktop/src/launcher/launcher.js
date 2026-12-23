(() => {
  const shellApi = window.fdbaseShell;
  const LOCALE_STORAGE_KEY = "fdbase_shell_locale";
  const RE_LOOPBACK_INPUT = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;
  const RE_PRIVATE_LAN_HOST =
    /^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.local)(?::\d+)?(?:\/|$)/i;

  const SVG_NS = "http://www.w3.org/2000/svg";

  function detectSavedLocalePref() {
    try {
      const saved = window.localStorage?.getItem(LOCALE_STORAGE_KEY);
      if (saved === "zh" || saved === "en" || saved === "auto") return saved;
    } catch {
      // Ephemeral partition may disallow storage.
    }
    return "auto";
  }

  let localePref = detectSavedLocalePref();

  function resolveEffectiveLocale() {
    if (localePref === "zh" || localePref === "en") return localePref;
    return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
  }

  let currentLocale = resolveEffectiveLocale();

  const DICT = {
    zh: {
      topbarLauncher: "",
      topbarPrefs: "偏好设置",
      topbarPair: "配对确认",
      topbarOffline: "连接诊断",
      returnToWorkspace: "返回工作台",
      preferences: "偏好设置",
      connectWorkspace: "连接新工作台",
      done: "完成",
      launcherTitle: "连接工作台",
      launcherModeServer: "服务器",
      launcherModePair: "配对链接",
      launcherModeAria: "连接方式",
      fieldServerUrl: "服务器地址",
      fieldPairLink: "配对链接",
      urlPlaceholder: "https://fdbase.example.com",
      pairLinkPlaceholder: "fdb://pair?origin=...",
      connect: "连接工作台",
      connectPairCta: "验证并配对",
      connecting: "正在连接…",
      connectedDone: "已连接，正在进入…",
      retryConnectCta: "重试连接",
      ritualTitle: "正在建立安全连接",
      ritualTitleSuccess: "连接就绪，正在进入工作台",
      ritualStep0: "校验服务与 TLS 安全通道",
      ritualStep1: "同步工作台版本与能力",
      ritualStep2: "载入独立安全会话",
      pairFootHint: "向管理员获取 fdb://pair 链接，粘贴即可完成配对",
      errInvalidPairLink: "请输入以 fdb://pair 开头的有效配对链接",
      quickLocalLabel: "连接本机开发服务",
      switching: "正在切换…",
      probing: "正在探测服务…",
      checkingCert: "正在读取证书指纹…",
      unreachable: "无法连接服务器",
      errRefused: "连接被拒绝，请确认服务已启动且端口正确",
      errDns: "域名无法解析，请检查网络连接或服务器拼写",
      errTimeout: "连接超时，请检查网络连通性、代理或防火墙设置",
      errCertSelfSigned: "服务器使用自签 TLS 证书，请核对下方 SPKI 指纹后信任钉扎",
      errCert: "TLS 证书校验失败，请核对域名与证书指纹",
      errNotFdbase: "目标地址可达，但未识别为有效的 FDBase 服务",
      errHttpPrefix: "服务器返回异常状态码",
      tryHttp: "改用 HTTP 重试",
      retryAction: "重试",
      clearAction: "清空",
      upgradeRequired: "桌面端版本过低，请升级后再连接",
      upgradeRecommended: "建议升级桌面端以获得完整兼容体验",
      hardBlockedTitle: "需要升级桌面端",
      hardBlockedDesc: "当前桌面端版本低于此服务器的强制最低兼容版本，请升级后再连接。",
      updateNowCta: "一键检查并更新",
      downloadUpdateCta: "下载更新",
      installUpdateCta: "重启并安装",
      openDownloadPage: "前往下载页",
      sectionUpdates: "桌面端更新",
      autoUpdateToggle: "允许自动检查更新",
      autoUpdateDesc: "自动检查并拉取 FDBase 桌面端及 fdbase-edge 差分更新",
      offlineModeToggle: "离线 / 气隙模式",
      offlineModeDesc: "禁止访问任何公网更新源，适用于内网或涉密环境",
      checkForUpdatesBtn: "检查更新",
      updateStatusIdle: "当前已是最新或尚未检查",
      updateStatusChecking: "正在检查更新…",
      updateStatusAvailable: "发现新版本",
      updateStatusNotAvailable: "当前已是最新版本",
      updateStatusDownloading: "正在下载更新",
      updateStatusDownloaded: "更新已下载完成，可立即重启安装",
      updateStatusDeferredRecording: "会议录音进行中，录音结束后即可一键重启安装",
      updateStatusInstalling: "正在关闭本机边车并安装更新…",
      updateStatusDisabled: "已关闭自动更新（离线或手动禁用）",
      updateStatusError: "检查更新失败",
      feedSourceServer: "企业服务端内网源",
      feedSourceCustom: "自定义更新源",
      feedSourceDefault: "官方发布源",
      certCardTitle: "发现未受信任的 TLS 证书",
      certCardDesc: "请与管理员核对以下 SPKI SHA-256 指纹。确认信任后，客户端将仅对此服务器主机钉扎该证书。",
      certHost: "主机",
      certSubject: "证书主体",
      certIssuer: "颁发者",
      certValidity: "有效期",
      certSelfSignedTag: "自签证书",
      certHostnameMismatch: "证书域名与当前主机不匹配，请谨慎核对",
      trustAndPin: "核对并信任此证书",
      trustingPin: "正在验证并连接…",
      copy: "复制",
      copied: "已复制到剪贴板",
      localDiscovered: "发现本机服务",
      localReadyCount: "{n} 台就绪",
      localPortPrefix: "本机",
      enterAction: "进入",
      localScanning: "正在扫描本机开发服务…",
      openLocal: "直接进入",
      savedWorkspaces: "已保存工作台",
      shortcutSwitchHint: "⌘1–9 快速切换",
      activeBadge: "当前",
      pinnedBadge: "已钉扎证书",
      computeActiveTip: "本机算力已连接",
      computeConnectingTip: "本机算力连接中",
      statusOffline: "离线",
      editAria: "编辑服务器",
      removeAria: "移出工作台",
      removeRootAria: "移除授权目录",
      confirmRemove: "确认移出",
      removeConsequence: "移出将清除本机登录态与独立缓存，不影响远端服务器数据。",
      cancel: "取消",
      emptyLocalTitle: "连接本机开发服务",
      emptyLocalDesc: "如果你正在本机运行 FDBase，可一键填入默认地址 127.0.0.1:8080",
      fillLocal: "填入本机地址",
      emptyPairTitle: "通过配对链接快速接入",
      emptyPairDesc: "向管理员获取 fdb://pair 链接，点击或直接粘贴到上方输入框即可完成信任配对",
      pairTitle: "确认配对服务器",
      pairSubtitle: "确认后将添加此服务器、钉扎证书指纹并建立加密会话",
      pairOrg: "组织",
      pairUser: "账号",
      pairOrigin: "服务器地址",
      pairCode: "配对码",
      pairFp: "证书 SPKI 指纹（SHA-256）",
      pairExpires: "链接有效期",
      pairRemaining: "剩余",
      pairExpired: "配对链接已过期，请向管理员重新获取",
      pairConnecting: "正在完成配对…",
      trustAndConnect: "信任并连接",
      offlineTitle: "无法连接工作台",
      offlineSubtitle: "桌面端会持续检测连通性，服务恢复后将自动重连",
      offlineServer: "目标工作台",
      offlineFailedAt: "断开时间",
      offlineErrorLabel: "错误诊断",
      offlineCountdown: "秒后自动重试…",
      offlinePaused: "自动重连已暂停",
      offlinePauseBtn: "暂停",
      offlineResumeBtn: "恢复",
      offlineRetryingNow: "正在尝试重新连接…",
      offlineRecovered: "服务已恢复，正在进入工作台…",
      offlineCertHint: "检测到 TLS 证书校验异常。可先核对或清除已钉扎证书指纹，或通过配对链接重新信任。",
      clearPinAndRetry: "清除钉扎并重试",
      copyDiagnostics: "复制诊断信息",
      openDataDir: "打开数据目录",
      switchServer: "切换工作台",
      retry: "立即重试",
      navServers: "工作台与连接",
      navCapabilities: "本地算力与目录",
      navEngines: "本地引擎与模型",
      navCompanion: "外部工具同步",
      navGeneral: "通用与诊断",
      paneServersTitle: "工作台与连接",
      paneServersDesc: "管理多台 FDBase 服务器、安全信任策略与 TLS 证书钉扎",
      paneCapTitle: "本地算力与目录",
      paneCapDesc: "按工作台独立控制反向算力隧道、本地工具权限与目录沙箱",
      paneEnginesTitle: "本地引擎与模型",
      paneEnginesDesc: "查看本机可用的 CLI 编程引擎与本地模型推理服务",
      paneCompanionTitle: "外部工具同步",
      paneCompanionDesc: "将 FDBase 网关配置同步到本机 Claude Code、Cursor 等外部开发工具",
      paneGeneralTitle: "通用与诊断",
      paneGeneralDesc: "配置桌面端启动行为、外观主题、语言与脱敏排障日志",
      fieldAlias: "显示别名",
      aliasPlaceholder: "例如：公司生产 / 个人主力",
      fieldUrl: "服务器地址",
      urlEditPlaceholder: "https://fdbase.example.com",
      fieldEnv: "环境标记",
      fieldTrust: "本地工具审批策略",
      envNone: "默认",
      envProd: "生产",
      envPersonal: "个人",
      envDev: "开发",
      trustStandardTitle: "标准模式（推荐）",
      trustStandardDesc: "远端触发本机敏感操作时，由 macOS 原生弹窗二次确认",
      trustTrustedTitle: "受信任模式",
      trustTrustedDesc: "允许已登录工作台通过单次加密令牌在界面内快捷审批",
      testConnection: "测试连接",
      testingConnection: "测试中…",
      openServer: "进入工作台",
      pinnedCert: "已钉扎 SPKI 指纹",
      clearPin: "清除钉扎",
      pinCleared: "已清除证书钉扎",
      saved: "设置已保存",
      noServers: "尚未添加任何工作台",
      addFirstServer: "前往连接工作台",
      targetServer: "配置目标工作台",
      reverseWsSection: "反向算力隧道",
      reverseWsToggle: "启用本机算力连接",
      reverseWsDesc: "通过单条加密出站 WebSocket 接收该工作台的本地任务调度",
      wsConnected: "已连接",
      wsConnecting: "连接中",
      wsBackoff: "重连等待中",
      wsClosing: "断开中",
      wsDisconnected: "已暂停",
      wsUnbound: "未绑定节点",
      slotsLabel: "活跃槽位",
      computeUnbound: "尚未绑定本机算力节点凭据，请先登录该工作台完成自动注册后再开启。",
      computeInsecure: "出于安全限制，非本机 HTTP 地址不支持开启本机算力隧道，请使用 HTTPS 或 localhost。",
      capabilitiesSection: "细粒度本地权限",
      groupFiles: "本机文件只读",
      groupFilesDesc: "允许工作台读取下方已授权目录中的文件（严格只读、禁止越权）",
      groupBrowser: "浏览器自动化",
      groupBrowserDesc: "允许通过受控浏览器上下文执行页面操作与截图",
      groupCli: "本机 CLI 引擎",
      groupCliDesc: "允许调度本机已安装的 Claude Code / Codex / Pi 等命令行引擎",
      groupModel: "本机模型桥接",
      groupModelDesc: "允许通过 Ollama / LM Studio 等本机回环模型服务执行推理",
      capHttpsRequired: "开启本机 CLI 引擎或模型桥接需要 HTTPS / tsnet 或本机回环地址。",
      allowedRoots: "授权工作目录",
      addDirectory: "添加目录…",
      noRoots: "尚未授权任何目录（默认拒绝全部本机文件访问）",
      revealInFinder: "在访达中显示",
      rootRemoved: "已移出授权目录",
      reAddDirectory: "重新添加…",
      watchFoldersSection: "热目录自动同步 (Watch Folder)",
      watchFoldersDesc: "监听本机文件夹变更并自动增量上传至指定资料空间（跳过 .git / .env / 密钥与 >50MB 文件）",
      watchFolderSpacePlaceholder: "目标空间 slug（如 personal）",
      watchFolderPrefixPlaceholder: "远端目录前缀（可选，如 inbox）",
      addWatchFolder: "添加热目录",
      noWatchFolders: "尚未配置热同步目录",
      watchFolderSyncNow: "立即同步",
      watchFolderSyncing: "同步中…",
      watchFolderWatching: "监听中",
      watchFolderPaused: "已暂停",
      watchFolderSyncedCount: "已同步",
      watchFolderFilesUnit: "个文件",
      watchFolderRemoved: "已移除热目录",
      watchFolderSyncResult: "同步完成",
      quickCaptureToggle: "全局快捷键 ⌥Space 快速速记",
      quickCaptureDesc: "在任意应用按 ⌥Space（Win/Linux 为 Alt+Space）呼出悬浮速记栏，一键存入资料库或问 AI 员工",
      scQuickCapture: "全局快速速记",
      companionBinaryMissing: "未在 PATH 中找到 fdbase 可执行文件，外部工具可能无法自动拉起网关。",
      recentEventsLabel: "最近诊断事件",
      rescan: "重新探测",
      scanning: "探测中…",
      detectedHarnesses: "已安装本机 CLI 引擎",
      notInstalledHarnesses: "未安装的受支持引擎",
      noHarnesses: "未在 PATH 中检测到受支持的 CLI 引擎（如 pi / codex / claude / opencode / agy）",
      localModels: "本机模型推理服务",
      noLocalModels: "未检测到运行中的本机模型服务（Ollama / LM Studio / vLLM / MLX）",
      modelOnline: "在线",
      modelOffline: "未启动",
      modelCount: "个模型",
      ready: "认证就绪",
      available: "已安装",
      companionPolicyGroup: "同步策略",
      companionMode: "工作台绑定模式",
      companionModeDesc: "决定外部 CLI / IDE 工具自动指向哪个 FDBase 工作台",
      followActive: "跟随当前工作台",
      lockedServer: "固定绑定",
      syncNow: "立即同步",
      syncing: "同步中…",
      unsync: "取消同步",
      unsyncing: "恢复中…",
      syncDone: "外部工具配置同步已完成",
      unsyncDone: "已安全移出托管块并保留用户自定义配置",
      companionNotSynced: "尚未同步（点击右侧「立即同步」写入配置）",
      companionTargets: "检测到的外部工具",
      targetSynced: "已同步",
      targetDetected: "已安装",
      targetNotDetected: "未安装",
      targetBackup: "含备份",
      sectionBehavior: "启动与窗口",
      launchAtLogin: "开机自动启动",
      launchAtLoginDesc: "登录系统后在后台自动启动 FDBase 桌面端",
      minimizeToTray: "关闭窗口时最小化到菜单栏",
      minimizeToTrayDesc: "保持本机算力与断线重连在后台安静运行",
      showTopChrome: "工作台顶部显示轻量连接微条",
      showTopChromeDesc: "展示当前工作台环境色点、导航、本机算力状态与快捷入口",
      sectionAppearance: "外观与语言",
      themeLabel: "界面外观",
      themeDesc: "可跟随系统自动切换浅色或深色纸面主题",
      themeSystem: "跟随系统",
      themeLight: "浅色",
      themeDark: "深色",
      langLabel: "界面语言",
      langDesc: "切换桌面壳层、偏好设置与诊断提示语言",
      langAuto: "自动",
      langZh: "简体中文",
      langEn: "English",
      sectionShortcuts: "快捷键速查",
      scPrefs: "打开偏好设置",
      scSwitcher: "切换工作台",
      scQuick: "直切第 1–9 台",
      scFind: "页内查找",
      scNav: "后退 / 前进",
      scReload: "刷新 / 强刷",
      scZoom: "缩放 / 重置",
      scBack: "关闭浮层 / 返回",
      sectionAbout: "设备与诊断",
      version: "桌面端版本",
      hostname: "主机名",
      deviceId: "设备 ID",
      exportDiagnostics: "导出脱敏诊断报告…",
      exportSuccess: "脱敏诊断报告已导出",
      actionFailed: "操作失败",
      lastScanned: "上次探测",
    },
    en: {
      topbarLauncher: "",
      topbarPrefs: "Preferences",
      topbarPair: "Confirm Pairing",
      topbarOffline: "Connection Diagnostics",
      returnToWorkspace: "Return to Workspace",
      preferences: "Preferences",
      connectWorkspace: "Connect Workspace",
      done: "Done",
      launcherTitle: "Connect Workspace",
      launcherModeServer: "Server",
      launcherModePair: "Pair Link",
      launcherModeAria: "Connection method",
      fieldServerUrl: "Server URL",
      fieldPairLink: "Pairing Link",
      urlPlaceholder: "https://fdbase.example.com",
      pairLinkPlaceholder: "fdb://pair?origin=...",
      connect: "Connect Workspace",
      connectPairCta: "Verify & Pair",
      connecting: "Connecting…",
      connectedDone: "Connected — Opening…",
      retryConnectCta: "Retry Connection",
      ritualTitle: "Connecting to Workspace",
      ritualTitleSuccess: "Connected — Opening Workspace",
      ritualStep0: "Verifying endpoint & TLS channel",
      ritualStep1: "Checking workspace version & capabilities",
      ritualStep2: "Loading isolated secure session",
      pairFootHint: "Paste an admin fdb://pair link to trust and sign in",
      errInvalidPairLink: "Enter a valid pairing link starting with fdb://pair",
      quickLocalLabel: "Connect local dev server",
      switching: "Switching…",
      probing: "Probing server…",
      checkingCert: "Inspecting TLS certificate…",
      unreachable: "Server unreachable",
      errRefused: "Connection refused — verify the server is running and port is open",
      errDns: "Hostname not found — check network connection or URL spelling",
      errTimeout: "Connection timed out — check network reachability or firewall",
      errCertSelfSigned: "Self-signed TLS certificate — verify the SPKI fingerprint below before trusting",
      errCert: "TLS certificate verification failed — inspect host and certificate fingerprint",
      errNotFdbase: "Server responded, but does not appear to be an FDBase instance",
      errHttpPrefix: "Server returned HTTP error",
      tryHttp: "Retry with HTTP",
      retryAction: "Retry",
      clearAction: "Clear",
      upgradeRequired: "Desktop upgrade required by this server",
      upgradeRecommended: "Desktop update recommended for full compatibility",
      hardBlockedTitle: "Desktop Update Required",
      hardBlockedDesc: "This desktop version is below the server's required minimum. Update Desktop before connecting.",
      updateNowCta: "Check & Update Now",
      downloadUpdateCta: "Download Update",
      installUpdateCta: "Restart to Install",
      openDownloadPage: "Open Download Page",
      sectionUpdates: "Desktop Updates",
      autoUpdateToggle: "Automatically check for updates",
      autoUpdateDesc: "Check and download incremental updates for FDBase Desktop and fdbase-edge",
      offlineModeToggle: "Offline / Air-gapped Mode",
      offlineModeDesc: "Disable all public update checks for air-gapped or private networks",
      checkForUpdatesBtn: "Check for Updates",
      updateStatusIdle: "Ready to check for updates",
      updateStatusChecking: "Checking for updates…",
      updateStatusAvailable: "Update available",
      updateStatusNotAvailable: "You're up to date",
      updateStatusDownloading: "Downloading update",
      updateStatusDownloaded: "Update ready to install",
      updateStatusDeferredRecording: "Recording in progress — install will unlock once recording stops",
      updateStatusInstalling: "Shutting down sidecar and installing update…",
      updateStatusDisabled: "Automatic updates disabled (offline or preference)",
      updateStatusError: "Update check failed",
      feedSourceServer: "Enterprise Server Feed",
      feedSourceCustom: "Custom Feed",
      feedSourceDefault: "Official Release Feed",
      certCardTitle: "Untrusted TLS Certificate",
      certCardDesc: "Verify this SPKI SHA-256 fingerprint with your administrator. Trusting pins this certificate strictly to this host.",
      certHost: "Host",
      certSubject: "Subject",
      certIssuer: "Issuer",
      certValidity: "Valid",
      certSelfSignedTag: "Self-signed",
      certHostnameMismatch: "Certificate hostname does not match the requested host — verify carefully",
      trustAndPin: "Trust & Pin Certificate",
      trustingPin: "Verifying & connecting…",
      copy: "Copy",
      copied: "Copied to clipboard",
      localDiscovered: "Local Servers Found",
      localReadyCount: "{n} ready",
      localPortPrefix: "Local",
      enterAction: "Enter",
      localScanning: "Scanning local development servers…",
      openLocal: "Open",
      savedWorkspaces: "Saved Workspaces",
      shortcutSwitchHint: "⌘1–9 to switch",
      activeBadge: "Active",
      pinnedBadge: "Pinned TLS",
      computeActiveTip: "Local compute connected",
      computeConnectingTip: "Local compute connecting",
      statusOffline: "Offline",
      editAria: "Edit workspace",
      removeAria: "Remove workspace",
      removeRootAria: "Remove allowed directory",
      confirmRemove: "Remove Workspace",
      removeConsequence: "Removing clears local cookies, session state, and cached credentials for this workspace.",
      cancel: "Cancel",
      emptyLocalTitle: "Connect to a local dev server",
      emptyLocalDesc: "Running FDBase locally? Prefill the default 127.0.0.1:8080 endpoint",
      fillLocal: "Use Localhost",
      emptyPairTitle: "Pair with an invite link",
      emptyPairDesc: "Click an admin fdb://pair link or paste it directly into the address field above",
      pairTitle: "Confirm Server Pairing",
      pairSubtitle: "Confirming adds this workspace, pins its TLS certificate, and signs in this device",
      pairOrg: "Organization",
      pairUser: "Account",
      pairOrigin: "Server Origin",
      pairCode: "Pair Code",
      pairFp: "Certificate SPKI Fingerprint (SHA-256)",
      pairExpires: "Expires",
      pairRemaining: "Expires in",
      pairExpired: "Pairing link expired — request a new link from your administrator",
      pairConnecting: "Completing pairing…",
      trustAndConnect: "Trust & Connect",
      offlineTitle: "Workspace Unreachable",
      offlineSubtitle: "FDBase will automatically reconnect once the server becomes reachable",
      offlineServer: "Workspace",
      offlineFailedAt: "Disconnected",
      offlineErrorLabel: "Diagnostic Details",
      offlineCountdown: "s until retry…",
      offlinePaused: "Auto-retry paused",
      offlinePauseBtn: "Pause",
      offlineResumeBtn: "Resume",
      offlineRetryingNow: "Reconnecting now…",
      offlineRecovered: "Reconnected — opening workspace…",
      offlineCertHint: "TLS certificate error detected. Inspect or clear the pinned fingerprint in Preferences, or re-pair.",
      clearPinAndRetry: "Clear Pin & Retry",
      copyDiagnostics: "Copy Diagnostics",
      openDataDir: "Open Data Folder",
      switchServer: "Switch Workspace",
      retry: "Retry Now",
      navServers: "Workspaces",
      navCapabilities: "Compute & Roots",
      navEngines: "CLI & Models",
      navCompanion: "Companion Sync",
      navGeneral: "General & Diagnostics",
      paneServersTitle: "Workspaces & Connections",
      paneServersDesc: "Manage FDBase servers, trust policies, and pinned TLS certificates",
      paneCapTitle: "Local Compute & Directories",
      paneCapDesc: "Configure per-workspace Reverse WS compute tunnel, tool permissions, and directory sandbox",
      paneEnginesTitle: "Local CLI & Model Servers",
      paneEnginesDesc: "Inspect local coding harnesses on PATH and loopback model inference servers",
      paneCompanionTitle: "Companion Tool Sync",
      paneCompanionDesc: "Sync FDBase gateway config to external tools like Claude Code, Cursor, and Codex",
      paneGeneralTitle: "General & Diagnostics",
      paneGeneralDesc: "Startup behavior, appearance theme, language, and redacted troubleshooting logs",
      fieldAlias: "Display Alias",
      aliasPlaceholder: "e.g. Production / Personal",
      fieldUrl: "Server URL",
      urlEditPlaceholder: "https://fdbase.example.com",
      fieldEnv: "Environment Tag",
      fieldTrust: "Local Tool Approval Policy",
      envNone: "Default",
      envProd: "Prod",
      envPersonal: "Personal",
      envDev: "Dev",
      trustStandardTitle: "Standard (Recommended)",
      trustStandardDesc: "Require native OS confirmation dialog for sensitive local actions",
      trustTrustedTitle: "Trusted",
      trustTrustedDesc: "Allow single-use cryptographic nonce approval inside the workspace UI",
      testConnection: "Test",
      testingConnection: "Testing…",
      openServer: "Open",
      pinnedCert: "Pinned SPKI Fingerprint",
      clearPin: "Clear Pin",
      pinCleared: "Pinned certificate cleared",
      saved: "Changes saved",
      noServers: "No workspaces configured yet",
      addFirstServer: "Connect a Workspace",
      targetServer: "Target Workspace",
      reverseWsSection: "Reverse Compute Tunnel",
      reverseWsToggle: "Enable Local Compute Connection",
      reverseWsDesc: "Maintain a single outbound encrypted WebSocket for local task execution",
      wsConnected: "Connected",
      wsConnecting: "Connecting",
      wsBackoff: "Reconnecting",
      wsClosing: "Closing",
      wsDisconnected: "Paused",
      wsUnbound: "Unbound",
      slotsLabel: "Active slots",
      computeUnbound: "Node credentials not bound yet. Sign in to this workspace first to enroll automatically.",
      computeInsecure: "Reverse WS compute tunnel requires HTTPS/tsnet or localhost.",
      capabilitiesSection: "Fine-Grained Capabilities",
      groupFiles: "Local Files (Read-Only)",
      groupFilesDesc: "Allow reading files strictly inside the allowed directories listed below",
      groupBrowser: "Browser Automation",
      groupBrowserDesc: "Allow controlled browser inspection and automation actions",
      groupCli: "Local CLI Agents",
      groupCliDesc: "Allow dispatching runs to local Claude Code, Codex, Pi, or OpenCode CLIs",
      groupModel: "Local Model Bridge",
      groupModelDesc: "Allow routing inference to loopback Ollama, LM Studio, or MLX servers",
      capHttpsRequired: "Enabling Local CLI Agents or Local Model Bridge requires HTTPS/tsnet or loopback.",
      allowedRoots: "Allowed Directories",
      addDirectory: "Add Directory…",
      noRoots: "No allowed directories (all local file access is fail-closed)",
      revealInFinder: "Reveal in Finder",
      rootRemoved: "Directory removed",
      reAddDirectory: "Re-add…",
      watchFoldersSection: "Watch Folders (Auto Sync)",
      watchFoldersDesc: "Watch local folders and incrementally upload new or changed files to a target space (ignores .git, .env, keys, and files >50 MB)",
      watchFolderSpacePlaceholder: "Target space slug (e.g. personal)",
      watchFolderPrefixPlaceholder: "Remote prefix (optional, e.g. inbox)",
      addWatchFolder: "Add Watch Folder",
      noWatchFolders: "No watch folders configured for this workspace",
      watchFolderSyncNow: "Sync Now",
      watchFolderSyncing: "Syncing…",
      watchFolderWatching: "Watching",
      watchFolderPaused: "Paused",
      watchFolderSyncedCount: "Synced",
      watchFolderFilesUnit: "files",
      watchFolderRemoved: "Watch folder removed",
      watchFolderSyncResult: "Sync complete",
      quickCaptureToggle: "Global ⌥Space Quick Capture",
      quickCaptureDesc: "Press ⌥Space (Alt+Space on Win/Linux) anywhere to capture notes, tasks, or prompts",
      scQuickCapture: "Global Quick Capture",
      companionBinaryMissing: "fdbase CLI binary was not found on PATH; external tools may fail to launch the gateway.",
      recentEventsLabel: "Recent diagnostic events",
      rescan: "Re-scan",
      scanning: "Scanning…",
      detectedHarnesses: "Installed CLI Harnesses",
      notInstalledHarnesses: "Not Installed",
      noHarnesses: "No supported local CLI harnesses detected on PATH (pi, codex, claude, opencode, agy).",
      localModels: "Local Model Inference Servers",
      noLocalModels: "No running local model servers detected (Ollama, LM Studio, vLLM, MLX).",
      modelOnline: "Online",
      modelOffline: "Offline",
      modelCount: "models",
      ready: "Auth Ready",
      available: "Installed",
      companionPolicyGroup: "Sync Policy",
      companionMode: "Target Workspace Mode",
      companionModeDesc: "Choose which workspace external CLI/IDE companions point to",
      followActive: "Follow Active",
      lockedServer: "Locked",
      syncNow: "Sync Now",
      syncing: "Syncing…",
      unsync: "Unsync",
      unsyncing: "Restoring…",
      syncDone: "Companion sync completed",
      unsyncDone: "Removed managed blocks while preserving custom settings",
      companionNotSynced: "Not synced yet — click Sync Now to write config",
      companionTargets: "External Tool Targets",
      targetSynced: "Synced",
      targetDetected: "Installed",
      targetNotDetected: "Not installed",
      targetBackup: "Backup",
      sectionBehavior: "Startup & Window",
      launchAtLogin: "Launch at login",
      launchAtLoginDesc: "Start FDBase Desktop automatically when you sign in",
      minimizeToTray: "Minimize to menu bar on close",
      minimizeToTrayDesc: "Keep local compute and background sync alive when window closes",
      showTopChrome: "Show top connection bar",
      showTopChromeDesc: "Display workspace indicator, navigation, compute status, and quick actions",
      sectionAppearance: "Appearance & Language",
      themeLabel: "Appearance",
      themeDesc: "Match system appearance or lock light / dark paper surfaces",
      themeSystem: "System",
      themeLight: "Light",
      themeDark: "Dark",
      langLabel: "Language",
      langDesc: "Controls desktop shell, preferences, and diagnostics copy",
      langAuto: "Auto",
      langZh: "简体中文",
      langEn: "English",
      sectionShortcuts: "Keyboard Shortcuts",
      scPrefs: "Preferences",
      scSwitcher: "Switch Workspace",
      scQuick: "Jump to 1–9",
      scFind: "Find in Page",
      scNav: "Back / Forward",
      scReload: "Reload / Hard Reload",
      scZoom: "Zoom / Reset",
      scBack: "Dismiss / Return",
      sectionAbout: "Device & Diagnostics",
      version: "Desktop Version",
      hostname: "Hostname",
      deviceId: "Device ID",
      exportDiagnostics: "Export Diagnostics…",
      exportSuccess: "Redacted diagnostics report exported",
      actionFailed: "Action failed",
      lastScanned: "Last scan",
    },
  };

  function tr() {
    return DICT[currentLocale] || DICT.en;
  }

  // --- Crisp Inline SVG Icon Factory (DOM-only) ---

  function createSvgIcon(kind, extraClass) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.75");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", extraClass ? `svg-icon ${extraClass}` : "svg-icon");

    const addEl = (tag, attrs) => {
      const el = document.createElementNS(SVG_NS, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      svg.appendChild(el);
    };

    switch (kind) {
      case "servers":
        addEl("rect", { x: "3", y: "4", width: "18", height: "6", rx: "2" });
        addEl("rect", { x: "3", y: "14", width: "18", height: "6", rx: "2" });
        addEl("line", { x1: "7", y1: "7", x2: "7.01", y2: "7" });
        addEl("line", { x1: "7", y1: "17", x2: "7.01", y2: "17" });
        break;
      case "cpu":
        addEl("rect", { x: "6", y: "6", width: "12", height: "12", rx: "2" });
        addEl("path", { d: "M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" });
        break;
      case "terminal":
        addEl("polyline", { points: "4 17 10 11 4 5" });
        addEl("line", { x1: "12", y1: "19", x2: "20", y2: "19" });
        break;
      case "link":
        addEl("path", { d: "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" });
        addEl("path", { d: "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" });
        break;
      case "sliders":
        addEl("line", { x1: "4", y1: "21", x2: "4", y2: "14" });
        addEl("line", { x1: "4", y1: "10", x2: "4", y2: "3" });
        addEl("line", { x1: "12", y1: "21", x2: "12", y2: "12" });
        addEl("line", { x1: "12", y1: "8", x2: "12", y2: "3" });
        addEl("line", { x1: "20", y1: "21", x2: "20", y2: "16" });
        addEl("line", { x1: "20", y1: "12", x2: "20", y2: "3" });
        addEl("line", { x1: "2", y1: "14", x2: "6", y2: "14" });
        addEl("line", { x1: "10", y1: "8", x2: "14", y2: "8" });
        addEl("line", { x1: "18", y1: "16", x2: "22", y2: "16" });
        break;
      case "lock":
        addEl("rect", { x: "5", y: "11", width: "14", height: "10", rx: "2" });
        addEl("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" });
        break;
      case "shield":
        addEl("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
        addEl("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
        addEl("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
        break;
      case "trash":
        addEl("polyline", { points: "3 6 5 6 21 6" });
        addEl("path", { d: "M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" });
        addEl("path", { d: "M10 11v6M14 11v6" });
        break;
      case "edit":
        addEl("path", { d: "M12 20h9" });
        addEl("path", { d: "M16.5 3.5a2.121 2.121 0 1 1 3 3L7 19l-4 1 1-4L16.5 3.5z" });
        break;
      case "folder":
        addEl("path", { d: "M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" });
        break;
      case "copy":
        addEl("rect", { x: "9", y: "9", width: "13", height: "13", rx: "2" });
        addEl("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" });
        break;
      case "chevron-down":
        addEl("polyline", { points: "6 9 12 15 18 9" });
        break;
      case "plus":
        addEl("line", { x1: "12", y1: "5", x2: "12", y2: "19" });
        addEl("line", { x1: "5", y1: "12", x2: "19", y2: "12" });
        break;
      case "external":
        addEl("path", { d: "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" });
        addEl("polyline", { points: "15 3 21 3 21 9" });
        addEl("line", { x1: "10", y1: "14", x2: "21", y2: "3" });
        break;
      case "globe":
        addEl("circle", { cx: "12", cy: "12", r: "10" });
        addEl("line", { x1: "2", y1: "12", x2: "22", y2: "12" });
        addEl("path", {
          d: "M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z",
        });
        break;
      case "alert-circle":
        addEl("circle", { cx: "12", cy: "12", r: "10" });
        addEl("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
        addEl("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
        break;
      case "arrow-right":
        addEl("line", { x1: "5", y1: "12", x2: "19", y2: "12" });
        addEl("polyline", { points: "12 5 19 12 12 19" });
        break;
      case "check":
        addEl("polyline", { points: "20 6 9 17 4 12", class: "tone-check-path" });
        break;
      case "x":
        addEl("line", { x1: "18", y1: "6", x2: "6", y2: "18" });
        addEl("line", { x1: "6", y1: "6", x2: "18", y2: "18" });
        break;
      case "spinner": {
        svg.setAttribute("class", "svg-icon tone-spinner");
        addEl("circle", { cx: "12", cy: "12", r: "9", opacity: "0.24" });
        addEl("path", { d: "M21 12a9 9 0 0 0-9-9" });
        break;
      }
      case "refresh":
        addEl("polyline", { points: "23 4 23 10 17 10" });
        addEl("path", { d: "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" });
        break;
      default:
        addEl("circle", { cx: "12", cy: "12", r: "4" });
    }
    return svg;
  }

  // --- DOM References ---

  const shellMain = document.getElementById("shell-main");
  const stagePane = document.getElementById("stage-pane");
  const brandPanelEl = document.getElementById("brand-panel");
  const brandFdbaseMark = document.getElementById("brand-fdbase-mark");
  const cardFdbaseMark = document.getElementById("card-fdbase-mark");
  const brandStageLabelEl = document.getElementById("brand-stage-label");
  const brandVersionBtn = document.getElementById("brand-version-btn");
  const brandVersionEl = document.getElementById("brand-version");
  const topbarTitle = document.getElementById("topbar-title");
  const topbarReturnBtn = document.getElementById("topbar-return-btn");
  const topbarPrefsBtn = document.getElementById("topbar-prefs-btn");
  const topbarLauncherBtn = document.getElementById("topbar-launcher-btn");
  const topbarDoneBtn = document.getElementById("topbar-done-btn");

  const viewLauncher = document.getElementById("view-launcher");
  const viewPair = document.getElementById("view-pair");
  const viewOffline = document.getElementById("view-offline");
  const viewPreferences = document.getElementById("view-preferences");

  const connectFormStage = document.getElementById("connect-form-stage");
  const connectRitualEl = document.getElementById("connect-ritual");
  const ritualTitleEl = document.getElementById("ritual-title");
  const ritualHostEl = document.getElementById("ritual-host");
  const ritualCancelBtn = document.getElementById("ritual-cancel-btn");
  const ritualStepsEl = document.getElementById("ritual-steps");

  const modeSegEl = document.getElementById("launcher-mode-seg");
  const modeThumbEl = document.getElementById("launcher-mode-thumb");
  const modeUrlBtn = document.getElementById("mode-url-btn");
  const modePairBtn = document.getElementById("mode-pair-btn");
  const connectFieldLabel = document.getElementById("connect-field-label");
  const connectInputShell = document.getElementById("connect-input-shell");
  const connectInputIcon = document.getElementById("connect-input-icon");
  const urlInput = document.getElementById("server-url");
  const urlClearBtn = document.getElementById("server-url-clear");
  const connectForm = document.getElementById("connect-form");
  const connectBtn = document.getElementById("connect-btn");
  const connectBtnIcon = document.getElementById("connect-btn-icon");
  const connectBtnLabel = document.getElementById("connect-btn-label");
  const probeStatus = document.getElementById("probe-status");
  const probeDot = document.getElementById("probe-dot");
  const probeText = document.getElementById("probe-text");
  const probeMeta = document.getElementById("probe-meta");
  const probeDiagnostic = document.getElementById("probe-diagnostic");
  const localSection = document.getElementById("local-section");
  const localSectionLabel = document.getElementById("local-section-label");
  const localSectionHint = document.getElementById("local-section-hint");
  const localCandidatesEl = document.getElementById("local-candidates");
  const serversSection = document.getElementById("servers-section");
  const emptyGuideEl = document.getElementById("empty-guide");
  const toastHost = document.getElementById("toast-host");

  // --- State ---

  let currentView = "launcher";
  let launcherMode = "url"; // "url" | "pair"
  let connectBtnStatus = "idle"; // "idle" | "loading" | "success" | "error"
  let ritualSeq = 0;
  let probeTimer = null;
  let probeSeq = 0;
  let lastProbe = null;
  let savedServers = [];
  let activeServerId = null;
  let serverLiveProbes = new Map();
  let serverComputeMap = new Map();
  let selectedServerIdx = -1;
  let pendingDeleteServerId = null;
  let expandedPrefServerId = null;

  let activePrefTab = "servers";
  let selectedCapServerId = null;
  let currentThemeSource = "system";
  let cachedAppInfo = null;
  let cachedUpdateState = null;
  let hardBlockedProbe = null;
  let updateStatusSubEl = null;
  let updateActionBtnEl = null;

  function isHardBlockedSkew(skew) {
    return skew === "hard_blocked" || skew === "upgrade_required";
  }

  function isSoftSkew(skew) {
    return skew === "soft_update_recommended" || skew === "upgrade_recommended";
  }

  function formatUpdateStatusText(st) {
    const t = tr();
    if (!st) return t.updateStatusIdle;
    const ver = st.availableVersion ? ` v${String(st.availableVersion).replace(/^v/i, "")}` : "";
    const feedTag =
      st.feedSource === "server"
        ? ` · ${t.feedSourceServer}`
        : st.feedSource === "custom"
          ? ` · ${t.feedSourceCustom}`
          : "";
    switch (st.status) {
      case "checking":
        return `${t.updateStatusChecking}${feedTag}`;
      case "available":
        return `${t.updateStatusAvailable}${ver}${feedTag}`;
      case "not_available":
        return `${t.updateStatusNotAvailable} (v${st.currentVersion})${feedTag}`;
      case "downloading":
        return `${t.updateStatusDownloading}${ver} (${Math.round(st.progressPercent || 0)}%)…`;
      case "downloaded":
        return `${t.updateStatusDownloaded}${ver}`;
      case "deferred_recording":
        return `${t.updateStatusDeferredRecording}${ver}`;
      case "installing":
        return t.updateStatusInstalling;
      case "disabled":
        return t.updateStatusDisabled;
      case "error":
        return `${t.updateStatusError}${st.error ? `: ${st.error}` : ""}`;
      default:
        return `${t.updateStatusIdle}${feedTag}`;
    }
  }

  function syncUpdateRowDom() {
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
      updateActionBtnEl.textContent = st.status === "downloading" ? `${Math.round(st.progressPercent || 0)}%` : t.updateStatusChecking;
      updateActionBtnEl.className = "compact";
      updateActionBtnEl.disabled = true;
    } else {
      updateActionBtnEl.textContent = t.checkForUpdatesBtn;
      updateActionBtnEl.className = "compact";
      updateActionBtnEl.disabled = st.status === "disabled";
    }
  }
  let imeComposing = false;

  let pairCountdownTimer = null;
  let offlineCountdownTimer = null;
  let offlineCountdownSec = 3;
  let offlinePaused = false;
  let offlineProbeInFlight = false;
  let currentOfflineState = null;

  let toastTimer = null;

  function isImeActive(e) {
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

  function applyTheme(source) {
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

  function setBrandStageState(state, hostText) {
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
        brandStageLabelEl.textContent = "PROBING";
      } else if (resolvedState === "connecting") {
        brandStageLabelEl.textContent = "HANDSHAKE";
      } else if (resolvedState === "success") {
        brandStageLabelEl.textContent = "CONNECTED";
      } else {
        brandStageLabelEl.textContent = "DESKTOP";
      }
    }
    if (brandVersionEl && cachedAppInfo && cachedAppInfo.version) {
      brandVersionEl.textContent = `v${cachedAppInfo.version}`;
    }
  }

  // --- Toast Notification (Tone UI P1-10) ---

  function showToast(text, opts) {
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

  async function copyToClipboard(text) {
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

  // --- Formatting Helpers ---

  function normalizeInputUrl(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return "";
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return trimmed;
    const isLoopback = RE_LOOPBACK_INPUT.test(trimmed);
    return `${isLoopback ? "http" : "https"}://${trimmed}`;
  }

  function isPairDeepLinkInput(raw) {
    return /^fdb:\/\/pair(?:\?|$)/i.test(String(raw || "").trim());
  }

  function formatSpkiGroups(raw) {
    const clean = String(raw || "")
      .trim()
      .replace(/^sha256:/i, "")
      .replace(/[:\s]/g, "")
      .toUpperCase();
    if (!clean) return "";
    return clean.match(/.{1,4}/g)?.join(" ") || clean;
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
      return String(iso);
    }
  }

  function formatDateWithYear(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    try {
      return d.toLocaleDateString(currentLocale === "zh" ? "zh-CN" : "en-US", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
      });
    } catch {
      return String(iso);
    }
  }

  function formatModelEngineName(engine) {
    const key = String(engine || "").toLowerCase();
    if (key === "ollama") return "Ollama";
    if (key === "lmstudio" || key === "lm-studio" || key === "lm_studio") return "LM Studio";
    if (key === "vllm") return "vLLM";
    if (key === "mlx") return "MLX";
    if (key === "llamacpp" || key === "llama.cpp") return "llama.cpp";
    return engine ? engine.charAt(0).toUpperCase() + engine.slice(1) : "Local Model";
  }

  function localizeWsState(wsState, bound) {
    const t = tr();
    if (bound === false && wsState === "disconnected") return { label: t.wsUnbound, kind: "" };
    switch (wsState) {
      case "connected":
        return { label: t.wsConnected, kind: "ok" };
      case "connecting":
        return { label: t.wsConnecting, kind: "warn" };
      case "backoff":
        return { label: t.wsBackoff, kind: "warn" };
      case "closing":
        return { label: t.wsClosing, kind: "" };
      default:
        return { label: t.wsDisconnected, kind: "" };
    }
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

  function describeOfflineReason(desc) {
    const t = tr();
    const raw = String(desc || "").trim();
    if (/ERR_CERT_|CERT_|SSL/i.test(raw)) {
      return { human: t.offlineCertHint, code: raw, isCert: true };
    }
    if (/ERR_CONNECTION_REFUSED/i.test(raw)) {
      return { human: t.errRefused, code: raw, isCert: false };
    }
    if (/ERR_NAME_NOT_RESOLVED/i.test(raw)) {
      return { human: t.errDns, code: raw, isCert: false };
    }
    if (/ERR_TIMED_OUT|ERR_CONNECTION_TIMED_OUT/i.test(raw)) {
      return { human: t.errTimeout, code: raw, isCert: false };
    }
    return { human: raw || t.unreachable, code: "", isCert: false };
  }

  // --- Shared Reusable UI Builders ---

  function createToneSwitch(checked, ariaLabel, onToggle) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "tone-switch";
    btn.setAttribute("role", "switch");
    btn.setAttribute("aria-checked", String(Boolean(checked)));
    btn.setAttribute("aria-label", ariaLabel);
    const thumb = document.createElement("span");
    thumb.className = "tone-switch-thumb";
    btn.appendChild(thumb);

    btn.addEventListener("click", async () => {
      if (btn.disabled) return;
      const next = btn.getAttribute("aria-checked") !== "true";
      btn.disabled = true;
      btn.setAttribute("aria-checked", String(next));
      try {
        await onToggle(next, btn);
      } catch (err) {
        btn.setAttribute("aria-checked", String(!next));
        showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
      } finally {
        btn.disabled = false;
      }
    });
    return btn;
  }

  function createSegmentedControl(options, activeValue, onSelect) {
    const group = document.createElement("div");
    group.className = "segmented";
    group.setAttribute("role", "group");
    for (const opt of options) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "seg-btn";
      btn.setAttribute("aria-pressed", String(opt.value === activeValue));
      if (opt.dotClass) {
        const dot = document.createElement("span");
        dot.className = `dot ${opt.dotClass}`;
        btn.appendChild(dot);
      }
      const span = document.createElement("span");
      span.textContent = opt.label;
      btn.appendChild(span);
      btn.addEventListener("click", async () => {
        if (btn.getAttribute("aria-pressed") === "true") return;
        for (const child of group.querySelectorAll(".seg-btn")) {
          child.setAttribute("aria-pressed", String(child === btn));
        }
        try {
          await onSelect(opt.value);
        } catch (err) {
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      group.appendChild(btn);
    }
    return group;
  }

  function createSettingsToggleRow(title, desc, checked, onToggle, extraBadge) {
    const row = document.createElement("div");
    row.className = "settings-row";

    const copy = document.createElement("div");
    copy.className = "row-copy";
    const label = document.createElement("div");
    label.className = "row-label";
    const labelText = document.createElement("span");
    labelText.textContent = title;
    label.appendChild(labelText);
    if (extraBadge) label.appendChild(extraBadge);
    copy.appendChild(label);
    if (desc) {
      const sub = document.createElement("div");
      sub.className = "row-sub";
      sub.textContent = desc;
      copy.appendChild(sub);
    }

    const sw = createToneSwitch(checked, title, onToggle);
    row.appendChild(copy);
    row.appendChild(sw);
    return { row, sw };
  }

  function appendKvRow(container, key, value, opts) {
    const row = document.createElement("div");
    row.className = opts && opts.multiline ? "kv-row multiline" : "kv-row";
    const k = document.createElement("span");
    k.className = "kv-key";
    k.textContent = key;
    const v = document.createElement("span");
    v.className = opts && opts.mono ? "kv-val mono" : "kv-val";
    v.textContent = value;
    if (opts && opts.valueId) v.id = opts.valueId;
    row.appendChild(k);
    row.appendChild(v);
    container.appendChild(row);
    return v;
  }

  // --- Topbar & View Switching ---

  function updateTopbar() {
    const t = tr();
    const hasActive = Boolean(activeServerId);

    topbarReturnBtn.classList.add("hidden");
    topbarPrefsBtn.classList.add("hidden");
    topbarLauncherBtn.classList.add("hidden");
    topbarDoneBtn.classList.add("hidden");

    if (currentView === "launcher") {
      topbarTitle.textContent = t.topbarLauncher;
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
      k2.textContent = "⌘,";
      topbarPrefsBtn.appendChild(k2);
      topbarPrefsBtn.classList.remove("hidden");
    } else if (currentView === "preferences") {
      topbarTitle.textContent = t.topbarPrefs;
      topbarDoneBtn.textContent = t.done;
      topbarDoneBtn.classList.remove("hidden");
    } else if (currentView === "pair") {
      topbarTitle.textContent = t.topbarPair;
    } else if (currentView === "offline") {
      topbarTitle.textContent = t.topbarOffline;
    }
  }

  function clearActiveTimers() {
    if (pairCountdownTimer !== null) {
      clearInterval(pairCountdownTimer);
      pairCountdownTimer = null;
    }
    if (offlineCountdownTimer !== null) {
      clearInterval(offlineCountdownTimer);
      offlineCountdownTimer = null;
    }
  }

  let hasMountedView = false;

  function showOnly(target, name) {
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
    document.body.classList.remove("has-scroll");
    shellMain.scrollTop = 0;
    if (stagePane) stagePane.scrollTop = 0;
    updateTopbar();
  }

  function syncClearBtnVisibility() {
    if (!urlClearBtn) return;
    urlClearBtn.classList.toggle("hidden", !urlInput.value);
  }

  function triggerShake(el) {
    if (!el) return;
    el.classList.remove("is-error-shake");
    void el.offsetWidth;
    el.classList.add("is-error-shake");
  }

  function syncSegmentedThumb() {
    if (!modeThumbEl || !modeUrlBtn || !modePairBtn || !modeSegEl) return;
    const activeBtn = launcherMode === "pair" ? modePairBtn : modeUrlBtn;
    const w = activeBtn.offsetWidth;
    if (!w) return;
    const offset = activeBtn.offsetLeft;
    modeThumbEl.style.width = `${w}px`;
    modeThumbEl.style.transform = `translateX(${offset}px)`;
    modeThumbEl.style.opacity = "1";
  }

  function setConnectBtnStatus(status, opts) {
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
    if (connectBtnLabel) {
      connectBtnLabel.textContent = nextLabel;
    } else {
      connectBtn.textContent = nextLabel;
    }
  }

  function setConnectBtnBusy(busy) {
    setConnectBtnStatus(busy ? "loading" : "idle");
  }

  function setRitualStepState(idx, state) {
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

  function openConnectRitual(hostLabel) {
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

  function updateConnectRitualStep(stepIdx, successAll) {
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

  function sleepMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function setLauncherMode(mode, opts) {
    const t = tr();
    launcherMode = mode === "pair" ? "pair" : "url";
    const isPair = launcherMode === "pair";

    if (modeUrlBtn && modePairBtn) {
      modeUrlBtn.setAttribute("aria-checked", String(!isPair));
      modePairBtn.setAttribute("aria-checked", String(isPair));
    }

    if (connectFieldLabel) {
      connectFieldLabel.textContent = isPair ? t.fieldPairLink : t.fieldServerUrl;
    }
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

    renderEmptyGuide();
    syncSegmentedThumb();
    requestAnimationFrame(syncSegmentedThumb);
    if (opts && opts.focus) {
      urlInput.focus();
    }
  }

  function setSegButtonLabel(btn, text) {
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
    document.documentElement.lang = currentLocale === "zh" ? "zh-CN" : "en";
    document.getElementById("launcher-title").textContent = t.launcherTitle;
    if (modeSegEl) modeSegEl.setAttribute("aria-label", t.launcherModeAria);
    setSegButtonLabel(modeUrlBtn, t.launcherModeServer);
    setSegButtonLabel(modePairBtn, t.launcherModePair);
    if (urlClearBtn) urlClearBtn.setAttribute("aria-label", t.clearAction);
    setLauncherMode(launcherMode);
    document.getElementById("pair-title").textContent = t.pairTitle;
    document.getElementById("pair-subtitle").textContent = t.pairSubtitle;
    document.getElementById("pair-cancel-btn").textContent = t.cancel;
    document.getElementById("pair-confirm-btn").textContent = t.trustAndConnect;
    document.getElementById("offline-title").textContent = t.offlineTitle;
    document.getElementById("offline-subtitle").textContent = t.offlineSubtitle;
    document.getElementById("offline-prefs-btn").textContent = t.preferences;
    document.getElementById("offline-switch-btn").textContent = t.switchServer;
    document.getElementById("offline-retry-btn").textContent = t.retry;
    const addSrvBtn = document.getElementById("prefs-add-server-btn");
    if (addSrvBtn) addSrvBtn.textContent = t.connectWorkspace;
    updateTopbar();
    buildPrefsNav();
  }

  function setLocalePreference(nextPref) {
    localePref = nextPref === "zh" || nextPref === "en" ? nextPref : "auto";
    currentLocale = resolveEffectiveLocale();
    try {
      window.localStorage?.setItem(LOCALE_STORAGE_KEY, localePref);
    } catch {
      // Ignore storage errors.
    }
    applyStaticLocale();
    if (currentView === "launcher") {
      renderServers(savedServers);
      renderEmptyGuide();
    } else if (currentView === "pair") {
      void initPairView();
    } else if (currentView === "offline") {
      void initOfflineView();
    } else if (currentView === "preferences") {
      switchPrefTab(activePrefTab);
    }
  }

  // --- Launcher View ---

  function setProbeState(kind, text, metaText) {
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
    const pulsing = !kind ? " is-pulsing" : "";
    probeDot.className = `dot${kind ? ` ${kind}` : ""}${pulsing}`;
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
  }

  function renderHardBlockedCard(probe) {
    const t = tr();
    hardBlockedProbe = probe;
    probeDiagnostic.textContent = "";
    probeDiagnostic.classList.remove("hidden");

    const card = document.createElement("div");
    card.className = "tone-inline-alert";
    card.setAttribute("data-tone", "destructive");
    card.setAttribute("role", "alert");

    const main = document.createElement("div");
    main.className = "tone-alert-main";
    const lead = document.createElement("div");
    lead.className = "tone-alert-lead";
    const iconWrap = document.createElement("span");
    iconWrap.className = "tone-alert-icon";
    iconWrap.appendChild(createSvgIcon("alert-circle"));

    const copy = document.createElement("div");
    copy.className = "tone-alert-copy";
    const title = document.createElement("div");
    title.className = "tone-alert-title";
    title.textContent = t.hardBlockedTitle;

    const curVer = cachedAppInfo && cachedAppInfo.version ? `v${cachedAppInfo.version}` : "";
    const reqVer = probe.hardBlockBelow || probe.minDesktopVersion || "";
    const body = document.createElement("p");
    body.className = "tone-alert-body";
    body.textContent = `${t.hardBlockedDesc}${curVer || reqVer ? ` (${curVer ? `${curVer} → ` : ""}>= v${String(reqVer).replace(/^v/i, "")})` : ""}`;

    copy.appendChild(title);
    copy.appendChild(body);

    const st = cachedUpdateState;
    if (st && st.status && st.status !== "idle") {
      const statusP = document.createElement("p");
      statusP.className = "tone-alert-body";
      statusP.textContent = formatUpdateStatusText(st);
      copy.appendChild(statusP);
    }

    lead.appendChild(iconWrap);
    lead.appendChild(copy);
    main.appendChild(lead);
    card.appendChild(main);

    const bar = document.createElement("div");
    bar.className = "diag-actions";

    if (shellApi && typeof shellApi.checkForUpdates === "function") {
      const ctaBtn = document.createElement("button");
      ctaBtn.type = "button";
      ctaBtn.className = "compact primary";
      const ver = st && st.availableVersion ? ` v${String(st.availableVersion).replace(/^v/i, "")}` : "";
      if (st && st.status === "downloaded") {
        ctaBtn.textContent = `${t.installUpdateCta}${ver}`;
        ctaBtn.addEventListener("click", () => void shellApi.installUpdate());
      } else if (st && st.status === "deferred_recording") {
        ctaBtn.textContent = `${t.installUpdateCta}${ver}`;
        ctaBtn.disabled = true;
      } else if (st && st.status === "available") {
        ctaBtn.textContent = `${t.downloadUpdateCta}${ver}`;
        ctaBtn.addEventListener("click", () => void shellApi.downloadUpdate());
      } else if (st && (st.status === "checking" || st.status === "downloading" || st.status === "installing")) {
        ctaBtn.textContent = st.status === "downloading" ? `${t.updateStatusDownloading} (${Math.round(st.progressPercent || 0)}%)…` : t.updateStatusChecking;
        ctaBtn.disabled = true;
      } else {
        ctaBtn.textContent = t.updateNowCta;
        ctaBtn.addEventListener("click", async () => {
          const next = await shellApi.checkForUpdates(probe.desktopUpdateFeedUrl ? { feedUrl: probe.desktopUpdateFeedUrl } : undefined);
          if (next && next.status === "available" && typeof shellApi.downloadUpdate === "function") {
            await shellApi.downloadUpdate();
          }
        });
      }
      bar.appendChild(ctaBtn);
    }

    if (shellApi && typeof shellApi.openExternal === "function") {
      const dlBtn = document.createElement("button");
      dlBtn.type = "button";
      dlBtn.className = "compact";
      dlBtn.textContent = t.openDownloadPage;
      const dlUrl = probe.desktopUpdateFeedUrl || "https://github.com/realchendahuang/fdbase/releases";
      dlBtn.addEventListener("click", () => void shellApi.openExternal(dlUrl));
      bar.appendChild(dlBtn);
    }

    const clearBtn = document.createElement("button");
    clearBtn.type = "button";
    clearBtn.className = "compact";
    clearBtn.textContent = t.clearAction;
    clearBtn.addEventListener("click", () => clearDiagnosticCard());
    bar.appendChild(clearBtn);

    card.appendChild(bar);
    probeDiagnostic.appendChild(card);
  }

  function renderErrorDiagnosticCard(message, actions) {
    probeDiagnostic.textContent = "";
    probeDiagnostic.classList.remove("hidden");
    urlInput.setAttribute("aria-invalid", "true");

    const card = document.createElement("div");
    card.className = "tone-inline-alert";
    card.setAttribute("data-tone", "destructive");
    card.setAttribute("role", "alert");

    const main = document.createElement("div");
    main.className = "tone-alert-main";

    const lead = document.createElement("div");
    lead.className = "tone-alert-lead";

    const iconWrap = document.createElement("span");
    iconWrap.className = "tone-alert-icon";
    iconWrap.appendChild(createSvgIcon("alert-circle"));

    const copy = document.createElement("div");
    copy.className = "tone-alert-copy";

    const title = document.createElement("div");
    title.className = "tone-alert-title";
    title.textContent = tr().unreachable;

    const body = document.createElement("p");
    body.className = "tone-alert-body";
    body.textContent = message;

    copy.appendChild(title);
    copy.appendChild(body);
    lead.appendChild(iconWrap);
    lead.appendChild(copy);
    main.appendChild(lead);

    if (actions && actions.length === 1) {
      const inlineAct = document.createElement("div");
      inlineAct.className = "tone-alert-inline-actions";
      const act = actions[0];
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = act.primary ? "compact primary" : "compact";
      btn.textContent = act.label;
      btn.addEventListener("click", act.onClick);
      inlineAct.appendChild(btn);
      main.appendChild(inlineAct);
      card.appendChild(main);
    } else {
      card.appendChild(main);
      if (actions && actions.length > 1) {
        const bar = document.createElement("div");
        bar.className = "diag-actions";
        for (const act of actions) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = act.primary ? "compact primary" : "compact";
          btn.textContent = act.label;
          btn.addEventListener("click", act.onClick);
          bar.appendChild(btn);
        }
        card.appendChild(bar);
      }
    }

    probeDiagnostic.appendChild(card);
  }

  function renderCertTrustCard(origin, certInfo) {
    const t = tr();
    probeDiagnostic.textContent = "";
    probeDiagnostic.classList.remove("hidden");

    const card = document.createElement("div");
    card.className = "tone-inline-alert";
    card.setAttribute("data-tone", "warning");
    card.setAttribute("role", "alert");

    const main = document.createElement("div");
    main.className = "tone-alert-main";
    const lead = document.createElement("div");
    lead.className = "tone-alert-lead";
    const iconWrap = document.createElement("span");
    iconWrap.className = "tone-alert-icon";
    iconWrap.appendChild(createSvgIcon("shield"));

    const copy = document.createElement("div");
    copy.className = "tone-alert-copy";
    const title = document.createElement("div");
    title.className = "tone-alert-title";
    title.textContent = t.certCardTitle;
    if (certInfo.selfSigned) {
      title.appendChild(document.createTextNode(" "));
      const tag = document.createElement("span");
      tag.className = "badge warn";
      tag.textContent = t.certSelfSignedTag;
      title.appendChild(tag);
    }

    const desc = document.createElement("p");
    desc.className = "tone-alert-body";
    desc.textContent = certInfo.hostnameMatch === false ? t.certHostnameMismatch : t.certCardDesc;

    copy.appendChild(title);
    copy.appendChild(desc);
    lead.appendChild(iconWrap);
    lead.appendChild(copy);
    main.appendChild(lead);
    card.appendChild(main);

    const kv = document.createElement("div");
    kv.className = "diag-kv";
    const addRow = (kText, vText) => {
      if (!vText) return;
      const r = document.createElement("div");
      r.className = "diag-kv-row";
      const k = document.createElement("span");
      k.className = "diag-kv-key";
      k.textContent = kText;
      const v = document.createElement("span");
      v.className = "diag-kv-val tabular";
      v.textContent = vText;
      r.appendChild(k);
      r.appendChild(v);
      kv.appendChild(r);
    };
    addRow(t.certHost, `${certInfo.hostname}:${certInfo.port}`);
    addRow(t.certSubject, certInfo.subject);
    addRow(t.certIssuer, certInfo.issuer);
    if (certInfo.validFrom || certInfo.validTo) {
      addRow(
        t.certValidity,
        `${formatDateWithYear(certInfo.validFrom)} – ${formatDateWithYear(certInfo.validTo)}`,
      );
    }
    card.appendChild(kv);

    const fpWrap = document.createElement("div");
    fpWrap.className = "fp-block";
    const fpText = document.createElement("span");
    fpText.className = "fp-code";
    fpText.textContent = formatSpkiGroups(certInfo.spkiSha256);
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "compact";
    copyBtn.appendChild(createSvgIcon("copy", "sm"));
    copyBtn.appendChild(document.createTextNode(t.copy));
    copyBtn.addEventListener("click", () => {
      void copyToClipboard(`sha256:${certInfo.spkiSha256}`);
    });
    fpWrap.appendChild(fpText);
    fpWrap.appendChild(copyBtn);
    card.appendChild(fpWrap);

    const actions = document.createElement("div");
    actions.className = "diag-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "compact";
    cancelBtn.textContent = t.cancel;
    cancelBtn.addEventListener("click", () => {
      clearDiagnosticCard();
      setProbeState("", "");
    });

    const trustBtn = document.createElement("button");
    trustBtn.type = "button";
    trustBtn.className = "compact primary";
    trustBtn.textContent = t.trustAndPin;
    trustBtn.addEventListener("click", async () => {
      if (!shellApi) return;
      trustBtn.disabled = true;
      trustBtn.textContent = tr().trustingPin;
      try {
        const pinnedProbe = await shellApi.probeServer(origin, {
          pinnedCertSpkiSha256: certInfo.spkiSha256,
          force: true,
        });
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
          await shellApi.updateServer(existing.id, {
            pinnedCertSpkiSha256: certInfo.spkiSha256,
          });
          await shellApi.switchServer(existing.id);
        } else {
          await shellApi.addServer({
            name: deriveName(pinnedProbe.url, pinnedProbe),
            url: pinnedProbe.url,
            pinnedCertSpkiSha256: certInfo.spkiSha256,
            brandName: pinnedProbe.brandName,
            serverVersion: pinnedProbe.version,
            setActive: true,
          });
        }
      } catch (err) {
        trustBtn.disabled = false;
        trustBtn.textContent = tr().trustAndPin;
        setProbeState("err", err instanceof Error ? err.message : tr().unreachable);
      }
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(trustBtn);
    card.appendChild(actions);

    probeDiagnostic.appendChild(card);
  }

  function renderEmptyGuide() {
    const t = tr();
    emptyGuideEl.textContent = "";

    const hasLocal = !localSection.classList.contains("hidden");
    if (savedServers.length > 0 || hasLocal) {
      emptyGuideEl.classList.add("hidden");
      return;
    }

    emptyGuideEl.classList.remove("hidden");

    if (launcherMode === "pair") {
      const hint = document.createElement("p");
      hint.className = "pair-foot-hint";
      hint.appendChild(createSvgIcon("shield", "sm"));
      const txt = document.createElement("span");
      txt.textContent = t.pairFootHint;
      hint.appendChild(txt);
      emptyGuideEl.appendChild(hint);
      return;
    }
    const localBtn = document.createElement("button");
    localBtn.type = "button";
    localBtn.className = "quick-local-btn";

    const left = document.createElement("span");
    left.className = "quick-local-left";
    left.appendChild(createSvgIcon("terminal", "sm"));
    const label = document.createElement("span");
    label.textContent = t.quickLocalLabel;
    left.appendChild(label);

    const right = document.createElement("span");
    right.className = "quick-local-right";
    const tag = document.createElement("span");
    tag.className = "mono-tag";
    tag.textContent = "127.0.0.1:8080";
    const arrow = createSvgIcon("arrow-right", "sm quick-local-arrow");
    right.appendChild(tag);
    right.appendChild(arrow);

    localBtn.appendChild(left);
    localBtn.appendChild(right);
    localBtn.addEventListener("click", () => {
      setLauncherMode("url");
      urlInput.value = "http://127.0.0.1:8080";
      syncClearBtnVisibility();
      urlInput.focus();
      void runProbe(urlInput.value);
    });

    emptyGuideEl.appendChild(localBtn);
  }

  // --- Humanized Instance Card Visual Builders (Tone UI v1.3) ---

  function formatHumanEndpoint(rawUrl) {
    const t = tr();
    try {
      const u = new URL(rawUrl);
      const isLoopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
      if (isLoopback) {
        const portPart = u.port ? `:${u.port}` : u.protocol === "https:" ? ":443" : ":80";
        return { label: `${t.localPortPrefix} ${portPart}`, isLocal: true, isTls: u.protocol === "https:" };
      }
      const hostPort = u.port ? `${u.hostname}:${u.port}` : u.hostname;
      return { label: hostPort, isLocal: false, isTls: u.protocol === "https:" };
    } catch {
      return { label: String(rawUrl || "").replace(/^https?:\/\//i, ""), isLocal: false, isTls: false };
    }
  }

  function createSvgEl(tag, attrs) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        el.setAttribute(k, String(v));
      }
    }
    return el;
  }

  function createInstanceGlyph(opts) {
    const wrap = document.createElement("span");
    wrap.className = "instance-glyph";
    wrap.setAttribute("aria-hidden", "true");
    const status = (opts && opts.status) || "idle";
    wrap.setAttribute("data-status", status);
    if (opts && opts.envColor) wrap.setAttribute("data-env", opts.envColor);

    const svg = createSvgEl("svg", {
      class: "instance-monolith-svg",
      viewBox: "0 0 24 24",
      fill: "none",
    });
    svg.appendChild(
      createSvgEl("rect", {
        class: "monolith-body",
        x: "3",
        y: "3",
        width: "18",
        height: "18",
        rx: "5",
        "stroke-width": "1.4",
      }),
    );
    svg.appendChild(
      createSvgEl("path", {
        class: "monolith-groove",
        d: "M12.5 21V16.2A3.7 3.7 0 0 1 16.2 12.5H21",
        "stroke-width": "1.35",
        "stroke-linecap": "round",
      }),
    );
    svg.appendChild(
      createSvgEl("circle", {
        class: "monolith-led",
        cx: "16.8",
        cy: "16.8",
        r: "1.9",
      }),
    );
    wrap.appendChild(svg);

    if (opts && opts.pinned) {
      const pinBadge = document.createElement("span");
      pinBadge.className = "instance-glyph-badge is-pinned";
      const lockSvg = createSvgEl("svg", {
        viewBox: "0 0 12 12",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "1.35",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      });
      lockSvg.appendChild(createSvgEl("rect", { x: "2.2", y: "5.4", width: "7.6", height: "5.2", rx: "1.4" }));
      lockSvg.appendChild(createSvgEl("path", { d: "M3.8 5.4V3.9a2.2 2.2 0 0 1 4.4 0v1.5" }));
      pinBadge.appendChild(lockSvg);
      wrap.appendChild(pinBadge);
    } else if (status === "ok" || status === "err") {
      const dotBadge = document.createElement("span");
      dotBadge.className = `instance-glyph-badge is-${status}`;
      wrap.appendChild(dotBadge);
    }

    return wrap;
  }

  function createSignalSpec(latencyMs, offlineLabel) {
    const item = document.createElement("span");
    item.className = "instance-spec";
    let tier = "unknown";
    let barsLit = 0;
    if (typeof latencyMs === "number") {
      if (latencyMs < 60) {
        tier = "fast";
        barsLit = 3;
      } else if (latencyMs < 200) {
        tier = "mid";
        barsLit = 2;
      } else {
        tier = "slow";
        barsLit = 1;
      }
    } else if (offlineLabel) {
      tier = "offline";
      barsLit = 0;
    }
    item.setAttribute("data-signal", tier);

    const svg = createSvgEl("svg", {
      class: "signal-bars-svg",
      viewBox: "0 0 14 12",
      fill: "none",
      "aria-hidden": "true",
    });
    const heights = [
      { x: 1.5, y: 7.5, h: 3.5 },
      { x: 5.75, y: 4.8, h: 6.2 },
      { x: 10, y: 2, h: 9 },
    ];
    heights.forEach((b, i) => {
      svg.appendChild(
        createSvgEl("rect", {
          class: i < barsLit ? "signal-bar is-lit" : "signal-bar",
          x: b.x,
          y: b.y,
          width: "2.5",
          height: b.h,
          rx: "1",
        }),
      );
    });
    item.appendChild(svg);

    const text = document.createElement("span");
    text.className = "instance-spec-text tabular";
    text.textContent = typeof latencyMs === "number" ? `${latencyMs}ms` : offlineLabel || "";
    item.appendChild(text);
    return item;
  }

  function createEndpointSpec(rawUrl) {
    const info = formatHumanEndpoint(rawUrl);
    const item = document.createElement("span");
    item.className = "instance-spec is-endpoint";
    const svg = createSvgEl("svg", {
      class: "instance-spec-icon",
      viewBox: "0 0 14 14",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.35",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    if (info.isLocal) {
      svg.appendChild(createSvgEl("rect", { x: "1.8", y: "2.4", width: "10.4", height: "7.2", rx: "1.6" }));
      svg.appendChild(createSvgEl("path", { d: "M4.4 11.8h5.2" }));
      svg.appendChild(createSvgEl("path", { d: "M4.5 5.2l1.3 1.1-1.3 1.1" }));
    } else {
      svg.appendChild(createSvgEl("circle", { cx: "7", cy: "7", r: "5.2" }));
      svg.appendChild(createSvgEl("path", { d: "M1.8 7h10.4" }));
      svg.appendChild(
        createSvgEl("path", {
          d: "M7 1.8a7.8 7.8 0 0 1 2.1 5.2A7.8 7.8 0 0 1 7 12.2a7.8 7.8 0 0 1-2.1-5.2A7.8 7.8 0 0 1 7 1.8z",
        }),
      );
    }
    item.appendChild(svg);

    const text = document.createElement("span");
    text.className = "instance-spec-text tabular";
    text.textContent = info.label;
    item.appendChild(text);
    return item;
  }

  function createVersionSpec(rawVer) {
    const clean = String(rawVer || "").trim().replace(/^v/i, "");
    if (!clean) return null;
    const item = document.createElement("span");
    item.className = "instance-spec is-version";
    const svg = createSvgEl("svg", {
      class: "instance-spec-icon",
      viewBox: "0 0 14 14",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.35",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    svg.appendChild(
      createSvgEl("path", {
        d: "M7.4 2.1L11.9 6.6a1.1 1.1 0 0 1 0 1.56l-3.74 3.74a1.1 1.1 0 0 1-1.56 0L2.1 7.4V2.9a.8.8 0 0 1 .8-.8h4.5z",
      }),
    );
    svg.appendChild(
      createSvgEl("circle", { cx: "5.1", cy: "5.1", r: "0.9", fill: "currentColor", stroke: "none" }),
    );
    item.appendChild(svg);

    const text = document.createElement("span");
    text.className = "instance-spec-text tabular";
    text.textContent = `v${clean}`;
    item.appendChild(text);
    return item;
  }

  function renderServers(servers) {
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
    label.textContent = `${t.savedWorkspaces} (${savedServers.length})`;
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

      const mainBtn = document.createElement("button");
      mainBtn.type = "button";
      mainBtn.className = "server-main-btn";
      mainBtn.title = srv.url;
      mainBtn.addEventListener("click", async () => {
        if (!shellApi) return;
        mainBtn.disabled = true;
        const seq = openConnectRitual(srv.url.replace(/^https?:\/\//i, ""));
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
          setProbeState("err", err instanceof Error ? err.message : t.unreachable);
        } finally {
          mainBtn.disabled = false;
        }
      });

      const liveStatus = live ? (live.reachable && live.healthy ? "ok" : "err") : "idle";
      mainBtn.appendChild(
        createInstanceGlyph({
          status: liveStatus,
          pinned: Boolean(srv.pinnedCertSpkiSha256),
          envColor: srv.envColor || "",
        }),
      );

      const copyCol = document.createElement("span");
      copyCol.className = "instance-copy";

      const titleLine = document.createElement("span");
      titleLine.className = "row-title-line";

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

      if (comp && comp.computeEnabled) {
        const cBadge = document.createElement("span");
        const wsLoc = localizeWsState(comp.wsState, comp.bound);
        cBadge.className = wsLoc.kind ? `badge ${wsLoc.kind}` : "badge";
        cBadge.title = comp.wsState === "connected" ? t.computeActiveTip : t.computeConnectingTip;
        cBadge.textContent = wsLoc.label;
        titleLine.appendChild(cBadge);
      }

      const specs = document.createElement("span");
      specs.className = "instance-specs";
      specs.appendChild(createEndpointSpec(srv.url));
      if (live) {
        if (live.reachable && live.healthy && typeof live.latencyMs === "number") {
          specs.appendChild(createSignalSpec(live.latencyMs, ""));
        } else if (!live.reachable) {
          specs.appendChild(createSignalSpec(null, t.statusOffline));
        }
      }
      const ver = (live && live.version) || srv.serverVersion;
      const verSpec = createVersionSpec(ver);
      if (verSpec) specs.appendChild(verSpec);

      copyCol.appendChild(titleLine);
      copyCol.appendChild(specs);
      mainBtn.appendChild(copyCol);

      const actions = document.createElement("div");
      actions.className = "row-actions";

      if (idx < 9) {
        const k = document.createElement("kbd");
        k.textContent = `⌘${idx + 1}`;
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
        expandedPrefServerId = srv.id;
        void initPreferencesView("servers");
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
            showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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

  async function probeSavedServersSilently(servers) {
    if (!shellApi || !Array.isArray(servers) || servers.length === 0) return;
    await Promise.all(
      servers.slice(0, 9).map(async (srv) => {
        try {
          const res = await shellApi.probeServer(srv.id);
          if (res) {
            serverLiveProbes.set(srv.id, res);
            if (currentView === "launcher") {
              renderServers(savedServers);
            }
          }
        } catch {
          // Non-fatal background latency check.
        }
      }),
    );
  }

  async function runProbe(rawUrl, options) {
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
      return;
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
        const labelText = res.brandName || deriveName(res.url, res);
        const metaParts = [];
        if (res.serverVersion || res.version) {
          const v = String(res.serverVersion || res.version).replace(/^v/i, "");
          metaParts.push(`v${v}`);
        }
        if (typeof res.latencyMs === "number") metaParts.push(`${res.latencyMs}ms`);
        if (isSoftSkew(res.versionSkew)) {
          setProbeState(
            "warn",
            `${labelText} · ${t.upgradeRecommended}${res.minDesktopVersion ? ` (>= v${String(res.minDesktopVersion).replace(/^v/i, "")})` : ""}`,
            metaParts.join(" · "),
          );
        } else {
          setProbeState("ok", labelText, metaParts.join(" · "));
        }
        if (connectBtnStatus === "error") setConnectBtnStatus("idle", { shake: false });
        return res;
      }

      // Check for TLS certificate failure -> inspect certificate & show trust/pin card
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
      const canSuggestHttp =
        hadNoScheme && RE_PRIVATE_LAN_HOST.test(trimmed) && normalized.startsWith("https://");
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
        onClick: () => {
          void runProbe(trimmed, { force: true });
        },
      });
      renderErrorDiagnosticCard(formatProbeDiagnostic(res), diagActions);
      return res;
    } catch (err) {
      if (seq === probeSeq) {
        lastProbe = null;
        setProbeState("", "");
        renderErrorDiagnosticCard(err instanceof Error ? err.message : t.unreachable, [
          {
            label: t.retryAction,
            onClick: () => void runProbe(trimmed, { force: true }),
          },
        ]);
      }
      return null;
    }
  }

  async function connectTarget(rawUrl, knownProbe) {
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
          renderErrorDiagnosticCard(err instanceof Error ? err.message : t.unreachable, []);
          setConnectBtnStatus("error");
        }
      }
      return;
    }

    const normalized = normalizeInputUrl(trimmed);
    if (!normalized) return;

    let displayHost = normalized.replace(/^https?:\/\//i, "");
    try {
      displayHost = new URL(normalized).host;
    } catch {
      // Keep fallback.
    }

    const seq = openConnectRitual(displayHost);
    setConnectBtnStatus("loading");
    try {
      const probe =
        knownProbe && knownProbe.url === normalized && knownProbe.healthy
          ? knownProbe
          : await runProbe(normalized);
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
        renderErrorDiagnosticCard(err instanceof Error ? err.message : tr().unreachable, []);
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
      (cand) => cand && !servers.some((s) => s.url === cand.url),
    );
    if (unsavedLocals.length > 0) {
      localSection.classList.remove("hidden");
      localSectionLabel.textContent = "";
      const radarSvg = createSvgEl("svg", {
        class: "section-radar-icon",
        viewBox: "0 0 14 14",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "1.35",
        "stroke-linecap": "round",
        "aria-hidden": "true",
      });
      radarSvg.appendChild(createSvgEl("circle", { cx: "7", cy: "7", r: "1.6", fill: "currentColor", stroke: "none" }));
      radarSvg.appendChild(createSvgEl("path", { d: "M4.4 4.4a3.7 3.7 0 0 0 0 5.2" }));
      radarSvg.appendChild(createSvgEl("path", { d: "M9.6 4.4a3.7 3.7 0 0 1 0 5.2" }));
      radarSvg.appendChild(createSvgEl("path", { d: "M2.5 2.5a6.4 6.4 0 0 0 0 9", opacity: "0.55" }));
      radarSvg.appendChild(createSvgEl("path", { d: "M11.5 2.5a6.4 6.4 0 0 1 0 9", opacity: "0.55" }));
      localSectionLabel.appendChild(radarSvg);
      localSectionLabel.appendChild(document.createTextNode(t.localDiscovered));
      localSectionHint.textContent = (t.localReadyCount || "{n}").replace("{n}", String(unsavedLocals.length));

      unsavedLocals.forEach((cand, idx) => {
        const cardBtn = document.createElement("button");
        cardBtn.type = "button";
        cardBtn.className = "local-instance-card";
        cardBtn.title = cand.url;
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

        cardBtn.appendChild(createInstanceGlyph({ status: "ok" }));

        const copyCol = document.createElement("span");
        copyCol.className = "instance-copy";

        const titleLine = document.createElement("span");
        titleLine.className = "row-title-line";
        const title = document.createElement("span");
        title.className = "row-title";
        title.textContent = cand.brandName || "Local FDBase";
        titleLine.appendChild(title);

        const specs = document.createElement("span");
        specs.className = "instance-specs";
        specs.appendChild(createEndpointSpec(cand.url));
        if (typeof cand.latencyMs === "number") {
          specs.appendChild(createSignalSpec(cand.latencyMs, ""));
        }
        const verSpec = createVersionSpec(cand.version);
        if (verSpec) specs.appendChild(verSpec);

        copyCol.appendChild(titleLine);
        copyCol.appendChild(specs);
        cardBtn.appendChild(copyCol);

        const enterWrap = document.createElement("span");
        enterWrap.className = "instance-enter";
        const enterLabel = document.createElement("span");
        enterLabel.textContent = t.enterAction || t.openLocal;
        const arrowSvg = createSvgEl("svg", {
          class: "instance-enter-arrow",
          viewBox: "0 0 14 14",
          fill: "none",
          stroke: "currentColor",
          "stroke-width": "1.5",
          "stroke-linecap": "round",
          "stroke-linejoin": "round",
          "aria-hidden": "true",
        });
        arrowSvg.appendChild(createSvgEl("path", { d: "M2.75 7h8.5" }));
        arrowSvg.appendChild(createSvgEl("path", { d: "M7.75 3.5L11.25 7l-3.5 3.5" }));
        enterWrap.appendChild(enterLabel);
        enterWrap.appendChild(arrowSvg);
        cardBtn.appendChild(enterWrap);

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
    const kv = document.getElementById("pair-kv");
    const fpWrap = document.getElementById("pair-fp-wrap");
    const statusEl = document.getElementById("pair-status");
    const dotEl = document.getElementById("pair-dot");
    const textEl = document.getElementById("pair-text");
    const confirmBtn = document.getElementById("pair-confirm-btn");

    kv.textContent = "";
    fpWrap.textContent = "";
    fpWrap.classList.add("hidden");
    statusEl.classList.add("hidden");
    confirmBtn.disabled = false;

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
    appendKvRow(kv, t.pairOrigin, pending.origin, { mono: true });
    if (pending.code) appendKvRow(kv, t.pairCode, pending.code, { mono: true });

    let expiresValEl = null;
    if (pending.preview && pending.preview.expiresAt) {
      expiresValEl = appendKvRow(kv, t.pairExpires, formatDateShort(pending.preview.expiresAt));
    }

    if (pending.fingerprint) {
      fpWrap.classList.remove("hidden");
      const label = document.createElement("div");
      label.className = "field-label";
      label.style.marginBottom = "6px";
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
      copyBtn.addEventListener("click", () => {
        void copyToClipboard(pending.fingerprint);
      });
      block.appendChild(code);
      block.appendChild(copyBtn);
      fpWrap.appendChild(label);
      fpWrap.appendChild(block);
    }

    if (pending.previewError) {
      statusEl.classList.remove("hidden");
      dotEl.className = "dot warn";
      textEl.textContent = pending.previewError;
    }

    // Live 1s expiry countdown with expired lockout
    if (pending.preview && pending.preview.expiresAt && expiresValEl) {
      const expMs = Date.parse(pending.preview.expiresAt);
      if (!Number.isNaN(expMs)) {
        const updateCountdown = () => {
          const diffSec = Math.floor((expMs - Date.now()) / 1000);
          if (diffSec <= 0) {
            expiresValEl.textContent = "00:00";
            expiresValEl.style.color = "var(--err)";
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
          expiresValEl.style.color = diffSec < 60 ? "var(--warn)" : "";
        };
        updateCountdown();
        pairCountdownTimer = setInterval(updateCountdown, 1000);
      }
    }

    document.getElementById("pair-cancel-btn").onclick = async () => {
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
        textEl.textContent = err instanceof Error ? err.message : String(err);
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
    currentOfflineState = state;

    const kv = document.getElementById("offline-kv");
    const reasonWrap = document.getElementById("offline-reason-wrap");
    const extraActions = document.getElementById("offline-extra-actions");
    const offlineDot = document.getElementById("offline-dot");
    const offlineText = document.getElementById("offline-text");
    const pauseBtn = document.getElementById("offline-pause-btn");
    const retryBtn = document.getElementById("offline-retry-btn");

    kv.textContent = "";
    reasonWrap.textContent = "";
    reasonWrap.classList.add("hidden");
    extraActions.textContent = "";

    if (!state) {
      await initLauncherView();
      return;
    }

    appendKvRow(kv, t.offlineServer, state.serverName ? `${state.serverName} (${state.serverUrl})` : state.serverUrl, {
      mono: true,
    });
    if (state.failedAt) {
      appendKvRow(kv, t.offlineFailedAt, formatDateShort(state.failedAt));
    }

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
      if (reason.code && reason.code !== reason.human) {
        const codeDiv = document.createElement("div");
        codeDiv.className = "offline-reason-code mono";
        codeDiv.textContent =
          typeof state.errorCode === "number"
            ? `${reason.code} (code ${state.errorCode})`
            : reason.code;
        box.appendChild(codeDiv);
      }

      reasonWrap.appendChild(label);
      reasonWrap.appendChild(box);
    }

    // Extra troubleshooting actions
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
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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
      dataBtn.addEventListener("click", () => {
        void shellApi.openDataDir().catch(() => {});
      });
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
          offlineText.textContent = err instanceof Error ? err.message : tr().unreachable;
        }
      } finally {
        offlineProbeInFlight = false;
        retryBtn.disabled = false;
        if (currentView === "offline") renderCountdownText();
      }
    };

    document.getElementById("offline-switch-btn").onclick = () => {
      void initLauncherView();
    };
    document.getElementById("offline-prefs-btn").onclick = () => {
      void initPreferencesView("servers");
    };

    renderCountdownText();
    offlineCountdownTimer = setInterval(() => {
      if (currentView !== "offline" || offlinePaused || offlineProbeInFlight) return;
      offlineCountdownSec -= 1;
      if (offlineCountdownSec <= 0) {
        void runAutoProbe();
      } else {
        renderCountdownText();
      }
    }, 1000);
  }

  // --- Native macOS Two-Column Preferences ---

  const PREF_NAV_ITEMS = [
    { id: "servers", icon: "servers", key: "navServers" },
    { id: "capabilities", icon: "cpu", key: "navCapabilities" },
    { id: "engines", icon: "terminal", key: "navEngines" },
    { id: "companion", icon: "link", key: "navCompanion" },
    { id: "general", icon: "sliders", key: "navGeneral" },
  ];

  function buildPrefsNav() {
    const t = tr();
    const nav = document.getElementById("prefs-nav");
    if (!nav) return;
    nav.textContent = "";

    PREF_NAV_ITEMS.forEach((item, idx) => {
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
        else if (e.key === "ArrowUp" || e.key === "ArrowLeft")
          nextIdx = (idx - 1 + PREF_NAV_ITEMS.length) % PREF_NAV_ITEMS.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = PREF_NAV_ITEMS.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          const targetItem = PREF_NAV_ITEMS[nextIdx];
          switchPrefTab(targetItem.id);
          const nextBtn = nav.querySelector(`[data-tab="${targetItem.id}"]`);
          if (nextBtn) nextBtn.focus();
        }
      });

      nav.appendChild(btn);
    });
  }

  function createPaneHeader(titleText, descText, rightEl) {
    const hdr = document.createElement("div");
    hdr.className = "pane-header";
    const left = document.createElement("div");
    const h2 = document.createElement("h2");
    h2.className = "pane-title";
    h2.textContent = titleText;
    const p = document.createElement("p");
    p.className = "pane-desc";
    p.textContent = descText;
    left.appendChild(h2);
    left.appendChild(p);
    hdr.appendChild(left);
    if (rightEl) hdr.appendChild(rightEl);
    return hdr;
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
    savedServers = servers;
    activeServerId = active && active.id ? active.id : null;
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

    servers.forEach((srv, idx) => {
      const isActive = srv.id === activeServerId;
      const grp = document.createElement("div");
      grp.className = "settings-group";
      if (idx > 0) grp.style.marginTop = "14px";

      // Header row
      const headRow = document.createElement("div");
      headRow.className = "settings-row";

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
            showToast(`${displayServerTitle(srv)} · ${res.latencyMs}ms`, { kind: "ok" });
          } else {
            showToast(formatProbeDiagnostic(res), { kind: "err" });
          }
        } catch (err) {
          showToast(err instanceof Error ? err.message : tr().unreachable, { kind: "err" });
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
          showToast(err instanceof Error ? err.message : tr().unreachable, { kind: "err" });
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
        pendingDeleteServerId = pendingDeleteServerId === srv.id ? null : srv.id;
        void renderPrefsServersPanel();
      });

      headActions.appendChild(testBtn);
      headActions.appendChild(openBtn);
      headActions.appendChild(delBtn);

      headRow.appendChild(titleLine);
      headRow.appendChild(headActions);
      grp.appendChild(headRow);

      // Confirmation row if pending remove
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
          pendingDeleteServerId = null;
          void renderPrefsServersPanel();
        });
        const okBtn = document.createElement("button");
        okBtn.type = "button";
        okBtn.className = "compact danger";
        okBtn.textContent = t.confirmRemove;
        okBtn.addEventListener("click", async () => {
          okBtn.disabled = true;
          try {
            pendingDeleteServerId = null;
            await shellApi.removeServer(srv.id);
            await renderPrefsServersPanel();
          } catch (err) {
            showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
          }
        });
        acts.appendChild(cBtn);
        acts.appendChild(okBtn);
        confirmRow.appendChild(msg);
        confirmRow.appendChild(acts);
        grp.appendChild(confirmRow);
      }

      // Fields row
      const formRow = document.createElement("div");
      formRow.className = "settings-row stack";

      const grid = document.createElement("div");
      grid.className = "field-grid";

      // Alias field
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
          nameSpan.textContent = displayServerTitle(updated);
          showToast(tr().saved, { kind: "ok" });
        } catch (err) {
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      aliasGroup.appendChild(aliasLabel);
      aliasGroup.appendChild(aliasInput);

      // URL field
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
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      urlGroup.appendChild(urlLabel);
      urlGroup.appendChild(urlEdit);

      // Environment segmented selector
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
      );
      envGroup.appendChild(envLabel);
      envGroup.appendChild(envSeg);

      // Trust Level 2-card selector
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
            showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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

      // Pinned TLS Fingerprint row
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
            showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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

    // Target server selector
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
      opt.textContent = `${displayServerTitle(srv)} (${srv.url})`;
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

    // Notice bar if unbound or insecure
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

    // Section 1: Reverse WS Compute Tunnel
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

    const wsDescParts = [t.reverseWsDesc];
    if (cfg.nodeSlug) wsDescParts.push(`Node: ${cfg.nodeSlug}`);

    const { row: wsRow } = createSettingsToggleRow(
      t.reverseWsToggle,
      wsDescParts.join(" · "),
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
      wsBadge,
    );
    wsGrp.appendChild(wsRow);
    panel.appendChild(wsGrp);

    // Section 2: Fine-grained Tool Groups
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
      const { row, sw } = createSettingsToggleRow(label, desc, Boolean(groups[key]), async (nextVal) => {
        try {
          const updated = await shellApi.setServerLocalCapabilities(selectedCapServerId, {
            [key]: nextVal,
          });
          groups[key] = Boolean(updated[key]);
          sw.setAttribute("aria-checked", String(Boolean(updated[key])));
          showToast(tr().saved, { kind: "ok" });
        } catch (err) {
          sw.setAttribute("aria-checked", String(Boolean(groups[key])));
          const msg = err instanceof Error ? err.message : String(err);
          showToast(/HTTPS\/tsnet/i.test(msg) ? tr().capHttpsRequired : msg, {
            kind: "err",
            durationMs: 4000,
          });
        }
      });
      if (requiresSecure && cfg.secureOrigin === false && !groups[key]) {
        sw.disabled = true;
        sw.title = t.capHttpsRequired;
      }
      capGrp.appendChild(row);
    }
    panel.appendChild(capGrp);

    // Section 3: Allowed Directories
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
        showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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
                if (res && !res.canceled) {
                  await renderPrefsCapabilitiesPanel();
                }
              },
            });
            await renderPrefsCapabilitiesPanel();
          } catch (err) {
            showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
          }
        });
        acts.appendChild(rmBtn);

        row.appendChild(pathBtn);
        row.appendChild(acts);
        rootsGrp.appendChild(row);
      }
    }
    panel.appendChild(rootsGrp);

    // Section 4: Hot Folder Incremental Sync (Watch Folder)
    if (typeof shellApi.listWatchFolders === "function") {
      const wfHeader = document.createElement("div");
      wfHeader.className = "group-title";
      const wfLabel = document.createElement("span");
      wfLabel.textContent = t.watchFoldersSection;
      wfHeader.appendChild(wfLabel);
      panel.appendChild(wfHeader);

      const wfGrp = document.createElement("div");
      wfGrp.className = "settings-group";

      // Add watch folder form row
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
      spaceInput.style.flex = "1 1 150px";
      spaceInput.style.minWidth = "130px";

      const prefixInput = document.createElement("input");
      prefixInput.type = "text";
      prefixInput.value = "";
      prefixInput.placeholder = t.watchFolderPrefixPlaceholder;
      prefixInput.style.flex = "1 1 150px";
      prefixInput.style.minWidth = "130px";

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
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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
          spaceBadge.textContent = wf.remotePrefix
            ? `${wf.spaceSlug}/${wf.remotePrefix}`
            : wf.spaceSlug;
          topLine.appendChild(spaceBadge);

          const statusBadge = document.createElement("span");
          statusBadge.className = wf.lastError
            ? "badge err"
            : wf.enabled
              ? "badge ok"
              : "badge";
          statusBadge.textContent = wf.enabled ? t.watchFolderWatching : t.watchFolderPaused;
          topLine.appendChild(statusBadge);

          copy.appendChild(topLine);

          const metaLine = document.createElement("div");
          metaLine.className = "row-sub tabular";
          const metaParts = [
            `${t.watchFolderSyncedCount} ${wf.syncedCount || 0} ${t.watchFolderFilesUnit}`,
          ];
          if (wf.lastSyncedAt) {
            metaParts.push(formatDateShort(wf.lastSyncedAt));
          }
          if (wf.lastError) {
            metaParts.push(wf.lastError);
          }
          metaLine.textContent = metaParts.join(" · ");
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
              const detail = syncRes
                ? `${tr().watchFolderSyncResult} (+${syncRes.uploaded} / ${syncRes.skipped} skipped${syncRes.failed ? ` / ${syncRes.failed} failed` : ""})`
                : tr().watchFolderSyncResult;
              showToast(detail, { kind: syncRes && syncRes.failed > 0 ? "warn" : "ok" });
              await renderPrefsCapabilitiesPanel();
            } catch (err) {
              showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
              syncNowBtn.disabled = false;
              syncNowBtn.textContent = tr().watchFolderSyncNow;
            }
          });
          acts.appendChild(syncNowBtn);

          const sw = document.createElement("button");
          sw.type = "button";
          sw.className = "switch";
          sw.setAttribute("role", "switch");
          sw.setAttribute("aria-checked", String(Boolean(wf.enabled)));
          sw.addEventListener("click", async () => {
            const nextEnabled = sw.getAttribute("aria-checked") !== "true";
            sw.disabled = true;
            try {
              await shellApi.toggleWatchFolder(wf.id, nextEnabled);
              showToast(tr().saved, { kind: "ok" });
              await renderPrefsCapabilitiesPanel();
            } catch (err) {
              showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
              sw.disabled = false;
            }
          });
          acts.appendChild(sw);

          const rmWfBtn = document.createElement("button");
          rmWfBtn.type = "button";
          rmWfBtn.className = "icon-btn danger-icon";
          rmWfBtn.setAttribute("aria-label", t.removeRootAria);
          rmWfBtn.title = t.removeRootAria;
          rmWfBtn.appendChild(createSvgIcon("trash", "sm"));
          rmWfBtn.addEventListener("click", async () => {
            rmWfBtn.disabled = true;
            try {
              await shellApi.removeWatchFolder(wf.id);
              showToast(tr().watchFolderRemoved, { kind: "ok" });
              await renderPrefsCapabilitiesPanel();
            } catch (err) {
              showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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

    // 1. CLI Harnesses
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
        const dot = document.createElement("span");
        dot.className = agent.auth_ready ? "dot ok" : "dot dev";
        const name = document.createElement("span");
        name.textContent = agent.display_name || agent.id;
        lbl.appendChild(dot);
        lbl.appendChild(name);
        copy.appendChild(lbl);

        const subParts = [];
        if (agent.version) subParts.push(agent.version);
        if (agent.resolved_path) subParts.push(agent.resolved_path);
        if (subParts.length > 0) {
          const sub = document.createElement("div");
          sub.className = "row-sub mono";
          sub.textContent = subParts.join(" · ");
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
      summary.appendChild(createSvgIcon("chevron-down", "sm"));
      summary.appendChild(
        document.createTextNode(`${t.notInstalledHarnesses} (${missingAgents.length})`),
      );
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

    // 2. Local Model Inference Servers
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
        const dot = document.createElement("span");
        dot.className = srv.status === "online" ? "dot ok" : "dot dev";
        const name = document.createElement("span");
        name.textContent = formatModelEngineName(srv.engine);
        lbl.appendChild(dot);
        lbl.appendChild(name);
        copy.appendChild(lbl);

        const sub = document.createElement("div");
        sub.className = "row-sub mono";
        const subParts = [srv.base_url];
        if (srv.status === "online" && typeof srv.latency_ms === "number") {
          subParts.push(`${srv.latency_ms}ms`);
        }
        sub.textContent = subParts.join(" · ");
        copy.appendChild(sub);

        const badge = document.createElement("span");
        if (srv.status === "online") {
          const count = Array.isArray(srv.models) ? srv.models.length : 0;
          badge.className = "badge ok tabular";
          badge.textContent = `${t.modelOnline} · ${count} ${t.modelCount}`;
        } else {
          badge.className = "badge";
          badge.textContent = t.modelOffline;
        }

        top.appendChild(copy);
        top.appendChild(badge);
        row.appendChild(top);

        if (srv.status === "online") {
          const detailsList = Array.isArray(srv.model_details) && srv.model_details.length > 0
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
              const extra = m.parameter_size || m.quantization || "";
              chip.textContent = extra ? `${m.name} · ${extra}` : m.name;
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

    // Mode row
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
        opt.textContent = `${displayServerTitle(srv)} (${srv.url})`;
        opt.selected = srv.id === companionCfg.lockedServerId;
        lockSelect.appendChild(opt);
      }
      lockSelect.addEventListener("change", async () => {
        try {
          await shellApi.setCompanionPolicy("locked", lockSelect.value);
          showToast(tr().saved, { kind: "ok" });
          await renderPrefsCompanionPanel();
        } catch (err) {
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      lockRow.appendChild(lockLbl);
      lockRow.appendChild(lockSelect);
      polGrp.appendChild(lockRow);
    }

    // Actions row
    const actRow = document.createElement("div");
    actRow.className = "settings-row";
    const actCopy = document.createElement("div");
    actCopy.className = "row-copy";
    const activeTargetUrl =
      (companionCfg.status && companionCfg.status.activeServerUrl) || "";
    const resolvedTargetSrv =
      companionCfg.mode === "locked"
        ? servers.find((s) => s.id === companionCfg.lockedServerId) || servers[0] || null
        : active || servers.find((s) => s.id === activeServerId) || servers[0] || null;
    const actSub = document.createElement("div");
    actSub.className = "row-sub mono";
    if (activeTargetUrl) {
      actSub.textContent = activeTargetUrl;
    } else if (resolvedTargetSrv) {
      actSub.textContent = `${resolvedTargetSrv.url} · ${t.companionNotSynced}`;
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
        if (res && res.ok === false && Array.isArray(res.errors) && res.errors.length > 0) {
          showToast(res.errors.join("; "), { kind: "err", durationMs: 4500 });
        } else {
          showToast(tr().unsyncDone, { kind: "ok" });
        }
        await renderPrefsCompanionPanel();
      } catch (err) {
        showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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
        if (res && res.ok === false && Array.isArray(res.errors) && res.errors.length > 0) {
          showToast(res.errors.join("; "), { kind: "err", durationMs: 4500 });
        } else {
          showToast(tr().syncDone, { kind: "ok" });
        }
        await renderPrefsCompanionPanel();
      } catch (err) {
        showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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

    // Companion targets
    const targets =
      companionCfg.status && Array.isArray(companionCfg.status.targets)
        ? companionCfg.status.targets
        : [];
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
    cachedAppInfo = appInfo || cachedAppInfo;
    if (prefs.themeSource) applyTheme(prefs.themeSource);

    // 1. Startup & Window
    const behTitle = document.createElement("div");
    behTitle.className = "group-title";
    behTitle.textContent = t.sectionBehavior;
    panel.appendChild(behTitle);

    const behGrp = document.createElement("div");
    behGrp.className = "settings-group";

    behGrp.appendChild(
      createSettingsToggleRow(t.launchAtLogin, t.launchAtLoginDesc, Boolean(prefs.launchAtLogin), async (nextVal) => {
        await shellApi.setAppPreferences({ launchAtLogin: nextVal });
        showToast(tr().saved, { kind: "ok" });
      }).row,
    );
    behGrp.appendChild(
      createSettingsToggleRow(
        t.minimizeToTray,
        t.minimizeToTrayDesc,
        prefs.minimizeToTray !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ minimizeToTray: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    behGrp.appendChild(
      createSettingsToggleRow(
        t.showTopChrome,
        t.showTopChromeDesc,
        prefs.showTopChrome !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ showTopChrome: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    behGrp.appendChild(
      createSettingsToggleRow(
        t.quickCaptureToggle,
        t.quickCaptureDesc,
        prefs.quickCaptureEnabled !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ quickCaptureEnabled: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    panel.appendChild(behGrp);

    // 1b. Desktop Notifications
    const notifTitle = document.createElement("div");
    notifTitle.className = "group-title";
    notifTitle.textContent = currentLocale === "zh" ? "桌面通知" : "Desktop Notifications";
    panel.appendChild(notifTitle);

    const notifGrp = document.createElement("div");
    notifGrp.className = "settings-group";
    const isZhUI = currentLocale === "zh";
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "开启系统原生通知" : "Enable native notifications",
        isZhUI ? "审批、AI 员工长任务、会议转写与热目录异常通过 macOS 通知中心推送" : "Deliver approvals, AI agent runs, transcripts, and sync alerts via OS notifications",
        prefs.notificationsEnabled !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notificationsEnabled: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "仅在后台或未聚焦时提醒" : "Notify only when unfocused",
        isZhUI ? "你正在看 FDBase 窗口时不打扰，切到其他 App 时再弹系统通知" : "Avoid interrupting you while FDBase is already in focus",
        prefs.notifyOnlyWhenUnfocused !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notifyOnlyWhenUnfocused: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "待我拍板与审批提醒" : "Pending approvals",
        isZhUI ? "有新审批单到达时立即通知，点击直达审批台" : "Alert when a new approval needs your decision",
        prefs.notifyApprovals !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notifyApprovals: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "AI 员工完成与权限请求" : "AI agent completions & HITL",
        isZhUI ? "后台长任务跑完或需要人工确认本机工具权限时提醒" : "Alert when an agent run finishes or requests local tool approval",
        prefs.notifyAgentEvents !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notifyAgentEvents: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "会议录音与转写完成" : "Meeting transcription ready",
        isZhUI ? "会议音频上传转写或纪要生成完毕后提醒查看" : "Alert when a meeting recording finishes transcribing",
        prefs.notifyMeetings !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notifyMeetings: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );
    notifGrp.appendChild(
      createSettingsToggleRow(
        isZhUI ? "热目录同步异常提醒" : "Watch folder sync alerts",
        isZhUI ? "本地热目录上传失败或连接中断时通知" : "Alert when a watched folder fails to sync",
        prefs.notifyWatchFolder !== false,
        async (nextVal) => {
          await shellApi.setAppPreferences({ notifyWatchFolder: nextVal });
          showToast(tr().saved, { kind: "ok" });
        },
      ).row,
    );

    if (typeof shellApi.sendTestNotification === "function") {
      const testRow = document.createElement("div");
      testRow.className = "settings-row";
      const testCopy = document.createElement("div");
      testCopy.className = "row-copy";
      const testLbl = document.createElement("div");
      testLbl.className = "row-label";
      testLbl.textContent = isZhUI ? "测试系统通知" : "Test Notification";
      const testSub = document.createElement("div");
      testSub.className = "row-sub";
      testSub.textContent = isZhUI
        ? "立刻发送一条原生系统通知，验证 macOS 通知权限是否已开启"
        : "Send an immediate native notification to verify OS permission";
      testCopy.appendChild(testLbl);
      testCopy.appendChild(testSub);
      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "compact";
      testBtn.textContent = isZhUI ? "发送测试通知" : "Send Test";
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        try {
          const ok = await shellApi.sendTestNotification();
          showToast(
            ok
              ? isZhUI
                ? "已发送系统测试通知"
                : "Test notification sent"
              : isZhUI
                ? "当前环境不支持或未授权系统通知"
                : "OS notifications unavailable",
            { kind: ok ? "ok" : "err" },
          );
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
      prefs.themeSource || currentThemeSource,
      async (nextTheme) => {
        applyTheme(nextTheme);
        await shellApi.setAppPreferences({ themeSource: nextTheme });
        showToast(tr().saved, { kind: "ok" });
      },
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
      localePref,
      async (nextLang) => {
        setLocalePreference(nextLang);
      },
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
    const isMac = !(appInfo && appInfo.platform && appInfo.platform !== "darwin");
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
            cachedUpdateState = await shellApi.getUpdateState().catch(() => cachedUpdateState);
            syncUpdateRowDom();
            showToast(tr().saved, { kind: "ok" });
          },
        ).row,
      );
      updGrp.appendChild(
        createSettingsToggleRow(
          t.offlineModeToggle,
          t.offlineModeDesc,
          Boolean(prefs.offlineMode),
          async (nextVal) => {
            await shellApi.setAppPreferences({ offlineMode: nextVal });
            cachedUpdateState = await shellApi.getUpdateState().catch(() => cachedUpdateState);
            syncUpdateRowDom();
            showToast(tr().saved, { kind: "ok" });
          },
        ).row,
      );

      cachedUpdateState = await shellApi.getUpdateState().catch(() => cachedUpdateState);
      const updRow = document.createElement("div");
      updRow.className = "settings-row";
      const updCopy = document.createElement("div");
      updCopy.className = "row-copy";
      const updLbl = document.createElement("div");
      updLbl.className = "row-label";
      updLbl.textContent = `${t.version}${appInfo ? ` v${appInfo.version}` : ""}`;
      const updSub = document.createElement("div");
      updSub.className = "row-sub";
      updateStatusSubEl = updSub;
      updCopy.appendChild(updLbl);
      updCopy.appendChild(updSub);

      const updBtn = document.createElement("button");
      updBtn.type = "button";
      updBtn.className = "compact";
      updateActionBtnEl = updBtn;
      updBtn.addEventListener("click", async () => {
        const st = cachedUpdateState;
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
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      syncUpdateRowDom();

      updRow.appendChild(updCopy);
      updRow.appendChild(updBtn);
      updGrp.appendChild(updRow);
      panel.appendChild(updGrp);
    }

    // 4. Device & Diagnostics
    const aboutTitle = document.createElement("div");
    aboutTitle.className = "group-title";
    aboutTitle.textContent = t.sectionAbout;
    panel.appendChild(aboutTitle);

    const aboutGrp = document.createElement("div");
    aboutGrp.className = "settings-group";

    if (appInfo) {
      const addInfoRow = (kText, vText, copyable) => {
        const r = document.createElement("div");
        r.className = "settings-row";
        const k = document.createElement("span");
        k.className = "row-label";
        k.textContent = kText;
        const right = document.createElement("div");
        right.className = "row-actions";
        const v = document.createElement("span");
        v.className = "row-sub mono";
        v.style.marginTop = "0";
        v.textContent = vText;
        right.appendChild(v);
        if (copyable) {
          const cp = document.createElement("button");
          cp.type = "button";
          cp.className = "icon-btn";
          cp.setAttribute("aria-label", t.copy);
          cp.title = t.copy;
          cp.appendChild(createSvgIcon("copy", "sm"));
          cp.addEventListener("click", () => void copyToClipboard(vText));
          right.appendChild(cp);
        }
        r.appendChild(k);
        r.appendChild(right);
        aboutGrp.appendChild(r);
      };

      addInfoRow(t.version, `v${appInfo.version} (${appInfo.platform}/${appInfo.arch})`, false);
      if (appInfo.hostname) addInfoRow(t.hostname, appInfo.hostname, true);
      if (appInfo.deviceId) addInfoRow(t.deviceId, appInfo.deviceId, true);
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
        cacheLbl.textContent = currentLocale === "zh" ? "本机文件缓存" : "Local File Cache";
        const cacheSub = document.createElement("div");
        cacheSub.className = "row-sub";
        const formatBytes = (b) => {
          if (!b) return "0 B";
          if (b < 1024) return `${b} B`;
          if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
          return `${(b / (1024 * 1024)).toFixed(1)} MB`;
        };
        const renderStatsText = (st) =>
          currentLocale === "zh"
            ? `已缓存 ${st.fileCount} 个文件 · ${formatBytes(st.totalBytes)} / ${formatBytes(st.maxBytes)}（二次打开秒开本机应用）`
            : `${st.fileCount} cached files · ${formatBytes(st.totalBytes)} / ${formatBytes(st.maxBytes)} (instant native reopen)`;
        cacheSub.textContent = renderStatsText(cacheStats);
        cacheCopy.appendChild(cacheLbl);
        cacheCopy.appendChild(cacheSub);
        cacheRow.appendChild(cacheCopy);

        if (typeof shellApi.clearFileCache === "function") {
          const clearBtn = document.createElement("button");
          clearBtn.type = "button";
          clearBtn.className = "compact";
          clearBtn.textContent = currentLocale === "zh" ? "清空缓存" : "Clear Cache";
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
              cacheSub.textContent = renderStatsText(nextStats);
              showToast(currentLocale === "zh" ? "本机文件缓存已清空" : "Local file cache cleared", {
                kind: "ok",
              });
            } catch (err) {
              clearBtn.disabled = false;
              showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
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
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        }
      });
      diagBtns.appendChild(openDirBtn);
    }

    if (typeof shellApi.exportDiagnostics === "function") {
      const expBtn = document.createElement("button");
      expBtn.type = "button";
      expBtn.className = "compact primary";
      expBtn.textContent = t.exportDiagnostics;
      expBtn.addEventListener("click", async () => {
        expBtn.disabled = true;
        try {
          const res = await shellApi.exportDiagnostics();
          if (res && !res.canceled) {
            showToast(tr().exportSuccess, { kind: "ok" });
          }
        } catch (err) {
          showToast(err instanceof Error ? err.message : tr().actionFailed, { kind: "err" });
        } finally {
          expBtn.disabled = false;
        }
      });
      diagBtns.appendChild(expBtn);
    }

    diagRow.appendChild(diagBtns);
    aboutGrp.appendChild(diagRow);
    panel.appendChild(aboutGrp);

    if (typeof shellApi.getDiagnostics === "function") {
      const diagSnap = await shellApi.getDiagnostics().catch(() => null);
      const events = diagSnap && Array.isArray(diagSnap.recentEvents) ? diagSnap.recentEvents : [];
      if (events.length > 0) {
        const details = document.createElement("details");
        details.className = "fold-section";
        const summary = document.createElement("summary");
        summary.appendChild(createSvgIcon("chevron-down", "sm"));
        summary.appendChild(
          document.createTextNode(`${t.recentEventsLabel} (${events.length})`),
        );
        details.appendChild(summary);

        const list = document.createElement("div");
        list.className = "diag-events-list";
        for (const ev of events.slice(-8).reverse()) {
          const r = document.createElement("div");
          r.className = "diag-event-row";
          const dot = document.createElement("span");
          dot.className =
            ev.level === "error" ? "dot err" : ev.level === "warn" ? "dot warn" : "dot dev";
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
    pendingDeleteServerId = null;
    if (initialTab && PREF_NAV_ITEMS.some((i) => i.id === initialTab)) {
      activePrefTab = initialTab;
    }
    buildPrefsNav();

    const verEl = document.getElementById("prefs-sidebar-ver");
    if (cachedAppInfo && verEl) {
      verEl.textContent = `FDBase v${cachedAppInfo.version}`;
    } else if (shellApi && verEl) {
      void shellApi
        .getAppInfo()
        .then((info) => {
          cachedAppInfo = info;
          if (info && info.platform && info.platform !== "darwin") {
            document.body.classList.add("platform-nonmac");
          }
          verEl.textContent = info ? `FDBase v${info.version}` : "";
        })
        .catch(() => {});
    }

    switchPrefTab(activePrefTab);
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
  topbarPrefsBtn.addEventListener("click", () => {
    void initPreferencesView();
  });
  if (brandVersionBtn) {
    brandVersionBtn.addEventListener("click", () => {
      void initPreferencesView("general");
    });
  }
  if (urlInput && brandPanelEl) {
    urlInput.addEventListener("focus", () => {
      brandPanelEl.setAttribute("data-focus", "true");
    });
    urlInput.addEventListener("blur", () => {
      brandPanelEl.removeAttribute("data-focus");
    });
  }
  topbarLauncherBtn.addEventListener("click", () => {
    void initLauncherView();
  });
  topbarDoneBtn.addEventListener("click", async () => {
    if (!shellApi) return;
    const returned = await shellApi.returnToServer().catch(() => false);
    if (!returned) await initLauncherView();
  });
  document.getElementById("prefs-add-server-btn")?.addEventListener("click", () => {
    void initLauncherView();
  });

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
      if (connectRitualEl && !connectRitualEl.classList.contains("hidden")) {
        closeConnectRitual();
        setConnectBtnStatus("idle", { shake: false });
        urlInput.focus();
        return;
      }
      if (pendingDeleteServerId) {
        pendingDeleteServerId = null;
        if (currentView === "launcher") renderServers(savedServers);
        else if (currentView === "preferences" && activePrefTab === "servers") {
          void renderPrefsServersPanel();
        }
        return;
      }
      if (currentView === "pair" && shellApi) {
        void shellApi.cancelPair().then(() => initLauncherView());
        return;
      }
      if (shellApi && (currentView === "preferences" || currentView === "launcher")) {
        void shellApi.returnToServer();
      }
      return;
    }

    // Cmd+, -> Preferences
    if (meta && e.key === ",") {
      e.preventDefault();
      void initPreferencesView();
      return;
    }

    // Launcher keyboard stream: Cmd+1..9, Cmd+L or / to focus URL, Up/Down/Enter for servers
    if (currentView === "launcher") {
      if (meta && e.key >= "1" && e.key <= "9") {
        const idx = Number(e.key) - 1;
        if (savedServers[idx] && shellApi) {
          e.preventDefault();
          void shellApi.switchServer(savedServers[idx].id);
        }
        return;
      }
      if ((meta && e.key.toLowerCase() === "l") || (e.key === "/" && document.activeElement !== urlInput)) {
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
    probeTimer = setTimeout(() => {
      void runProbe(val);
    }, 360);
  });

  connectForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (imeComposing) return;
    void connectTarget(urlInput.value, lastProbe);
  });

  if (shellApi && typeof shellApi.onUpdateState === "function") {
    shellApi.onUpdateState((nextState) => {
      cachedUpdateState = nextState;
      syncUpdateRowDom();
      if (hardBlockedProbe && currentView === "launcher") {
        renderHardBlockedCard(hardBlockedProbe);
      }
    });
  }

  // Subscribe to flash-free main-process route events
  if (shellApi && typeof shellApi.onShellRoute === "function") {
    shellApi.onShellRoute((route) => {
      if (!route || typeof route.path !== "string") return;
      if (route.path.includes("confirm-pair")) void initPairView();
      else if (route.path.includes("offline")) void initOfflineView();
      else if (route.path.includes("preferences")) void initPreferencesView(route.tab);
      else void initLauncherView();
    });
  }

  // Bootstrap theme, platform, locale, and initial route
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
    if (routePath.includes("confirm-pair")) {
      await initPairView();
    } else if (routePath.includes("offline")) {
      await initOfflineView();
    } else if (routePath.includes("preferences")) {
      await initPreferencesView();
    } else {
      await initLauncherView();
    }
  }

  void bootstrap();
})();
