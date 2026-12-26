const LOCALE_STORAGE_KEY = "fdbase_shell_locale";
const RE_LOOPBACK_INPUT = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;
export const RE_PRIVATE_LAN_HOST =
  /^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.local)(?::\d+)?(?:\/|$)/i;

function detectSavedLocalePref() {
  try {
    const saved = window.localStorage?.getItem(LOCALE_STORAGE_KEY);
    if (saved === "zh" || saved === "en" || saved === "auto") return saved;
  } catch {
    // Ephemeral partition may disallow storage.
  }
  return "auto";
}

let localePref: "zh" | "en" | "auto" = detectSavedLocalePref();

function resolveEffectiveLocale(): "zh" | "en" {
  if (localePref === "zh" || localePref === "en") return localePref;
  return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
}

let currentLocale: "zh" | "en" = resolveEffectiveLocale();

export function getLocalePref() {
  return localePref;
}

export function getCurrentLocale() {
  return currentLocale;
}

export function setLocalePrefState(nextPref: string): "zh" | "en" {
  localePref = nextPref === "zh" || nextPref === "en" ? nextPref : "auto";
  currentLocale = resolveEffectiveLocale();
  try {
    window.localStorage?.setItem(LOCALE_STORAGE_KEY, localePref);
  } catch {
    // Ignore storage errors.
  }
  return currentLocale;
}

export const DICT = {
  zh: {
    topbarLauncher: "",
    topbarPrefs: "偏好设置",
    topbarPair: "",
    topbarOffline: "",
    returnToWorkspace: "返回工作台",
    preferences: "偏好设置",
    connectWorkspace: "连接新工作台",
    done: "完成",
    launcherTitle: "连接工作台",
    launcherModeServer: "服务器",
    launcherModePersonal: "本机个人",
    launcherModePair: "配对链接",
    launcherModeAria: "连接方式",
    fieldServerUrl: "已有服务器地址（局域网 / 云端 / 团队）",
    fieldPairLink: "配对链接",
    urlPlaceholder: "workspace.company.com",
    pairLinkPlaceholder: "粘贴管理员发来的配对链接",
    connect: "连接工作台",
    connectPairCta: "验证并配对",
    connecting: "正在连接…",
    connectedDone: "已连接，正在进入…",
    retryConnectCta: "重试连接",
    ritualTitle: "正在建立安全连接",
    ritualTitleSuccess: "连接就绪，正在进入工作台",
    ritualStep0: "确认安全连接",
    ritualStep1: "同步工作台版本与能力",
    ritualStep2: "载入独立安全会话",
    brandStageIdle: "桌面端",
    brandStageProbing: "正在验证",
    brandStageConnecting: "正在连接",
    brandStageSuccess: "已连接",
    pairFootHint: "向管理员获取配对链接，粘贴即可完成配对",
    errInvalidPairLink: "请粘贴有效的配对链接",
    quickLocalLabel: "本机个人使用 · 检测环境并一键启动",
    personalPanelDesc: "数据保存在这台电脑上，启动后会自动探测并配对进入。",
    personalDetectBtn: "重新检测",
    personalDetecting: "正在检测本机运行环境…",
    personalEnvReady: "已检测到本机容器环境",
    personalEnvMissing: "未检测到本机容器环境",
    personalEnvMissingHint: "请先安装 OrbStack 或 Docker Desktop，随后在终端运行下方命令。",
    personalCliReady: "命令行工具就绪",
    personalCliMissing: "未检测到命令行工具",
    personalCmdLabel: "在终端执行一键启动命令",
    personalCopyCmd: "复制命令",
    personalAutoProbeBtn: "自动探测并配对",
    personalAutoProbing: "正在等待本机工作台就绪…（点击停止）",
    personalProbeTimeout: "暂未发现本机工作台，请确认终端已执行启动命令后重试",
    personalOpenGuide: "安装指南",
    personalRunningTitle: "本机工作台已就绪",
    personalConnectNow: "立即进入本机工作台",
    personalCloudTitle: "FDBase 个人云托管",
    personalCloudDesc: "免安装，官方个人云工作台",
    personalCloudBadge: "即将推出",
    switching: "正在切换…",
    probing: "正在查找工作台…",
    checkingCert: "正在核对安全证书…",
    unreachable: "暂时无法连接工作台",
    errRefused: "暂时连不上工作台，请确认服务已开启",
    errDns: "找不到该地址，请检查网络或拼写",
    errTimeout: "连接超时，请检查网络连通性或防火墙设置",
    errCertSelfSigned: "此工作台使用私有安全证书，请确认来源可信后继续",
    errCert: "安全证书验证未通过，请向管理员确认工作台地址",
    errNotFdbase: "目标地址可达，但未识别为有效的 FDBase 工作台",
    errHttpPrefix: "工作台暂时无法响应",
    errEdgeUnavailable: "本机助手服务正在启动中，请稍后重试",
    errAudioUnavailable: "本机录音组件暂不可用，请重启桌面端后重试",
    errInvalidUrl: "工作台地址格式有误，请检查后重试",
    errInvalidInput: "填写的内容不完整或格式有误，请检查后重试",
    errNoActiveServer: "请先连接一个工作台后再试",
    errNotFound: "未找到该工作台，可能已被移除",
    errPairFailed: "配对未能完成，请重新获取链接后再试",
    errUploadFailed: "上传未能完成，请稍后重试",
    errDownloadFailed: "文件下载失败，请稍后重试",
    errOriginMismatch: "目标地址与当前工作台不一致，已取消操作",
    errOidcFailed: "单点登录未能完成，请重试",
    tryHttp: "改用局域网直连重试",
    retryAction: "重试连接",
    clearAction: "清空",
    clearAddressAria: "清空服务器地址",
    dismissNotice: "关闭提示",
    aboutFdbase: "关于 FDBase",
    prefsAria: "桌面端偏好设置",
    upgradeRequired: "桌面端版本过低，请升级后再连接",
    upgradeRecommended: "建议升级桌面端以获得完整兼容体验",
    hardBlockedTitle: "需要升级桌面端",
    hardBlockedDesc: "当前桌面端版本低于此工作台的最低要求，请升级后再连接。",
    updateNowCta: "一键检查并更新",
    downloadUpdateCta: "下载更新",
    installUpdateCta: "重启并安装",
    openDownloadPage: "前往下载页",
    sectionUpdates: "桌面端更新",
    autoUpdateToggle: "允许自动检查更新",
    autoUpdateDesc: "自动检查并获取 FDBase 桌面端更新",
    offlineModeToggle: "离线 / 内网模式",
    offlineModeDesc: "禁止访问任何公网更新源，适用于内网或隔离环境",
    checkForUpdatesBtn: "检查更新",
    updateStatusIdle: "当前已是最新或尚未检查",
    updateStatusChecking: "正在检查更新…",
    updateStatusAvailable: "发现新版本",
    updateStatusNotAvailable: "当前已是最新版本",
    updateStatusDownloading: "正在下载更新",
    updateStatusDownloaded: "更新已下载完成，可立即重启安装",
    updateStatusDeferredRecording: "会议录音进行中，录音结束后即可一键重启安装",
    updateStatusInstalling: "正在准备并安装更新…",
    updateStatusDisabled: "已关闭自动更新（离线或手动禁用）",
    updateStatusError: "检查更新失败，请稍后重试",
    feedSourceServer: "企业内网更新源",
    feedSourceCustom: "自定义更新源",
    feedSourceDefault: "官方发布源",
    certCardTitle: "确认私有安全证书",
    certCardDesc: "此工作台使用团队私有安全证书。请确认地址来自您的团队，确认后仅对此工作台生效。",
    certHost: "地址",
    certSubject: "证书主体",
    certIssuer: "颁发机构",
    certValidity: "有效期",
    certSelfSignedTag: "私有证书",
    certHostnameMismatch: "证书所属地址与当前工作台不一致，请谨慎核对",
    trustAndPin: "确认并信任",
    trustingPin: "正在验证并连接…",
    l2CertDetails: "查看证书与安全指纹",
    l2PairDetails: "查看连接与安全详情",
    l2OfflineDetails: "查看诊断详情",
    l2DeviceDetails: "设备信息与诊断",
    copy: "复制",
    copied: "已复制到剪贴板",
    localDiscovered: "发现本机工作台",
    localDefaultName: "本机工作台",
    localRunningSub: "正在本机运行",
    localSavedRunningSub: "本机运行中",
    localSavedOfflineSub: "本机暂未启动",
    remoteOfflineSub: "暂时无法连接",
    localReadyCount: "{n} 台就绪",
    localPortPrefix: "本机",
    enterAction: "进入",
    localScanning: "正在查找本机工作台…",
    openLocal: "直接进入",
    savedWorkspaces: "已保存工作台",
    shortcutSwitchHint: "⌘1–9 快速切换",
    activeBadge: "当前",
    pinnedBadge: "已信任私有证书",
    computeActiveTip: "本机协作已开启",
    computeConnectingTip: "本机协作连接中",
    statusOffline: "离线",
    editAria: "编辑工作台",
    removeAria: "移出工作台",
    removeRootAria: "移除授权文件夹",
    removeWatchFolderAria: "移除同步文件夹",
    confirmRemove: "确认移出",
    removeConsequence: "移出将清除本机登录态与本地缓存，不影响远端工作台数据。",
    cancel: "取消",
    emptyLocalTitle: "连接本机工作台",
    emptyLocalDesc: "如果你正在这台电脑上运行 FDBase，可一键直接连接",
    fillLocal: "连接本机工作台",
    emptyPairTitle: "通过配对链接快速接入",
    emptyPairDesc: "向管理员获取配对链接，点击或粘贴到上方输入框即可完成配对",
    pairTitle: "确认配对工作台",
    pairSubtitle: "确认后将添加此工作台并建立安全连接",
    pairOrg: "组织",
    pairUser: "账号",
    pairOrigin: "工作台地址",
    pairCode: "配对码",
    pairFp: "安全证书指纹",
    pairExpires: "链接有效期",
    pairRemaining: "剩余",
    pairExpired: "配对链接已过期，请向管理员重新获取",
    pairConnecting: "正在完成配对…",
    trustAndConnect: "信任并连接",
    offlineTitle: "无法连接工作台",
    offlineSubtitle: "桌面端会持续检测连通性，恢复后将自动重连",
    offlineServer: "目标工作台",
    offlineFailedAt: "断开时间",
    offlineErrorLabel: "原因说明",
    offlineCountdown: "秒后自动重试…",
    offlinePaused: "自动重连已暂停",
    offlinePauseBtn: "暂停重试",
    offlineResumeBtn: "恢复重试",
    offlineRetryingNow: "正在尝试重新连接…",
    offlineRecovered: "连接已恢复，正在进入工作台…",
    offlineCertHint: "检测到工作台安全证书已变更，可重新确认信任后连接。",
    clearPinAndRetry: "重新信任并连接",
    copyDiagnostics: "复制诊断信息",
    openDataDir: "打开数据目录",
    switchServer: "切换工作台",
    retry: "立即重试",
    navGroupDaily: "日常管理",
    navGroupAdvanced: "高级协作",
    navServers: "工作台与连接",
    navCapabilities: "本机协作与文件",
    navEngines: "本地工具与模型",
    navCompanion: "外部工具同步",
    navGeneral: "通用与关于",
    paneServersTitle: "工作台与连接",
    paneServersDesc: "管理已连接的工作台、本机操作确认方式与证书信任",
    paneCapTitle: "本机协作与文件",
    paneCapDesc: "按工作台控制本机协作权限、授权文件夹与自动同步",
    paneEnginesTitle: "本地工具与模型",
    paneEnginesDesc: "查看这台电脑上已安装的本地编程助手与本地模型服务",
    paneCompanionTitle: "外部工具同步",
    paneCompanionDesc: "将 FDBase 配置同步到本机 Claude Code、Cursor 等外部工具",
    paneGeneralTitle: "通用与关于",
    paneGeneralDesc: "配置桌面端启动行为、外观主题、语言与更新",
    fieldAlias: "显示名称",
    aliasPlaceholder: "例如：公司主力 / 个人工作台",
    fieldUrl: "工作台地址",
    urlEditPlaceholder: "workspace.company.com",
    fieldEnv: "颜色标签",
    fieldTrust: "本机操作确认方式",
    envNone: "默认",
    envProd: "生产",
    envPersonal: "个人",
    envDev: "开发",
    trustStandardTitle: "标准模式（推荐）",
    trustStandardDesc: "执行本机敏感操作前，由系统弹窗二次确认",
    trustTrustedTitle: "快捷确认模式",
    trustTrustedDesc: "允许已登录工作台在界面内快捷确认本机操作",
    testConnection: "测试连接",
    testingConnection: "测试中…",
    testConnectedOk: "连接正常",
    openServer: "进入工作台",
    pinnedCert: "已信任私有证书",
    clearPin: "取消信任",
    pinCleared: "已取消证书信任",
    extraCertsTitle: "扩展服务私有证书",
    extraCertsDesc: "仅用于企业内网独立域名的文档协作或嵌入式扩展服务，按精确地址与证书指纹校验。",
    extraCertOriginPh: "https://docs.corp.internal:9980",
    extraCertFpPh: "64 位 SHA-256 证书指纹（可点击探测自动获取）",
    extraCertInspect: "探测指纹",
    extraCertAdd: "信任并添加",
    saved: "设置已保存",
    noServers: "尚未添加任何工作台",
    addFirstServer: "前往连接工作台",
    targetServer: "目标工作台",
    reverseWsSection: "本机协作开关",
    reverseWsToggle: "允许工作台调用本机能力",
    reverseWsDesc: "开启后，该工作台可在授权范围内读取本机文件或调用本地工具",
    wsConnected: "已就绪",
    wsConnecting: "连接中",
    wsBackoff: "重连等待中",
    wsClosing: "断开中",
    wsDisconnected: "已暂停",
    wsUnbound: "待登录激活",
    slotsLabel: "运行任务",
    computeUnbound: "请先登录该工作台，系统会自动完成本机关联后再开启。",
    signInToWorkspace: "前往登录",
    computeInsecure: "出于安全保护，仅受加密保护的工作台或本机工作台支持开启此能力。",
    capabilitiesSection: "可调用的本机能力",
    groupFiles: "本机文件只读",
    groupFilesDesc: "允许工作台读取下方已授权文件夹中的文件（严格只读、不越界）",
    groupBrowser: "浏览器协作",
    groupBrowserDesc: "允许通过受控浏览器执行页面操作与截图",
    groupCli: "本机编程助手",
    groupCliDesc: "允许调度本机已安装的 Claude Code / Codex / Pi 等编程助手",
    groupModel: "本机模型服务",
    groupModelDesc: "允许调用这台电脑上运行的 Ollama / LM Studio 等本地模型",
    capHttpsRequired: "开启本机编程助手或本地模型需要工作台使用加密连接或运行在本机。",
    allowedRoots: "授权文件夹",
    addDirectory: "添加文件夹…",
    noRoots: "尚未授权任何文件夹（默认禁止访问本机文件）",
    revealInFinder: "在文件夹中显示",
    rootRemoved: "已移出授权文件夹",
    reAddDirectory: "重新添加…",
    watchFoldersSection: "文件夹自动同步",
    watchFoldersDesc: "自动监听本机文件夹并将新增或修改的文件同步到指定资料库（自动跳过隐私与超大文件）",
    watchFolderSpacePlaceholder: "目标资料库名称（如 personal）",
    watchFolderPrefixPlaceholder: "子文件夹名称（可选，如 inbox）",
    addWatchFolder: "添加同步文件夹",
    noWatchFolders: "尚未配置自动同步文件夹",
    watchFolderSyncNow: "立即同步",
    watchFolderSyncing: "同步中…",
    watchFolderWatching: "自动同步中",
    watchFolderPaused: "已暂停",
    watchFolderSyncedCount: "已同步",
    watchFolderFilesUnit: "个文件",
    watchFolderRemoved: "已移除同步文件夹",
    watchFolderSyncResult: "同步完成",
    watchFolderUploadedLabel: "上传",
    watchFolderFailedLabel: "失败",
    watchFolderItemUnit: "个",
    quickCaptureToggle: "全局快捷键 ⌥Space 快速速记",
    quickCaptureDesc: "在任意应用按 ⌥Space（Win/Linux 为 Alt+Space）呼出悬浮速记栏，一键存入资料库或问 AI 员工",
    scQuickCapture: "全局快速速记",
    sectionNotifications: "桌面通知",
    notifEnableTitle: "开启系统原生通知",
    notifEnableDesc: "审批、AI 员工长任务、会议转写与文件夹同步异常通过系统通知中心推送",
    notifUnfocusedTitle: "仅在后台或未聚焦时提醒",
    notifUnfocusedDesc: "你正在看 FDBase 窗口时不打扰，切到其他应用时再弹系统通知",
    notifApprovalsTitle: "待我拍板与审批提醒",
    notifApprovalsDesc: "有新审批单到达时立即通知，点击直达审批台",
    notifAgentTitle: "AI 员工完成与确认请求",
    notifAgentDesc: "后台长任务跑完或需要人工确认本机工具权限时提醒",
    notifMeetingsTitle: "会议录音与转写完成",
    notifMeetingsDesc: "会议音频上传转写或纪要生成完毕后提醒查看",
    notifWatchFolderTitle: "同步文件夹异常提醒",
    notifWatchFolderDesc: "本地同步文件夹上传失败或连接中断时通知",
    notifTestTitle: "测试系统通知",
    notifTestDesc: "立刻发送一条系统通知，确认通知权限已开启",
    notifTestBtn: "发送测试通知",
    notifTestSent: "已发送系统测试通知",
    notifTestUnavailable: "当前环境不支持或未授权系统通知",
    companionBinaryMissing: "未检测到 FDBase 命令行工具，外部工具可能无法自动连接。",
    recentEventsLabel: "最近运行记录",
    rescan: "重新检测",
    scanning: "检测中…",
    detectedHarnesses: "已安装的本机编程助手",
    notInstalledHarnesses: "未安装的支持助手",
    noHarnesses: "未检测到已安装的本地编程助手（如 Claude Code / Codex / Pi / OpenCode）",
    localModels: "本机模型服务",
    noLocalModels: "未检测到运行中的本机模型服务（Ollama / LM Studio / vLLM / MLX）",
    modelOnline: "运行中",
    modelOffline: "未启动",
    modelCount: "个可用模型",
    ready: "已就绪",
    available: "已安装",
    companionPolicyGroup: "同步方式",
    companionMode: "工作台跟随方式",
    companionModeDesc: "决定外部开发工具自动指向哪个 FDBase 工作台",
    followActive: "跟随当前工作台",
    lockedServer: "固定指定工作台",
    syncNow: "立即同步",
    syncing: "同步中…",
    unsync: "取消同步",
    unsyncing: "恢复中…",
    syncDone: "外部工具配置同步已完成",
    unsyncDone: "已取消同步，您的自定义配置已完整保留",
    companionNotSynced: "尚未同步（点击右侧「立即同步」即可生效）",
    companionTargets: "检测到的外部工具",
    targetSynced: "已同步",
    targetDetected: "已安装",
    targetNotDetected: "未安装",
    targetBackup: "含备份",
    sectionBehavior: "启动与窗口",
    launchAtLogin: "开机自动启动",
    launchAtLoginDesc: "登录系统后在后台自动启动 FDBase 桌面端",
    minimizeToTray: "关闭窗口时最小化到菜单栏",
    minimizeToTrayDesc: "保持本机协作与自动重连在后台安静运行",
    showTopChrome: "工作台顶部显示轻量导航条",
    showTopChromeDesc: "展示当前工作台名称、前进后退与偏好设置快捷入口",
    sectionAppearance: "外观与语言",
    themeLabel: "界面外观",
    themeDesc: "可跟随系统自动切换浅色或深色主题",
    themeSystem: "跟随系统",
    themeLight: "浅色",
    themeDark: "深色",
    langLabel: "界面语言",
    langDesc: "切换桌面端界面与提示语言",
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
    sectionAbout: "关于与维护",
    version: "桌面端版本",
    hostname: "电脑名称",
    deviceId: "设备编号",
    localFileCache: "本机文件缓存",
    localFileCacheClear: "清空缓存",
    localFileCacheCleared: "本机文件缓存已清空",
    localFileCacheStats: "已缓存 {count} 个文件，共占用 {size}（再次打开可直接秒开）",
    exportDiagnostics: "导出诊断报告…",
    exportSuccess: "诊断报告已导出",
    actionFailed: "操作未能完成，请稍后重试",
    lastScanned: "上次检测",
    prefsSearchPlaceholder: "搜索设置…",
    prefsSearchAria: "搜索设置",
    prefsSearchClearAria: "清空搜索",
    prefsSearchResultsAria: "搜索结果",
    prefsSearchEmpty: "未找到匹配的设置",
    openShort: "打开",
    returnShort: "返回",
    editLabel: "编辑",
    collapseLabel: "收起",
    watchFolderChooseAdd: "选择文件夹并添加",
    tencentMeetingWatchPreset: "一键监听腾讯会议录制目录",
    tencentMeetingPresetMissing: "未找到默认的腾讯会议录制目录，请手动选择文件夹",
    complianceNoticeSection: "会议录音合规告知",
    complianceNoticeDesc: "录音前可将告知话术粘贴到腾讯会议聊天区；已默认锁定关闭跨会议声纹采集",
    copyComplianceNoticeBtn: "复制合规告知话术",
    complianceNoticeCopied: "已复制合规告知话术，可粘贴到腾讯会议聊天区",
    sectionHealth: "状态与维护",
    healthWorkspaceLabel: "当前工作台",
    healthEngineLabel: "本机协作引擎",
    healthCacheLabel: "本机文件缓存",
    healthNotConnected: "未连接",
    healthReady: "就绪",
    healthStandby: "待命",
    healthAttention: "连接异常",
    healthCacheEmpty: "暂无缓存",
    scSearchPrefs: "搜索设置",
    engineVersion: "协作引擎版本",
    searchItemWorkspaces: "工作台与连接",
    searchItemAppearance: "外观与主题",
    searchItemLanguage: "界面语言",
    searchItemStartup: "启动与窗口",
    searchItemNotifications: "桌面通知",
    searchItemUpdates: "更新与离线模式",
    searchItemHealth: "状态、缓存与诊断",
    searchItemShortcuts: "快捷键速查",
    searchItemCompute: "本机协作开关",
    searchItemRoots: "授权文件夹",
    searchItemWatchFolders: "文件夹自动同步",
    searchItemHarnesses: "本机编程助手",
    searchItemModels: "本机模型服务",
    searchItemCompanion: "外部工具同步",
  },
  en: {
    topbarLauncher: "",
    topbarPrefs: "Preferences",
    topbarPair: "",
    topbarOffline: "",
    returnToWorkspace: "Return to Workspace",
    preferences: "Preferences",
    connectWorkspace: "Connect Workspace",
    done: "Done",
    launcherTitle: "Connect Workspace",
    launcherModeServer: "Workspace",
    launcherModePersonal: "Personal",
    launcherModePair: "Pair Link",
    launcherModeAria: "Connection method",
    fieldServerUrl: "Workspace Address (LAN / Cloud / Team)",
    fieldPairLink: "Pairing Link",
    urlPlaceholder: "workspace.company.com",
    pairLinkPlaceholder: "Paste the pairing link from your admin",
    connect: "Connect Workspace",
    connectPairCta: "Verify & Pair",
    connecting: "Connecting…",
    connectedDone: "Connected — Opening…",
    retryConnectCta: "Retry Connection",
    ritualTitle: "Connecting to Workspace",
    ritualTitleSuccess: "Connected — Opening Workspace",
    ritualStep0: "Verifying secure connection",
    ritualStep1: "Checking workspace version & capabilities",
    ritualStep2: "Loading isolated secure session",
    brandStageIdle: "Desktop",
    brandStageProbing: "Checking",
    brandStageConnecting: "Connecting",
    brandStageSuccess: "Connected",
    pairFootHint: "Paste an invite link from your admin to trust and sign in",
    errInvalidPairLink: "Please paste a valid pairing link",
    quickLocalLabel: "Personal local setup · Check & start on this computer",
    personalPanelDesc: "Data stays on this computer. Start it locally and FDBase will auto-detect and pair.",
    personalDetectBtn: "Re-check",
    personalDetecting: "Checking local runtime environment…",
    personalEnvReady: "Local container runtime detected",
    personalEnvMissing: "No local container runtime detected",
    personalEnvMissingHint: "Install OrbStack or Docker Desktop first, then run the command below.",
    personalCliReady: "CLI ready",
    personalCliMissing: "CLI not detected",
    personalCmdLabel: "Run one-command startup in terminal",
    personalCopyCmd: "Copy Command",
    personalAutoProbeBtn: "Auto-Detect & Pair",
    personalAutoProbing: "Waiting for local workspace… (Stop)",
    personalProbeTimeout: "No local workspace detected yet — run the startup command and try again",
    personalOpenGuide: "Setup Guide",
    personalRunningTitle: "Local workspace is ready",
    personalConnectNow: "Open Local Workspace",
    personalCloudTitle: "FDBase Personal Cloud",
    personalCloudDesc: "Zero-setup managed personal workspace",
    personalCloudBadge: "Coming soon",
    switching: "Switching…",
    probing: "Looking up workspace…",
    checkingCert: "Checking security certificate…",
    unreachable: "Workspace unreachable",
    errRefused: "Could not reach workspace — verify that it is running",
    errDns: "Address not found — check your network or spelling",
    errTimeout: "Connection timed out — check your network or firewall",
    errCertSelfSigned: "This workspace uses a private security certificate — confirm with your admin before trusting",
    errCert: "Security certificate check failed — confirm the address with your admin",
    errNotFdbase: "Address responded, but does not appear to be an FDBase workspace",
    errHttpPrefix: "Workspace is temporarily unavailable",
    errEdgeUnavailable: "Local assistant service is starting — please try again shortly",
    errAudioUnavailable: "Local audio engine is temporarily unavailable",
    errInvalidUrl: "Invalid workspace address — please check and try again",
    errInvalidInput: "Please check your input and try again",
    errNoActiveServer: "Connect a workspace before continuing",
    errNotFound: "Workspace not found — it may have been removed",
    errPairFailed: "Pairing could not be completed — request a new link and try again",
    errUploadFailed: "Upload could not be completed — please try again",
    errDownloadFailed: "File download failed — please try again",
    errOriginMismatch: "Target address does not match the active workspace",
    errOidcFailed: "Sign-in could not be completed — please try again",
    tryHttp: "Retry over local network",
    retryAction: "Retry Connection",
    clearAction: "Clear",
    clearAddressAria: "Clear workspace address",
    dismissNotice: "Dismiss",
    aboutFdbase: "About FDBase",
    prefsAria: "Desktop Preferences",
    upgradeRequired: "Desktop update required by this workspace",
    upgradeRecommended: "Desktop update recommended for full compatibility",
    hardBlockedTitle: "Desktop Update Required",
    hardBlockedDesc: "This desktop version is older than what this workspace requires. Update before connecting.",
    updateNowCta: "Check & Update Now",
    downloadUpdateCta: "Download Update",
    installUpdateCta: "Restart to Install",
    openDownloadPage: "Open Download Page",
    sectionUpdates: "Desktop Updates",
    autoUpdateToggle: "Automatically check for updates",
    autoUpdateDesc: "Automatically check and download FDBase Desktop updates",
    offlineModeToggle: "Offline / Private Network Mode",
    offlineModeDesc: "Disable public update checks for isolated or private networks",
    checkForUpdatesBtn: "Check for Updates",
    updateStatusIdle: "Ready to check for updates",
    updateStatusChecking: "Checking for updates…",
    updateStatusAvailable: "Update available",
    updateStatusNotAvailable: "You're up to date",
    updateStatusDownloading: "Downloading update",
    updateStatusDownloaded: "Update ready to install",
    updateStatusDeferredRecording: "Recording in progress — install will unlock once recording stops",
    updateStatusInstalling: "Preparing and installing update…",
    updateStatusDisabled: "Automatic updates disabled (offline or preference)",
    updateStatusError: "Update check failed. Please try again later.",
    feedSourceServer: "Enterprise Update Source",
    feedSourceCustom: "Custom Update Source",
    feedSourceDefault: "Official Release",
    certCardTitle: "Confirm Private Security Certificate",
    certCardDesc: "This workspace uses a private certificate. Confirm it belongs to your team before trusting.",
    certHost: "Address",
    certSubject: "Subject",
    certIssuer: "Issuer",
    certValidity: "Valid",
    certSelfSignedTag: "Private",
    certHostnameMismatch: "Certificate address does not match this workspace — verify carefully",
    trustAndPin: "Confirm & Trust",
    trustingPin: "Verifying & connecting…",
    l2CertDetails: "View certificate & fingerprint",
    l2PairDetails: "View connection & security details",
    l2OfflineDetails: "View diagnostic details",
    l2DeviceDetails: "Device & diagnostic details",
    copy: "Copy",
    copied: "Copied to clipboard",
    localDiscovered: "Local Workspace Found",
    localDefaultName: "Local Workspace",
    localRunningSub: "Running on this Mac",
    localRunningSubGeneric: "Running locally",
    localSavedRunningSub: "Running locally",
    localSavedOfflineSub: "Not running",
    remoteOfflineSub: "Currently unreachable",
    localReadyCount: "{n} ready",
    localPortPrefix: "Local",
    enterAction: "Enter",
    localScanning: "Looking for local workspace…",
    openLocal: "Open Workspace",
    savedWorkspaces: "Saved Workspaces",
    shortcutSwitchHint: "⌘1–9 to switch",
    activeBadge: "Active",
    pinnedBadge: "Trusted Certificate",
    computeActiveTip: "Local assistant active",
    computeConnectingTip: "Local assistant connecting",
    statusOffline: "Offline",
    editAria: "Edit workspace",
    removeAria: "Remove workspace",
    removeRootAria: "Remove allowed folder",
    removeWatchFolderAria: "Remove sync folder",
    confirmRemove: "Remove Workspace",
    removeConsequence: "Removing clears local sign-in state and cache for this workspace. Remote data stays safe.",
    cancel: "Cancel",
    emptyLocalTitle: "Connect to a local workspace",
    emptyLocalDesc: "Running FDBase on this computer? Connect with one click",
    fillLocal: "Connect Local Workspace",
    emptyPairTitle: "Pair with an invite link",
    emptyPairDesc: "Click an admin invite link or paste it into the field above",
    pairTitle: "Confirm Workspace Pairing",
    pairSubtitle: "Confirming adds this workspace and sets up a secure connection",
    pairOrg: "Organization",
    pairUser: "Account",
    pairOrigin: "Workspace Address",
    pairCode: "Pair Code",
    pairFp: "Security Fingerprint",
    pairExpires: "Expires",
    pairRemaining: "Expires in",
    pairExpired: "Pairing link expired — request a new link from your administrator",
    pairConnecting: "Completing pairing…",
    trustAndConnect: "Trust & Connect",
    offlineTitle: "Workspace Unreachable",
    offlineSubtitle: "FDBase will automatically reconnect once the workspace is available again",
    offlineServer: "Workspace",
    offlineFailedAt: "Disconnected",
    offlineErrorLabel: "Details",
    offlineCountdown: "s until retry…",
    offlinePaused: "Auto-retry paused",
    offlinePauseBtn: "Pause Retry",
    offlineResumeBtn: "Resume Retry",
    offlineRetryingNow: "Reconnecting now…",
    offlineRecovered: "Reconnected — opening workspace…",
    offlineCertHint: "This workspace's security certificate changed. Re-trust it to reconnect.",
    clearPinAndRetry: "Re-trust & Reconnect",
    copyDiagnostics: "Copy Diagnostics",
    openDataDir: "Open Data Folder",
    switchServer: "Switch Workspace",
    retry: "Retry Now",
    navGroupDaily: "Daily Management",
    navGroupAdvanced: "Advanced Collaboration",
    navServers: "Workspaces",
    navCapabilities: "Local & Files",
    navEngines: "Local Tools & Models",
    navCompanion: "Companion Sync",
    navGeneral: "General & About",
    paneServersTitle: "Workspaces & Connections",
    paneServersDesc: "Manage connected workspaces, approval policies, and certificate trust",
    paneCapTitle: "Local Collaboration & Files",
    paneCapDesc: "Control local permissions, shared folders, and auto-sync per workspace",
    paneEnginesTitle: "Local Tools & Models",
    paneEnginesDesc: "View local coding assistants and local model services on this computer",
    paneCompanionTitle: "Companion Tool Sync",
    paneCompanionDesc: "Sync FDBase settings to external tools like Claude Code, Cursor, and Codex",
    paneGeneralTitle: "General & About",
    paneGeneralDesc: "Startup behavior, appearance theme, language, and updates",
    fieldAlias: "Display Name",
    aliasPlaceholder: "e.g. Company / Personal",
    fieldUrl: "Workspace Address",
    urlEditPlaceholder: "workspace.company.com",
    fieldEnv: "Color Tag",
    fieldTrust: "Local Action Approval",
    envNone: "Default",
    envProd: "Prod",
    envPersonal: "Personal",
    envDev: "Dev",
    trustStandardTitle: "Standard (Recommended)",
    trustStandardDesc: "Require native system confirmation dialog for sensitive local actions",
    trustTrustedTitle: "Quick Approval",
    trustTrustedDesc: "Allow quick approval inside the signed-in workspace UI",
    testConnection: "Test Connection",
    testingConnection: "Testing…",
    testConnectedOk: "Connected",
    openServer: "Open Workspace",
    pinnedCert: "Trusted Private Certificate",
    clearPin: "Remove Trust",
    pinCleared: "Certificate trust removed",
    extraCertsTitle: "Additional Trusted Certificates",
    extraCertsDesc: "For separate intranet document editors or embedded extensions. Matched strictly by exact address and fingerprint.",
    extraCertOriginPh: "https://docs.corp.internal:9980",
    extraCertFpPh: "64-char SHA-256 fingerprint (or click Inspect)",
    extraCertInspect: "Inspect",
    extraCertAdd: "Trust & Add",
    saved: "Changes saved",
    noServers: "No workspaces configured yet",
    addFirstServer: "Connect a Workspace",
    targetServer: "Target Workspace",
    reverseWsSection: "Local Collaboration",
    reverseWsToggle: "Allow workspace to use local capabilities",
    reverseWsDesc: "Let this workspace access authorized folders and local tools on this computer",
    wsConnected: "Ready",
    wsConnecting: "Connecting",
    wsBackoff: "Reconnecting",
    wsClosing: "Closing",
    wsDisconnected: "Paused",
    wsUnbound: "Sign in to activate",
    slotsLabel: "Active tasks",
    computeUnbound: "Sign in to this workspace first to automatically activate local collaboration.",
    signInToWorkspace: "Sign in",
    computeInsecure: "Local collaboration requires a secure encrypted workspace or a local workspace.",
    capabilitiesSection: "Allowed Local Capabilities",
    groupFiles: "Local Files (Read-Only)",
    groupFilesDesc: "Allow reading files strictly inside the authorized folders listed below",
    groupBrowser: "Browser Automation",
    groupBrowserDesc: "Allow controlled browser inspection and automation actions",
    groupCli: "Local Coding Assistants",
    groupCliDesc: "Allow running locally installed Claude Code, Codex, Pi, or OpenCode assistants",
    groupModel: "Local Model Services",
    groupModelDesc: "Allow using local Ollama, LM Studio, or MLX model servers on this computer",
    capHttpsRequired: "Enabling local assistants or local models requires an encrypted or local workspace.",
    allowedRoots: "Authorized Folders",
    addDirectory: "Add Folder…",
    noRoots: "No authorized folders yet (local file access is off by default)",
    revealInFinder: "Reveal in Folder",
    rootRemoved: "Folder removed",
    reAddDirectory: "Re-add…",
    watchFoldersSection: "Auto-Sync Folders",
    watchFoldersDesc: "Watch local folders and automatically upload new or changed files to a library (skips private and large files)",
    watchFolderSpacePlaceholder: "Target library name (e.g. personal)",
    watchFolderPrefixPlaceholder: "Subfolder name (optional, e.g. inbox)",
    addWatchFolder: "Add Sync Folder",
    noWatchFolders: "No auto-sync folders configured for this workspace",
    watchFolderSyncNow: "Sync Now",
    watchFolderSyncing: "Syncing…",
    watchFolderWatching: "Watching",
    watchFolderPaused: "Paused",
    watchFolderSyncedCount: "Synced",
    watchFolderFilesUnit: "files",
    watchFolderRemoved: "Sync folder removed",
    watchFolderSyncResult: "Sync complete",
    watchFolderUploadedLabel: "uploaded",
    watchFolderFailedLabel: "failed",
    watchFolderItemUnit: "",
    quickCaptureToggle: "Global ⌥Space Quick Capture",
    quickCaptureDesc: "Press ⌥Space (Alt+Space on Win/Linux) anywhere to capture notes, tasks, or prompts",
    scQuickCapture: "Global Quick Capture",
    sectionNotifications: "Desktop Notifications",
    notifEnableTitle: "Enable native notifications",
    notifEnableDesc: "Deliver approvals, AI agent runs, transcripts, and sync alerts via system notifications",
    notifUnfocusedTitle: "Notify only when unfocused",
    notifUnfocusedDesc: "Avoid interrupting you while FDBase is already in focus",
    notifApprovalsTitle: "Pending approvals",
    notifApprovalsDesc: "Alert when a new approval needs your decision",
    notifAgentTitle: "AI agent completions & approvals",
    notifAgentDesc: "Alert when an agent run finishes or requests local tool approval",
    notifMeetingsTitle: "Meeting transcription ready",
    notifMeetingsDesc: "Alert when a meeting recording finishes transcribing",
    notifWatchFolderTitle: "Sync folder alerts",
    notifWatchFolderDesc: "Alert when a synced folder fails to upload or disconnects",
    notifTestTitle: "Test Notification",
    notifTestDesc: "Send a test notification to verify system permission",
    notifTestBtn: "Send Test",
    notifTestSent: "Test notification sent",
    notifTestUnavailable: "System notifications unavailable",
    companionBinaryMissing: "FDBase command-line tool not detected; external tools may not connect automatically.",
    recentEventsLabel: "Recent activity log",
    rescan: "Re-scan",
    scanning: "Scanning…",
    detectedHarnesses: "Installed Local Assistants",
    notInstalledHarnesses: "Not Installed",
    noHarnesses: "No supported local assistants detected (Claude Code, Codex, Pi, OpenCode).",
    localModels: "Local Model Services",
    noLocalModels: "No running local model servers detected (Ollama, LM Studio, vLLM, MLX).",
    modelOnline: "Running",
    modelOffline: "Stopped",
    modelCount: "models",
    ready: "Ready",
    available: "Installed",
    companionPolicyGroup: "Sync Policy",
    companionMode: "Target Workspace Mode",
    companionModeDesc: "Choose which workspace external tools connect to",
    followActive: "Follow Active",
    lockedServer: "Locked",
    syncNow: "Sync Now",
    syncing: "Syncing…",
    unsync: "Unsync",
    unsyncing: "Restoring…",
    syncDone: "Companion sync completed",
    unsyncDone: "Sync removed while keeping your custom settings",
    companionNotSynced: "Not synced yet — click Sync Now to apply",
    companionTargets: "External Tool Targets",
    targetSynced: "Synced",
    targetDetected: "Installed",
    targetNotDetected: "Not installed",
    targetBackup: "Backup",
    sectionBehavior: "Startup & Window",
    launchAtLogin: "Launch at login",
    launchAtLoginDesc: "Start FDBase Desktop automatically when you sign in",
    minimizeToTray: "Minimize to menu bar on close",
    minimizeToTrayDesc: "Keep local collaboration and background sync alive when window closes",
    showTopChrome: "Show top navigation bar",
    showTopChromeDesc: "Display workspace switcher, navigation, and quick preferences entry",
    sectionAppearance: "Appearance & Language",
    themeLabel: "Appearance",
    themeDesc: "Match system appearance or choose light / dark theme",
    themeSystem: "System",
    themeLight: "Light",
    themeDark: "Dark",
    langLabel: "Language",
    langDesc: "Controls desktop shell and preferences language",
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
    sectionAbout: "About & Maintenance",
    version: "Desktop Version",
    hostname: "Computer Name",
    deviceId: "Device ID",
    localFileCache: "Local File Cache",
    localFileCacheClear: "Clear Cache",
    localFileCacheCleared: "Local file cache cleared",
    localFileCacheStats: "{count} cached files ({size}) for faster reopening",
    exportDiagnostics: "Export Diagnostics…",
    exportSuccess: "Diagnostics report exported",
    actionFailed: "Action could not be completed. Please try again.",
    lastScanned: "Last scan",
    prefsSearchPlaceholder: "Search settings…",
    prefsSearchAria: "Search settings",
    prefsSearchClearAria: "Clear search",
    prefsSearchResultsAria: "Search results",
    prefsSearchEmpty: "No matching settings",
    openShort: "Open",
    returnShort: "Return",
    editLabel: "Edit",
    collapseLabel: "Done",
    watchFolderChooseAdd: "Choose Folder & Add",
    tencentMeetingWatchPreset: "Watch Tencent Meeting Recordings",
    tencentMeetingPresetMissing: "Default Tencent Meeting recordings folder not found; choose a folder manually",
    complianceNoticeSection: "Meeting Recording Compliance",
    complianceNoticeDesc: "Paste this notice into Tencent Meeting chat before recording; cross-meeting voiceprint is locked off",
    copyComplianceNoticeBtn: "Copy Compliance Notice",
    complianceNoticeCopied: "Compliance notice copied for Tencent Meeting chat",
    sectionHealth: "Health & Maintenance",
    healthWorkspaceLabel: "Active Workspace",
    healthEngineLabel: "Local Engine",
    healthCacheLabel: "Local File Cache",
    healthNotConnected: "Not connected",
    healthReady: "Ready",
    healthStandby: "Standby",
    healthAttention: "Needs attention",
    healthCacheEmpty: "Empty",
    scSearchPrefs: "Search Settings",
    engineVersion: "Local Engine Version",
    searchItemWorkspaces: "Workspaces & Connections",
    searchItemAppearance: "Appearance & Theme",
    searchItemLanguage: "Language",
    searchItemStartup: "Startup & Window",
    searchItemNotifications: "Desktop Notifications",
    searchItemUpdates: "Updates & Offline Mode",
    searchItemHealth: "Health, Cache & Diagnostics",
    searchItemShortcuts: "Keyboard Shortcuts",
    searchItemCompute: "Local Collaboration",
    searchItemRoots: "Authorized Folders",
    searchItemWatchFolders: "Auto-Sync Folders",
    searchItemHarnesses: "Local Coding Assistants",
    searchItemModels: "Local Model Services",
    searchItemCompanion: "Companion Tool Sync",
  },
};

export function tr() {
  return DICT[currentLocale] || DICT.en;
}

export function isHardBlockedSkew(skew?: string | null): boolean {
  return skew === "hard_blocked" || skew === "upgrade_required";
}

export function isSoftSkew(skew?: string | null): boolean {
  return skew === "soft_update_recommended" || skew === "upgrade_recommended";
}

export function formatUpdateStatusText(st?: any): string {
  const t = tr();
  if (!st) return t.updateStatusIdle;
  const ver = st.availableVersion ? ` v${String(st.availableVersion).replace(/^v/i, "")}` : "";
  const feedTag =
    st.feedSource === "server"
      ? ` — ${t.feedSourceServer}`
      : st.feedSource === "custom"
        ? ` — ${t.feedSourceCustom}`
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
      return t.updateStatusError;
    default:
      return `${t.updateStatusIdle}${feedTag}`;
  }
}

export function normalizeInputUrl(raw: unknown): string {
  const trimmed = String(raw || "").trim();
  if (!trimmed || /[\u0000-\u001f\u007f-\u009f]/.test(trimmed)) return "";
  if (/^(?:javascript|data|file|vbscript|blob|smb|about):/i.test(trimmed)) return "";
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `${RE_LOOPBACK_INPUT.test(trimmed) ? "http" : "https"}://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname || parsed.username || parsed.password) {
      return "";
    }
    return parsed.origin;
  } catch {
    return "";
  }
}

export function isPairDeepLinkInput(raw: unknown): boolean {
  return /^fdb:\/\/pair\/?(?:\?|$)/i.test(String(raw || "").trim());
}

export function formatSpkiGroups(raw: unknown): string {
  const clean = String(raw || "")
    .trim()
    .replace(/^sha256:/i, "")
    .replace(/[:\s]/g, "")
    .toUpperCase();
  if (!clean) return "";
  return clean.match(/.{1,4}/g)?.join(" ") || clean;
}

export function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  } catch {
    return false;
  }
}

export function formatCleanHost(rawUrl: unknown): string {
  try {
    const u = new URL(String(rawUrl));
    return u.hostname;
  } catch {
    return String(rawUrl || "").replace(/^https?:\/\//i, "");
  }
}

export function deriveName(url: string, probe?: { brandName?: string } | null): string {
  if (probe && probe.brandName && probe.brandName !== "FDBase") return probe.brandName;
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export function displayServerTitle(srv: { alias?: string; brandName?: string; name: string }): string {
  return srv.alias || (srv.brandName && srv.brandName !== "FDBase" ? srv.brandName : srv.name);
}

export function resolveLocalDisplayName(rawBrand: unknown): string {
  const t = tr();
  const trimmed = String(rawBrand || "").trim();
  if (!trimmed || /^local\s+fdbase$/i.test(trimmed) || /^fdbase$/i.test(trimmed)) {
    return t.localDefaultName;
  }
  return trimmed;
}

export function resolveFriendlyHostLabel(rawUrl?: string | null, preferredName?: string | null): string {
  const t = tr();
  const trimmedName = String(preferredName || "").trim();
  if (trimmedName && !/^(local fdbase|127\.0\.0\.1|localhost)/i.test(trimmedName)) {
    return trimmedName;
  }
  if (rawUrl && isLoopbackUrl(rawUrl)) return t.localDefaultName;
  if (rawUrl) {
    const host = formatCleanHost(rawUrl);
    if (host) return host;
  }
  return t.localDefaultName;
}

export function buildInstanceTooltip(url?: string, version?: string, latencyMs?: number): string {
  const lines: string[] = [];
  if (url) lines.push(url);
  if (version) lines.push(`v${String(version).replace(/^v/i, "")}`);
  if (typeof latencyMs === "number") lines.push(`${latencyMs}ms`);
  return lines.join("\n");
}

export function formatDateShort(iso?: string | number | null): string {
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

export function formatDateWithYear(iso?: string | number | null): string {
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

export function formatModelEngineName(engine?: string): string {
  const key = String(engine || "").toLowerCase();
  if (key === "ollama") return "Ollama";
  if (key === "lmstudio" || key === "lm-studio" || key === "lm_studio") return "LM Studio";
  if (key === "vllm") return "vLLM";
  if (key === "mlx") return "MLX";
  if (key === "llamacpp" || key === "llama.cpp") return "llama.cpp";
  return engine ? engine.charAt(0).toUpperCase() + engine.slice(1) : "Local Model";
}

export function localizeWsState(wsState?: string, bound?: boolean): { label: string; kind: string } {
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

export function formatWatchFolderSyncToast(syncRes?: { uploaded?: number; failed?: number } | null): string {
  const t = tr();
  if (!syncRes) return t.watchFolderSyncResult;
  if (currentLocale === "zh") {
    const failedPart = syncRes.failed
      ? `，${t.watchFolderFailedLabel} ${syncRes.failed} ${t.watchFolderItemUnit}`
      : "";
    return `${t.watchFolderSyncResult}：${t.watchFolderUploadedLabel} ${syncRes.uploaded} ${t.watchFolderItemUnit}${failedPart}`;
  }
  const failedPart = syncRes.failed ? `, ${syncRes.failed} ${t.watchFolderFailedLabel}` : "";
  return `${t.watchFolderSyncResult}: ${syncRes.uploaded} ${t.watchFolderUploadedLabel}${failedPart}`;
}

export function formatBytesHuman(bytes?: number): string {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatFileCacheStatsText(st: { fileCount?: number; totalBytes?: number }): string {
  return tr()
    .localFileCacheStats.replace("{count}", String(st.fileCount || 0))
    .replace("{size}", formatBytesHuman(st.totalBytes || 0));
}
