(() => {
  const api = window.fdbaseQuickCapture;

  const dialogEl = /** @type {HTMLElement | null} */ (document.querySelector(".qc-card"));
  const modesContainer = document.querySelector(".qc-modes");
  const modeButtons = /** @type {HTMLButtonElement[]} */ (Array.from(document.querySelectorAll(".qc-mode-pill")));
  const serverLabelEl = document.getElementById("qc-server-label");
  const escHintEl = document.getElementById("qc-esc-hint");
  const inputEl = /** @type {HTMLTextAreaElement | null} */ (document.getElementById("qc-input"));
  const attachmentEl = document.getElementById("qc-attachment");
  const attachmentThumbEl = document.getElementById("qc-attachment-thumb");
  const attachmentLabelEl = document.getElementById("qc-attachment-label");
  const attachmentClearBtn = document.getElementById("qc-attachment-clear");
  const pasteBtn = document.getElementById("qc-paste-btn");
  const pasteLabelEl = document.getElementById("qc-paste-label");
  const clipboardDotEl = document.getElementById("qc-clipboard-dot");
  const toastEl = document.getElementById("qc-toast");
  const shortcutHintEl = document.getElementById("qc-shortcut-hint");
  const submitBtn = /** @type {HTMLButtonElement | null} */ (document.getElementById("qc-submit-btn"));

  const COPY = {
    zh: {
      dialogLabel: "快速速记",
      modesLabel: "捕获模式",
      modes: {
        note: "速记进资料库",
        agent: "问 AI 员工",
        task: "记入待办",
      },
      placeholders: {
        note: "记录灵感、摘录或会议片段…",
        agent: "直接向 AI 员工提问或派发任务…",
        task: "写下待办事项或跟进动作…",
      },
      submitLabel: {
        note: "保存记录",
        agent: "发送提问",
        task: "保存待办",
      },
      submitting: "处理中…",
      paste: "粘贴剪贴板",
      attachmentLabel: "已附加剪贴板截图",
      removeAttachment: "移除截图",
      escTitle: "按 Esc 隐藏",
      clipboardEmpty: "剪贴板为空",
      clipboardPasted: "已粘贴剪贴板内容",
      clipboardImageAttached: "已附加剪贴板截图",
      clipboardError: "读取剪贴板失败",
      savedOk: "已保存",
      sentOk: "已发送",
      openedOk: "已在主窗口打开",
      noWorkspace: "请先连接工作台后再保存",
      invalidInput: "请先输入内容或粘贴截图",
      pluginNotInstalled: "当前工作台未安装对应插件，请先在扩展中心安装",
      submitError: "保存失败，请稍后重试",
      inputAria: "快速速记内容",
      localDefaultName: "本机工作台",
    },
    en: {
      dialogLabel: "Quick Capture",
      modesLabel: "Capture mode",
      modes: {
        note: "Quick Note",
        agent: "Ask AI",
        task: "Quick Task",
      },
      placeholders: {
        note: "Capture a note, snippet, or meeting excerpt…",
        agent: "Ask your AI teammate or delegate a task…",
        task: "Write a task or follow-up action…",
      },
      submitLabel: {
        note: "Save Capture",
        agent: "Send Prompt",
        task: "Save Task",
      },
      submitting: "Sending…",
      paste: "Paste Clipboard",
      attachmentLabel: "Screenshot attached",
      removeAttachment: "Remove screenshot",
      escTitle: "Press Esc to hide",
      clipboardEmpty: "Clipboard is empty",
      clipboardPasted: "Pasted from clipboard",
      clipboardImageAttached: "Screenshot attached",
      clipboardError: "Failed to read clipboard",
      savedOk: "Saved",
      sentOk: "Sent",
      openedOk: "Opened in workspace",
      noWorkspace: "Connect a workspace before saving",
      invalidInput: "Enter text or paste a screenshot first",
      pluginNotInstalled: "Required plugin is not installed on this workspace. Install it from Extensions.",
      submitError: "Could not save. Please try again.",
      inputAria: "Quick capture text",
      localDefaultName: "Local Workspace",
    },
  };

  /** @type {"note" | "agent" | "task"} */
  let activeMode = "note";
  let isZh = (navigator.language || "").toLowerCase().startsWith("zh");
  let imeComposing = false;
  let submitting = false;
  let attachedImageDataUrl = "";
  let toastTimer = null;
  let autoHideTimer = null;

  const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");

  function t() {
    return isZh ? COPY.zh : COPY.en;
  }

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

  function resolveServerDisplayName(rawName) {
    const trimmed = typeof rawName === "string" ? rawName.trim() : "";
    if (!trimmed) return "FDBase";
    if (/^(local fdbase|127\.0\.0\.1|localhost)/i.test(trimmed)) {
      return t().localDefaultName;
    }
    return trimmed;
  }

  const CAPTURE_ERROR_CODE_MAP = Object.freeze({
    NO_ACTIVE_SERVER: "noWorkspace",
    INVALID_INPUT: "invalidInput",
    PLUGIN_NOT_INSTALLED: "pluginNotInstalled",
    SERVER_UNREACHABLE: "submitError",
    UPLOAD_FAILED: "submitError",
  });

  function extractCaptureErrorCode(raw) {
    if (!raw) return "";
    if (typeof raw === "object") {
      if (typeof raw.errorCode === "string" && raw.errorCode.trim()) return raw.errorCode.trim().toUpperCase();
      if (typeof raw.code === "string" && raw.code.trim()) return raw.code.trim().toUpperCase();
    }
    const msg = typeof raw === "string" ? raw.trim() : raw instanceof Error ? raw.message.trim() : "";
    const match = msg.match(/\[([A-Z][A-Z0-9_]{2,40})\]/);
    return match && match[1] ? match[1] : "";
  }

  function humanizeCaptureError(raw) {
    const copy = t();
    const code = extractCaptureErrorCode(raw);
    if (code === "PLUGIN_NOT_INSTALLED" && raw && typeof raw === "object" && typeof raw.message === "string" && raw.message.trim()) {
      return raw.message.trim();
    }
    if (code && CAPTURE_ERROR_CODE_MAP[code]) return copy[CAPTURE_ERROR_CODE_MAP[code]];
    return copy.submitError;
  }

  function humanizeCaptureSuccess(res) {
    const copy = t();
    const code = res && typeof res === "object" && typeof res.code === "string" ? res.code.toUpperCase() : "";
    if (code === "SAVED") return copy.savedOk;
    if (code === "OPENED") return activeMode === "agent" ? copy.sentOk : copy.openedOk;
    return activeMode === "agent" ? copy.sentOk : copy.savedOk;
  }

  function clearToast() {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    toastEl.textContent = "";
    toastEl.classList.remove("ok", "err");
  }

  function showToast(message, kind) {
    clearToast();
    toastEl.textContent = message;
    if (kind === "ok" || kind === "err") {
      toastEl.classList.add(kind);
    }
    toastTimer = window.setTimeout(() => {
      toastTimer = null;
      toastEl.textContent = "";
      toastEl.classList.remove("ok", "err");
    }, 2800);
  }

  function cancelAutoHide() {
    if (autoHideTimer !== null) {
      window.clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
  }

  function updateSubmitState() {
    const hasContent = inputEl.value.trim().length > 0 || Boolean(attachedImageDataUrl);
    submitBtn.disabled = submitting || !hasContent;
    const copy = t();
    submitBtn.textContent = submitting ? copy.submitting : copy.submitLabel[activeMode];
  }

  function renderAttachment() {
    if (attachedImageDataUrl && attachedImageDataUrl.startsWith("data:image/")) {
      attachmentThumbEl.setAttribute("src", attachedImageDataUrl);
      attachmentEl.classList.remove("hidden");
    } else {
      attachedImageDataUrl = "";
      attachmentThumbEl.removeAttribute("src");
      attachmentEl.classList.add("hidden");
    }
    updateSubmitState();
  }

  function applyLocale() {
    const copy = t();
    document.documentElement.lang = isZh ? "zh-CN" : "en";
    if (dialogEl) dialogEl.setAttribute("aria-label", copy.dialogLabel);
    if (modesContainer) modesContainer.setAttribute("aria-label", copy.modesLabel);
    for (const btn of modeButtons) {
      const mode = btn.getAttribute("data-mode");
      if (mode && copy.modes[mode]) {
        btn.textContent = copy.modes[mode];
      }
    }
    inputEl.placeholder = copy.placeholders[activeMode];
    inputEl.setAttribute("aria-label", copy.inputAria);
    pasteLabelEl.textContent = copy.paste;
    attachmentLabelEl.textContent = copy.attachmentLabel;
    attachmentClearBtn.setAttribute("aria-label", copy.removeAttachment);
    escHintEl.setAttribute("title", copy.escTitle);
    shortcutHintEl.textContent = isMac ? "⌘↵" : "Ctrl↵";
    updateSubmitState();
  }

  function setMode(nextMode) {
    if (nextMode !== "note" && nextMode !== "agent" && nextMode !== "task") return;
    activeMode = nextMode;
    for (const btn of modeButtons) {
      const selected = btn.getAttribute("data-mode") === activeMode;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
    }
    const copy = t();
    inputEl.placeholder = copy.placeholders[activeMode];
    updateSubmitState();
    inputEl.focus();
  }

  function applyContext(ctx) {
    if (!ctx || typeof ctx !== "object") return;
    cancelAutoHide();
    applyTheme(ctx.themeSource, ctx.shouldUseDarkColors);
    if (typeof ctx.locale === "string" && ctx.locale) {
      isZh = ctx.locale.toLowerCase().startsWith("zh");
    }
    serverLabelEl.textContent = resolveServerDisplayName(ctx.serverName);
    serverLabelEl.removeAttribute("title");
    const hasClip = Boolean(ctx.hasClipboardText || ctx.hasClipboardImage);
    clipboardDotEl.classList.toggle("hidden", !hasClip);
    applyLocale();
  }

  function replayCardEntrance() {
    if (!dialogEl) return;
    dialogEl.classList.remove("qc-enter");
    void dialogEl.offsetWidth;
    dialogEl.classList.add("qc-enter");
  }

  function focusInput() {
    window.requestAnimationFrame(() => {
      inputEl.focus();
    });
    inputEl.focus();
  }

  function hideWindow() {
    cancelAutoHide();
    if (api && typeof api.hide === "function") {
      void api.hide();
    }
  }

  async function handlePasteClipboard() {
    if (!api || typeof api.readClipboard !== "function" || submitting) return;
    const copy = t();
    try {
      const clip = await api.readClipboard();
      let pastedText = false;
      let pastedImage = false;
      if (clip && typeof clip.imageDataUrl === "string" && clip.imageDataUrl.startsWith("data:image/")) {
        attachedImageDataUrl = clip.imageDataUrl;
        renderAttachment();
        pastedImage = true;
      }
      if (clip && typeof clip.text === "string" && clip.text.trim()) {
        const incoming = clip.text;
        const current = inputEl.value;
        if (!current) {
          inputEl.value = incoming;
        } else {
          const sep = current.endsWith("\n") ? "" : "\n";
          inputEl.value = `${current}${sep}${incoming}`;
        }
        inputEl.selectionStart = inputEl.value.length;
        inputEl.selectionEnd = inputEl.value.length;
        pastedText = true;
      }
      updateSubmitState();
      if (pastedImage && !pastedText) {
        showToast(copy.clipboardImageAttached, "ok");
      } else if (pastedText || pastedImage) {
        showToast(copy.clipboardPasted, "ok");
      } else {
        showToast(copy.clipboardEmpty, "");
      }
      inputEl.focus();
    } catch {
      showToast(copy.clipboardError, "err");
    }
  }

  async function handleSubmit() {
    if (!api || typeof api.submit !== "function" || submitting) return;
    const text = inputEl.value;
    const includeImage = Boolean(attachedImageDataUrl);
    if (!text.trim() && !includeImage) return;

    submitting = true;
    clearToast();
    updateSubmitState();

    try {
      const res = await api.submit({
        mode: activeMode,
        text,
        ...(includeImage ? { includeImage: true } : {}),
      });
      if (res && res.ok) {
        inputEl.value = "";
        attachedImageDataUrl = "";
        renderAttachment();
        showToast(humanizeCaptureSuccess(res), "ok");
        cancelAutoHide();
        if (activeMode === "agent") {
          hideWindow();
        } else {
          autoHideTimer = window.setTimeout(() => {
            autoHideTimer = null;
            hideWindow();
          }, 420);
        }
      } else {
        showToast(humanizeCaptureError(res), "err");
      }
    } catch (err) {
      showToast(humanizeCaptureError(err), "err");
    } finally {
      submitting = false;
      updateSubmitState();
    }
  }

  modeButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-mode");
      if (mode) setMode(mode);
    });
    btn.addEventListener("keydown", (e) => {
      if (imeComposing || e.isComposing || e.keyCode === 229) return;
      let nextIdx = -1;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % modeButtons.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + modeButtons.length) % modeButtons.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = modeButtons.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        const targetBtn = modeButtons[nextIdx];
        const nextMode = targetBtn?.getAttribute("data-mode");
        if (nextMode) setMode(nextMode);
        if (targetBtn && typeof targetBtn.focus === "function") targetBtn.focus();
      }
    });
  });

  inputEl.addEventListener("compositionstart", () => {
    imeComposing = true;
  });
  inputEl.addEventListener("compositionend", () => {
    imeComposing = false;
    updateSubmitState();
  });

  inputEl.addEventListener("input", () => {
    updateSubmitState();
  });

  inputEl.addEventListener("keydown", (e) => {
    if (imeComposing || e.isComposing || e.keyCode === 229) return;
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      void handleSubmit();
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      hideWindow();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (imeComposing || e.isComposing || e.keyCode === 229) return;
    if (e.key === "Escape") {
      e.preventDefault();
      hideWindow();
      return;
    }
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
      if (e.key === "1") {
        e.preventDefault();
        setMode("note");
      } else if (e.key === "2") {
        e.preventDefault();
        setMode("agent");
      } else if (e.key === "3") {
        e.preventDefault();
        setMode("task");
      }
    }
  });

  pasteBtn.addEventListener("click", () => {
    void handlePasteClipboard();
  });

  attachmentClearBtn.addEventListener("click", () => {
    attachedImageDataUrl = "";
    renderAttachment();
    inputEl.focus();
  });

  submitBtn.addEventListener("click", () => {
    void handleSubmit();
  });

  window.addEventListener("focus", () => {
    focusInput();
  });

  if (api) {
    if (typeof api.onOpen === "function") {
      api.onOpen((ctx) => {
        clearToast();
        applyContext(ctx);
        replayCardEntrance();
        focusInput();
      });
    }
    if (typeof api.getContext === "function") {
      void api
        .getContext()
        .then((ctx) => {
          applyContext(ctx);
          replayCardEntrance();
          focusInput();
        })
        .catch(() => {
          applyLocale();
          replayCardEntrance();
          focusInput();
        });
    } else {
      applyLocale();
      replayCardEntrance();
      focusInput();
    }
  } else {
    applyLocale();
    replayCardEntrance();
    focusInput();
  }
})();
