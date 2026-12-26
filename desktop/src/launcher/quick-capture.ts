(() => {
  type CaptureMode = "note" | "agent" | "task";
  const api = window.fdbaseQuickCapture;
  const $ = <T extends HTMLElement = HTMLElement>(id: string): T => document.getElementById(id) as T;

  const dialogEl = document.querySelector<HTMLElement>(".qc-card");
  const modesContainer = document.querySelector(".qc-modes");
  const modeButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".qc-mode-pill"));
  const serverLabelEl = $("qc-server-label");
  const escHintEl = $("qc-esc-hint");
  const inputEl = $<HTMLTextAreaElement>("qc-input");
  const attachmentEl = $("qc-attachment");
  const attachmentThumbEl = $<HTMLImageElement>("qc-attachment-thumb");
  const attachmentLabelEl = $("qc-attachment-label");
  const attachmentClearBtn = $<HTMLButtonElement>("qc-attachment-clear");
  const pasteBtn = $<HTMLButtonElement>("qc-paste-btn");
  const pasteLabelEl = $("qc-paste-label");
  const clipboardDotEl = $("qc-clipboard-dot");
  const toastEl = $("qc-toast");
  const shortcutHintEl = $("qc-shortcut-hint");
  const submitBtn = $<HTMLButtonElement>("qc-submit-btn");

  const COPY = {
    zh: {
      dialogLabel: "快速速记",
      modesLabel: "捕获模式",
      modes: {
        note: "速记进资料库",
        agent: "问 AI 员工",
        task: "记入待办",
      } as Record<CaptureMode, string>,
      placeholders: {
        note: "记录灵感、摘录或会议片段…",
        agent: "直接向 AI 员工提问或派发任务…",
        task: "写下待办事项或跟进动作…",
      } as Record<CaptureMode, string>,
      submitLabel: {
        note: "保存记录",
        agent: "发送提问",
        task: "保存待办",
      } as Record<CaptureMode, string>,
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
      } as Record<CaptureMode, string>,
      placeholders: {
        note: "Capture a note, snippet, or meeting excerpt…",
        agent: "Ask your AI teammate or delegate a task…",
        task: "Write a task or follow-up action…",
      } as Record<CaptureMode, string>,
      submitLabel: {
        note: "Save Capture",
        agent: "Send Prompt",
        task: "Save Task",
      } as Record<CaptureMode, string>,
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
      submitError: "Could not save. Please try again.",
      inputAria: "Quick capture text",
      localDefaultName: "Local Workspace",
    },
  };

  let activeMode: CaptureMode = "note";
  let isZh = (navigator.language || "").toLowerCase().startsWith("zh");
  let imeComposing = false;
  let submitting = false;
  let attachedImageDataUrl = "";
  let toastTimer: number | null = null;
  let autoHideTimer: number | null = null;

  const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");

  function t() {
    return isZh ? COPY.zh : COPY.en;
  }

  function applyTheme(themeSource?: string, shouldUseDark?: boolean): void {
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

  function resolveServerDisplayName(rawName: unknown): string {
    const trimmed = typeof rawName === "string" ? rawName.trim() : "";
    if (!trimmed) return "FDBase";
    if (/^(local fdbase|127\.0\.0\.1|localhost)/i.test(trimmed)) {
      return t().localDefaultName;
    }
    return trimmed;
  }

  const CAPTURE_ERROR_CODE_MAP: Readonly<Record<string, "noWorkspace" | "invalidInput" | "submitError">> =
    Object.freeze({
      NO_ACTIVE_SERVER: "noWorkspace",
      INVALID_INPUT: "invalidInput",
      SERVER_UNREACHABLE: "submitError",
      UPLOAD_FAILED: "submitError",
    });

  function extractCaptureErrorCode(raw: unknown): string {
    if (!raw) return "";
    if (typeof raw === "object") {
      const obj = raw as Record<string, unknown>;
      if (typeof obj.errorCode === "string" && obj.errorCode.trim()) return obj.errorCode.trim().toUpperCase();
      if (typeof obj.code === "string" && obj.code.trim()) return obj.code.trim().toUpperCase();
    }
    const msg = typeof raw === "string" ? raw.trim() : raw instanceof Error ? raw.message.trim() : "";
    const match = msg.match(/\[([A-Z][A-Z0-9_]{2,40})\]/);
    return match && match[1] ? match[1] : "";
  }

  function humanizeCaptureError(raw: unknown): string {
    const copy = t();
    const code = extractCaptureErrorCode(raw);
    const key = code ? CAPTURE_ERROR_CODE_MAP[code] : undefined;
    if (key) return copy[key];
    return copy.submitError;
  }

  function humanizeCaptureSuccess(res: unknown): string {
    const copy = t();
    const obj = res && typeof res === "object" ? (res as Record<string, unknown>) : null;
    const code = obj && typeof obj.code === "string" ? obj.code.toUpperCase() : "";
    if (code === "SAVED") return copy.savedOk;
    if (code === "OPENED") return activeMode === "agent" ? copy.sentOk : copy.openedOk;
    return activeMode === "agent" ? copy.sentOk : copy.savedOk;
  }

  function clearToast(): void {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    toastEl.textContent = "";
    toastEl.classList.remove("ok", "err");
  }

  function showToast(message: string, kind: "" | "ok" | "err"): void {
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

  function cancelAutoHide(): void {
    if (autoHideTimer !== null) {
      window.clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
  }

  function updateSubmitState(): void {
    const hasContent = inputEl.value.trim().length > 0 || Boolean(attachedImageDataUrl);
    submitBtn.disabled = submitting || !hasContent;
    const copy = t();
    submitBtn.textContent = submitting ? copy.submitting : copy.submitLabel[activeMode];
  }

  function renderAttachment(): void {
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

  function applyLocale(): void {
    const copy = t();
    document.documentElement.lang = isZh ? "zh-CN" : "en";
    if (dialogEl) dialogEl.setAttribute("aria-label", copy.dialogLabel);
    if (modesContainer) modesContainer.setAttribute("aria-label", copy.modesLabel);
    for (const btn of modeButtons) {
      const mode = btn.getAttribute("data-mode") as CaptureMode | null;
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

  function setMode(nextMode: string): void {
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

  function applyContext(ctx: any): void {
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

  function replayCardEntrance(): void {
    if (!dialogEl) return;
    dialogEl.classList.remove("qc-enter");
    void dialogEl.offsetWidth;
    dialogEl.classList.add("qc-enter");
  }

  function focusInput(): void {
    window.requestAnimationFrame(() => {
      inputEl.focus();
    });
    inputEl.focus();
  }

  function hideWindow(): void {
    cancelAutoHide();
    if (api && typeof api.hide === "function") {
      void api.hide();
    }
  }

  async function handlePasteClipboard(): Promise<void> {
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

  async function handleSubmit(): Promise<void> {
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
      api.onOpen((ctx: unknown) => {
        clearToast();
        applyContext(ctx);
        replayCardEntrance();
        focusInput();
      });
    }
    if (typeof api.getContext === "function") {
      void api
        .getContext()
        .then((ctx: unknown) => {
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
