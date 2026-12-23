(() => {
  const api = window.fdbaseQuickCapture;

  // Inject Tone UI snappy/pressRelease motion styles without altering quick-capture.html
  if (!document.getElementById("qc-motion-style")) {
    const motionStyle = document.createElement("style");
    motionStyle.id = "qc-motion-style";
    motionStyle.textContent = `
      :root {
        --spring-snappy: linear(0, 0.0251, 0.0873, 0.1709, 0.2645, 0.3605, 0.4533, 0.5399, 0.6182, 0.6874, 0.7475, 0.7987, 0.8417, 0.8773, 0.9065, 0.9299, 0.9486, 0.9633, 0.9746, 0.9832, 0.9896, 0.9944, 0.9977, 1, 1);
        --spring-press: linear(0, 0.0673, 0.2155, 0.3875, 0.551, 0.6902, 0.8, 0.8812, 0.9377, 0.9746, 0.9967, 1.0086, 1.0138, 1.0147, 1.0135, 1.0112, 1.0086, 1.0063, 1);
      }
      @keyframes qc-card-enter {
        from {
          opacity: 0;
          transform: translateY(-5px) scale(0.985);
        }
        to {
          opacity: 1;
          transform: translateY(0) scale(1);
        }
      }
      .qc-card.qc-enter {
        animation: qc-card-enter 240ms var(--spring-snappy) both;
      }
      .qc-mode-pill,
      .qc-btn,
      .qc-icon-btn {
        transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, transform 230ms var(--spring-press);
      }
      .qc-mode-pill:active:not(:disabled),
      .qc-btn:active:not(:disabled),
      .qc-icon-btn:active:not(:disabled) {
        transform: scale(0.98);
      }
      @keyframes qc-chip-enter {
        from {
          opacity: 0;
          transform: translateY(3px);
        }
        to {
          opacity: 1;
          transform: translateY(0);
        }
      }
      .qc-attachment:not(.hidden) {
        animation: qc-chip-enter 200ms var(--spring-snappy) both;
      }
      .qc-toast {
        transition: opacity 160ms ease, color 160ms ease;
      }
      @media (prefers-reduced-motion: reduce) {
        .qc-card.qc-enter,
        .qc-attachment:not(.hidden) {
          animation: none !important;
        }
        .qc-mode-pill,
        .qc-btn,
        .qc-icon-btn,
        .qc-toast {
          transition-duration: 0.01ms !important;
        }
        .qc-mode-pill:active:not(:disabled),
        .qc-btn:active:not(:disabled),
        .qc-icon-btn:active:not(:disabled) {
          transform: none !important;
        }
      }
    `;
    document.head.appendChild(motionStyle);
  }
  const dialogEl = document.querySelector(".qc-card");
  const modesContainer = document.querySelector(".qc-modes");
  const modeButtons = Array.from(document.querySelectorAll(".qc-mode-pill"));
  const serverLabelEl = document.getElementById("qc-server-label");
  const escHintEl = document.getElementById("qc-esc-hint");
  const inputEl = document.getElementById("qc-input");
  const attachmentEl = document.getElementById("qc-attachment");
  const attachmentThumbEl = document.getElementById("qc-attachment-thumb");
  const attachmentLabelEl = document.getElementById("qc-attachment-label");
  const attachmentClearBtn = document.getElementById("qc-attachment-clear");
  const pasteBtn = document.getElementById("qc-paste-btn");
  const pasteLabelEl = document.getElementById("qc-paste-label");
  const clipboardDotEl = document.getElementById("qc-clipboard-dot");
  const toastEl = document.getElementById("qc-toast");
  const shortcutHintEl = document.getElementById("qc-shortcut-hint");
  const submitBtn = document.getElementById("qc-submit-btn");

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
        note: "保存",
        agent: "发送",
        task: "保存",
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
      submitError: "提交失败，请重试",
      inputAria: "快速捕获内容",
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
        note: "Save",
        agent: "Send",
        task: "Save",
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
      submitError: "Failed to submit. Please try again.",
      inputAria: "Quick capture text",
    },
  };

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
    } else if (typeof shouldUseDark === "boolean") {
      document.documentElement.setAttribute("data-theme", shouldUseDark ? "dark" : "light");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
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
    const serverName =
      typeof ctx.serverName === "string" && ctx.serverName.trim()
        ? ctx.serverName.trim()
        : typeof ctx.serverOrigin === "string" && ctx.serverOrigin.trim()
          ? ctx.serverOrigin.trim()
          : "FDBase";
    serverLabelEl.textContent = serverName;
    if (typeof ctx.serverOrigin === "string" && ctx.serverOrigin.trim()) {
      serverLabelEl.setAttribute("title", ctx.serverOrigin.trim());
    } else {
      serverLabelEl.removeAttribute("title");
    }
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

    const copy = t();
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
        const okMsg =
          typeof res.message === "string" && res.message.trim()
            ? res.message.trim()
            : activeMode === "agent"
              ? copy.sentOk
              : copy.savedOk;
        showToast(okMsg, "ok");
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
        const errMsg =
          res && typeof res.error === "string" && res.error.trim()
            ? res.error.trim()
            : copy.submitError;
        showToast(errMsg, "err");
      }
    } catch (err) {
      const errMsg = err instanceof Error && err.message ? err.message : copy.submitError;
      showToast(errMsg, "err");
    } finally {
      submitting = false;
      updateSubmitState();
    }
  }

  for (const btn of modeButtons) {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-mode");
      if (mode) setMode(mode);
    });
  }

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
