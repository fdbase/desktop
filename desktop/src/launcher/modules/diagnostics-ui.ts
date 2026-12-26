// FDBase Desktop Launcher — Crash Recovery Banner & Help/Feedback Modal (ADR-0009)
import { el } from "./disclosure.js";

type ToastFn = (msg: string, opts?: { kind?: string; actionLabel?: string; onAction?: () => void }) => void;

export async function mountPendingCrashBanner(shellApi: any, isZh: boolean, showToast: ToastFn): Promise<void> {
  if (!shellApi || typeof shellApi.listPendingCrashes !== "function") return;
  const crashes = await shellApi.listPendingCrashes().catch(() => []);
  if (!Array.isArray(crashes) || crashes.length === 0) return;
  document.getElementById("fdb-crash-recovery-banner")?.remove();
  const crash = crashes[0];
  const note = el("input", { className: "fdb-diag-input", attrs: { type: "text", placeholder: isZh ? "补充一句刚才的操作（选填）" : "What were you doing? (optional)" } });
  const sendBtn = el("button", {
    type: "button", className: "primary compact", text: isZh ? "发送脱敏崩溃报告" : "Send crash report",
    onClick: async () => {
      sendBtn.disabled = true;
      try {
        const res = await shellApi.submitPendingCrash(crash.crashId, { userNote: note.value.trim() || undefined });
        if (res && res.ok) { showToast(isZh ? "崩溃报告已发送，感谢帮助改进" : "Crash report sent. Thank you!", { kind: "ok" }); banner.remove(); }
        else { showToast(isZh ? "离线模式或发送失败，可稍后导出离线包" : "Offline or failed; export offline bundle instead", { kind: "warn" }); sendBtn.disabled = false; }
      } catch { showToast(isZh ? "发送失败，请稍后重试" : "Failed to send crash report", { kind: "err" }); sendBtn.disabled = false; }
    },
  });
  const dismissBtn = el("button", { type: "button", className: "compact", text: isZh ? "忽略" : "Dismiss", onClick: async () => { await shellApi.dismissPendingCrash(crash.crashId).catch(() => {}); banner.remove(); } });
  const details = el("details", { className: "fdb-diag-details" }, el("summary", { text: isZh ? "预览将发送的脱敏崩溃详情" : "Preview redacted crash payload" }), el("pre", { className: "fdb-diag-pre", text: JSON.stringify(crash, null, 2) }));
  const banner = el("section", { className: "fdb-crash-banner", attrs: { id: "fdb-crash-recovery-banner", role: "status" } },
    el("div", { className: "fdb-diag-title", text: isZh ? `FDBase 上次意外退出（共 ${crashes.length} 条脱敏崩溃报告待处理）` : `FDBase exited unexpectedly (${crashes.length} redacted crash report ready)` }),
    el("div", { className: "fdb-diag-row" }, note, sendBtn, dismissBtn), details);
  document.body.appendChild(banner);
}

export function openFeedbackDialog(shellApi: any, isZh: boolean, showToast: ToastFn): void {
  if (!shellApi || typeof shellApi.submitFeedback !== "function") return;
  document.getElementById("fdb-feedback-dialog-backdrop")?.remove();
  const cat = el("select", { className: "fdb-diag-input" },
    el("option", { attrs: { value: "bug" }, text: isZh ? "遇到问题 / Bug" : "Report a bug" }),
    el("option", { attrs: { value: "help" }, text: isZh ? "使用求助" : "Get help" }),
    el("option", { attrs: { value: "feature" }, text: isZh ? "功能建议" : "Feature suggestion" }));
  const desc = el("textarea", { className: "fdb-diag-textarea", attrs: { rows: "4", placeholder: isZh ? "请简述现象或复现步骤（密钥与本机路径会自动脱敏）" : "Describe what happened (secrets & home paths auto-redacted)" } });
  const contact = el("input", { className: "fdb-diag-input", attrs: { type: "text", placeholder: isZh ? "联系方式（选填：邮箱 / 微信 / 飞书）" : "Contact (optional: email or handle)" } });
  const inc = el("input", { attrs: { type: "checkbox" } });
  inc.checked = true;
  const status = el("div", { className: "fdb-diag-status" });
  const close = (): void => {
    backdrop.remove();
  };
  const submit = el("button", {
    type: "button", className: "primary compact", text: isZh ? "提交反馈" : "Send feedback",
    onClick: async () => {
      const msg = desc.value.trim();
      if (!msg) { status.textContent = isZh ? "请填写反馈内容。" : "Please enter a description."; return; }
      submit.disabled = true; status.textContent = isZh ? "正在脱敏并提交…" : "Redacting & sending…";
      try {
        const res = await shellApi.submitFeedback({ category: cat.value, message: msg, contact: contact.value.trim() || undefined, includeDiagnostics: Boolean(inc.checked) });
        if (res && res.ok) {
          showToast(res.offlineExported ? (isZh ? `已导出离线包：${res.exportedPath || ""}` : `Offline exported: ${res.exportedPath || ""}`) : (isZh ? `反馈已送达（编号 ${res.ticketCode || "OK"}）` : `Feedback submitted (${res.ticketCode || "OK"})`), { kind: "ok" });
          close(); return;
        }
        status.textContent = isZh ? "发送未成功，请检查网络或切换离线导出。" : "Submission failed; check network or try offline export.";
      } catch { status.textContent = isZh ? "发送失败，请稍后重试。" : "Failed to submit feedback."; }
      finally { submit.disabled = false; }
    },
  });
  const modal = el("div", { className: "fdb-feedback-modal", attrs: { role: "dialog", "aria-modal": "true" } },
    el("div", { className: "fdb-diag-title", text: isZh ? "帮助与问题反馈" : "Help & Feedback" }), cat, desc, contact,
    el("label", { className: "fdb-diag-check" }, inc, isZh ? "附带脱敏运行诊断信息（不含业务数据与密钥）" : "Include redacted diagnostics (zero secrets or user data)"),
    status, el("div", { className: "fdb-diag-actions" }, el("button", { type: "button", className: "compact", text: isZh ? "取消" : "Cancel", onClick: close }), submit));
  const backdrop: HTMLDivElement = el("div", { className: "fdb-feedback-backdrop", attrs: { id: "fdb-feedback-dialog-backdrop" }, onClick: (ev: MouseEvent) => { if (ev.target === backdrop) close(); } }, modal);
  document.body.appendChild(backdrop);
  desc.focus();
}
