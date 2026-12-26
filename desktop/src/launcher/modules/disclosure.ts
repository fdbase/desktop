import { humanizeError } from "./error-humanizer.js";

const SVG_NS = "http://www.w3.org/2000/svg";

export type ToastFn = (msg: string, opts?: { kind?: string; actionLabel?: string; onAction?: () => void }) => void;

export interface ElOpts {
  className?: string;
  text?: string | number;
  type?: string;
  title?: string;
  placeholder?: string;
  value?: string | number;
  disabled?: boolean;
  attrs?: Record<string, string | number | boolean | null | undefined>;
  onClick?: (ev: MouseEvent) => void | Promise<void>;
}

export function createSvgEl(tag: string, attrs?: Record<string, string | number>): SVGElement {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
  }
  return node;
}

export function createSvgIcon(kind: string, extraClass?: string): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", extraClass ? `svg-icon ${extraClass}` : "svg-icon");

  const addEl = (tag: string, attrs: Record<string, string>) => {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    svg.appendChild(node);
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
    case "spinner":
      svg.setAttribute("class", "svg-icon tone-spinner");
      addEl("circle", { cx: "12", cy: "12", r: "9", opacity: "0.24" });
      addEl("path", { d: "M21 12a9 9 0 0 0-9-9" });
      break;
    case "refresh":
      addEl("polyline", { points: "23 4 23 10 17 10" });
      addEl("path", { d: "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" });
      break;
    default:
      addEl("circle", { cx: "12", cy: "12", r: "4" });
  }
  return svg;
}

export function createInstanceGlyph(status?: string): HTMLSpanElement {
  const wrap = document.createElement("span");
  wrap.className = "instance-glyph";
  wrap.setAttribute("aria-hidden", "true");
  wrap.setAttribute("data-status", status || "idle");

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
      r: "2.1",
    }),
  );
  wrap.appendChild(svg);
  return wrap;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  opts?: ElOpts | null,
  ...children: Array<Node | string | null | undefined | false>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (opts) {
    if (opts.className) node.className = opts.className;
    if (opts.text !== undefined) node.textContent = String(opts.text);
    if (opts.type) (node as any).type = opts.type;
    if (opts.title) node.title = opts.title;
    if (opts.placeholder) (node as any).placeholder = opts.placeholder;
    if (opts.value !== undefined) (node as any).value = opts.value;
    if (opts.disabled) (node as any).disabled = true;
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) {
        if (v !== undefined && v !== null) node.setAttribute(k, String(v));
      }
    }
    if (opts.onClick) node.addEventListener("click", opts.onClick as EventListener);
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

export function createL2Disclosure(
  summaryText: string,
  buildBody: (body: HTMLDivElement) => void,
  opts?: { sectionId?: string },
): HTMLDetailsElement {
  const details = document.createElement("details");
  details.className = opts && opts.sectionId ? "l2-disclosure pref-section" : "l2-disclosure";
  if (opts && opts.sectionId) details.setAttribute("data-pref-section", opts.sectionId);
  const summary = document.createElement("summary");
  summary.appendChild(createSvgIcon("chevron-down", "sm"));
  summary.appendChild(document.createTextNode(summaryText));
  details.appendChild(summary);
  const body = document.createElement("div");
  body.className = "l2-disclosure-body";
  buildBody(body);
  details.appendChild(body);
  return details;
}

export function createToneSwitch(
  checked: boolean,
  ariaLabel: string,
  onToggle: (next: boolean, btn: HTMLButtonElement) => void | Promise<void>,
  showToast?: ToastFn,
): HTMLButtonElement {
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
      if (showToast) showToast(humanizeError(err), { kind: "err" });
    } finally {
      btn.disabled = false;
    }
  });
  return btn;
}

export function createSegmentedControl<T extends string>(
  options: Array<{ value: T; label: string; dotClass?: string }>,
  activeValue: T,
  onSelect: (val: T) => void | Promise<void>,
  showToast?: ToastFn,
): HTMLDivElement {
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
        if (showToast) showToast(humanizeError(err), { kind: "err" });
      }
    });
    group.appendChild(btn);
  }
  return group;
}

export function createSettingsToggleRow(
  title: string,
  desc: string | undefined,
  checked: boolean,
  onToggle: (next: boolean, btn: HTMLButtonElement) => void | Promise<void>,
  showToast?: ToastFn,
  extraBadge?: Node,
): { row: HTMLDivElement; sw: HTMLButtonElement } {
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

  const sw = createToneSwitch(checked, title, onToggle, showToast);
  row.appendChild(copy);
  row.appendChild(sw);
  return { row, sw };
}

export function appendKvRow(
  container: HTMLElement,
  key: string,
  value: string,
  opts?: { multiline?: boolean; mono?: boolean; valueId?: string },
): HTMLSpanElement {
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

export function createPaneHeader(titleText: string, descText?: string, rightEl?: Node): HTMLDivElement {
  const hdr = document.createElement("div");
  hdr.className = "pane-header";
  const left = document.createElement("div");
  const h2 = document.createElement("h2");
  h2.className = "pane-title";
  h2.textContent = titleText;
  left.appendChild(h2);
  if (descText) {
    const p = document.createElement("p");
    p.className = "pane-desc";
    p.textContent = descText;
    left.appendChild(p);
  }
  hdr.appendChild(left);
  if (rightEl) hdr.appendChild(rightEl);
  return hdr;
}
