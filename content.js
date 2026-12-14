/*
 * Link Guard content script: shows a small risk card when you hover over or
 * tab to a link. Scoring is done by scorer.js on this device.
 */
(() => {
  "use strict";
  if (window.__linkGuardLoaded) return;
  window.__linkGuardLoaded = true;

  const S = window.LinkGuardScorer;
  const HOVER_DELAY = 280;
  const LEVELS = {
    safe: { label: "Looks safe", color: "#3ddc84" },
    suspicious: { label: "Be careful", color: "#ffb020" },
    risky: { label: "Risky link", color: "#ff4d5e" },
    trusted: { label: "Trusted site", color: "#5aa9ff" }
  };

  let settings = { enabled: true, quiet: false, allowlist: [] };
  let currentLink = null;
  let showTimer = null;
  const cache = new Map();

  chrome.storage.sync.get({ enabled: true, quiet: false, allowlist: [] }, s => { settings = s; });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "sync") return;
    for (const k of Object.keys(changes)) settings[k] = changes[k].newValue;
    cache.clear();
    if (!settings.enabled) hide();
  });

  // ---- Tooltip, kept in a shadow root so page CSS can't touch it ----------
  const host = document.createElement("link-guard-tooltip");
  const shadow = host.attachShadow({ mode: "closed" });
  shadow.innerHTML = `
    <style>
      :host { all: initial; }
      .card {
        position: fixed; z-index: 2147483647; box-sizing: border-box;
        width: max-content; max-width: 340px; min-width: 220px;
        padding: 10px 12px 9px; border-radius: 10px;
        background: #121419; color: #e8eaf0;
        border: 1px solid #2a2e38; border-left: 3px solid var(--c);
        box-shadow: 0 10px 28px rgba(0,0,0,.5);
        font: 12.5px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        opacity: 0; transform: translateY(4px); pointer-events: none;
        transition: opacity .12s ease, transform .12s ease;
      }
      .card.show { opacity: 1; transform: none; }
      .top { display: flex; align-items: center; gap: 8px; }
      .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--c);
             box-shadow: 0 0 8px var(--c); flex: none; }
      .level { font-weight: 650; color: var(--c); letter-spacing: .2px; }
      .score { margin-left: auto; color: #8b91a1; font-variant-numeric: tabular-nums; font-size: 11.5px; }
      .bar { height: 3px; margin: 7px 0 8px; border-radius: 2px; background: #262a33; overflow: hidden; }
      .bar i { display: block; height: 100%; background: var(--c); }
      .dest { color: #9aa1b2; word-break: break-all; }
      .dest b { color: #f2f4f8; font-weight: 600; }
      .via { color: #7d8496; font-size: 11.5px; margin-top: 2px; }
      ul { margin: 7px 0 0; padding: 0; list-style: none; }
      li { position: relative; padding-left: 13px; margin-top: 3px; color: #d3d7e0; }
      li::before { content: ""; position: absolute; left: 2px; top: .6em; width: 5px; height: 5px;
                   border-radius: 50%; background: var(--c); opacity: .85; }
      li.minor { color: #8b91a1; }
      li.minor::before { background: #5c6273; }
      .foot { margin-top: 7px; color: #5f6677; font-size: 10.5px; }
    </style>
    <div class="card" role="tooltip" aria-live="polite"></div>`;
  const card = shadow.querySelector(".card");
  function attach() {
    if (!host.isConnected && document.documentElement) document.documentElement.appendChild(host);
  }

  const esc = s => String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Show the registrable part of the host in bold: login.<b>paypal.com</b>
  function hostHtml(r) {
    const shown = r.displayHost || r.host;
    const reg = S.toUnicodeHost(r.registrable || "");
    if (reg && shown.endsWith(reg)) {
      return esc(shown.slice(0, shown.length - reg.length)) + "<b>" + esc(reg) + "</b>";
    }
    return "<b>" + esc(shown) + "</b>";
  }

  function render(r, trusted) {
    const level = trusted ? "trusted" : r.level;
    const L = LEVELS[level];
    card.style.setProperty("--c", L.color);
    const reasons = trusted ? [] : r.reasons.slice(0, 4);
    const minor = level === "safe";
    card.innerHTML = `
      <div class="top">
        <span class="dot"></span><span class="level">${L.label}</span>
        ${trusted ? "" : `<span class="score">${r.score}/100 risk</span>`}
      </div>
      ${trusted ? '<div style="height:6px"></div>' : `<div class="bar"><i style="width:${Math.max(3, r.score)}%"></i></div>`}
      <div class="dest">Goes to ${hostHtml(r)}</div>
      ${r.via ? `<div class="via">Opens through a ${esc(r.via)} redirect</div>` : ""}
      ${trusted ? '<div class="via">On your trusted list</div>' : ""}
      ${reasons.length ? `<ul>${reasons.map(x => `<li class="${minor ? "minor" : ""}">${esc(x.text)}</li>`).join("")}</ul>` : ""}
      ${!trusted && !reasons.length ? '<div class="via">No warning signs found</div>' : ""}
      <div class="foot">Link Guard \u00b7 checked on your device</div>`;
  }

  function place(link) {
    const rects = link.getClientRects();
    const rect = rects.length ? rects[rects.length - 1] : link.getBoundingClientRect();
    const gap = 8;
    const vw = document.documentElement.clientWidth || window.innerWidth;
    const vh = window.innerHeight;
    card.style.left = "0px";
    card.style.top = "0px";
    const w = card.offsetWidth, h = card.offsetHeight;
    let left = Math.min(Math.max(8, rect.left), vw - w - 8);
    let top = rect.bottom + gap;
    if (top + h > vh - 8) top = Math.max(8, rect.top - h - gap);
    card.style.left = left + "px";
    card.style.top = top + "px";
  }

  function hide() {
    clearTimeout(showTimer);
    currentLink = null;
    card.classList.remove("show");
  }

  function hrefOf(a) {
    if (typeof a.href === "string") return a.href;
    const raw = a.getAttribute("href") || a.getAttribute("xlink:href"); // SVG links
    try { return new URL(raw, document.baseURI).href; } catch (e) { return null; }
  }

  function check(a) {
    const href = hrefOf(a);
    if (!href) return null;
    const text = (a.innerText || a.textContent || "").slice(0, 300);
    const key = href + "\n" + text;
    if (!cache.has(key)) {
      if (cache.size > 500) cache.clear();
      cache.set(key, S.scoreUrl(href, text));
    }
    return cache.get(key);
  }

  function show(a) {
    if (!settings.enabled || !a.isConnected) return;
    const r = check(a);
    if (!r) return hide();
    const trusted = S.isTrusted(r.host, settings.allowlist);
    if (settings.quiet && (trusted || r.level === "safe")) return hide();
    attach();
    render(r, trusted);
    place(a);
    card.classList.add("show");
  }

  function linkFrom(target) {
    if (!(target instanceof Element)) return null;
    return target.closest("a[href], area[href]");
  }

  document.addEventListener("mouseover", e => {
    if (!settings.enabled) return;
    const a = linkFrom(e.target);
    if (a === currentLink) return;
    clearTimeout(showTimer);
    if (!a) return hide();
    currentLink = a;
    // Moving straight from one link to another feels better with no delay.
    const delay = card.classList.contains("show") ? 0 : HOVER_DELAY;
    showTimer = setTimeout(() => { if (currentLink === a) show(a); }, delay);
  }, true);

  document.addEventListener("mouseout", e => {
    if (!currentLink) return;
    const to = e.relatedTarget;
    if (to instanceof Node && currentLink.contains(to)) return;
    if (linkFrom(e.target) === currentLink) hide();
  }, true);

  // Keyboard users: show the card when a link gets focus.
  document.addEventListener("focusin", e => {
    const a = linkFrom(e.target);
    if (!a || !settings.enabled) return;
    currentLink = a;
    show(a);
  }, true);
  document.addEventListener("focusout", e => { if (linkFrom(e.target) === currentLink) hide(); }, true);

  document.addEventListener("keydown", e => { if (e.key === "Escape") hide(); }, true);
  document.addEventListener("mousedown", hide, true);
  window.addEventListener("scroll", hide, { capture: true, passive: true });
  window.addEventListener("blur", hide);
})();
