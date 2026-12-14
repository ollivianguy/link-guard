(() => {
  "use strict";
  const S = window.LinkGuardScorer;
  const $ = id => document.getElementById(id);
  const DEFAULTS = { enabled: true, quiet: false, allowlist: [] };
  const COLORS = { safe: "#3ddc84", suspicious: "#ffb020", risky: "#ff4d5e", trusted: "#5aa9ff" };
  const LABELS = { safe: "Looks safe", suspicious: "Be careful", risky: "Risky link", trusted: "Trusted site" };
  let state = { ...DEFAULTS };

  const esc = s => String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const save = patch => { state = { ...state, ...patch }; chrome.storage.sync.set(patch); renderAll(); };

  function renderStatus() {
    $("enabled").checked = state.enabled;
    $("status").textContent = state.enabled
      ? "On: hover over any link to see its risk."
      : "Off: links aren't being checked.";
    $("status").className = "status" + (state.enabled ? " on" : "");
    $("quiet").checked = state.quiet;
  }

  function renderList() {
    const ul = $("list");
    ul.innerHTML = "";
    for (const d of state.allowlist) {
      const li = document.createElement("li");
      const span = document.createElement("span");
      span.textContent = d;
      const btn = document.createElement("button");
      btn.textContent = "\u00d7";
      btn.title = "Remove " + d;
      btn.setAttribute("aria-label", "Remove " + d);
      btn.addEventListener("click", () => save({ allowlist: state.allowlist.filter(x => x !== d) }));
      li.append(span, btn);
      ul.appendChild(li);
    }
    $("empty").hidden = state.allowlist.length > 0;
  }

  function renderAll() { renderStatus(); renderList(); renderTrustCurrent(); }

  function addDomain(input) {
    const d = S.normaliseDomain(input);
    $("addError").hidden = true;
    if (!d) {
      $("addError").textContent = "That doesn't look like a website address.";
      $("addError").hidden = false;
      return false;
    }
    if (!state.allowlist.includes(d)) save({ allowlist: [...state.allowlist, d].sort() });
    return true;
  }

  // "Trust <current site>" button, using the tab you opened the popup on.
  let currentSite = null;
  function renderTrustCurrent() {
    const btn = $("trustCurrent");
    if (!currentSite || S.isTrusted(currentSite, state.allowlist)) { btn.hidden = true; return; }
    btn.textContent = "+ Trust " + currentSite;
    btn.hidden = false;
  }
  chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
    const url = tabs && tabs[0] && tabs[0].url;
    try {
      const u = new URL(url);
      if (u.protocol === "http:" || u.protocol === "https:") currentSite = S.registrableOf(u.hostname);
    } catch (e) { /* opera:// pages etc. */ }
    renderTrustCurrent();
  });
  $("trustCurrent").addEventListener("click", () => currentSite && addDomain(currentSite));

  $("demo").addEventListener("click", () => chrome.tabs.create({ url: chrome.runtime.getURL("demo.html") }));
  $("enabled").addEventListener("change", e => save({ enabled: e.target.checked }));
  $("quiet").addEventListener("change", e => save({ quiet: e.target.checked }));
  $("addForm").addEventListener("submit", e => {
    e.preventDefault();
    if (addDomain($("addInput").value)) $("addInput").value = "";
  });

  // Paste-and-check box
  $("checkForm").addEventListener("submit", e => {
    e.preventDefault();
    const box = $("checkResult");
    let value = $("checkInput").value.trim();
    if (!value) { box.hidden = true; return; }
    if (!/^[a-z][a-z0-9+.-]*:/i.test(value)) value = "https://" + value;
    const r = S.scoreUrl(value, "");
    box.hidden = false;
    if (!r) {
      box.style.setProperty("--c", "#8b91a1");
      box.innerHTML = '<div class="dest">That isn\'t a web link I can check.</div>';
      return;
    }
    const trusted = S.isTrusted(r.host, state.allowlist);
    const level = trusted ? "trusted" : r.level;
    box.style.setProperty("--c", COLORS[level]);
    const reasons = trusted ? [] : r.reasons.slice(0, 5);
    box.innerHTML = `
      <div class="top"><span class="dot"></span><span class="lvl">${LABELS[level]}</span>
        ${trusted ? "" : `<span class="score">${r.score}/100 risk</span>`}</div>
      <div class="dest">Goes to <b>${esc(r.displayHost)}</b>${r.via ? " (through a " + esc(r.via) + " redirect)" : ""}</div>
      ${reasons.length ? `<ul>${reasons.map(x => `<li>${esc(x.text)}</li>`).join("")}</ul>`
        : `<div class="dest">${trusted ? "On your trusted list" : "No warning signs found"}</div>`}`;
  });

  chrome.storage.sync.get(DEFAULTS, s => { state = s; renderAll(); });
})();
