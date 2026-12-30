from __future__ import annotations

APP_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CyberLens Device Health</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #10161c; --panel: #182129; --panel-2: #1f2b36; --hover: #283848; --line: #314252; --code: #0c1116;
      --text: #e7eef5; --muted: #b0bfcd; --accent: #7ec8f0; --primary: #1e6091; --primary-hover: #2873ab;
      --selected: #1d3a52; --swap: #c3a6f0; --bad: #ff8d7a; --warn: #f0c36a; --ok: #8fdb9a; --focus: #f5c542;
      --s1: 4px; --s2: 8px; --s3: 12px; --s4: 16px; --s5: 24px; --s6: 32px;
      --mono: ui-monospace, "Cascadia Mono", "Noto Sans Mono", Consolas, monospace;
    }
    * { box-sizing: border-box; scrollbar-color: var(--line) transparent; }
    html, body { margin: 0; height: 100%; background: var(--bg); color: var(--text); }
    body { font: 15px/1.5 system-ui, "Segoe UI", "Noto Sans", sans-serif; }
    [hidden] { display: none !important; }
    ::selection { background: #2b7bb9; color: #fff; }
    :focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
    h1, h2, h3, p, dl, dd, ol, ul { margin: 0; }
    h1 { font-size: 1.15rem; }
    h2 { font-size: 1.5rem; line-height: 1.25; text-wrap: balance; }
    h3 { font-size: 1.05rem; }
    a { color: var(--accent); text-underline-offset: 3px; }
    button, input, select, textarea { font: inherit; color: inherit; }
    .muted { color: var(--muted); }
    .small { font-size: 0.85rem; }
    .bad { color: var(--bad); } .warn { color: var(--warn); } .ok { color: var(--ok); }

    .btn { background: var(--panel-2); border: 1px solid var(--line); border-radius: 6px; padding: 6px 14px; cursor: pointer; white-space: nowrap; transition: background .15s; }
    .btn:hover:not(:disabled) { background: var(--hover); }
    .btn:disabled { opacity: .55; cursor: default; }
    .btn.primary { background: var(--primary); border-color: var(--primary); color: #fff; font-weight: 600; }
    .btn.primary:hover:not(:disabled) { background: var(--primary-hover); }
    .btn.sm { padding: 3px 10px; font-size: .85rem; }
    .btn[aria-pressed="true"] { background: var(--selected); border-color: var(--accent); }
    .linkish { background: none; border: 0; padding: 0; color: var(--accent); text-decoration: underline; text-underline-offset: 3px; cursor: pointer; text-align: left; }
    input[type=search], input[type=text], input[type=password], select, textarea {
      background: var(--panel-2); border: 1px solid var(--line); border-radius: 6px; padding: 6px 10px; min-width: 0; caret-color: var(--accent);
    }
    textarea::placeholder, input::placeholder { color: #9fb0c0; }
    input[type=checkbox] { accent-color: var(--accent); width: 16px; height: 16px; margin: 0; }

    .app { display: grid; grid-template-rows: auto auto auto 1fr; height: 100vh; }
    header { display: flex; flex-wrap: wrap; align-items: center; gap: var(--s3); padding: var(--s3) var(--s4); background: var(--panel); border-bottom: 1px solid var(--line); }
    .controls { margin-left: auto; display: flex; flex-wrap: wrap; align-items: center; gap: var(--s3); }
    .check { display: flex; align-items: center; gap: var(--s2); cursor: pointer; }
    progress { width: 100%; height: 3px; display: block; border: 0; accent-color: var(--accent); }
    .banner { display: flex; gap: var(--s3); align-items: center; justify-content: space-between; padding: var(--s2) var(--s4); background: #3a2424; color: var(--bad); }

    .layout { grid-row: 4; display: grid; grid-template-columns: 310px minmax(0, 1fr) 350px; min-height: 0; }
    .layout.nochat { grid-template-columns: 310px minmax(0, 1fr); }
    .layout.nochat .chat { display: none; }
    .side, .chat { background: var(--panel); display: flex; flex-direction: column; min-height: 0; }
    .side { border-right: 1px solid var(--line); }
    .side-top { padding: var(--s4); display: grid; gap: var(--s3); }
    .side-top h2 { font-size: 1.15rem; }
    .filters { display: flex; gap: 6px; flex-wrap: wrap; }
    .list { flex: 1; overflow: auto; padding: 0 var(--s2) var(--s2); }
    .item { display: grid; grid-template-columns: 10px 1fr; gap: 10px; width: 100%; text-align: left; background: none; border: 0; border-radius: 6px; padding: 10px; cursor: pointer; margin-bottom: 2px; }
    .item:hover { background: var(--hover); }
    .item[aria-current="true"] { background: var(--selected); }
    .item strong { display: block; font-weight: 600; overflow-wrap: anywhere; }
    .item .muted { display: block; font-size: .82rem; overflow-wrap: anywhere; }
    .dot { width: 10px; height: 10px; border-radius: 50%; margin-top: 6px; background: var(--warn); }
    .dot.serious { background: var(--bad); }
    .side-foot { padding: var(--s3) var(--s4); border-top: 1px solid var(--line); display: grid; gap: var(--s2); }

    main { overflow: auto; min-height: 0; padding: var(--s5) var(--s6) var(--s6); }
    .content { max-width: 760px; overflow-wrap: anywhere; }
    .meta { display: flex; flex-wrap: wrap; align-items: center; gap: var(--s2); margin: var(--s3) 0 var(--s4); }
    .meta .btn { margin-left: auto; }
    .badge { font-size: .8rem; font-weight: 600; padding: 2px 9px; border-radius: 4px; background: var(--panel-2); color: var(--muted); white-space: nowrap; }
    .badge.bad { background: #3a2424; color: var(--bad); }
    .badge.warn { background: #38301f; color: var(--warn); }
    .badge.info { background: #1b3040; color: var(--accent); }
    .tabs { display: flex; gap: var(--s4); border-bottom: 1px solid var(--line); margin-bottom: var(--s5); }
    .tabs button { background: none; border: 0; border-bottom: 2px solid transparent; padding: 8px 2px; color: var(--muted); cursor: pointer; margin-bottom: -1px; }
    .tabs button[aria-selected="true"] { color: var(--text); border-color: var(--accent); font-weight: 600; }
    section + section { margin-top: var(--s6); }
    .sec-head { display: flex; align-items: center; gap: var(--s3); margin-bottom: var(--s2); flex-wrap: wrap; }
    .hint { color: var(--muted); font-size: .85rem; margin: -4px 0 var(--s3); }
    .cause { font-size: 1.08rem; max-width: 70ch; }
    .why { color: var(--muted); margin-top: var(--s2); max-width: 72ch; }
    dl { display: grid; grid-template-columns: minmax(110px, max-content) minmax(0, 1fr); gap: 6px var(--s5); }
    dt { color: var(--muted); }
    .facts { background: var(--panel); border-radius: 8px; padding: var(--s3) var(--s4); margin-top: var(--s4); }
    .jump { margin-top: var(--s4); }
    .legend { display: flex; gap: var(--s4); margin-bottom: var(--s3); }
    .legend i { display: inline-block; width: 10px; height: 10px; margin-right: 6px; background: var(--accent); }
    .mem { margin-bottom: var(--s3); }
    .mem-top { display: flex; justify-content: space-between; gap: var(--s3); font-variant-numeric: tabular-nums; }
    .mem-top b { white-space: nowrap; }
    .bar { display: flex; height: 8px; background: var(--panel-2); border-radius: 4px; overflow: hidden; margin: var(--s1) 0; }
    .bar .r { background: var(--accent); } .bar .s, .legend i.s { background: var(--swap); }
    .mono { font-family: var(--mono); font-size: .8rem; }
    .steps { list-style: none; padding: 0; counter-reset: n; display: grid; gap: var(--s4); }
    .steps li { counter-increment: n; display: grid; grid-template-columns: 26px minmax(0, 1fr); gap: var(--s3); }
    .steps li::before { content: counter(n); background: var(--panel-2); border-radius: 4px; text-align: center; font-size: .85rem; font-weight: 600; height: 24px; line-height: 24px; }
    .steps.info li { grid-template-columns: 1fr; } .steps.info li::before { display: none; }
    .warning { background: #38301f; color: var(--warn); border-radius: 6px; padding: 6px 10px; font-size: .88rem; margin-bottom: 6px; }
    .code { display: flex; gap: var(--s3); align-items: flex-start; justify-content: space-between; background: var(--code); border: 1px solid var(--line); border-radius: 6px; padding: var(--s2) var(--s3); margin-top: var(--s2); }
    .code pre { margin: 0; font: .82rem/1.5 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; align-self: center; }
    .plain { padding-left: 1.2em; display: grid; gap: 6px; }
    .empty { padding-top: 48px; display: grid; gap: var(--s3); justify-items: start; max-width: 56ch; }

    .chat { border-left: 1px solid var(--line); padding: var(--s4); gap: var(--s2); }
    .chat-head { display: flex; justify-content: space-between; align-items: center; }
    .log { flex: 1; overflow: auto; display: flex; flex-direction: column; gap: var(--s3); min-height: 120px; }
    .turn { white-space: pre-wrap; overflow-wrap: anywhere; }
    .turn b { display: block; color: var(--accent); font-size: .85rem; }
    .quick { display: grid; gap: 6px; }
    .quick .btn { text-align: left; white-space: normal; }
    #chat-form { display: grid; gap: var(--s2); }
    textarea { resize: vertical; min-height: 72px; width: 100%; }
    .send { display: flex; justify-content: space-between; align-items: center; gap: var(--s2); }

    dialog { background: var(--panel); color: var(--text); border: 1px solid var(--line); border-radius: 10px; padding: var(--s5); width: min(480px, calc(100vw - 32px)); box-shadow: 0 12px 32px rgba(0,0,0,.45); }
    dialog.wide { width: min(640px, calc(100vw - 32px)); }
    dialog::backdrop { background: rgba(5, 9, 13, .7); }
    dialog h2 { font-size: 1.2rem; margin-bottom: var(--s2); }
    .form { display: grid; gap: var(--s3); margin-top: var(--s4); }
    .field { display: grid; gap: var(--s1); }
    .field > span, .field > label { font-weight: 600; font-size: .9rem; }
    .keyrow { display: flex; gap: var(--s2); } .keyrow input { flex: 1; }
    summary { color: var(--accent); cursor: pointer; }
    details .form { margin-top: var(--s3); }
    .actions { display: flex; gap: var(--s2); justify-content: flex-end; margin-top: var(--s4); }
    .actions .left { margin-right: auto; }
    .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }

    @media (max-width: 1180px) {
      .layout, .layout.nochat { grid-template-columns: 280px minmax(0, 1fr); }
      .layout:not(.nochat) main { display: none; }
    }
    @media (max-width: 760px) {
      .app { height: auto; min-height: 100vh; }
      .layout, .layout.nochat { grid-template-columns: minmax(0, 1fr); }
      .controls { margin-left: 0; }
      .side { border-right: 0; border-bottom: 1px solid var(--line); }
      .list { max-height: 260px; }
      main { padding: var(--s5) var(--s4); }
      dl { grid-template-columns: minmax(0, 1fr); gap: 0; }
      dd { margin-bottom: var(--s2); }
    }
    @media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
  </style>
</head>
<body>
  <div class="app">
    <header>
      <h1>CyberLens</h1>
      <span id="status" class="muted small" role="status"></span>
      <div class="controls">
        <button class="btn" id="toggle-chat" type="button" aria-controls="chat">Hide assistant</button>
        <label class="check" title="Sends the problem type, computer model, and OS version to public search sites."><input id="online" type="checkbox"> Search the web too</label>
        <select id="hours" aria-label="Time range to scan">
          <option value="12">Last 12 hours</option>
          <option value="24">Last 24 hours</option>
          <option value="48" selected>Last 2 days</option>
          <option value="168">Last 7 days</option>
        </select>
        <button class="btn primary" id="scan" type="button">Scan now</button>
      </div>
    </header>
    <progress id="progress" hidden aria-label="Scanning"></progress>
    <div class="banner" id="banner" role="alert" hidden><span id="banner-text"></span><button class="btn sm" id="dismiss" type="button">Dismiss</button></div>
    <div class="layout" id="layout">
      <aside class="side" aria-label="Problems">
        <div class="side-top">
          <div><h2 id="headline">No scan yet</h2><p id="summary" class="muted small">Problems will be listed here.</p></div>
          <div id="tools" hidden>
            <label class="sr" for="search">Search problems</label>
            <input id="search" type="search" placeholder="Search problems" style="width:100%;margin-bottom:12px">
            <div class="filters" id="filters"></div>
          </div>
        </div>
        <nav class="list" id="list" aria-label="Problem list"></nav>
        <div class="side-foot" id="foot" hidden>
          <p id="warn-note" class="warn small" hidden></p>
          <button class="btn" id="open-device" type="button">About this computer</button>
        </div>
      </aside>
      <main id="main" tabindex="-1"></main>
      <section class="chat" id="chat" aria-label="Assistant">
        <div class="chat-head"><h3>Assistant</h3><button class="btn sm" id="open-settings" type="button">Settings</button></div>
        <p id="ai-state" class="muted small"></p>
        <div class="log" id="chat-log" aria-live="polite"></div>
        <button class="btn primary" id="setup" type="button" hidden>Set up assistant</button>
        <form id="chat-form" hidden>
          <div class="quick" id="quick"></div>
          <label class="sr" for="chat-input">Your question</label>
          <textarea id="chat-input" placeholder="Ask about this problem"></textarea>
          <div class="send"><span class="muted small">Enter sends, Shift+Enter adds a line</span><button class="btn primary" id="chat-send" type="submit">Send</button></div>
        </form>
      </section>
    </div>
  </div>

  <dialog id="device" class="wide" aria-labelledby="device-title">
    <h2 id="device-title">About this computer</h2>
    <dl id="device-body" style="margin-top:16px;overflow-wrap:anywhere"></dl>
    <div class="actions"><button class="btn" id="copy-device" type="button">Copy all</button><button class="btn primary" data-close type="button">Close</button></div>
  </dialog>

  <dialog id="settings" aria-labelledby="settings-title">
    <form id="settings-form">
      <h2 id="settings-title">Assistant settings</h2>
      <p class="muted small">Your key is stored on this computer. Questions and details of the selected problem are sent to the provider you choose.</p>
      <div class="form">
        <label class="field"><span>Provider</span>
          <select id="provider">
            <option value="openai">OpenAI</option><option value="openrouter">OpenRouter</option><option value="groq">Groq</option>
            <option value="ollama">Ollama (on this computer)</option><option value="anthropic">Anthropic</option><option value="custom">Custom</option>
          </select>
        </label>
        <div class="field"><label for="api-key">API key</label>
          <div class="keyrow"><input id="api-key" type="password" autocomplete="off"><button class="btn" id="show-key" type="button">Show</button></div>
          <p class="muted small" id="key-state"></p>
        </div>
        <details id="advanced"><summary>Advanced settings</summary>
          <div class="form">
            <label class="field"><span>Model</span><input id="model" type="text" autocomplete="off"></label>
            <label class="field"><span>Server address (base URL)</span><input id="base-url" type="text" autocomplete="off"></label>
          </div>
        </details>
        <p class="bad" id="settings-error" role="alert" hidden></p>
      </div>
      <div class="actions">
        <button class="btn left" id="clear-key" type="button">Remove saved key</button>
        <button class="btn" data-close type="button">Cancel</button>
        <button class="btn primary" type="submit">Save</button>
      </div>
    </form>
  </dialog>

  <script>
    const state = { view: null, selected: null, group: "all", tab: "overview", history: [], ai: {}, asking: false, scanning: false, copies: [] };
    const $ = (id) => document.getElementById(id);
    const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const narrow = matchMedia("(max-width: 1180px)");
    const current = () => state.view && state.view.incidents.find(i => i.id === state.selected);
    const providerName = (p) => { const o = [...$("provider").options].find(o => o.value === p); return o ? o.text : p; };

    async function api(path, body) {
      let res;
      try {
        res = await fetch(path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      } catch { throw new Error("Can't reach CyberLens. Check that it is still running, then try again."); }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { const err = new Error(data.error || `Request failed (${res.status}).`); err.status = res.status; throw err; }
      return data;
    }

    async function copy(text, btn) {
      const old = btn.dataset.label || (btn.dataset.label = btn.textContent);
      try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; }
      catch { btn.textContent = "Couldn't copy"; }
      setTimeout(() => btn.textContent = old, 1500);
    }
    function copyBtn(text, label = "Copy") {
      state.copies.push(text);
      return `<button class="btn sm" type="button" data-copy="${state.copies.length - 1}">${label}</button>`;
    }
    const code = (t) => `<div class="code"><pre>${esc(t)}</pre>${copyBtn(t)}</div>`;
    const pairs = (rows) => rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    const sec = (title, inner, hint = "", id = "") => inner ? `<section${id ? ` id="${id}"` : ""}><div class="sec-head"><h3>${esc(title)}</h3></div>${hint ? `<p class="hint">${esc(hint)}</p>` : ""}${inner}</section>` : "";
    const empty = (title, text, action = "") => `<div class="empty"><h2>${esc(title)}</h2><p class="muted">${esc(text)}</p>${action}</div>`;
    const welcome = () => empty("Find out what's wrong with this computer", "CyberLens reads your system logs, explains crashes and errors, and suggests what to try. Scanning only reads logs and changes nothing.", `<button class="btn primary" type="button" data-scan>Scan this computer</button>`);

    function showChat(show) {
      $("layout").classList.toggle("nochat", !show);
      $("toggle-chat").textContent = show ? "Hide assistant" : "Show assistant";
      $("toggle-chat").setAttribute("aria-expanded", show);
    }

    function load(report) {
      state.view = report.view;
      state.selected = state.view.lead || (state.view.incidents[0] || {}).id || null;
      state.group = "all"; state.tab = "overview"; state.history = [];
      $("search").value = "";
      const v = state.view, has = v.incidents.length > 0;
      $("status").textContent = v.scanned ? `Last scan: ${v.scanned}` : "";
      $("scan").textContent = "Scan again";
      $("headline").textContent = v.headline; $("headline").className = v.tone;
      $("summary").textContent = has ? v.summary : "";
      $("tools").hidden = !has; $("foot").hidden = false;
      const n = v.warnings.length;
      $("warn-note").hidden = !n;
      $("warn-note").textContent = `${n} scan warning${n > 1 ? "s" : ""}. See About this computer.`;
      renderList(); renderDetail(); renderChat();
    }

    function visible() {
      const words = $("search").value.toLowerCase().split(/\s+/).filter(Boolean);
      return state.view.incidents.filter(i => (state.group === "all" || i.group === state.group) &&
        words.every(w => `${i.title} ${i.subtitle} ${i.culprit} ${i.cause}`.toLowerCase().includes(w)));
    }

    function renderList() {
      const v = state.view;
      $("filters").innerHTML = [["all", "All"], ["serious", "Serious"], ["minor", "Minor"]].map(([k, n]) =>
        `<button class="btn sm" type="button" data-group="${k}" aria-pressed="${state.group === k}">${n} ${v.counts[k]}</button>`).join("");
      if (!v.incidents.length) { $("list").innerHTML = ""; return; }
      const items = visible();
      $("list").innerHTML = items.length ? items.map(i => `
        <button class="item" type="button" data-id="${esc(i.id)}" aria-current="${i.id === state.selected}">
          <span class="dot ${i.group}"></span>
          <span><strong>${esc(i.title)}</strong><span class="muted">${esc([i.lead ? "Start here" : i.severity, i.subtitle].filter(Boolean).join(" · "))}</span></span>
        </button>`).join("") : `<div style="padding:10px"><p class="muted" style="margin-bottom:8px">No problems match.</p><button class="btn sm" type="button" data-reset>Show all problems</button></div>`;
    }

    function select(id) {
      state.selected = id;
      if (narrow.matches) showChat(false);
      document.querySelectorAll(".item").forEach(b => b.setAttribute("aria-current", b.dataset.id === id));
      renderDetail();
      $("main").scrollTop = 0;
      if (innerWidth <= 760) $("main").scrollIntoView();
    }

    const memory = (rows) => `<div class="legend small muted"><span><i></i>RAM</span><span><i class="s"></i>Swap</span></div>` + rows.map(m => `
      <div class="mem"><div class="mem-top"><span>${esc(m.name)}</span><b>${esc(m.total)} (${esc(m.share)})</b></div>
      <div class="bar" aria-hidden="true"><span class="r" style="width:${m.ram_pct}%"></span><span class="s" style="width:${m.swap_pct}%"></span></div>
      <p class="muted small">RAM ${esc(m.ram)} · Swap ${esc(m.swap)} · ${esc(m.count)}${m.note ? " · " + esc(m.note) : ""}</p>
      ${m.cmdline ? `<p class="muted mono">${esc(m.cmdline)}</p>` : ""}</div>`).join("");

    function overview(i) {
      const tone = { confirmed: "info", likely: "warn" }[i.confidence] || "";
      const steps = i.steps.filter(g => g.kind !== "link").map((g, n) => sec(g.name, `<ol class="steps ${g.kind}">${g.items.map(s =>
        `<li><div>${s.warning ? `<p class="warning">Warning: ${esc(s.warning)}</p>` : ""}<p>${esc(s.text)}</p>${s.command ? code(s.command) : ""}</div></li>`).join("")}</ol>`, g.hint, n ? "" : "steps")).join("");
      const links = i.steps.filter(g => g.kind === "link").flatMap(g => g.items).filter(s => /^https?:/.test(s.url || ""));
      const list = (items) => items.length ? `<ul class="plain">${items.map(x => `<li>${x}</li>`).join("")}</ul>` : "";
      return `<section><div class="sec-head"><h3>What happened</h3>${i.confidence_label ? `<span class="badge ${tone}">${esc(i.confidence_label)}</span>` : ""}</div>
        <p class="cause">${esc(i.cause)}</p>${i.why ? `<p class="why">${esc(i.why)}</p>` : ""}
        ${i.confidence_hint ? `<p class="why small">${esc(i.confidence_hint)}</p>` : ""}
        ${i.highlights.length ? `<dl class="facts">${pairs(i.highlights)}</dl>` : ""}
        ${i.memory.length && steps ? `<button class="btn jump" type="button" data-jump>Jump to what to do</button>` : ""}</section>
        ${i.memory.length ? sec("What was using memory", memory(i.memory.slice(0, 5)), "Measured at the moment memory ran out.") : ""}
        ${sec("Connected problems", list(i.related.map(r => `<button class="linkish" type="button" data-id="${esc(r.id)}">${esc(r.title)}</button><br><span class="muted small">${esc(r.reason)}</span>`)))}
        ${steps}
        ${sec("What CyberLens couldn't find", list(i.missing.map(m => `<span class="muted">${esc(m)}</span>`)))}
        ${sec("Look online", list(links.map(s => `<a href="${esc(s.url)}" target="_blank" rel="noreferrer">${esc(s.title || s.text)}</a>`)))}`;
    }

    function details(i) {
      return `<p class="muted" style="margin-bottom:24px">${esc(i.culprit)}</p>
        ${i.memory.length > 5 ? sec("All recorded memory users", memory(i.memory)) : ""}
        ${sec("Log line behind this conclusion", i.support ? code(i.support) : "")}
        ${sec("Facts from the log", i.facts.length ? `<dl>${pairs(i.facts)}</dl>` : "")}
        ${sec("Log lines", i.evidence.length ? code(i.evidence.join("\n\n")) : `<p class="muted">No log lines were saved for this problem.</p>`)}`;
    }

    function renderDetail() {
      renderQuick();
      const i = current();
      state.copies = [];
      if (!i) { $("main").innerHTML = state.view ? empty(state.view.headline, state.view.summary) : welcome(); return; }
      const tab = (k, n) => `<button type="button" role="tab" data-tab="${k}" aria-selected="${state.tab === k}">${n}</button>`;
      $("main").innerHTML = `<div class="content"><h2>${esc(i.title)}</h2>
        <div class="meta"><span class="badge ${i.group === "serious" ? "bad" : "warn"}">${i.severity}</span>${i.lead ? `<span class="badge info">Start here</span>` : ""}
        <span class="muted small">${esc(i.seen)}</span>${copyBtn(i.text, "Copy details")}</div>
        <div class="tabs" role="tablist">${tab("overview", "Overview")}${tab("details", "Technical details")}</div>
        <div role="tabpanel">${state.tab === "overview" ? overview(i) : details(i)}</div></div>`;
    }

    async function scan() {
      if (state.scanning || state.asking) return;
      state.scanning = true;
      const online = $("online").checked;
      $("banner").hidden = true; $("progress").hidden = false;
      $("scan").disabled = true; $("scan").textContent = "Scanning…";
      $("status").textContent = online ? "Reading logs and searching the web. This can take a minute." : "Reading this computer's logs…";
      if (!state.view) $("main").innerHTML = empty("Scanning this computer", "CyberLens is reading your system logs. It only reads them and changes nothing.");
      try { load(await api("/api/device/inspect", { hours: Number($("hours").value), online })); }
      catch (err) {
        $("status").textContent = "Scan failed";
        $("banner-text").textContent = `The scan didn't finish. ${err.message}`; $("banner").hidden = false;
        $("scan").textContent = state.view ? "Scan again" : "Scan now";
        if (!state.view) renderDetail();
      } finally { state.scanning = false; $("scan").disabled = false; $("progress").hidden = true; }
    }

    function renderQuick() {
      const i = current();
      $("quick").innerHTML = i ? i.questions.map((q, n) => `<button class="btn sm" type="button" data-q="${n}">${esc(q.label)}</button>`).join("") : "";
    }

    function renderChat(pending, error) {
      const turns = [...state.history, ...(pending ? [{ role: "user", content: pending }] : [])];
      let html = turns.map(t => `<div class="turn"><b>${t.role === "user" ? "You" : "Assistant"}</b>${esc(t.content)}</div>`).join("");
      if (!turns.length) html = `<p class="muted">${state.ai.ready
        ? "Pick a question below or type your own. The assistant sees the selected problem and your computer's details."
        : "Connect an AI provider with your own API key, or use Ollama to run a model on this computer. The assistant only gives advice. It can't change anything on your computer."}</p>`;
      if (pending) html += `<p class="muted">Thinking…</p>`;
      if (error) html += `<p class="bad" role="alert">${esc(error)}</p>`;
      $("chat-log").innerHTML = html;
      $("chat-log").scrollTop = $("chat-log").scrollHeight;
    }

    async function ask(message) {
      message = message.trim();
      if (!message || state.asking || state.scanning) return;
      state.asking = true; $("chat-send").disabled = true; $("chat-send").textContent = "Thinking…";
      $("chat-input").value = "";
      renderChat(message);
      try {
        const data = await api("/api/device/chat", { message, incident_id: state.selected, history: state.history });
        state.history.push({ role: "user", content: message }, { role: "assistant", content: data.reply });
        renderChat();
      } catch (err) {
        renderChat(null, err.message);
        if (!$("chat-input").value) $("chat-input").value = message;
      } finally { state.asking = false; $("chat-send").disabled = false; $("chat-send").textContent = "Send"; }
    }

    function setAi(data) {
      state.ai = data;
      $("ai-state").textContent = data.ready ? `Using ${providerName(data.provider)} · ${data.model}` : "Optional. Helps explain problems and walk through fixes.";
      $("setup").hidden = !!data.ready; $("chat-form").hidden = !data.ready;
      renderChat();
    }

    function fillSettings() {
      const p = $("provider").value, ai = state.ai, same = p === ai.provider;
      const defaults = (ai.provider_defaults || {})[p] || {};
      const values = same ? ai : defaults;
      $("base-url").value = values.base_url || ""; $("model").value = values.model || "";
      $("advanced").open = p === "custom" || (same && (ai.model !== defaults.model || ai.base_url !== defaults.base_url));
      $("key-state").textContent = p === "ollama" ? "Ollama runs on this computer and needs no key."
        : ai.api_key_set && same ? `A key ending in ${ai.api_key_masked.slice(-4)} is saved. Leave this blank to keep it.`
        : ai.api_key_set ? `Enter your ${providerName(p)} key. Saving removes the previously saved key.`
        : "Paste the key from your provider account.";
      $("settings-error").hidden = true;
    }

    function openSettings() {
      $("provider").value = state.ai.provider || "openai";
      $("api-key").value = ""; $("api-key").type = "password"; $("show-key").textContent = "Show";
      $("clear-key").hidden = !state.ai.api_key_set;
      fillSettings();
      $("settings").showModal();
    }

    async function saveSettings(body) {
      try { setAi(await api("/api/device/ai/settings", body)); $("api-key").value = ""; $("settings").close(); }
      catch (err) { $("settings-error").textContent = err.message; $("settings-error").hidden = false; }
    }

    document.addEventListener("click", (e) => {
      const b = e.target.closest("button"); if (!b) return;
      const d = b.dataset;
      if (d.id) select(d.id);
      else if (d.group) { state.group = d.group; renderList(); document.querySelector(`[data-group="${d.group}"]`).focus(); }
      else if ("reset" in d) { state.group = "all"; $("search").value = ""; renderList(); }
      else if (d.tab) { state.tab = d.tab; renderDetail(); document.querySelector(`[data-tab="${d.tab}"]`).focus(); }
      else if (d.copy) copy(state.copies[d.copy], b);
      else if ("jump" in d) $("steps").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
      else if ("scan" in d) scan();
      else if (d.q) ask(current().questions[d.q].text);
      else if ("close" in d) b.closest("dialog").close();
    });
    $("list").addEventListener("keydown", (e) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      const next = e.key === "ArrowDown" ? e.target.nextElementSibling : e.target.previousElementSibling;
      if (next && next.dataset.id) { e.preventDefault(); next.focus(); select(next.dataset.id); }
    });
    $("search").addEventListener("input", renderList);
    $("scan").addEventListener("click", scan);
    $("dismiss").addEventListener("click", () => $("banner").hidden = true);
    $("toggle-chat").addEventListener("click", () => showChat($("layout").classList.contains("nochat")));
    narrow.addEventListener("change", () => showChat(!narrow.matches));
    const deviceRows = () => [...state.view.device, ...state.view.warnings.map(w => ["Warning", w])];
    $("open-device").addEventListener("click", () => { $("device-body").innerHTML = pairs(deviceRows()); $("device").showModal(); });
    $("copy-device").addEventListener("click", (e) => copy(deviceRows().map(r => r.join(": ")).join("\n"), e.currentTarget));
    $("open-settings").addEventListener("click", openSettings);
    $("setup").addEventListener("click", openSettings);
    $("provider").addEventListener("change", fillSettings);
    $("show-key").addEventListener("click", () => { const k = $("api-key"), hidden = k.type === "password"; k.type = hidden ? "text" : "password"; $("show-key").textContent = hidden ? "Hide" : "Show"; });
    $("settings-form").addEventListener("submit", (e) => { e.preventDefault(); saveSettings({ provider: $("provider").value, base_url: $("base-url").value, model: $("model").value, api_key: $("api-key").value.trim() }); });
    $("clear-key").addEventListener("click", () => saveSettings({ clear_key: true }));
    $("chat-form").addEventListener("submit", (e) => { e.preventDefault(); ask($("chat-input").value); });
    $("chat-input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); ask($("chat-input").value); } });

    showChat(!narrow.matches);
    renderDetail();
    api("/api/device/ai/settings").then(setAi).catch(() => setAi({}));
    api("/api/device/report").then(r => { if (!state.scanning && !state.view) load(r); }).catch(() => {});
  </script>
</body>
</html>
"""
