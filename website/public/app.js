(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  // Release details
  fetch("/downloads/latest.json").then((r) => r.json()).then((m) => {
    const file = m.file.split("/").pop();
    $$("[data-download]").forEach((a) => (a.href = m.file));
    $$("[data-version]").forEach((n) => (n.textContent = m.version));
    $$("[data-file]").forEach((n) => (n.textContent = file));
    $$("[data-size]").forEach((n) => (n.textContent = `${Math.round(m.bytes / 1024)} KB`));
    $("#sha").textContent = m.sha256;
  }).catch(() => {});

  // Install tabs
  const tabs = $$('[role="tab"]');
  function selectTab(tab, focus) {
    tabs.forEach((t) => {
      const on = t === tab;
      t.setAttribute("aria-selected", on);
      t.tabIndex = on ? 0 : -1;
      $("#" + t.getAttribute("aria-controls")).hidden = !on;
    });
    if (focus) tab.focus();
  }
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => selectTab(t));
    t.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        selectTab(tabs[(i + 1) % tabs.length], true);
      }
    });
  });
  const ua = navigator.userAgent;
  const label = $("[data-download-label]");
  if (/Windows/.test(ua)) {
    selectTab($("#tab-windows"));
    label.textContent = "Download for Windows";
  } else if (!/Linux|X11/.test(ua) || /Android|CrOS/.test(ua)) {
    label.textContent = "Download CyberLens";
    $(".cta .meta").textContent = "Runs on Linux and Windows computers. Open this page on your computer to install it.";
  }
  $$("[data-download]").forEach((a) => a.addEventListener("click", () => {
    if (a.closest(".hero")) $("#download").scrollIntoView();
  }));

  $("#distro").addEventListener("change", (e) => ($("#distro-cmd").textContent = e.target.value));
  $$("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
    const code = b.previousElementSibling;
    try {
      await navigator.clipboard.writeText(code.textContent);
      b.textContent = "Copied";
      $("#announce").textContent = "Command copied";
    } catch {
      getSelection().selectAllChildren(code);
      b.textContent = "Press Ctrl+C";
      $("#announce").textContent = "Copying failed. The command is selected, so press Ctrl+C.";
    }
    setTimeout(() => (b.textContent = "Copy"), 2000);
  }));

  // Sample report
  const report = $("#report");
  function detail(inc) {
    const d = el("article", "detail");
    const head = el("div", "detail-head");
    head.append(el("span", `sev ${inc.group}`, inc.severity), el("span", "muted", inc.culprit));
    d.append(head, el("h3", "", inc.title));
    const cause = el("div", "cause");
    const conf = el("p", "conf");
    conf.append(el("span", `tag ${inc.confidence}`, inc.confidence_label), el("span", "muted", inc.confidence_hint));
    cause.append(conf, el("p", "cause-text", inc.cause), el("p", "muted", inc.why));
    d.append(cause);
    if (inc.memory.length) {
      d.append(el("h4", "", "Largest memory users"));
      const list = el("ul", "mem");
      inc.memory.forEach((m) => {
        const li = el("li");
        const bar = el("span", "bar");
        const fill = el("span");
        fill.style.width = m.share;
        bar.append(fill);
        li.append(el("span", "", m.name), bar, el("span", "num", m.total));
        list.append(li);
      });
      d.append(list);
    }
    inc.steps.forEach((g) => {
      d.append(el("h4", "", g.name));
      const ul = el("ul", "todo");
      g.items.forEach((s) => {
        const li = el("li", "", s.text);
        if (s.command) li.append(el("code", "", s.command));
        if (s.warning) li.append(el("span", "warning", s.warning));
        ul.append(li);
      });
      d.append(ul);
    });
    d.append(el("h4", "", "Log evidence"));
    const pre = el("pre", "evidence");
    pre.append(el("code", "", inc.evidence.join("\n")));
    d.append(pre);
    return d;
  }
  function load() {
    report.setAttribute("aria-busy", "true");
    fetch("/sample.json").then((r) => {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    }).then((items) => {
      const list = el("ul", "list");
      list.setAttribute("aria-label", "Problems in the sample report");
      const pane = el("div", "pane");
      pane.setAttribute("aria-live", "polite");
      const show = (i) => {
        $$("button", list).forEach((b, j) => b.setAttribute("aria-pressed", i === j));
        pane.replaceChildren(detail(items[i]));
      };
      items.forEach((inc, i) => {
        const li = el("li");
        const b = el("button");
        b.type = "button";
        const sub = el("span", "sub");
        sub.append(el("span", `sev ${inc.group}`, inc.severity), el("span", "num muted", inc.time));
        b.append(el("span", "name", inc.title), sub);
        b.addEventListener("click", () => show(i));
        li.append(b);
        list.append(li);
      });
      report.replaceChildren(list, pane);
      show(0);
    }).catch(() => {
      const p = el("p", "report-status", "The sample report didn't load. Check your connection and try again. ");
      const b = el("button", "link", "Try again");
      b.addEventListener("click", load);
      p.append(b);
      report.replaceChildren(p);
    }).finally(() => report.setAttribute("aria-busy", "false"));
  }
  load();
})();
