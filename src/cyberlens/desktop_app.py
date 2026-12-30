from __future__ import annotations

import queue
import threading
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from tkinter import ttk
from typing import Any, Callable

from cyberlens.dashboard import DashboardSession
from cyberlens.dashboard_view import PROVIDER_NAMES, RANGES, matches, report_view
from cyberlens.utility.ai_chat import AiChatError
from cyberlens.utility.byok import PROVIDERS

BG = "#10161c"
PANEL = "#182129"
PANEL2 = "#1f2b36"
HOVER = "#283848"
LINE = "#314252"
CODE = "#0c1116"
TEXT = "#e7eef5"
MUTED = "#b0bfcd"
ACCENT = "#7ec8f0"
PRIMARY = "#1e6091"
PRIMARY_HOVER = "#2873ab"
SELECTED = "#1d3a52"
CRASH = "#ff8d7a"
WARN = "#f0c36a"
OK = "#8fdb9a"
FOCUS = "#f5c542"
TONES = {"bad": (CRASH, "#3a2424"), "warn": (WARN, "#38301f"), "ok": (OK, "#1f3328"), "info": (ACCENT, "#1b3040"), "muted": (MUTED, PANEL2)}
CONF_TONES = {"confirmed": "info", "likely": "warn", "unknown": "muted"}


def _pick(root: tk.Misc, names: tuple[str, ...], fallback: str) -> str:
    have = set(tkfont.families(root))
    return next((n for n in names if n in have), tkfont.nametofont(fallback).actual("family"))


class ScrollArea(tk.Frame):
    """A vertically scrolling frame whose content fills the available width."""

    def __init__(self, parent: tk.Misc, bg: str, padx: int = 0, pady: int = 0):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0, yscrollincrement=20, width=10, height=10)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self._on_scroll)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body = tk.Frame(self.canvas, bg=bg, padx=padx, pady=pady)
        self._win = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.body.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=(0, 0, e.width, e.height)))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._win, width=e.width))

    def _on_scroll(self, first: str, last: str) -> None:
        self.bar.set(first, last)
        needed = float(first) > 0 or float(last) < 1
        if needed and not self.bar.winfo_manager():
            self.bar.pack(side="right", fill="y", before=self.canvas)
        elif not needed and self.bar.winfo_manager():
            self.bar.pack_forget()

    def clear(self) -> None:
        for child in self.body.winfo_children():
            child.destroy()
        self.canvas.yview_moveto(0)

    def scroll(self, units: int) -> None:
        if self.body.winfo_height() > self.canvas.winfo_height():
            self.canvas.yview_scroll(units, "units")

    def reveal(self, widget: tk.Misc) -> None:
        self.update_idletasks()
        total = max(1, self.body.winfo_height())
        top = widget.winfo_rooty() - self.body.winfo_rooty()
        bottom = top + widget.winfo_height()
        view_top = self.canvas.canvasy(0)
        height = self.canvas.winfo_height()
        if top < view_top:
            self.canvas.yview_moveto(top / total)
        elif bottom > view_top + height:
            self.canvas.yview_moveto((bottom - height) / total)


class DesktopDashboard:
    def __init__(self, session: DashboardSession | None = None, *, auto_scan: bool = True) -> None:
        self.session = session or DashboardSession()
        self.auto_scan = auto_scan
        self.root = tk.Tk()
        self.root.title("CyberLens")
        width = min(1360, self.root.winfo_screenwidth() - 80)
        height = min(860, self.root.winfo_screenheight() - 100)
        self.root.geometry(f"{width}x{height}")
        self.root.minsize(min(900, width), min(600, height))
        self.root.configure(bg=BG)
        self.sans = _pick(self.root, ("Segoe UI", "Inter", "Noto Sans", "Cantarell", "Ubuntu", "DejaVu Sans"), "TkDefaultFont")
        self.mono = _pick(self.root, ("Cascadia Mono", "Consolas", "JetBrains Mono", "Noto Sans Mono", "DejaVu Sans Mono", "Liberation Mono"), "TkFixedFont")
        self._busy = False
        self._asking = False
        self._jobs: queue.Queue[Callable[[], None]] = queue.Queue()
        self._settings_win: tk.Toplevel | None = None
        self._device_win: tk.Toplevel | None = None
        self.view: dict[str, Any] | None = None
        self.group = "all"
        self.tab = "overview"
        self._rows: dict[str, tk.Frame] = {}
        self._chat_open = True
        self._narrow = False
        self._style()
        self._build()
        self._render_ai_status()
        self._render_chat()
        if self.session.report:
            self._render_report()
        else:
            self._render_empty()
        self.root.after(80, self._drain)
        if self.auto_scan:
            self.root.after(150, self.start_scan)

    # ------------------------------------------------------------ widgets

    def f(self, size: int = 10, bold: bool = False) -> tuple:
        return (self.sans, size, "bold" if bold else "normal")

    def _style(self) -> None:
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2, foreground=TEXT, arrowcolor=TEXT,
                    bordercolor=LINE, lightcolor=PANEL2, darkcolor=PANEL2, padding=5, selectbackground=PANEL2, selectforeground=TEXT)
        s.map("TCombobox", fieldbackground=[("readonly", PANEL2)], foreground=[("readonly", TEXT)],
              selectbackground=[("readonly", PANEL2)], selectforeground=[("readonly", TEXT)],
              background=[("active", HOVER)], bordercolor=[("focus", FOCUS)])
        self.root.option_add("*TCombobox*Listbox.background", PANEL2)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", PRIMARY)
        self.root.option_add("*TCombobox*Listbox.font", self.f())
        s.configure("Vertical.TScrollbar", background=LINE, troughcolor=BG, bordercolor=BG, lightcolor=LINE, darkcolor=LINE, arrowcolor=MUTED, gripcount=0)
        s.map("Vertical.TScrollbar", background=[("active", "#4a6075")])
        s.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        s.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL, bordercolor=BG, lightcolor=ACCENT, darkcolor=ACCENT, thickness=3)

    def _label(self, parent: tk.Misc, text: str, *, size: int = 10, bold: bool = False, fg: str = TEXT, wrap: bool = False, mono: bool = False, **kw) -> tk.Label:
        font = (self.mono, size) if mono else self.f(size, bold)
        lbl = tk.Label(parent, text=text, bg=kw.pop("bg", parent.cget("bg")), fg=fg, font=font, justify="left", anchor="w", bd=0, **kw)
        if wrap:
            lbl.configure(wraplength=300, width=1)
            lbl.bind("<Configure>", lambda e: lbl.configure(wraplength=max(80, e.width - 2)))
        return lbl

    def _para(self, parent: tk.Misc, text: str, pady: Any = 0, **kw) -> tk.Label:
        lbl = self._label(parent, text, wrap=True, **kw)
        lbl.pack(fill="x", pady=pady)
        return lbl

    def _button(self, parent: tk.Misc, text: str, command: Callable[[], Any], kind: str = "secondary", small: bool = False, **kw) -> tk.Button:
        bg, hover, fg = {
            "primary": (PRIMARY, PRIMARY_HOVER, "#ffffff"),
            "secondary": (PANEL2, HOVER, TEXT),
            "ghost": (parent.cget("bg"), HOVER, ACCENT),
            "selected": (SELECTED, SELECTED, "#ffffff"),
        }[kind]
        btn = tk.Button(parent, text=text, command=command, bg=bg, fg=fg, activebackground=hover, activeforeground=fg,
                        disabledforeground="#7d8c9a", relief="flat", bd=0, cursor="hand2", overrelief="flat",
                        highlightthickness=1, highlightbackground=LINE if kind == "secondary" else parent.cget("bg"),
                        highlightcolor=FOCUS, font=self.f(9 if small else 10, kind == "primary"),
                        padx=8 if small else 14, pady=3 if small else 6, **kw)
        btn.bind("<Enter>", lambda e: btn.configure(bg=hover) if str(btn["state"]) != "disabled" else None)
        btn.bind("<Leave>", lambda e: btn.configure(bg=bg))
        btn.bind("<Return>", lambda e: btn.invoke())
        return btn

    def _badge(self, parent: tk.Misc, text: str, tone: str) -> tk.Label:
        fg, bg = TONES[tone]
        return tk.Label(parent, text=text, fg=fg, bg=bg, font=self.f(9, True), padx=8, pady=2)

    def _entry(self, parent: tk.Misc, **kw) -> tk.Entry:
        return tk.Entry(parent, bg=PANEL2, fg=TEXT, insertbackground=TEXT, relief="flat", highlightthickness=1,
                        highlightbackground=LINE, highlightcolor=FOCUS, font=self.f(), **kw)

    def _rule(self, parent: tk.Misc, pady: Any = 0) -> None:
        tk.Frame(parent, bg=LINE, height=1).pack(fill="x", pady=pady)

    def _heading(self, parent: tk.Misc, text: str, hint: str = "") -> tk.Label:
        label = self._para(parent, text, pady=(28, 2 if hint else 8), size=12, bold=True)
        if hint:
            self._para(parent, hint, pady=(0, 8), fg=MUTED, size=9)
        return label

    def _copy(self, text: str, btn: tk.Button | None = None) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        if btn is not None:
            old = btn.cget("text")
            if old != "Copied":
                btn.configure(text="Copied")
                btn.after(1500, lambda: btn.winfo_exists() and btn.configure(text=old))

    def _copy_button(self, parent: tk.Misc, text: str, label: str = "Copy") -> tk.Button:
        btn = self._button(parent, label, lambda: self._copy(text, btn), small=True)
        return btn

    def _background(self, work: Callable[[], Any], done: Callable[[Any, Exception | None], None]) -> None:
        def run() -> None:
            try:
                result = work()
                self._jobs.put(lambda: done(result, None))
            except Exception as exc:
                self._jobs.put(lambda err=exc: done(None, err))

        threading.Thread(target=run, daemon=True).start()

    def _drain(self) -> None:
        while not self._jobs.empty():
            self._jobs.get_nowait()()
        self.root.after(80, self._drain)

    # ------------------------------------------------------------ layout

    def _build(self) -> None:
        header = tk.Frame(self.root, bg=PANEL, padx=16, pady=10)
        header.pack(fill="x")
        self._label(header, "CyberLens", size=14, bold=True).pack(side="left")
        self.status = self._label(header, "", fg=MUTED, size=9)
        self.status.pack(side="left", padx=(16, 0))

        self.scan_btn = self._button(header, "Scan now", self.start_scan, "primary")
        self.scan_btn.pack(side="right")
        self.range = ttk.Combobox(header, values=[label for _, label in RANGES], width=13, state="readonly", font=self.f())
        self.range.set(dict(RANGES)[48])
        self.range.pack(side="right", padx=(0, 8))
        self.online = tk.BooleanVar(value=False)
        tk.Checkbutton(header, text="Search the web too", variable=self.online, bg=PANEL, fg=TEXT, selectcolor=PANEL2,
                       activebackground=PANEL, activeforeground=TEXT, highlightthickness=1, highlightbackground=PANEL,
                       highlightcolor=FOCUS, font=self.f(), bd=0).pack(side="right", padx=(0, 12))
        self.chat_btn = self._button(header, "Hide assistant", self.toggle_chat)
        self.chat_btn.pack(side="right", padx=(0, 16))

        self.progress_slot = tk.Frame(self.root, bg=LINE, height=3)
        self.progress_slot.pack(fill="x")
        self.progress_slot.pack_propagate(False)
        self.progress = ttk.Progressbar(self.progress_slot, mode="indeterminate")

        self.banner = tk.Frame(self.root, bg=TONES["bad"][1], padx=16, pady=8)
        self._button(self.banner, "Dismiss", self.banner.pack_forget, small=True).pack(side="right")
        self.banner_text = self._label(self.banner, "", fg=CRASH, wrap=True)
        self.banner_text.pack(side="left", fill="x", expand=True)

        self.body = tk.Frame(self.root, bg=BG)
        self.body.pack(fill="both", expand=True)

        # Problem list
        self.side = tk.Frame(self.body, bg=PANEL, width=310)
        self.side.pack(side="left", fill="y")
        self.side.pack_propagate(False)
        top = tk.Frame(self.side, bg=PANEL, padx=16, pady=14)
        top.pack(fill="x")
        self.headline = self._para(top, "No scan yet", size=13, bold=True)
        self.summary = self._para(top, "", fg=MUTED, size=9, pady=(2, 12))
        self._label(top, "Search problems", fg=MUTED, size=9).pack(anchor="w", pady=(0, 3))
        self.query = tk.StringVar()
        self.search = self._entry(top, textvariable=self.query)
        self.search.pack(fill="x", ipady=5)
        self.query.trace_add("write", lambda *_: self._render_list())
        self.filters = tk.Frame(top, bg=PANEL)
        self.filters.pack(fill="x", pady=(10, 0))

        foot = tk.Frame(self.side, bg=PANEL, padx=16, pady=10)
        foot.pack(side="bottom", fill="x")
        self.device_btn = self._button(foot, "About this computer", self.open_device)
        self.device_btn.pack(fill="x")
        self.warn_label = self._label(foot, "", fg=WARN, size=9, wrap=True)
        tk.Frame(self.side, bg=LINE, height=1).pack(side="bottom", fill="x")
        self.list_area = ScrollArea(self.side, PANEL, padx=8, pady=4)
        self.list_area.pack(fill="both", expand=True)

        # Assistant
        self.chat = tk.Frame(self.body, bg=PANEL, width=340, padx=16, pady=14)
        self.chat.pack(side="right", fill="y")
        self.chat.pack_propagate(False)
        self._build_chat()

        # Detail
        self.center = tk.Frame(self.body, bg=BG)
        self.center.pack(side="left", fill="both", expand=True)
        self.detail_head = tk.Frame(self.center, bg=BG, padx=28, pady=0)
        self.detail_head.pack(fill="x", pady=(20, 0))
        self.detail = ScrollArea(self.center, BG, padx=28, pady=16)
        self.detail.pack(fill="both", expand=True)

        self.root.bind_all("<MouseWheel>", lambda e: self._wheel(e, -3 if e.delta > 0 else 3))
        self.root.bind_all("<Button-4>", lambda e: self._wheel(e, -3))
        self.root.bind_all("<Button-5>", lambda e: self._wheel(e, 3))
        self.body.bind("<Configure>", self._on_resize)
        self.root.bind("<F5>", lambda e: self.start_scan())
        self.root.bind("<Control-f>", lambda e: self.search.focus_set())
        self.search.bind("<Escape>", lambda e: self.query.set(""))
        self.search.bind("<Down>", lambda e: self._step(1))
        self.root.bind("<Alt-Down>", lambda e: self._step(1))
        self.root.bind("<Alt-Up>", lambda e: self._step(-1))
        self.root.bind("<Next>", lambda e: self.detail.scroll(15))
        self.root.bind("<Prior>", lambda e: self.detail.scroll(-15))

    def _build_chat(self) -> None:
        head = tk.Frame(self.chat, bg=PANEL)
        head.pack(fill="x")
        self._label(head, "Assistant", size=12, bold=True).pack(side="left")
        self.settings_btn = self._button(head, "Settings", self.open_settings, small=True)
        self.settings_btn.pack(side="right")
        self.ai_state = self._para(self.chat, "", fg=MUTED, size=9, pady=(4, 10))

        self.composer = tk.Frame(self.chat, bg=PANEL)
        self.composer.pack(side="bottom", fill="x")
        self.quick = tk.Frame(self.composer, bg=PANEL)
        self.quick.pack(fill="x", pady=(8, 4))
        self.chat_input = tk.Text(self.composer, height=3, width=10, wrap="word", bg=PANEL2, fg=TEXT, insertbackground=TEXT,
                                  relief="flat", highlightthickness=1, highlightbackground=LINE, highlightcolor=FOCUS,
                                  font=self.f(), padx=8, pady=6, undo=True)
        self.chat_input.pack(fill="x", pady=(4, 8))
        self.chat_input.bind("<Return>", self._on_enter)
        self.chat_input.bind("<Shift-Return>", lambda e: None)
        self.chat_input.bind("<Tab>", lambda e: (e.widget.tk_focusNext().focus_set(), "break")[1])
        row = tk.Frame(self.composer, bg=PANEL)
        row.pack(fill="x")
        self.ask_btn = self._button(row, "Send", self.ask_companion, "primary")
        self.ask_btn.pack(side="right")
        self._label(row, "Enter sends, Shift+Enter adds a line", fg=MUTED, size=8).pack(side="left")

        self.chat_log = tk.Text(self.chat, width=10, height=5, wrap="word", bg=PANEL, fg=TEXT, relief="flat", bd=0,
                                highlightthickness=0, font=self.f(), spacing2=3, cursor="arrow", state="disabled")
        self.chat_log.pack(fill="both", expand=True)
        self.chat_log.tag_configure("who", foreground=ACCENT, font=self.f(9, True), spacing1=10)
        self.chat_log.tag_configure("muted", foreground=MUTED)
        self.chat_log.tag_configure("error", foreground=CRASH, spacing1=10)

    def _wheel(self, event: tk.Event, units: int) -> None:
        widget = event.widget
        while isinstance(widget, tk.Misc):
            if isinstance(widget, ScrollArea):
                widget.scroll(units)
                return
            widget = widget.master

    def _on_enter(self, event: tk.Event) -> str | None:
        if event.state & 0x1:
            return None
        self.ask_companion()
        return "break"

    def _on_resize(self, event: tk.Event) -> None:
        narrow = event.width < 1180
        if narrow != self._narrow:
            self._narrow = narrow
            self._show_chat(not narrow)

    def toggle_chat(self) -> None:
        self._show_chat(not self._chat_open)

    def _show_chat(self, show: bool) -> None:
        """In a narrow window the assistant takes the place of the detail pane."""
        self._chat_open = show
        self.chat.pack_forget()
        self.center.pack_forget()
        if show and self._narrow:
            self.chat.pack(side="left", fill="both", expand=True)
        else:
            if show:
                self.chat.pack(side="right", fill="y")
            self.center.pack(side="left", fill="both", expand=True)
        self.chat_btn.configure(text="Hide assistant" if show else "Show assistant")

    def _set_status(self, text: str) -> None:
        self.status.configure(text=text)

    def _show_error(self, text: str) -> None:
        self.banner_text.configure(text=text)
        self.banner.pack(fill="x", before=self.body)

    # ------------------------------------------------------------ scanning

    def start_scan(self) -> None:
        if self._busy or self._asking:
            return
        self._busy = True
        self.banner.pack_forget()
        self.scan_btn.configure(state="disabled", text="Scanning…")
        self.progress.pack(fill="both", expand=True)
        self.progress.start(12)
        online = bool(self.online.get())
        self._set_status("Reading logs and searching the web. This can take a minute." if online else "Reading this computer's logs…")
        if not self.view:
            self._message("Scanning this computer", "CyberLens is reading your system logs. It only reads them and changes nothing.")
        hours = {label: h for h, label in RANGES}.get(self.range.get(), 48)
        self._background(lambda: self.session.scan(hours=hours, online=online), self._scan_done)

    def _scan_done(self, report: dict[str, Any] | None, error: Exception | None) -> None:
        self._busy = False
        self.progress.stop()
        self.progress.pack_forget()
        self.scan_btn.configure(state="normal", text="Scan again" if self.session.report else "Scan now")
        if error is not None:
            self._set_status("Scan failed")
            self._show_error(f"The scan didn't finish: {error}. Try scanning again.")
            if not self.view:
                self._render_empty()
            return
        self.group = "all"
        self.query.set("")
        self._render_report()
        self._render_chat()

    # ------------------------------------------------------------ rendering

    def _clear_head(self) -> None:
        for child in self.detail_head.winfo_children():
            child.destroy()

    def _message(self, title: str, text: str, action: tuple[str, Callable[[], Any]] | None = None) -> None:
        self._clear_head()
        self.detail.clear()
        box = tk.Frame(self.detail.body, bg=BG)
        box.pack(fill="x", pady=(60, 0))
        self._para(box, title, size=16, bold=True)
        self._para(box, text, fg=MUTED, size=11, pady=(8, 16))
        if action:
            self._button(box, action[0], action[1], "primary").pack(anchor="w")

    def _render_empty(self) -> None:
        self.headline.configure(text="No scan yet", fg=TEXT)
        self.summary.configure(text="Problems will be listed here.")
        self.device_btn.configure(state="disabled")
        self._message("Find out what's wrong with this computer",
                      "CyberLens reads your system logs, explains crashes and errors, and suggests what to try. Scanning only reads logs and changes nothing.",
                      ("Scan this computer", self.start_scan))

    def _render_report(self) -> None:
        self.view = report_view(self.session.report or {})
        v = self.view
        self.scan_btn.configure(text="Scan again")
        self.device_btn.configure(state="normal")
        self._set_status(f"Last scan: {v['scanned']}" if v["scanned"] else "")
        self.headline.configure(text=v["headline"], fg=TONES[v["tone"]][0])
        self.summary.configure(text=v["summary"] if v["incidents"] else "")
        n = len(v["warnings"])
        if n:
            self.warn_label.configure(text=f"{n} scan warning{'s' if n > 1 else ''}. See About this computer.")
            self.warn_label.pack(fill="x", pady=(0, 6), before=self.device_btn)
        else:
            self.warn_label.pack_forget()
        self.tab = "overview"
        self._render_filters()
        self._render_list()
        self._render_detail()

    def _render_filters(self) -> None:
        for child in self.filters.winfo_children():
            child.destroy()
        if not self.view or not self.view["incidents"]:
            return
        for key, name in (("all", "All"), ("serious", "Serious"), ("minor", "Minor")):
            self._button(self.filters, f"{name} {self.view['counts'][key]}", lambda k=key: self.set_group(k),
                         "selected" if key == self.group else "secondary", small=True).pack(side="left", padx=(0, 6))

    def set_group(self, group: str) -> None:
        self.group = group
        self._render_filters()
        self._render_list()

    def _visible(self) -> list[dict[str, Any]]:
        return [i for i in (self.view or {}).get("incidents", []) if matches(i, self.group, self.query.get())]

    def _render_list(self) -> None:
        self.list_area.clear()
        self._rows = {}
        if not self.view or not self.view["incidents"]:
            return
        items = self._visible()
        if not items:
            box = tk.Frame(self.list_area.body, bg=PANEL, padx=8, pady=8)
            box.pack(fill="x")
            self._para(box, "No problems match.", fg=MUTED)
            self._button(box, "Show all problems", self._reset_filters, small=True).pack(anchor="w", pady=(8, 0))
            return
        for inc in items:
            self._row(inc)

    def _reset_filters(self) -> None:
        self.query.set("")
        self.set_group("all")

    def _row(self, inc: dict[str, Any]) -> None:
        bg = SELECTED if inc["id"] == self.session.selected_id else PANEL
        row = tk.Frame(self.list_area.body, bg=bg, padx=8, pady=8, takefocus=1, cursor="hand2",
                       highlightthickness=1, highlightbackground=bg, highlightcolor=FOCUS)
        row.pack(fill="x", pady=1)
        dot = tk.Canvas(row, width=10, height=10, bg=bg, highlightthickness=0)
        dot.create_oval(1, 1, 9, 9, fill=CRASH if inc["group"] == "serious" else WARN, outline="")
        dot.pack(side="left", anchor="n", padx=(0, 10), pady=(5, 0))
        text = tk.Frame(row, bg=bg)
        text.pack(side="left", fill="x", expand=True)
        self._para(text, inc["title"], bold=True)
        sub = " · ".join(x for x in ("Start here" if inc["lead"] else inc["severity"], inc["subtitle"]) if x)
        self._para(text, sub, fg=MUTED, size=9, pady=(2, 0))
        self._rows[inc["id"]] = row

        def bind(w: tk.Misc) -> None:
            w.bind("<Button-1>", lambda e: self.select(inc["id"]))
            w.bind("<Enter>", lambda e: self._paint(inc["id"], HOVER))
            w.bind("<Leave>", lambda e: self._paint(inc["id"]))
            for c in w.winfo_children():
                bind(c)

        bind(row)
        row.bind("<Return>", lambda e: self.select(inc["id"]))
        row.bind("<space>", lambda e: self.select(inc["id"]))
        row.bind("<Down>", lambda e: self._step(1))
        row.bind("<Up>", lambda e: self._step(-1))

    def _paint(self, inc_id: str, hover: str | None = None) -> None:
        row = self._rows.get(inc_id)
        if row is None:
            return
        bg = SELECTED if inc_id == self.session.selected_id else (hover or PANEL)

        def paint(w: tk.Misc) -> None:
            w.configure(bg=bg)
            for c in w.winfo_children():
                paint(c)

        paint(row)
        row.configure(highlightbackground=bg)

    def _step(self, delta: int) -> str:
        ids = list(self._rows)
        if ids:
            cur = ids.index(self.session.selected_id) if self.session.selected_id in ids else -1
            target = ids[max(0, min(len(ids) - 1, cur + delta))]
            self.select(target)
            self._rows[target].focus_set()
            self.list_area.reveal(self._rows[target])
        return "break"

    def select(self, inc_id: str) -> None:
        old = self.session.selected_id
        self.session.select(inc_id)
        if old:
            self._paint(old)
        self._paint(inc_id)
        if self._narrow and self._chat_open:
            self._show_chat(False)
        self._render_detail()

    def _current(self) -> dict[str, Any] | None:
        return next((i for i in (self.view or {}).get("incidents", []) if i["id"] == self.session.selected_id), None)

    def set_tab(self, tab: str) -> None:
        self.tab = tab
        self._render_detail()

    def _render_detail(self) -> None:
        self._render_quick()
        inc = self._current()
        if inc is None:
            if self.view:
                self._message(self.view["headline"], self.view["summary"])
            return
        self._clear_head()
        self.detail.clear()
        head = self.detail_head
        self._para(head, inc["title"], size=16, bold=True)
        meta = tk.Frame(head, bg=BG)
        meta.pack(fill="x", pady=(8, 12))
        self._badge(meta, inc["severity"], "bad" if inc["group"] == "serious" else "warn").pack(side="left")
        if inc["lead"]:
            self._badge(meta, "Start here", "info").pack(side="left", padx=(6, 0))
        self._copy_button(meta, inc["text"], "Copy details").pack(side="right")
        self._label(meta, inc["seen"], fg=MUTED, size=9, wrap=True).pack(side="left", fill="x", expand=True, padx=(10, 8))
        tabs = tk.Frame(head, bg=BG)
        tabs.pack(fill="x")
        for key, name in (("overview", "Overview"), ("details", "Technical details")):
            cell = tk.Frame(tabs, bg=BG)
            cell.pack(side="left", padx=(0, 8))
            active = key == self.tab
            btn = self._button(cell, name, lambda k=key: self.set_tab(k), "ghost")
            btn.configure(fg=TEXT if active else MUTED, font=self.f(10, active))
            btn.pack()
            tk.Frame(cell, bg=ACCENT if active else BG, height=2).pack(fill="x")
        self._rule(head)
        (self._overview if self.tab == "overview" else self._details)(self.detail.body, inc)

    def _overview(self, body: tk.Frame, inc: dict[str, Any]) -> None:
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=(0, 8))
        self._label(row, "What happened", size=12, bold=True).pack(side="left")
        if inc["confidence_label"]:
            self._badge(row, inc["confidence_label"], CONF_TONES.get(inc["confidence"], "muted")).pack(side="left", padx=(10, 0))
        self._para(body, inc["cause"], size=11)
        if inc["why"]:
            self._para(body, inc["why"], fg=MUTED, pady=(6, 0))
        if inc["confidence_hint"]:
            self._para(body, inc["confidence_hint"], fg=MUTED, size=9, pady=(6, 0))
        if inc["highlights"]:
            grid = tk.Frame(body, bg=PANEL, padx=14, pady=10)
            grid.pack(fill="x", pady=(14, 0))
            for i, (k, v) in enumerate(inc["highlights"]):
                self._label(grid, k, fg=MUTED).grid(row=i, column=0, sticky="nw", padx=(0, 20), pady=2)
                self._label(grid, v, wrap=True).grid(row=i, column=1, sticky="ew", pady=2)
            grid.columnconfigure(1, weight=1)

        if inc["memory"]:
            actions = tk.Frame(body, bg=BG)
            actions.pack(fill="x", pady=(12, 0))
            self._button(actions, "Jump to what to do", lambda: self.detail.canvas.yview_moveto(
                self._steps_anchor.winfo_y() / max(1, body.winfo_height()) - 0.01)).pack(side="left")
            self._heading(body, "What was using memory", "Measured at the moment memory ran out.")
            legend = tk.Frame(body, bg=BG)
            legend.pack(fill="x", pady=(0, 6))
            for name, color in (("RAM", ACCENT), ("Swap", "#c3a6f0")):
                tk.Frame(legend, bg=color, width=10, height=10).pack(side="left", padx=(0, 6))
                self._label(legend, name, fg=MUTED, size=9).pack(side="left", padx=(0, 14))
            for m in inc["memory"][:5]:
                self._memory_row(body, m)

        if inc["related"]:
            self._heading(body, "Connected problems")
            for r in inc["related"]:
                self._button(body, r["title"], lambda i=r["id"]: self.select(i), "ghost").pack(anchor="w")
                self._para(body, r["reason"], fg=MUTED, size=9)

        self._steps_anchor = tk.Frame(body, bg=BG, height=1)
        self._steps_anchor.pack(fill="x")
        for group in inc["steps"]:
            if group["kind"] == "link":
                continue
            self._heading(body, group["name"], group["hint"])
            for n, step in enumerate(group["items"], 1):
                self._step_row(body, n, step, group["kind"])

        if inc["missing"]:
            self._heading(body, "What CyberLens couldn't find")
            for m in inc["missing"]:
                self._para(body, f"•  {m}", fg=MUTED, pady=2)

        links = [s for g in inc["steps"] if g["kind"] == "link" for s in g["items"] if str(s.get("url") or "").startswith(("http://", "https://"))]
        if links:
            self._heading(body, "Look online")
            for s in links:
                btn = self._button(body, (s.get("title") or s.get("text") or "Open link")[:80], lambda u=s["url"]: webbrowser.open(u), "ghost", anchor="w")
                btn.pack(anchor="w")
        tk.Frame(body, bg=BG, height=16).pack()

    def _memory_row(self, body: tk.Frame, m: dict[str, Any]) -> None:
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=5)
        top = tk.Frame(row, bg=BG)
        top.pack(fill="x")
        self._label(top, f"{m['total']}  ({m['share']})", bold=True).pack(side="right")
        self._label(top, m["name"], wrap=True).pack(side="left", fill="x", expand=True)
        bar = tk.Canvas(row, height=8, bg=PANEL2, highlightthickness=0, width=10)
        bar.pack(fill="x", pady=3)

        def draw(e: tk.Event) -> None:
            bar.delete("all")
            a = e.width * m["ram_pct"] / 100
            bar.create_rectangle(0, 0, a, 8, fill=ACCENT, width=0)
            bar.create_rectangle(a, 0, a + e.width * m["swap_pct"] / 100, 8, fill="#c3a6f0", width=0)

        bar.bind("<Configure>", draw)
        info = f"RAM {m['ram']} · Swap {m['swap']} · {m['count']}" + (f" · {m['note']}" if m["note"] else "")
        self._para(row, info, fg=MUTED, size=9)
        if m["cmdline"]:
            self._para(row, m["cmdline"], fg=MUTED, size=8, mono=True)

    def _step_row(self, body: tk.Frame, n: int, step: dict[str, Any], kind: str) -> None:
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=6)
        if kind != "info":
            tk.Label(row, text=str(n), bg=PANEL2, fg=TEXT, font=self.f(9, True), width=3, pady=2).pack(side="left", anchor="n", padx=(0, 12))
        col = tk.Frame(row, bg=BG)
        col.pack(side="left", fill="x", expand=True)
        if step.get("warning"):
            warn = tk.Frame(col, bg=TONES["warn"][1], padx=10, pady=6)
            warn.pack(fill="x", pady=(0, 6))
            self._para(warn, f"Warning: {step['warning']}", fg=WARN, size=9)
        self._para(col, str(step.get("text") or ""))
        if step.get("command"):
            self._code(col, step["command"])

    def _code(self, parent: tk.Misc, text: str) -> None:
        box = tk.Frame(parent, bg=CODE, padx=10, pady=8, highlightthickness=1, highlightbackground=LINE)
        box.pack(fill="x", pady=(6, 0))
        self._copy_button(box, text).pack(side="right", anchor="n", padx=(10, 0))
        self._label(box, text, mono=True, size=9, wrap=True).pack(side="left", fill="x", expand=True)

    def _details(self, body: tk.Frame, inc: dict[str, Any]) -> None:
        self._para(body, inc["culprit"], fg=MUTED)
        if len(inc["memory"]) > 5:
            self._heading(body, "All recorded memory users")
            for m in inc["memory"]:
                self._memory_row(body, m)
        if inc["support"]:
            self._heading(body, "Log line behind this conclusion")
            self._code(body, inc["support"])
        if inc["facts"]:
            self._heading(body, "Facts from the log")
            grid = tk.Frame(body, bg=BG)
            grid.pack(fill="x")
            grid.columnconfigure(1, weight=1)
            for i, (k, v) in enumerate(inc["facts"]):
                self._label(grid, k, fg=MUTED).grid(row=i, column=0, sticky="nw", padx=(0, 20), pady=3)
                self._label(grid, v, wrap=True).grid(row=i, column=1, sticky="ew", pady=3)
        self._heading(body, "Log lines")
        if inc["evidence"]:
            self._code(body, "\n\n".join(inc["evidence"]))
        else:
            self._para(body, "No log lines were saved for this problem.", fg=MUTED)

    def detail_text(self) -> str:
        """All visible text in the detail pane."""
        out: list[str] = []

        def walk(w: tk.Misc) -> None:
            for c in w.winfo_children():
                if isinstance(c, (tk.Label, tk.Button)):
                    out.append(str(c.cget("text")))
                walk(c)

        walk(self.center)
        return "\n".join(out)

    # ------------------------------------------------------------ device

    def _dialog(self, title: str) -> tuple[tk.Toplevel, tk.Frame]:
        win = tk.Toplevel(self.root, bg=PANEL)
        win.title(title)
        win.transient(self.root)
        win.geometry(f"+{self.root.winfo_rootx() + 120}+{self.root.winfo_rooty() + 80}")
        win.bind("<Escape>", lambda e: win.destroy())
        frame = tk.Frame(win, bg=PANEL, padx=20, pady=18)
        frame.pack(fill="both", expand=True)
        return win, frame

    def open_device(self) -> None:
        if not self.view:
            return
        if self._device_win is not None and self._device_win.winfo_exists():
            self._device_win.destroy()
        self._device_win, frame = self._dialog("About this computer")
        self._label(frame, "About this computer", size=13, bold=True).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
        rows = list(self.view["device"]) + [("Warning", w) for w in self.view["warnings"]]
        for i, (k, v) in enumerate(rows, 1):
            self._label(frame, k, fg=WARN if k == "Warning" else MUTED).grid(row=i, column=0, sticky="nw", padx=(0, 20), pady=3)
            self._label(frame, v, wraplength=420).grid(row=i, column=1, sticky="w", pady=3)
        actions = tk.Frame(frame, bg=PANEL)
        actions.grid(row=len(rows) + 1, column=0, columnspan=2, sticky="e", pady=(16, 0))
        self._copy_button(actions, "\n".join(f"{k}: {v}" for k, v in rows), "Copy all").pack(side="left", padx=(0, 8))
        self._button(actions, "Close", self._device_win.destroy, "primary").pack(side="left")

    # ------------------------------------------------------------ assistant

    def _render_ai_status(self) -> None:
        settings = self.session.ai_status()
        self._ai_ready = bool(settings.get("ready"))
        if self._ai_ready:
            name = PROVIDER_NAMES.get(settings.get("provider"), settings.get("provider"))
            self.ai_state.configure(text=f"Using {name} · {settings.get('model')}")
        else:
            self.ai_state.configure(text="Optional. Helps explain problems and walk through fixes.")
        self._render_quick()

    def _render_quick(self) -> None:
        for child in self.quick.winfo_children():
            child.destroy()
        if not getattr(self, "_ai_ready", False):
            self.chat_input.pack_forget()
            self.ask_btn.master.pack_forget()
            self._button(self.quick, "Set up assistant", self.open_settings, "primary").pack(fill="x")
            return
        if not self.chat_input.winfo_manager():
            self.chat_input.pack(fill="x", pady=(4, 8))
            self.ask_btn.master.pack(fill="x")
        inc = self._current()
        if inc:
            for q in inc["questions"]:
                self._button(self.quick, q["label"], lambda t=q["text"]: self._ask(t), small=True, anchor="w").pack(fill="x", pady=2)

    def _write_chat(self, text: str, tag: str = "") -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", text, tag)
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

    def _render_chat(self, pending: str | None = None) -> None:
        self.chat_log.configure(state="normal")
        self.chat_log.delete("1.0", "end")
        self.chat_log.configure(state="disabled")
        turns = list(self.session.history) + ([{"role": "user", "content": pending}] if pending else [])
        if not turns:
            if self._ai_ready:
                self._write_chat("Pick a question below or type your own. The assistant sees the selected problem and your computer's details.", "muted")
            else:
                self._write_chat("Connect an AI provider with your own API key, or use Ollama to run a model on this computer.\n\nThe assistant only gives advice. It can't change anything on your computer.", "muted")
            return
        for turn in turns:
            self._write_chat(("You" if turn.get("role") == "user" else "Assistant") + "\n", "who")
            self._write_chat(f"{turn.get('content')}\n")
        if pending:
            self._write_chat("\nThinking…", "muted")

    def ask_fix(self) -> None:
        inc = self._current()
        self._ask(inc["questions"][0]["text"] if inc else "What should I do first?")

    def ask_companion(self) -> None:
        message = self.chat_input.get("1.0", "end").strip()
        if message and self._ask(message):
            self.chat_input.delete("1.0", "end")

    def _ask(self, message: str) -> bool:
        if self._busy or self._asking:
            return False
        self._asking = True
        if not self._chat_open:
            self._show_chat(True)
        self._last_question = message
        self.ask_btn.configure(state="disabled", text="Thinking…")
        self._render_chat(pending=message)
        self._background(lambda: self.session.ask(message), lambda _r, err: self._ask_done(err))
        return True

    def _ask_done(self, error: Exception | None) -> None:
        self._asking = False
        self.ask_btn.configure(state="normal", text="Send")
        self._render_chat()
        if error is None:
            return
        self._write_chat(f"\n{error}\n", "error")
        last = getattr(self, "_last_question", "")
        if last and not self.chat_input.get("1.0", "end").strip():
            self.chat_input.insert("1.0", last)
        if isinstance(error, AiChatError) and ("API key" in str(error) or "AI settings" in str(error)):
            self.open_settings()

    def open_settings(self) -> None:
        if self._settings_win is not None and self._settings_win.winfo_exists():
            self._settings_win.lift()
            return
        settings = self.session.ai_status()
        win, frame = self._dialog("Assistant settings")
        self._settings_win = win
        win.resizable(False, False)
        self._label(frame, "Assistant settings", size=13, bold=True).pack(anchor="w")
        self._label(frame, "Your key is stored on this computer. Questions and details of the selected problem are sent to the provider you choose.",
                    fg=MUTED, wraplength=400).pack(anchor="w", pady=(4, 14))

        def field(parent: tk.Misc, name: str) -> tk.Frame:
            box = tk.Frame(parent, bg=PANEL)
            box.pack(fill="x", pady=(0, 10))
            self._label(box, name, bold=True, size=9).pack(anchor="w", pady=(0, 4))
            return box

        names = {PROVIDER_NAMES.get(p, p): p for p in sorted(PROVIDERS, key=lambda p: list(PROVIDER_NAMES).index(p) if p in PROVIDER_NAMES else 99)}
        current = str(settings.get("provider") or "openai")
        combo = ttk.Combobox(field(frame, "Provider"), values=list(names), state="readonly", font=self.f(), width=40)
        combo.set(PROVIDER_NAMES.get(current, current))
        combo.pack(fill="x")

        key_box = field(frame, "API key")
        key_row = tk.Frame(key_box, bg=PANEL)
        key_row.pack(fill="x")
        key = self._entry(key_row, show="•")
        key.pack(side="left", fill="x", expand=True, ipady=5)

        def reveal() -> None:
            hidden = bool(key.cget("show"))
            key.configure(show="" if hidden else "•")
            show.configure(text="Hide" if hidden else "Show")

        show = self._button(key_row, "Show", reveal, small=True)
        show.pack(side="left", padx=(8, 0))
        note = self._label(key_box, "", fg=MUTED, size=9, wraplength=400)
        note.pack(anchor="w", pady=(4, 0))

        adv_btn = self._button(frame, "Show advanced settings", lambda: toggle_adv(), "ghost", small=True)
        adv_btn.pack(anchor="w")
        adv = tk.Frame(frame, bg=PANEL)
        fields: dict[str, tk.Entry] = {}
        for name, label in (("model", "Model"), ("base_url", "Server address (base URL)")):
            entry = self._entry(field(adv, label))
            entry.insert(0, str(settings.get(name) or ""))
            entry.pack(fill="x", ipady=5)
            fields[name] = entry

        error = self._label(frame, "", fg=CRASH, wraplength=400)
        error.pack(anchor="w", pady=(8, 0))

        def toggle_adv(force: bool | None = None) -> None:
            opened = bool(adv.winfo_manager())
            want = (not opened) if force is None else force
            if want and not opened:
                adv.pack(fill="x", pady=(8, 0), before=error)
            elif not want and opened:
                adv.pack_forget()
            adv_btn.configure(text="Hide advanced settings" if want else "Show advanced settings")

        def chosen() -> str:
            return names.get(combo.get(), combo.get())

        def refresh() -> None:
            p = chosen()
            saved = bool(settings.get("api_key_set"))
            if p == "ollama":
                text = "Ollama runs on this computer and needs no key."
            elif saved and p == current:
                text = f"A key ending in {str(settings.get('api_key_masked') or '')[-4:]} is saved. Leave this blank to keep it."
            elif saved:
                text = f"Enter your {PROVIDER_NAMES.get(p, p)} key. Saving removes the previously saved key."
            else:
                text = "Paste the key from your provider account."
            note.configure(text=text)
            if p == "custom" or any(str(settings.get(n) or "") != PROVIDERS.get(current, {}).get(n) for n in fields if p == current):
                toggle_adv(True)

        def on_provider(_event: object | None = None) -> None:
            values = settings if chosen() == current else PROVIDERS[chosen()]
            for name, entry in fields.items():
                entry.delete(0, "end")
                entry.insert(0, str(values.get(name) or ""))
            error.configure(text="")
            refresh()

        combo.bind("<<ComboboxSelected>>", on_provider)
        refresh()

        def finish() -> None:
            self._render_ai_status()
            self._render_chat()
            win.destroy()

        def save(_event: object | None = None) -> None:
            try:
                self.session.save_ai(provider=chosen(), base_url=fields["base_url"].get(), model=fields["model"].get(), api_key=key.get().strip())
            except Exception as exc:
                error.configure(text=str(exc))
                return
            finish()

        def clear() -> None:
            self.session.save_ai(clear_key=True)
            finish()

        win.bind("<Return>", save)
        buttons = tk.Frame(frame, bg=PANEL)
        buttons.pack(fill="x", pady=(12, 0))
        if settings.get("api_key_set"):
            self._button(buttons, "Remove saved key", clear).pack(side="left")
        self._button(buttons, "Save", save, "primary").pack(side="right")
        self._button(buttons, "Cancel", win.destroy).pack(side="right", padx=(0, 8))
        key.focus_set()

    def run(self) -> None:
        self.root.mainloop()


def launch_desktop(*, auto_scan: bool = True) -> None:
    DesktopDashboard(auto_scan=auto_scan).run()
