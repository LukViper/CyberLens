from __future__ import annotations

from pathlib import Path

from cyberlens.dashboard import DashboardSession
from cyberlens.utility.identity import collect_identity
from cyberlens.utility.inspect import inspect_logs
from cyberlens.utility.runner import MapRunner

FIXTURES = Path(__file__).parent / "fixtures" / "device"
LINUX_ROOT = FIXTURES / "linux_root"


def _session(tmp_path: Path, monkeypatch) -> DashboardSession:
    monkeypatch.setenv("CYBERLENS_CONFIG_DIR", str(tmp_path / "cfg"))
    text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    ident = collect_identity(
        sys_root=LINUX_ROOT,
        runner=MapRunner(
            {
                "lspci": (
                    "0000:00:02.0 VGA compatible controller [0300]: Intel Corporation UHD Graphics [8086:9a68] (rev 01)\n"
                    "0000:01:00.0 VGA compatible controller [0300]: NVIDIA Corporation GA107 [GeForce RTX 2050] [10de:25ad] (rev a1)\n"
                ),
                "uname": "7.3.8-200.fc44.x86_64\n",
            },
            available={"lspci", "uname"},
        ),
        platform_name="linux",
    )

    def fake_inspect(**kwargs):
        return inspect_logs(kwargs.get("log_text") or text, device=ident, online=False)

    def fake_chat(report, message, history=None, incident_id=None):
        problem = (report.get("primary_problem") or {}).get("title") or "problem"
        return f"Troubleshoot {problem}: {message}"

    return DashboardSession(inspect_fn=fake_inspect, chat_fn=fake_chat)


def test_dashboard_scan_identifies_problem_and_companion_can_troubleshoot(tmp_path: Path, monkeypatch):
    session = _session(tmp_path, monkeypatch)
    report = session.scan(log_text=(FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8"), hours=48)
    assert report["primary_problem"]
    assert "NVIDIA" in report["primary_problem"]["title"] or "NVIDIA" in report["primary_problem"]["culprit"]
    assert session.selected_incident()
    reply = session.ask("What should I fix first?")
    assert "Troubleshoot" in reply
    assert session.history[-1]["role"] == "assistant"


def _app(session):
    import tkinter as tk

    import pytest

    try:
        tk.Tk().destroy()
    except tk.TclError:
        pytest.skip("no display")
    from cyberlens.desktop_app import DesktopDashboard

    app = DesktopDashboard(session, auto_scan=False)
    app.root.withdraw()
    return app


def _walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from _walk(child)


def test_view_model_orders_and_explains(tmp_path: Path, monkeypatch):
    from datetime import datetime

    from cyberlens.dashboard_view import friendly_time, matches, report_view

    report = _session(tmp_path, monkeypatch).scan()
    view = report_view(report)
    assert view["incidents"][0]["lead"]
    assert view["counts"]["all"] == len(report["incidents"])
    titles = [i["title"] for i in view["incidents"]]
    assert "node crashed" in titles and "bluetooth failed" in titles
    assert [i["title"] for i in view["incidents"] if matches(i, "minor", "bluetooth")] == ["bluetooth failed"]
    now = datetime(2026, 12, 30, 12)
    assert friendly_time("2026-12-30T09:05:00", now) == "Today, 09:05"
    assert friendly_time("2026-12-29T09:05:00", now) == "Yesterday, 09:05"
    assert report_view({"records_examined": 0})["headline"] == "No logs could be read"
    assert report_view({"records_examined": 5, "lookback_hours": 24})["headline"] == "No problems found"


def test_desktop_window_renders_scan_results(tmp_path: Path, monkeypatch):
    session = _session(tmp_path, monkeypatch)
    session.scan(log_text=(FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8"))
    app = _app(session)
    try:
        assert "nvidia" in app.detail_text().lower()
        assert len(app._rows) == len(app.view["incidents"])
        first = session.selected_id
        app._step(1)
        assert session.selected_id != first
        app.set_group("minor")
        assert len(app._rows) == app.view["counts"]["minor"]
        app.query.set("zzzz")
        assert not app._rows
        app._reset_filters()
        assert len(app._rows) == app.view["counts"]["all"]
        app._scan_done(None, RuntimeError("boom"))
        assert "boom" in app.banner_text.cget("text")
        app.open_device()
        assert app._device_win.winfo_exists()
    finally:
        app.root.destroy()


def test_desktop_settings_follow_provider_and_show_errors(tmp_path: Path, monkeypatch):
    from cyberlens.utility.ai_chat import AiChatError

    for name in ("API_KEY", "PROVIDER", "BASE_URL", "MODEL"):
        monkeypatch.delenv(f"CYBERLENS_AI_{name}", raising=False)
    app = _app(_session(tmp_path, monkeypatch))
    try:
        assert "Scan this computer" in app.detail_text()
        app._ask_done(AiChatError("groq rejected the API key (HTTP 401)."))
        assert "groq rejected" in app.chat_log.get("1.0", "end")
        widgets = list(_walk(app._settings_win))
        combo = next(w for w in widgets if w.winfo_class() == "TCombobox")
        combo.set("Groq")
        combo.event_generate("<<ComboboxSelected>>")
        app.root.update()
        entries = [w for w in widgets if w.winfo_class() == "Entry"]
        values = [w.get() for w in entries]
        assert "https://api.groq.com/openai/v1" in values
        assert "openai/gpt-oss-20b" in values
        entries[0].insert(0, "gsk_test")
        next(w for w in widgets if w.winfo_class() == "Button" and w.cget("text") == "Save").invoke()
        assert "Groq" in app.ai_state.cget("text")
    finally:
        app.root.destroy()
