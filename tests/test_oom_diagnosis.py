from __future__ import annotations

import json
from pathlib import Path

from cyberlens.utility import inspect_device, inspect_logs
from cyberlens.utility.ai_chat import SYSTEM_PROMPT, build_report_context
from cyberlens.utility.detect import detect_incidents
from cyberlens.utility.diagnose import diagnose_incidents
from cyberlens.utility.linux import collect_linux_logs, parse_plain_log
from cyberlens.utility.oom import live_process_lookup, parse_oom_events, rank_memory_users, redact_cmdline
from cyberlens.utility.report import format_user_report
from cyberlens.utility.runner import CommandResult
from cyberlens.utility.schema import ComponentInfo, DeviceIdentity, LogRecord
from cyberlens.utility.system_profile import collect_system_profile

FIXTURES = Path(__file__).parent / "fixtures" / "device"
OOM = (FIXTURES / "linux_oom.log").read_text(encoding="utf-8")
BOOT = "a" * 32


def _device(**system) -> DeviceIdentity:
    return DeviceIdentity(
        platform="linux",
        os_family="linux",
        os_name="Fedora Linux",
        distro_id=system.pop("distro", "fedora"),
        kernel_or_build="7.0",
        components=[ComponentInfo(category="gpu", vendor_id="10de", vendor_name="NVIDIA", driver_name="nvidia", driver_version="620.85.02")],
        system=system,
    )


def _one(report, kind):
    found = [i for i in report.incidents if i.kind == kind]
    assert len(found) == 1, [i.title for i in found]
    return found[0]


def test_whole_oom_block_is_parsed_once():
    report = inspect_logs(OOM, device=_device())
    inc = _one(report, "oom_kill")
    f = inc.facts
    assert (f["trigger"], f["trigger_pid"]) == ("brave", 10046)
    assert (f["victim"], f["victim_pid"]) == ("brave", 9799)
    assert f["constraint"] == "global_oom"
    assert (f["swap_free_kib"], f["swap_total_kib"]) == (4, 8388604)
    assert f["boot_id"] == BOOT
    assert f["processes_in_table"] == 9
    assert inc.count == 1
    assert report.primary_problem["lead_incident_id"] == inc.incident_id


def test_memory_users_are_grouped_and_ranked_by_ram_plus_swap():
    top = _one(inspect_logs(OOM, device=_device()), "oom_kill").facts["top_memory_users"]
    assert [u["name"] for u in top[:3]] == ["java", "brave", "MainThread"]
    assert top[0]["processes"] == 2
    assert top[0]["ram_mib"] == round(1250000 * 4 / 1024)
    assert top[0]["swap_mib"] == round(750000 * 4 / 1024)
    assert top[0]["unidentified"] is True


def test_command_line_and_cgroup_identify_generic_names():
    event = parse_oom_events(parse_plain_log(OOM))[0]
    table = {
        4000: {"cmdline": ["java", "-Xmx4g", "-cp", "x.jar", "org.gradle.launcher.daemon.bootstrap.GradleDaemon"]},
        4001: {"cgroup": "/user.slice/app.slice/app-org.example.Studio-4001.scope"},
        5000: {"cmdline": ["node", "/srv/node_modules/vite/bin/vite.js", "--token", "hunter2"]},
    }
    ranked = {u["name"]: u for u in rank_memory_users(event, lambda b, pid, c, t: table.get(pid))}
    assert "java: org.gradle.launcher.daemon.bootstrap.GradleDaemon" in ranked
    assert ranked["org.example.Studio (java)"]["identified_by"] == "cgroup"
    assert "hunter2" not in ranked["node: vite"]["cmdline"]


def test_live_lookup_requires_same_boot_and_earlier_start(tmp_path: Path):
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("aaaa-bbbb\n")
    (proc / "stat").write_text("btime 1000000000\n")
    (proc / "42").mkdir()
    (proc / "42/stat").write_text("42 (MainThread) S " + " ".join(["0"] * 18) + " 100000 0")
    (proc / "42/comm").write_text("MainThread\n")
    (proc / "42/cmdline").write_text("node\0/srv/app.js\0")
    (proc / "42/cgroup").write_text("0::/system.slice/app.service\n")
    lookup = live_process_lookup(tmp_path)
    assert lookup("aaaabbbb", 42, "MainThread", "2001-09-10T00:00:00+00:00")["cmdline"] == ["node", "/srv/app.js"]
    assert lookup("cccc", 42, "MainThread", "2001-09-10T00:00:00+00:00") is None
    assert lookup("aaaabbbb", 42, "MainThread", "2001-09-09T01:47:00+00:00") is None


def test_redaction():
    out = " ".join(redact_cmdline(["app", "--password=s3cret", "--api-key", "abc123", "https://u:pw@host/x", "-Ddb.password=zz", "PATHX=1"]))
    for secret in ("s3cret", "abc123", "pw@", "zz"):
        assert secret not in out
    assert "PATHX=1" in out


def test_duplicates_merge_by_boot_pid_and_time():
    kill = "Out of memory: Killed process 77 (app) total-vm:1kB"

    def rec(ts, boot="b1", msg=kill):
        return LogRecord("t", msg, timestamp=ts, process="kernel", boot_id=boot)

    t = "2026-12-30T10:00:00+00:00"
    assert len(parse_oom_events([rec(t), rec(t)])) == 1
    assert len(parse_oom_events([rec(t, msg="x invoked oom-killer: gfp_mask=0x0, order=0"), rec(t)])) == 1
    assert len(parse_oom_events([rec(t), rec(t, boot="b2")])) == 2
    assert len(parse_oom_events([rec(t), rec(t, msg=kill.replace("77", "78"))])) == 2
    assert len(parse_oom_events([rec(t), rec("2026-12-30T11:00:00+00:00")])) == 2


def test_cgroup_oom_and_legacy_table():
    log = "\n".join([
        "[  100.000001] worker invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0",
        "[  100.000002] memory: usage 524288kB, limit 524288kB, failcnt 10",
        "[  100.000003] Tasks state (memory values in pages):",
        "[  100.000004] [  pid  ]   uid  tgid total_vm      rss pgtables_bytes swapents oom_score_adj name",
        "[  100.000005] [  500]  1000   500   200000   120000   900000        0             0 Web Content",
        "[  100.000006] oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,oom_memcg=/system.slice/build.service,task_memcg=/system.slice/build.service,task=Web Content,pid=500,uid=1000",
        "[  100.000007] Memory cgroup out of memory: Killed process 500 (Web Content) total-vm:800000kB, anon-rss:480000kB",
    ])
    inc = _one(inspect_logs(log, device=_device(swap_type="none", root_filesystem="ext4")), "oom_kill")
    assert inc.facts["constraint"] == "cgroup"
    assert inc.facts["cgroup_limit_mib"] == 512
    assert inc.facts["victim"] == "build (Web Content)"
    assert not any("mkswap" in (s.command or "") for s in inc.solutions)


def test_causes_carry_confidence_and_evidence():
    for name in ("linux_oom.log", "linux_nvidia_crash.log"):
        report = inspect_logs((FIXTURES / name).read_text(), device=_device())
        for inc in report.incidents:
            assert inc.cause_confidence in {"confirmed", "likely", "unknown"}
            assert inc.cause_evidence
    partial = _one(inspect_logs("Out of memory: Killed process 9 (chrome) total-vm:1kB", device=_device()), "oom_kill")
    assert partial.cause_confidence == "unknown"
    assert any("process table" in m for m in partial.missing)


def test_links_need_evidence():
    report = inspect_logs(OOM, device=_device())
    oom, svc, nv = _one(report, "oom_kill"), _one(report, "service_failed"), _one(report, "nvidia_driver")
    assert [r["incident_id"] for r in oom.related] == [svc.incident_id]
    assert svc.cause_confidence == "confirmed"
    assert nv.related == []
    assert nv.incident_id not in report.primary_problem["incident_ids"]
    assert not any("nvidia" in (s.text + (s.url or "")).lower() for s in oom.solutions)

    fixture = inspect_logs((FIXTURES / "linux_nvidia_crash.log").read_text(), device=_device())
    assert len(fixture.primary_problem["incident_ids"]) == 1


def test_detector_false_positives():
    log = "\n".join([
        "Dec 29 01:00:00 h kernel: traps: app[42] general protection fault ip:1 sp:2 error:0 in app[1+2]",
        "Dec 29 01:00:01 h NetworkManager[1]: adapter failed",
        "Dec 29 01:00:02 h kernel: Oops: 0000 [#1] SMP",
        "Dec 29 01:00:02 h kernel: RIP: 0010:foo+0x1/0x2 [iwlwifi]",
    ])
    report = inspect_logs(log, device=_device())
    assert sorted(i.kind for i in report.incidents) == ["app_crash", "kernel_oops"]
    assert _one(report, "kernel_oops").culprit_version == "7.0"
    boots = "\n".join([
        "-- Boot 1111 --", "Dec 28 01:00:00 h kernel: NVRM: loading NVIDIA UNIX x86_64 Kernel Module  600.1.1",
        "-- Boot 2222 --", "Dec 29 01:00:00 h kernel: NVRM: loading NVIDIA UNIX x86_64 Kernel Module  620.85.02",
    ])
    assert inspect_logs(boots, device=_device()).incidents == []


def test_ai_receives_parsed_facts():
    assert "Use only this evidence. If something is missing, ask for it. Suggest read-only checks before any change." in SYSTEM_PROMPT
    report = inspect_logs(OOM, device=_device(root_filesystem="btrfs", swap_type="zram"))
    oom = _one(report, "oom_kill")
    ctx = json.loads(build_report_context(report.to_dict(), oom.incident_id))
    brief = ctx["incidents"][0]
    assert brief["facts"]["top_memory_users"][0]["name"] == "java"
    assert brief["assessment"]["confidence"] == "confirmed"
    assert brief["read_only_checks"] and all(c["warning"] for c in brief["changes"])
    assert ctx["system"]["root_filesystem"] == "btrfs"
    assert [i["kind"] for i in ctx["incidents"]] == ["oom_kill", "service_failed"]


def test_system_profile(tmp_path: Path):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text("/dev/sda2 / btrfs rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n")
    (tmp_path / "proc/swaps").write_text("Filename Type Size Used Priority\n/dev/zram0 partition 8388604 0 100\n")
    (tmp_path / "proc/meminfo").write_text("MemTotal: 16000000 kB\n")
    p = collect_system_profile(tmp_path, "pop", ["ubuntu", "debian"])
    assert (p["distro_family"], p["root_filesystem"], p["swap_type"]) == ("debian", "btrfs", "zram")


def _commands(log, kind, **system):
    inc = _one(inspect_logs(log, device=_device(**system)), kind)
    kinds = [s.kind for s in inc.solutions if s.source == "local"]
    assert kinds == sorted(kinds, key=["check", "info", "change"].index)
    assert all(s.warning for s in inc.solutions if s.kind == "change")
    return " | ".join(s.command or "" for s in inc.solutions)


def test_advice_fits_the_system():
    assert "btrfs filesystem mkswapfile" in _commands(OOM, "oom_kill", root_filesystem="btrfs", swap_type="zram")
    assert "mkswap /swapfile" in _commands(OOM, "oom_kill", root_filesystem="ext4", swap_type="none")
    assert "swapon /" not in _commands(OOM, "oom_kill")
    assert "btrfs scrub" in _commands("BTRFS error (device sda2): bad tree block start", "filesystem_error")
    assert "e2fsck" in _commands("EXT4-fs error (device sda2): bad", "filesystem_error")
    assert "apt upgrade" in _commands("NVRM: Xid (PCI:0000:01:00): 79", "gpu_reset", distro="ubuntu")
    assert "dnf" not in _commands("NVRM: Xid (PCI:0000:01:00): 79", "gpu_reset", distro="gentoo")


def test_collector_recovers_oom_blocks_outside_the_cap(monkeypatch):
    import cyberlens.utility.linux as linux

    monkeypatch.setattr(linux, "_MAX_LINES", 2)

    def row(sec, msg):
        return json.dumps({"__REALTIME_TIMESTAMP": str(sec * 1_000_000), "MESSAGE": msg, "SYSLOG_IDENTIFIER": "kernel", "_BOOT_ID": BOOT})

    old = [row(1000, "x invoked oom-killer: gfp_mask=0x0, order=0"), row(1000, "Free swap  = 0kB"),
           row(1000, "Total swap = 1024kB"), row(1000, "Out of memory: Killed process 5 (y) total-vm:1kB")]

    class Runner:
        def which(self, name):
            return name if name == "journalctl" else None

        def run(self, argv, timeout=15):
            if "-g" in argv:
                out = [old[0], old[3]]
            elif any(a.startswith("@") for a in argv):
                out = old
            elif "_TRANSPORT=kernel" in argv:
                out = [row(5000, "a"), row(5001, "b")]
            else:
                out = []
            return CommandResult(list(argv), 0, "\n".join(out), "")

    records, sources = collect_linux_logs(Runner())
    assert "journalctl:oom" in sources
    report = inspect_device(runner=Runner(), platform_name="linux", sys_root=FIXTURES / "linux_root")
    assert _one(report, "oom_kill").facts["swap_total_kib"] == 1024
    assert records


def test_text_report_and_dashboards_show_facts(tmp_path: Path, monkeypatch):
    report = inspect_logs(OOM, device=_device(root_filesystem="btrfs", swap_type="zram"))
    text = format_user_report(report)
    for expected in ("Cause (confirmed)", "Top memory users at kill time", "Read-only checks", "Warning:", "Linked by evidence"):
        assert expected in text

    from cyberlens.device_api import _with_view

    view = _with_view(report.to_dict())["view"]["incidents"][0]
    assert view["memory"][0]["name"] == "java"

    import tkinter as tk

    try:
        tk.Tk().destroy()
    except tk.TclError:
        return
    from cyberlens.dashboard import DashboardSession
    from cyberlens.desktop_app import DesktopDashboard

    monkeypatch.setenv("CYBERLENS_CONFIG_DIR", str(tmp_path))
    session = DashboardSession(inspect_fn=lambda **kw: report)
    session.scan()
    app = DesktopDashboard(session, auto_scan=False)
    app.root.withdraw()
    try:
        text = app.detail_text()
        for expected in ("What was using memory", "Confirmed", "Check first", "Warning:", "Connected problems"):
            assert expected in text
        app.set_tab("details")
        assert "Facts from the log" in app.detail_text()
        assert ("Filesystem", "btrfs") in app.view["device"]
    finally:
        app.root.destroy()


def test_old_saved_reports_still_render():
    from cyberlens.utility.report import incident_lines

    old = {"incident_id": "inc-001", "cause": "c", "culprit": "x", "solutions": [{"text": "t", "source": "local"}]}
    assert "Cause: c" in incident_lines(old)
    assert json.loads(build_report_context({"incidents": [old]}))["incidents"][0]["assessment"]["confidence"] == "unknown"
    assert diagnose_incidents(detect_incidents([], _device()), _device()) == []
