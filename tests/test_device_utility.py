from __future__ import annotations

import json
from pathlib import Path

from cyberlens.cli import main
from cyberlens.pipeline import analyze_text
from cyberlens.utility import inspect_device, inspect_logs, to_updateguard_payload
from cyberlens.utility.identity import collect_identity
from cyberlens.utility.linux import parse_coredump_json, parse_journal_json_lines
from cyberlens.utility.runner import CommandResult, LiveRunner, MapRunner
from cyberlens.utility.schema import DeviceIdentity
from cyberlens.utility.scrape import parse_bugzilla_csv, parse_search_html
from cyberlens.utility.windows import parse_windows_events_xml

FIXTURES = Path(__file__).parent / "fixtures" / "device"
LINUX_ROOT = FIXTURES / "linux_root"


def _linux_runner() -> MapRunner:
    return MapRunner(
        {
            "lspci": (
                "0000:00:02.0 VGA compatible controller [0300]: Intel Corporation UHD Graphics [8086:9a68] (rev 01)\n"
                "0000:01:00.0 VGA compatible controller [0300]: NVIDIA Corporation GA107 [GeForce RTX 2050] [10de:25ad] (rev a1)\n"
            ),
            "uname": "7.3.8-200.fc44.x86_64\n",
            "rpm": (
                "kernel\t7.3.8-200.fc44\n"
                "kernel-core\t7.3.8-200.fc44\n"
                "linux-firmware\t20251201-1.fc44\n"
                "nvidia-gpu-firmware\t20251201-1.fc44\n"
                "xorg-x11-drv-nvidia\t3:620.85.02-1.fc44\n"
                "bash\t5.2.37-1.fc44\n"
            ),
            "dkms": "",
            "fwupdmgr": CommandResult(["fwupdmgr", "get-updates", "--json"], 2, "", "No updatable devices"),
        },
        available={"lspci", "uname", "rpm", "dkms", "fwupdmgr"},
    )


def test_linux_identity_from_fixture_root():
    warnings: list[str] = []
    ident = collect_identity(
        sys_root=LINUX_ROOT,
        runner=_linux_runner(),
        platform_name="linux",
        warnings=warnings,
    )
    assert ident.manufacturer.startswith("ASUSTeK")
    assert "FX506HF" in (ident.model or "")
    assert ident.os_version == "44"
    assert ident.kernel_or_build == "7.3.8-200.fc44.x86_64"
    assert ident.bios_version == "FX506HF.312"
    nvidia = next(c for c in ident.components if c.vendor_id == "10de")
    intel = next(c for c in ident.components if c.vendor_id == "8086")
    assert nvidia.driver_version == "620.85.02"
    assert nvidia.driver_in_tree is False
    assert intel.driver_name == "i915"
    assert intel.driver_in_tree is True
    assert intel.driver_version == ident.kernel_or_build
    assert ident.cpu_vendor == "Intel"
    assert ident.cpu_model and "i5-11400H" in ident.cpu_model
    assert any(p.name == "kernel" for p in ident.packages)
    assert all(p.name != "bash" for p in ident.packages)
    assert "RTX 2050" in (nvidia.product_name or "")


def test_linux_log_crashes_name_culprit_cause_and_solutions():
    text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    ident = collect_identity(sys_root=LINUX_ROOT, runner=_linux_runner(), platform_name="linux")
    report = inspect_logs(text, device=ident, online=False)
    kinds = {i.kind for i in report.incidents}
    assert "kernel_alloc_fail" in kinds
    assert "nvidia_driver" in kinds
    assert "app_crash" in kinds
    assert "oom_kill" in kinds
    assert "disk_io" in kinds
    assert "service_failed" in kinds
    alloc = next(i for i in report.incidents if i.kind == "kernel_alloc_fail")
    nvidia_inc = next(i for i in report.incidents if i.kind == "nvidia_driver")
    assert "nvidia_uvm" in alloc.culprit
    assert alloc.cause
    assert alloc.why
    assert any(s.source == "local" for s in alloc.solutions)
    assert "FX506HF" in alloc.search_query
    assert "620.85.02" in alloc.search_query
    assert "Fedora" in alloc.search_query
    assert "620.85.02" in nvidia_inc.culprit
    assert ident.kernel_or_build not in nvidia_inc.culprit
    assert "driver_mismatch" not in kinds
    assert report.primary_problem
    assert "NVIDIA" in report.primary_problem["title"] or "NVIDIA" in report.primary_problem["culprit"]
    assert any("SBIOS" in line or "ACPI" in line for line in nvidia_inc.evidence)
    # Benign desktop noise must not become an incident.
    blob = " ".join(ev for i in report.incidents for ev in i.evidence)
    assert "scheduling attributes" not in blob
    assert report.status == "crash_found"


def test_windows_event_xml_detects_bugcheck_and_app_crash():
    xml = (FIXTURES / "windows_events.xml").read_text(encoding="utf-8")
    records = parse_windows_events_xml(xml)
    assert len(records) == 4
    ident = DeviceIdentity(
        platform="windows",
        os_family="windows",
        os_name="Microsoft Windows 11 Pro",
        os_version="24H2",
        distro_id="windows",
        kernel_or_build="26100",
        manufacturer="ASUSTeK COMPUTER INC.",
        model="ASUS TUF Gaming F15 FX506HF_FX506HF",
    )
    report = inspect_device(
        windows_xml=xml,
        platform_name="windows",
        runner=MapRunner({}, available=set()),
        online=False,
        live_logs=False,
    )
    # inspect_device still collects Windows identity via PowerShell; with no shell it warns.
    kinds = {i.kind for i in report.incidents}
    assert "app_crash" in kinds
    assert "unexpected_reboot" in kinds
    assert "windows_bugcheck" in kinds
    assert "gpu_reset" in kinds
    crash = next(i for i in report.incidents if i.kind == "app_crash")
    assert "Game.exe" in crash.culprit
    bugs = [i for i in report.incidents if i.kind == "windows_bugcheck"]
    assert any(i.culprit.startswith("0x") for i in bugs)
    payload = to_updateguard_payload(report)
    assert payload["schema"] == "cyberlens.updateguard.bridge.v2"
    assert payload["matching_profile_hint"]["os"]["family"] == "windows"
    assert payload["health"]["incident_count"] >= 3
    assert payload["updateguard_hints"]["holds"] == []
    assert all(inc.get("first_seen") is not None or inc.get("last_seen") is None for inc in payload["health"]["incidents"])
    # Keep ident referenced so Windows fixture identity stays part of the contract.
    assert ident.model


def test_updateguard_payload_keeps_matching_data_timestamps_and_review_hints():
    text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    ident = collect_identity(sys_root=LINUX_ROOT, runner=_linux_runner(), platform_name="linux")
    report = inspect_logs(text, device=ident, online=False)
    payload = to_updateguard_payload(report)
    profile = payload["matching_profile_hint"]
    assert payload["updateguard_hints"]["holds"] == []
    assert "hold_updates_for" not in payload["updateguard_hints"]
    intel = next(c for c in profile["components"] if c["driver_name"] == "i915")
    nvidia = next(c for c in profile["components"] if c["driver_name"] == "nvidia")
    assert intel["driver_in_tree"] is True
    assert nvidia["driver_in_tree"] is False
    assert profile["cpu_vendor"] == "Intel"
    assert profile["cpu_model"]
    assert any(p["name"].startswith("kernel") for p in profile["packages"])
    assert profile["dkms"] == []
    assert profile["firmware_updates"] == []
    gpu_incidents = [i for i in report.incidents if i.culprit_component == "gpu"]
    warning = next(w for w in payload["updateguard_hints"]["warnings"] if w["component"] == "gpu")
    assert warning["action"] == "review_before_update"
    assert warning["confidence"] == "low"
    assert set(warning["incident_ids"]) == {i.incident_id for i in gpu_incidents}
    assert payload["health"]["primary_problem"]
    assert "620.85.02" in payload["health"]["primary_problem"]["culprit"]
    nvidia_inc = next(i for i in payload["health"]["incidents"] if i["kind"] == "nvidia_driver")
    assert nvidia_inc["first_seen"]
    assert nvidia_inc["last_seen"]
    assert any("ACPI D-Notifier" in line for line in nvidia_inc["evidence"])
    assert any("SBIOS" in (s.get("text") or "") or "ACPI" in (s.get("text") or "") for s in nvidia_inc["solutions"])


def test_online_scrape_uses_device_query_and_adds_web_solutions():
    html = (FIXTURES / "ddg_results.html").read_text(encoding="utf-8")
    parsed = parse_search_html(html)
    assert parsed
    assert any("bugzilla.redhat.com" in row["url"] for row in parsed)
    csv_rows = parse_bugzilla_csv((FIXTURES / "bugzilla.csv").read_text(encoding="utf-8"))
    assert csv_rows and csv_rows[0]["url"].endswith("2428800")

    seen_urls: list[str] = []
    csv_text = (FIXTURES / "bugzilla.csv").read_text(encoding="utf-8")

    def fake_fetch(url: str) -> str:
        seen_urls.append(url)
        if "bugzilla.redhat.com" in url:
            return csv_text
        return html

    text = (FIXTURES / "linux_nvidia_crash.log").read_text(encoding="utf-8")
    ident = collect_identity(sys_root=LINUX_ROOT, runner=_linux_runner(), platform_name="linux")
    report = inspect_logs(text, device=ident, online=True, fetcher=fake_fetch)
    assert seen_urls
    assert any("FX506HF" in url or "Fedora" in url or "nvidia" in url.lower() for url in seen_urls)
    alloc = next(i for i in report.incidents if i.kind == "kernel_alloc_fail")
    assert any(s.source == "web" for s in alloc.solutions)
    assert alloc.web_sources


def test_journal_and_coredump_parsers():
    journal = json.dumps(
        {
            "__REALTIME_TIMESTAMP": "1798490782000000",
            "MESSAGE": "NVRM: Xid (PCI:0000:01:00): 79, pid=1",
            "_COMM": "kernel",
            "PRIORITY": "3",
        }
    )
    recs = parse_journal_json_lines(journal)
    assert recs[0].process == "kernel"
    assert recs[0].timestamp
    assert "Xid" in recs[0].message
    from cyberlens.utility.linux import parse_plain_log

    plain = parse_plain_log("Dec 29 02:13:03 host kernel: NVRM: ACPI D-Notifier\n")
    assert plain[0].timestamp and "02:13:03" in plain[0].timestamp
    dumps = parse_coredump_json(
        json.dumps([{"time": 1798490782000000, "pid": 9, "sig": 11, "exe": "/usr/bin/foo", "corefile": "present"}])
    )
    assert dumps[0].process == "foo"
    assert "sig=11" in dumps[0].message


def test_runner_refuses_non_allowlisted_commands():
    runner = LiveRunner()
    try:
        runner.run(["rm", "-rf", "/tmp/nope"])
        assert False, "expected refusal"
    except Exception as exc:
        assert "allowlisted" in str(exc)


def test_existing_nlp_pipeline_still_works():
    result = analyze_text("Apache/2.4.49 (Unix) configured")
    assert result.events
    assert result.events[0].raw_text.startswith("Apache/2.4.49")


def test_cli_inspect_log_file_json(tmp_path: Path, capsys):
    log_path = FIXTURES / "linux_nvidia_crash.log"
    code = main(["inspect", "--log-file", str(log_path), "--offline", "--json", "--platform", "linux"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["schema"] == "cyberlens.device_health.v1"
    assert payload["incidents"]
    assert code == 1


def test_cli_analyze_help_still_present():
    try:
        main(["analyze", "--help"])
    except SystemExit as exc:
        assert exc.code == 0
