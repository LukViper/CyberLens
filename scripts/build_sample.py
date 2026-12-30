"""Generate the sample report shown on the website from the test fixtures."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cyberlens.dashboard_view import report_view  # noqa: E402
from cyberlens.utility.identity import collect_identity  # noqa: E402
from cyberlens.utility.inspect import inspect_logs  # noqa: E402
from cyberlens.utility.runner import MapRunner  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "device"
EXTRA = [
    "2026-12-30T14:14:45+05:30 host coredump: pid=241379 sig=6 exe=/usr/bin/node corefile=present",
    "2026-12-30T13:17:00+05:30 host systemd[1]: bluetooth.service: Failed with result 'exit-code'.",
    "2026-12-30T11:02:10+05:30 host kernel: nvme0n1: I/O error, dev nvme0n1, sector 1234",
]


def main() -> None:
    text = (FIXTURES / "linux_oom.log").read_text(encoding="utf-8") + "\n" + "\n".join(EXTRA)
    runner = MapRunner({"uname": "7.3.8-200.fc44.x86_64\n"}, available={"uname"})
    device = collect_identity(sys_root=FIXTURES / "linux_root", runner=runner, platform_name="linux")
    report = inspect_logs(text, device=device, online=False).to_dict()
    view = report_view(report)
    out = []
    for inc in view["incidents"]:
        if inc["title"].startswith("app-"):
            continue
        steps = []
        for group in inc["steps"]:
            if group["kind"] not in ("check", "change"):
                continue
            items = [i for i in group["items"] if "aaaa" not in (i.get("command") or "")][:2]
            steps.append({"name": group["name"], "items": [{k: i.get(k) for k in ("text", "command", "warning")} for i in items]})
        keep = {k: inc[k] for k in ("title", "group", "severity", "culprit", "confidence", "confidence_label", "confidence_hint", "cause", "why")}
        keep["time"] = inc["seen"].split(", ")[-1]
        keep["memory"] = [{k: m[k] for k in ("name", "total", "share")} for m in (inc.get("memory") or [])[:3]]
        keep["evidence"] = inc["evidence"][:3]
        keep["steps"] = steps
        out.append(keep)
    target = ROOT / "website" / "public" / "sample.json"
    target.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
