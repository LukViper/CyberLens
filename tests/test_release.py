import importlib.util
import io
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_release", ROOT / "scripts" / "build_release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


def test_bundle_runs_without_the_repository(tmp_path):
    with zipfile.ZipFile(io.BytesIO(release.build_zip())) as zf:
        zf.extractall(tmp_path)
    app = tmp_path / "CyberLens"
    log = ROOT / "tests" / "fixtures" / "device" / "linux_oom.log"
    code = (
        "import sys; from pathlib import Path; sys.path.insert(0, 'src')\n"
        "from cyberlens.dashboard_view import report_view\n"
        "from cyberlens.utility import inspect_device\n"
        f"r = inspect_device(log_text=Path({str(log)!r}).read_text(), online=False, live_logs=False)\n"
        "assert report_view(r.to_dict())['incidents']\n"
    )
    subprocess.run([sys.executable, "-I", "-c", code], cwd=app, check=True)


def test_published_bundle_is_current():
    with zipfile.ZipFile(release.SITE / "downloads" / f"CyberLens-{release.version()}.zip") as zf:
        have = {n.split("/", 1)[1]: zf.read(n) for n in zf.namelist()}
    assert have == {n: d for n, (d, _) in release.contents().items()}, "Run: python scripts/build_release.py"
