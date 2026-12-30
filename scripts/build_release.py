"""Build the downloadable desktop app for the website.

Usage: python scripts/build_release.py [--check]
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "cyberlens"
TEMPLATES = ROOT / "packaging"
SITE = ROOT / "website" / "public"
TOP = "CyberLens"


def version() -> str:
    text = (PKG / "utility" / "schema.py").read_text(encoding="utf-8")
    return re.search(r'UTILITY_VERSION\s*=\s*"([^"]+)"', text).group(1)


def app_modules() -> list[Path]:
    """The desktop app and every sibling module it imports."""
    todo = [PKG / "desktop_app.py", *sorted((PKG / "utility").glob("*.py"))]
    seen: set[Path] = set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            for name in names:
                parts = name.split(".")
                if parts[0] == "cyberlens" and len(parts) > 1:
                    dep = PKG / f"{parts[1]}.py"
                    if dep.exists():
                        todo.append(dep)
    return sorted(seen)


def contents() -> dict[str, tuple[bytes, int]]:
    files: dict[str, tuple[bytes, int]] = {}

    def add(name: str, data: bytes, mode: int = 0o644) -> None:
        files[name] = (data, mode)

    # The bundle holds only the desktop app, so the web server is never shipped.
    add("src/cyberlens/__init__.py", b'"""CyberLens device health."""\n')
    for path in app_modules():
        add(f"src/cyberlens/{path.relative_to(PKG).as_posix()}", path.read_bytes())
    add("data/device_solutions.json", (ROOT / "data" / "device_solutions.json").read_bytes())
    add("cyberlens_app.py", (TEMPLATES / "cyberlens_app.py").read_bytes())
    add("start-cyberlens.sh", (TEMPLATES / "start-cyberlens.sh").read_bytes(), 0o755)
    bat = (TEMPLATES / "Start CyberLens.bat").read_text(encoding="utf-8")
    add("Start CyberLens.bat", bat.replace("\n", "\r\n").encode("utf-8"))
    readme = (TEMPLATES / "README.txt").read_text(encoding="utf-8").replace("{version}", version())
    add("README.txt", readme.encode("utf-8"))
    return files


def build_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, (data, mode) in sorted(contents().items()):
            info = zipfile.ZipInfo(f"{TOP}/{name}", date_time=(2026, 12, 30, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, data)
    return buf.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the published bundle is stale")
    args = parser.parse_args()
    out = SITE / "downloads"
    name = f"CyberLens-{version()}.zip"
    if args.check:
        try:
            with zipfile.ZipFile(out / name) as zf:
                have = {n[len(TOP) + 1:]: zf.read(n) for n in zf.namelist()}
        except FileNotFoundError:
            have = {}
        if have != {n: d for n, (d, _) in contents().items()}:
            print("The website download is stale. Run: python scripts/build_release.py", file=sys.stderr)
            return 1
        return 0
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("CyberLens-*.zip"):
        old.unlink()
    data = build_zip()
    (out / name).write_bytes(data)
    meta = {"version": version(), "file": f"/downloads/{name}", "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    (out / "latest.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
