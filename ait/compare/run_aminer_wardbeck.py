#!/usr/bin/env python3
"""Train and test the supplied Wardbeck AMiner configs on the paper split."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "aminer-runtime"
PY = ROOT / ".venv-aminer314" / "bin" / "python"
SPLITS = ROOT / "splits"
CONFIGS = ROOT / "configs"
OUT = ROOT / "aminer"


def write_config(src: Path, dest: Path, log_path: Path, learn: bool, output: Path, persistence: Path, log_dir: Path) -> None:
    data = yaml.safe_load(src.read_text(encoding="utf-8"))
    data["LearnMode"] = learn
    data["AminerUser"] = os.environ.get("USER", "luk_viper")
    data["AminerGroup"] = os.environ.get("USER", "luk_viper")
    data["LogResourceList"] = [f"file://{log_path}"]
    data["Core.PersistenceDir"] = str(persistence)
    data["Core.LogDir"] = str(log_dir)
    handlers = data.get("EventHandlers") or []
    if not handlers:
        handlers = [{"id": "stpefile", "type": "StreamPrinterEventHandler", "json": True, "pretty": False}]
        data["EventHandlers"] = handlers
    for handler in handlers:
        handler["output_file_path"] = str(output)
        handler["json"] = True
    dest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def run_aminer(config: Path, log_file: Path) -> None:
    cmd = [
        str(PY),
        str(RUNTIME / "aminer.py"),
        "--config",
        str(config),
        "--offline-mode",
        "--from-begin",
        "-d",
        "1",
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(RUNTIME)
    print("RUN", " ".join(cmd), flush=True)
    with log_file.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(cmd, cwd=RUNTIME, env=env, stdout=fh, stderr=subprocess.STDOUT, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"aminer failed ({proc.returncode}); see {log_file}")


def run_kind(kind: str) -> None:
    src = CONFIGS / ("apache-wardbeck.yaml" if kind == "access" else "audit-wardbeck.yaml")
    work = OUT / kind
    if work.exists():
        shutil.rmtree(work)
    persistence = work / "persistence"
    log_dir = work / "log"
    persistence.mkdir(parents=True)
    log_dir.mkdir(parents=True)
    os.chmod(persistence, 0o700)
    os.chmod(log_dir, 0o700)

    train_cfg = work / "train.yml"
    test_cfg = work / "test.yml"
    train_out = work / "train.json"
    test_out = work / "test.json"
    write_config(src, train_cfg, SPLITS / f"{kind}.train.log", True, train_out, persistence, log_dir)
    write_config(src, test_cfg, SPLITS / f"{kind}.test.log", False, test_out, persistence, log_dir)
    run_aminer(train_cfg, work / "train.log")
    run_aminer(test_cfg, work / "test.log")
    print(f"{kind} train_bytes={train_out.stat().st_size if train_out.exists() else 0} test_bytes={test_out.stat().st_size if test_out.exists() else 0}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=["access", "audit", "both"])
    args = parser.parse_args()
    kinds = ["access", "audit"] if args.kind == "both" else [args.kind]
    for kind in kinds:
        run_kind(kind)


if __name__ == "__main__":
    main()
