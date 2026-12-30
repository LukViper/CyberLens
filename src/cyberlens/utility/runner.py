from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol, Sequence


ALLOWED_COMMANDS = frozenset(
    {
        "journalctl",
        "coredumpctl",
        "uname",
        "nvidia-smi",
        "lspci",
        "wevtutil",
        "powershell",
        "pwsh",
        "rpm",
        "dpkg-query",
        "dkms",
        "fwupdmgr",
        "modinfo",
        "dmesg",
    }
)


class CommandError(RuntimeError):
    pass


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], timeout: float = 15.0) -> CommandResult: ...

    def which(self, name: str) -> str | None: ...


class LiveRunner:
    """Read-only subprocess runner. Only allowlisted diagnostic commands may run."""

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def run(self, argv: Sequence[str], timeout: float = 15.0) -> CommandResult:
        if not argv:
            raise CommandError("empty command")
        cmd = str(argv[0])
        base = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if base.endswith(".exe"):
            base = base[:-4]
        if base not in ALLOWED_COMMANDS:
            raise CommandError(f"refusing to run non-allowlisted command: {base}")
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise CommandError(f"{base} is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandError(f"{base} timed out after {timeout:.0f}s") from exc
        return CommandResult(
            argv=list(argv),
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )


class MapRunner:
    """Test double: map a command basename to stdout or a CommandResult."""

    def __init__(self, mapping: dict[str, CommandResult | str], available: set[str] | None = None):
        self.mapping = mapping
        self.available = available if available is not None else set(mapping)
        self.calls: list[list[str]] = []

    def which(self, name: str) -> str | None:
        return name if name in self.available else None

    def run(self, argv: Sequence[str], timeout: float = 15.0) -> CommandResult:
        self.calls.append(list(argv))
        base = str(argv[0]).rsplit("/", 1)[-1]
        if base not in self.mapping:
            return CommandResult(list(argv), 127, "", f"{base} not mocked")
        value = self.mapping[base]
        if isinstance(value, CommandResult):
            return value
        return CommandResult(list(argv), 0, value, "")
