from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from cyberlens.identity import dest_scope
from cyberlens.log_context import parse_log_context
from cyberlens.schema import AttackHit, EventType, NormalizedEvent

MODEL_VERSION = "baseline-nb-v0.1"
MIN_HOST_LOGINS = 8
LOGIN_SURPRISE = 3.2  # bits; rare source class after add-one smoothing

_SSH_LOGIN = re.compile(
    r"Accepted\s+(?:password|publickey)\s+for\s+(\S+)\s+from\s+(\S+)",
    re.I,
)
_SUDO_CMD = re.compile(r"COMMAND=(?P<cmd>\S+(?:\s+\S+){0,3})")


def _src_class(ip: str | None) -> str:
    if not ip:
        return "unknown"
    scope = dest_scope(ip)
    if scope == "internal":
        parts = ip.split(".")
        return "internal:" + ".".join(parts[:3])
    if scope == "external":
        return "external"
    return "unknown"


def _hour_bucket(event: NormalizedEvent) -> str:
    ctx = parse_log_context(event.raw_text)
    if ctx.timestamp is None:
        return "unknown"
    hour = ctx.timestamp.hour
    if hour < 6:
        return "night"
    if hour < 12:
        return "morning"
    if hour < 18:
        return "afternoon"
    return "evening"


def _command_token(event: NormalizedEvent, joined_command: str | None = None) -> str | None:
    if joined_command:
        return joined_command.split()[0].split("/")[-1].lower()
    m = _SUDO_CMD.search(event.raw_text)
    if m:
        return m.group("cmd").split()[0].split("/")[-1].lower()
    return None


class HostBaseline:
    """Per-host categorical model with add-one smoothing."""

    def __init__(self) -> None:
        self.login_n: Counter[str] = Counter()
        self.login_user: dict[str, Counter[str]] = defaultdict(Counter)
        self.login_src: dict[str, Counter[str]] = defaultdict(Counter)
        self.login_pair: dict[str, Counter[tuple[str, str]]] = defaultdict(Counter)
        self.login_hour: dict[str, Counter[str]] = defaultdict(Counter)
        self.accounts: dict[str, Counter[str]] = defaultdict(Counter)
        self.cmd_n: Counter[str] = Counter()
        self.cmd: dict[str, Counter[str]] = defaultdict(Counter)

    def observe(self, event: NormalizedEvent, command: str | None = None) -> None:
        ctx = parse_log_context(event.raw_text)
        host = ctx.host or "_"
        login = _SSH_LOGIN.search(event.raw_text)
        if login:
            user, ip = login.group(1), login.group(2)
            src = _src_class(ip)
            hour = _hour_bucket(event)
            self.login_n[host] += 1
            self.login_user[host][user] += 1
            self.login_src[host][src] += 1
            self.login_pair[host][(user, src)] += 1
            self.login_hour[host][hour] += 1
            self.accounts[host][user] += 1
        token = _command_token(event, command)
        if token:
            self.cmd_n[host] += 1
            self.cmd[host][token] += 1
            user_m = re.search(r"\bsudo(?:\[\d+\])?:\s+(\S+)\s+:", event.raw_text)
            if user_m:
                self.accounts[host][user_m.group(1)] += 1

    def _p(self, count: int, total: int, vocab: int) -> float:
        return (count + 1) / (total + max(vocab, 1) + 1)

    def login_surprise(self, event: NormalizedEvent) -> tuple[float, str] | None:
        login = _SSH_LOGIN.search(event.raw_text)
        if not login:
            return None
        ctx = parse_log_context(event.raw_text)
        host = ctx.host or "_"
        total = self.login_n[host]
        if total < MIN_HOST_LOGINS:
            return None
        user, ip = login.group(1), login.group(2)
        src = _src_class(ip)
        hour = _hour_bucket(event)
        p_src = self._p(self.login_src[host][src], total, len(self.login_src[host]))
        p_pair = self._p(self.login_pair[host][(user, src)], total, max(len(self.login_pair[host]), 1))
        p_hour = self._p(self.login_hour[host][hour], total, len(self.login_hour[host]))
        # Source rarity dominates; hour is a weak prior.
        surprise = -math.log2(p_src) - 0.35 * math.log2(p_hour) - 0.25 * math.log2(p_pair)
        detail = (
            f"host={host} user={user} src={src} "
            f"P(src|host)={p_src:.3f} P(user,src|host)={p_pair:.3f} surprise={surprise:.2f} bits"
        )
        return surprise, detail

    def account_surprise(self, host: str, user: str) -> tuple[float, str] | None:
        total = sum(self.accounts[host].values())
        if total < MIN_HOST_LOGINS:
            return None
        count = self.accounts[host][user]
        p = self._p(count, total, len(self.accounts[host]))
        surprise = -math.log2(p)
        return surprise, f"host={host} account={user} P(account|host)={p:.3f} surprise={surprise:.2f} bits"

    def command_is_usual(self, event: NormalizedEvent, command: str | None = None) -> bool:
        ctx = parse_log_context(event.raw_text)
        host = ctx.host or "_"
        token = _command_token(event, command)
        if not token or self.cmd_n[host] < 5:
            return False
        return self.cmd[host][token] >= 3


def fit_baseline(
    events: list[NormalizedEvent],
    commands: dict[str, str] | None = None,
) -> HostBaseline:
    model = HostBaseline()
    commands = commands or {}
    for event in events:
        model.observe(event, commands.get(event.event_id))
    return model


def score_event(
    event: NormalizedEvent,
    baseline: HostBaseline,
    command: str | None = None,
) -> list[AttackHit]:
    hits: list[AttackHit] = []
    login = baseline.login_surprise(event)
    if login is not None:
        surprise, detail = login
        ctx_login = parse_log_context(event.raw_text)
        src = _src_class(ctx_login.source_ip)
        host = ctx_login.host or "_"
        rare_external = baseline.login_src[host]["external"] <= 2
        if src == "external" and (surprise >= LOGIN_SURPRISE or rare_external):
            hits.append(
                AttackHit(
                    kind="unusual_login",
                    field="baseline",
                    evidence=detail[:180],
                    decoded=event.raw_text,
                    pattern="neglog-p-src-host",
                    confidence=min(0.99, 0.7 + surprise / 20),
                )
            )
    ctx = parse_log_context(event.raw_text)
    host = ctx.host or "_"
    new_user = re.search(r"new user: name=([^,\s]+)", event.raw_text)
    if new_user:
        scored = baseline.account_surprise(host, new_user.group(1))
        if scored and scored[0] >= LOGIN_SURPRISE:
            hits.append(
                AttackHit(
                    kind="unusual_account",
                    field="baseline",
                    evidence=scored[1][:180],
                    decoded=event.raw_text,
                    pattern="neglog-p-account-host",
                    confidence=0.86,
                )
            )
    # Rare commands are scored only as supporting context; Sigma/host rules decide alerts.
    token_usual = baseline.command_is_usual(event, command)
    if (
        event.event_type == EventType.PROCESS_CREATION
        and command
        and not token_usual
        and baseline.cmd_n[host] >= 5
    ):
        token = _command_token(event, command)
        if token and baseline.cmd[host][token] <= 1:
            p = baseline._p(baseline.cmd[host][token], baseline.cmd_n[host], len(baseline.cmd[host]))
            surprise = -math.log2(p)
            if surprise >= 3.5 and token not in {"docker", "chmod", "base64", "truncate", "tar"}:
                hits.append(
                    AttackHit(
                        kind="unusual_command",
                        field="baseline",
                        evidence=f"host={host} cmd={token} surprise={surprise:.2f} bits",
                        decoded=command,
                        pattern="neglog-p-cmd-host",
                        confidence=0.8,
                    )
                )
    return hits
