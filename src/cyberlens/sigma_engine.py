from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import re

from cyberlens.audit_parse import JoinedAudit
from cyberlens.http_parse import parse_access_log
from cyberlens.identity import user_name
from cyberlens.schema import AttackHit

_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s+:.*?COMMAND=(.*)$")

MODEL_VERSION = "sigma-subset-v0.1"

_MOD = re.compile(
    r"^(?P<field>[^|]+)(?:\|(?P<mods>[a-z|]+))?$",
    re.I,
)


def _load_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the Sigma subset used by CyberLens: nested maps, lists, and scalars."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    pending_key: tuple[int, Any, str] | None = None

    def current_container(indent: int) -> Any:
        while stack and stack[-1][0] >= indent:
            stack.pop()
        return stack[-1][1]

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        parent = current_container(indent)
        if line.startswith("- "):
            value = _scalar(line[2:].strip())
            if not isinstance(parent, list):
                if pending_key is None:
                    continue
                indent_k, container, key = pending_key
                new_list: list[Any] = []
                container[key] = new_list
                stack.append((indent_k, new_list))
                parent = new_list
                pending_key = None
            parent.append(value)
            continue
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        key = key.strip().strip("'\"")
        rest = rest.strip()
        if not isinstance(parent, dict):
            continue
        if rest == "":
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
            pending_key = (indent, parent, key)
        else:
            parent[key] = _scalar(rest)
            pending_key = None
    return root


def _scalar(value: str) -> Any:
    if value.startswith(("'", '"')) and value.endswith(("'", '"')) and len(value) >= 2:
        return value[1:-1]
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return value


def load_rules(data_dir: Path) -> list[dict[str, Any]]:
    folder = data_dir / "sigma"
    if not folder.exists():
        return []
    rules = []
    for path in sorted(folder.glob("*.yml")) + sorted(folder.glob("*.yaml")):
        doc = _load_simple_yaml(path.read_text(encoding="utf-8"))
        if doc.get("detection"):
            doc["_path"] = path.name
            rules.append(doc)
    return rules


def event_fields(line: str, joined: JoinedAudit | None = None) -> dict[str, str]:
    fields: dict[str, str] = {"message": line, "raw": line}
    req = parse_access_log(line)
    if req is not None:
        path = req.decoded_path
        stem, _, query = path.partition("?")
        fields.update(
            {
                "cs-method": req.method,
                "cs-uri-stem": stem,
                "cs-uri-query": query,
                "c-uri": path,
                "c-useragent": req.user_agent,
                "cs-user-agent": req.user_agent,
                "src_ip": req.client_ip,
            }
        )
    if joined is not None:
        image = joined.exe or ""
        fields.update(
            {
                "Image": image,
                "CommandLine": joined.command or image,
                "User": user_name(joined.uid) or "",
                "uid": joined.uid or "",
                "auid": joined.auid or "",
                "ParentImage": joined.parent_exe or "",
                "ParentCommandLine": joined.parent_comm or "",
                "CurrentDirectory": "",
            }
        )
    sudo = _SUDO.search(line)
    if sudo and "CommandLine" not in fields:
        cmd = sudo.group(2).strip()
        fields.update(
            {
                "User": sudo.group(1),
                "CommandLine": cmd,
                "Image": cmd.split()[0] if cmd else "",
            }
        )
    return fields


def _values(spec: Any) -> list[str]:
    if spec is None:
        return []
    if isinstance(spec, list):
        return [str(v) for v in spec]
    return [str(spec)]


def _match_field(fields: dict[str, str], key: str, spec: Any) -> bool:
    m = _MOD.match(key)
    if not m:
        return False
    field = m.group("field")
    mods = (m.group("mods") or "").split("|") if m.group("mods") else []
    hay = str(fields.get(field, fields.get(field.lower(), "")) or "")
    needles = _values(spec)
    if not needles:
        return False
    checks = []
    for needle in needles:
        if "re" in mods:
            ok = re.search(needle, hay) is not None
        elif "contains" in mods:
            ok = needle.lower() in hay.lower()
        elif "startswith" in mods:
            ok = hay.lower().startswith(needle.lower())
        elif "endswith" in mods:
            ok = hay.lower().endswith(needle.lower())
        else:
            ok = hay.lower() == needle.lower()
        checks.append(ok)
    if "all" in mods:
        return all(checks)
    return any(checks)


def _match_selection(fields: dict[str, str], selection: Any) -> bool:
    if isinstance(selection, list):
        return any(_match_selection(fields, item) for item in selection)
    if not isinstance(selection, dict):
        return False
    return all(_match_field(fields, key, spec) for key, spec in selection.items())


def _eval_condition(condition: str, matched: dict[str, bool]) -> bool:
    tokens = re.findall(r"\(|\)|\b(?:and|or|not|1 of|all of)\b|[A-Za-z0-9_*]+", condition, flags=re.I)
    i = 0

    def peek() -> str | None:
        return tokens[i] if i < len(tokens) else None

    def take() -> str:
        nonlocal i
        tok = tokens[i]
        i += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while peek() and peek().lower() == "or":
            take()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_not()
        while peek() and peek().lower() == "and":
            take()
            rhs = parse_not()
            val = val and rhs
        return val

    def parse_not() -> bool:
        if peek() and peek().lower() == "not":
            take()
            return not parse_not()
        return parse_primary()

    def names_for(pattern: str) -> list[str]:
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return [n for n in matched if n.startswith(prefix)]
        return [pattern] if pattern in matched else [pattern]

    def parse_primary() -> bool:
        tok = peek()
        if tok == "(":
            take()
            val = parse_or()
            if peek() == ")":
                take()
            return val
        if tok and tok.lower() in {"1 of", "all of"}:
            quant = take().lower()
            target = take() if peek() else "them"
            if target.lower() == "them":
                names = list(matched)
            else:
                names = names_for(target)
            flags = [matched.get(n, False) for n in names]
            return any(flags) if quant.startswith("1") else all(flags) if flags else False
        if tok is None:
            return False
        name = take()
        return matched.get(name, False)

    if not tokens:
        return False
    return parse_or()


def match_rule(rule: dict[str, Any], fields: dict[str, str]) -> bool:
    detection = rule.get("detection") or {}
    condition = str(detection.get("condition") or "selection")
    matched = {}
    for name, spec in detection.items():
        if name == "condition":
            continue
        matched[name] = _match_selection(fields, spec)
    try:
        return _eval_condition(condition, matched)
    except Exception:
        return False


def detect_sigma(
    line: str,
    rules: list[dict[str, Any]],
    joined: JoinedAudit | None = None,
) -> list[AttackHit]:
    if not rules:
        return []
    fields = event_fields(line, joined)
    req = parse_access_log(line)
    hits: list[AttackHit] = []
    for rule in rules:
        logsource = rule.get("logsource") or {}
        category = str(logsource.get("category") or "")
        product = str(logsource.get("product") or "")
        if category == "webserver" and req is None:
            continue
        if category == "process_creation" and joined is None and "COMMAND=" not in line:
            continue
        if product == "linux" and req is not None:
            continue
        if not match_rule(rule, fields):
            continue
        title = str(rule.get("title") or rule.get("_path") or "sigma")
        level = str(rule.get("level") or "medium")
        conf = {"critical": 0.97, "high": 0.93, "medium": 0.86, "low": 0.7}.get(level, 0.85)
        hits.append(
            AttackHit(
                kind=str(rule.get("kind") or "sigma"),
                field="sigma",
                evidence=title[:180],
                decoded=fields.get("CommandLine") or fields.get("c-uri") or line,
                pattern=str(rule.get("id") or rule.get("_path")),
                confidence=conf,
            )
        )
    return hits
