from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from cyberlens.schema import EventType

MODEL_VERSION = "t1-format-tfidf-v0.2"
UNSURE_THRESHOLD = 0.58

# Cue phrases → event type (rule baseline features also used as prior).
CUES: list[tuple[EventType, tuple[str, ...]]] = [
    (EventType.AUTHENTICATION_FAILURE, (
        "failed password", "authentication failure", "failed login",
        "invalid credentials", "failed logon", "auth fail",
        "account failed to log on", "authentication failed",
        "login failed", "password rejected", "invalid user",
    )),
    (EventType.AUTHENTICATION_SUCCESS, (
        "accepted password", "session opened", "successful login",
        "logon success", "authentication succeeded", "accepted publickey",
        "password accepted",
    )),
    (EventType.PRIVILEGE_ESCALATION, (
        "sudo:", "privilege", "escalat", "setuid", "pam_unix(sudo",
        "pkexec", "sudoedit",
    )),
    (EventType.PROCESS_CREATION, (
        "started", "exec", "process created", "cmd.exe", "spawned",
        "execve", "new process",
    )),
    (EventType.NETWORK_CONNECTION, (
        "connection from", "connect to", "accepted connection",
        "firewall", "dst port", "incoming connection",
    )),
    (EventType.SERVICE_ERROR, (
        "error", "fatal", "segfault", "panic", "failed to start",
        "couldn't start", "null pointer",
    )),
    (EventType.SOFTWARE_BANNER, (
        "server version", "httpd", "openssh_", "banner", "running",
        "apache/", "apache http", "nginx/", "openssl ", "log4j", "jndi",
        "configured -- resuming", "server listening",
    )),
]


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9./_-]+", " ", text.lower())


def format_score(text: str) -> tuple[EventType, float] | None:
    """High-precision labels for known log formats, applied before the classifier."""
    from cyberlens.http_parse import parse_access_log, parse_error_log

    req = parse_access_log(text)
    if req is not None:
        path = req.decoded_path.lower()
        if "/login" in path and req.status in {401, 403}:
            return EventType.AUTHENTICATION_FAILURE, 0.9
        if "/login" in path and req.status in {200, 204, 302, 303}:
            return EventType.AUTHENTICATION_SUCCESS, 0.72
        return EventType.NETWORK_CONNECTION, 0.93
    if parse_error_log(text) is not None:
        return EventType.SERVICE_ERROR, 0.9

    low = text.lower()
    # Prefer primary security semantics over the surrounding log format.
    rule_lab, rule_conf = rule_score(text)
    if rule_lab in {
        EventType.AUTHENTICATION_FAILURE,
        EventType.AUTHENTICATION_SUCCESS,
        EventType.PRIVILEGE_ESCALATION,
    } and rule_conf >= 0.55:
        return rule_lab, max(rule_conf, 0.9)
    if "sshd" in low and "failed password" in low:
        return EventType.AUTHENTICATION_FAILURE, 0.96
    if "sshd" in low and ("accepted password" in low or "accepted publickey" in low):
        return EventType.AUTHENTICATION_SUCCESS, 0.96
    if "firewall:" in low or "action=drop" in low or "action=accept" in low:
        return EventType.NETWORK_CONNECTION, 0.9
    if "dnsmasq" in low and "query[" in low:
        return EventType.NETWORK_CONNECTION, 0.9
    if re.search(r"\bsudo(?:\[\d+\])?:", low):
        return EventType.PRIVILEGE_ESCALATION, 0.92
    return None


def rule_score(text: str) -> tuple[EventType, float]:
    n = _norm(text)
    hits: dict[EventType, int] = defaultdict(int)
    for etype, cues in CUES:
        for cue in cues:
            if cue in n:
                hits[etype] += 1
    if not hits:
        return EventType.UNRESOLVED, 0.0
    best = max(hits, key=hits.get)
    total = sum(hits.values())
    return best, min(0.99, 0.55 + 0.15 * hits[best] / max(total, 1))


def tokenize_bow(text: str) -> list[str]:
    unigrams = [t for t in _norm(text).split() if t]
    bigrams = [f"{a}_{b}" for a, b in zip(unigrams, unigrams[1:])]
    return unigrams + bigrams


class TfidfClassifier:
    """Multinomial log-linear over TF–IDF (closed vocabulary, no sklearn)."""

    def __init__(self) -> None:
        self.idf: dict[str, float] = {}
        self.class_weights: dict[EventType, dict[str, float]] = {}
        self.classes: list[EventType] = []
        self.fitted = False

    def fit(self, texts: list[str], labels: list[EventType]) -> None:
        docs = [tokenize_bow(t) for t in texts]
        df: Counter[str] = Counter()
        for toks in docs:
            df.update(set(toks))
        n = max(len(docs), 1)
        self.idf = {term: math.log((n + 1) / (c + 1)) + 1.0 for term, c in df.items()}
        self.classes = sorted(set(labels), key=lambda e: e.value)
        sums: dict[EventType, Counter[str]] = {c: Counter() for c in self.classes}
        for toks, lab in zip(docs, labels):
            tf = Counter(toks)
            for term, cnt in tf.items():
                sums[lab][term] += cnt * self.idf.get(term, 1.0)
        self.class_weights = {}
        for lab, ctr in sums.items():
            norm = math.sqrt(sum(v * v for v in ctr.values())) or 1.0
            self.class_weights[lab] = {k: v / norm for k, v in ctr.items()}
        self.fitted = True

    def predict(self, text: str) -> tuple[EventType, float]:
        formatted = format_score(text)
        if formatted is not None:
            return formatted
        rule_lab, rule_conf = rule_score(text)
        # Explicit lexical cues are high-precision; do not let bag-of-words override them.
        if rule_lab != EventType.UNRESOLVED and rule_conf >= 0.55:
            return rule_lab, rule_conf
        if not self.fitted:
            if rule_conf < UNSURE_THRESHOLD:
                return EventType.UNRESOLVED, rule_conf
            return rule_lab, rule_conf
        toks = tokenize_bow(text)
        tf = Counter(toks)
        vec = {t: (c * self.idf.get(t, 1.0)) for t, c in tf.items()}
        nrm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        vec = {k: v / nrm for k, v in vec.items()}
        scores: dict[EventType, float] = {}
        for lab, w in self.class_weights.items():
            scores[lab] = sum(vec.get(t, 0.0) * wt for t, wt in w.items())
        if not scores:
            return EventType.UNRESOLVED, 0.0
        best = max(scores, key=scores.get)
        raw = scores[best]
        conf = max(0.0, min(0.99, (raw + 1) / 2))
        if conf < UNSURE_THRESHOLD:
            return EventType.UNRESOLVED, conf
        return best, conf


_GLOBAL = TfidfClassifier()


def seed_classifier(texts: list[str], labels: list[EventType]) -> None:
    _GLOBAL.fit(texts, labels)


def normalize_event(text: str) -> tuple[EventType, float]:
    formatted = format_score(text)
    if formatted is not None:
        return formatted
    if _GLOBAL.fitted:
        return _GLOBAL.predict(text)
    lab, conf = rule_score(text)
    if conf < UNSURE_THRESHOLD:
        return EventType.UNRESOLVED, conf
    return lab, conf
