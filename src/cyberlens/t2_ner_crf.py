from __future__ import annotations

import json
import pickle
import re
from functools import lru_cache
from pathlib import Path

from cyberlens.preprocess import Token
from cyberlens.schema import Entity
from cyberlens.t2_ner import software_gazetteer

MODEL_VERSION = "t2-crf-v0.2"
ENTITY_TYPES = (
    "ip", "port", "username", "process", "software", "version",
    "os", "file", "domain", "timestamp",
)

# Domain-aware tokenizer: preserves timestamps, Unix paths, Windows executables,
# IPs/domains/dotted versions, and hyphenated identifiers while splitting around
# '/', '_', '[', ']', '(', ')', ':' delimiters in banners/syslog headers.
DOMAIN_TOKEN_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?"
    r"|\d{2}:\d{2}:\d{2}"
    r"|\d{2}:\d{2}"
    r"|(?<![A-Za-z0-9])/[A-Za-z0-9._/-]+"
    r"|[A-Za-z0-9._-]+\.exe\b"
    r"|[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)+"
    r"|[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
    r"|[^\sA-Za-z0-9]"
)


def domain_tokenize(text: str) -> list[Token]:
    return [Token(m.group(), m.start(), m.end()) for m in DOMAIN_TOKEN_RE.finditer(text)]


def _model_path(data_dir: Path | None = None) -> Path:
    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    return root / "models" / "t2_crf.pkl"


def model_available(data_dir: Path | None = None) -> bool:
    return _model_path(data_dir).exists()


def _shape(tok: str) -> str:
    out = []
    for ch in tok:
        if ch.isdigit():
            out.append("d")
        elif ch.isalpha():
            out.append("x" if ch.islower() else "X")
        else:
            out.append(ch)
    return ("".join(out))[:20]


@lru_cache(maxsize=1)
def _gazetteer_lower() -> set[str]:
    return {g.lower() for g in software_gazetteer()}


def _gazetteer_flags(tok: str) -> dict[str, bool]:
    low = tok.lower()
    flags = {f"gaz_{a}": False for a in ("ip", "port", "user", "proc", "sw", "ver", "os", "file", "dom", "ts")}
    if re.fullmatch(r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)", tok):
        flags["gaz_ip"] = True
    if tok.isdigit() and 0 < int(tok) <= 65535:
        flags["gaz_port"] = True
    if low in _gazetteer_lower():
        flags["gaz_sw"] = True
    if re.fullmatch(r"\d+\.\d+(?:\.\d+)*[a-zA-Z]?(?:p\d+)?", tok):
        flags["gaz_ver"] = True
    if low in {"unix", "linux", "ubuntu", "debian", "centos", "freebsd", "windows", "fedora", "rhel"}:
        flags["gaz_os"] = True
    if tok.startswith("/") or low.endswith(".exe"):
        flags["gaz_file"] = True
    if re.search(r"\.(com|net|org|io|local|edu|example)$", low):
        flags["gaz_dom"] = True
    if re.fullmatch(r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|\d{2}:\d{2}(?::\d{2})?|\d{4}-\d{2}-\d{2}.*)", tok, re.I):
        flags["gaz_ts"] = True
    return flags


def token_features(tok: str, i: int, toks: list[str]) -> dict[str, str | bool]:
    feats: dict[str, str | bool] = {
        "bias": True,
        "tok": tok.lower(),
        "shape": _shape(tok),
        "isdigit": tok.isdigit(),
        "hasdigit": any(c.isdigit() for c in tok),
        "hasalpha": any(c.isalpha() for c in tok),
        "hasslash": "/" in tok,
        "hasdot": "." in tok,
        "ispunct": len(tok) == 1 and not tok.isalnum(),
    }
    if i > 0:
        feats["prev"] = toks[i - 1].lower()
        feats["prev_shape"] = _shape(toks[i - 1])
    else:
        feats["BOS"] = True
    if i > 1:
        feats["prev2"] = toks[i - 2].lower()
    if i + 1 < len(toks):
        feats["next"] = toks[i + 1].lower()
        feats["next_shape"] = _shape(toks[i + 1])
    else:
        feats["EOS"] = True
    if i + 2 < len(toks):
        feats["next2"] = toks[i + 2].lower()
    feats.update(_gazetteer_flags(tok))
    return feats


def _bio_for_token(start: int, end: int, entities: list[dict]) -> str:
    best = "O"
    for ent in entities:
        es, ee = ent["start"], ent["end"]
        if start >= es and end <= ee:
            et = ent["type"]
            tag = f"B-{et}" if start == es else f"I-{et}"
            if best == "O" or len(tag) > len(best):
                best = tag
    return best


def sentences_from_d2(rows: list[dict]) -> tuple[list[list[dict]], list[list[str]]]:
    X: list[list[dict]] = []
    y: list[list[str]] = []
    for row in rows:
        text = row["text"]
        toks = domain_tokenize(text)
        if not toks:
            continue
        tok_texts = [t.text for t in toks]
        feats = [token_features(t.text, i, tok_texts) for i, t in enumerate(toks)]
        tags = [
            _bio_for_token(t.start, t.end, row.get("entities", []))
            for t in toks
        ]
        X.append(feats)
        y.append(tags)
    return X, y


def _augment_silver_entities(rows: list[dict]) -> list[dict]:
    """Add regex NER spans as silver labels where gold annotations are sparse."""
    from cyberlens.t2_ner import extract_entities

    out: list[dict] = []
    for row in rows:
        text = row["text"]
        occupied = [(e["start"], e["end"]) for e in row.get("entities", []) if "start" in e]
        ents = list(row.get("entities", []))
        for ent in extract_entities(text, backend="regex"):
            if any(not (ent.end <= s or ent.start >= e) for s, e in occupied):
                continue
            ents.append(
                {"type": ent.type, "text": ent.text, "start": ent.start, "end": ent.end}
            )
            occupied.append((ent.start, ent.end))
        out.append({**row, "entities": ents})
    return out


def train_crf(data_dir: Path | None = None, *, silver: bool = True) -> dict:
    try:
        import sklearn_crfsuite
    except ImportError as exc:
        raise RuntimeError("Install optional ML deps: pip install -e '.[ml]'") from exc

    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    path = root / "datasets" / "d2_ner.jsonl"
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    train_rows = [r for r in rows if r.get("split") in (None, "train", "dev")]
    if silver:
        train_rows = _augment_silver_entities(train_rows)
    X, y = sentences_from_d2(train_rows)
    crf = sklearn_crfsuite.CRF(
        algorithm="lbfgs",
        c1=0.1,
        c2=0.1,
        max_iterations=100,
        all_possible_transitions=True,
    )
    crf.fit(X, y)
    out = _model_path(root)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as f:
        pickle.dump(crf, f)
    _load_crf_cached.cache_clear()
    return {
        "n_sentences": len(X),
        "model_path": str(out),
        "labels": list(crf.classes_),
        "silver_augment": silver,
    }


@lru_cache(maxsize=4)
def _load_crf_cached(path_str: str, mtime_ns: int):
    with Path(path_str).open("rb") as f:
        return pickle.load(f)


def _load_crf(data_dir: Path | None = None):
    path = _model_path(data_dir)
    return _load_crf_cached(str(path), path.stat().st_mtime_ns)


def _tags_to_entities(text: str, toks: list[Token], tags: list[str]) -> list[Entity]:
    entities: list[Entity] = []
    i = 0
    while i < len(tags):
        tag = tags[i]
        if tag == "O" or "-" not in tag:
            i += 1
            continue
        _kind, etype = tag.split("-", 1)
        if etype not in ENTITY_TYPES:
            i += 1
            continue
        start = toks[i].start
        j = i + 1
        while j < len(tags) and tags[j] == f"I-{etype}":
            j += 1
        end = toks[j - 1].end
        span = text[start:end]
        entities.append(Entity(type=etype, text=span, start=start, end=end, confidence=0.85))
        i = j
    return entities


def extract_entities_crf(text: str, data_dir: Path | None = None) -> list[Entity]:
    if not model_available(data_dir):
        return []
    crf = _load_crf(data_dir)
    toks = domain_tokenize(text)
    if not toks:
        return []
    tok_texts = [t.text for t in toks]
    X = [token_features(t.text, i, tok_texts) for i, t in enumerate(toks)]
    tags = crf.predict([X])[0]
    return _tags_to_entities(text, toks, tags)
