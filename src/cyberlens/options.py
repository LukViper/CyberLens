from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PipelineOptions:
    """Runtime toggles for ablation studies."""

    ner_backend: str = "auto"  # auto | regex | crf
    ranker: str = "auto"  # auto | bm25 | ltr
    skip_t1: bool = False
    skip_linking: bool = False
    skip_version_gate: bool = False
    # Fit the host baseline only on events strictly before this timestamp.
    # ISO-like values such as "2022-01-24 03:01:00" are accepted.
    baseline_until: str | None = None

    def t2_version_label(self, regex_ver: str, crf_ver: str) -> str:
        if self.ner_backend == "regex":
            return regex_ver
        if self.ner_backend == "crf":
            return crf_ver
        return crf_ver  # auto prefers crf when loaded
