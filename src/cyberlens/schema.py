from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class EventType(str, Enum):
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    AUTHENTICATION_SUCCESS = "AUTHENTICATION_SUCCESS"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    PROCESS_CREATION = "PROCESS_CREATION"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    SERVICE_ERROR = "SERVICE_ERROR"
    SOFTWARE_BANNER = "SOFTWARE_BANNER"
    UNRESOLVED = "UNRESOLVED"


class IdentityStatus(str, Enum):
    OBSERVED = "Observed"
    INFERRED = "Inferred"
    UNRESOLVED = "Unresolved"


class LinkStatus(str, Enum):
    LINKED = "linked"
    AMBIGUOUS = "ambiguous"
    UNRESOLVED = "unresolved"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INSUFFICIENT = "INSUFFICIENT"


class FindingStatus(str, Enum):
    CONFIRMED = "confirmed"
    CANDIDATE = "candidate"
    ALERT = "alert"
    INSUFFICIENT = "insufficient"


@dataclass
class Entity:
    type: str
    text: str
    start: int
    end: int
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProductLink:
    mention: str
    mention_start: int
    mention_end: int
    product_id: str | None
    cpe: str | None
    score: float
    status: LinkStatus
    identity: IdentityStatus
    version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["identity"] = self.identity.value
        return d


@dataclass
class AttackHit:
    kind: str
    field: str
    evidence: str
    decoded: str
    pattern: str
    confidence: float = 0.95

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CorrelationAlert:
    kind: str
    source_ip: str
    window_start: str
    window_end: str
    event_ids: list[str]
    count: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CveCandidate:
    cve_id: str
    score: float
    reasons: list[str]
    severity: str | None = None
    description: str | None = None
    version_compatible: bool | None = None
    cwe: str | None = None
    cvss: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NormalizedEvent:
    event_id: str
    raw_text: str
    event_type: EventType
    event_type_confidence: float
    entities: list[Entity] = field(default_factory=list)
    product_links: list[ProductLink] = field(default_factory=list)
    attacks: list[AttackHit] = field(default_factory=list)
    model_versions: dict[str, str] = field(default_factory=dict)
    source_ip: str | None = None
    timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "raw_text": self.raw_text,
            "event_type": self.event_type.value,
            "event_type_confidence": self.event_type_confidence,
            "entities": [e.to_dict() for e in self.entities],
            "product_links": [p.to_dict() for p in self.product_links],
            "attacks": [a.to_dict() for a in self.attacks],
            "model_versions": self.model_versions,
            "source_ip": self.source_ip,
            "timestamp": self.timestamp,
        }


@dataclass
class Finding:
    finding_id: str
    event_id: str
    candidate_cves: list[CveCandidate]
    selected_candidate: str | None
    confidence: Confidence
    explanation: str
    evidence_spans: list[dict[str, Any]]
    kb_version: str
    model_versions: dict[str, str]
    status: FindingStatus = FindingStatus.INSUFFICIENT
    linked_products: list[dict[str, Any]] = field(default_factory=list)
    support_events: list[str] = field(default_factory=list)
    attacks: list[AttackHit] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "event_id": self.event_id,
            "support_events": self.support_events,
            "linked_products": self.linked_products,
            "candidate_cves": [c.to_dict() for c in self.candidate_cves],
            "selected_candidate": self.selected_candidate,
            "status": self.status.value,
            "confidence": self.confidence.value,
            "explanation": self.explanation,
            "evidence_spans": self.evidence_spans,
            "attacks": [a.to_dict() for a in self.attacks],
            "kb_version": self.kb_version,
            "model_versions": self.model_versions,
        }


@dataclass
class AnalysisResult:
    events: list[NormalizedEvent]
    findings: list[Finding]
    kb_version: str
    model_versions: dict[str, str]
    input_sha256: str = ""
    warnings: list[str] = field(default_factory=list)
    correlations: list[CorrelationAlert] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "events": [e.to_dict() for e in self.events],
            "findings": [f.to_dict() for f in self.findings],
            "kb_version": self.kb_version,
            "model_versions": self.model_versions,
            "input_sha256": self.input_sha256,
            "warnings": self.warnings,
            "correlations": [c.to_dict() for c in self.correlations],
        }
