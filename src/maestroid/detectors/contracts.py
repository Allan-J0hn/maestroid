from __future__ import annotations

from typing import Literal, NotRequired, TypedDict


class EvidenceRef(TypedDict):
    artifact_id: str
    kind: Literal["snippet", "fact", "graph-node", "graph-edge", "tool-output"]
    key: str


class MatchLocation(TypedDict):
    file_path: str
    class_name: str
    method_name: str
    line_start: int
    line_end: int


class ConfidenceBasis(TypedDict):
    signals: list[str]
    penalties: list[str]
    ownership: Literal["first_party", "third_party", "unknown"]


class DetectorMatchBase(TypedDict):
    detector_id: str
    detector_family: str
    title: str
    summary: str
    severity: str
    confidence: float
    evidence_refs: list[EvidenceRef]
    primary_location: MatchLocation
    confidence_basis: ConfidenceBasis


class ApiMisuseMatch(DetectorMatchBase, total=False):
    rule_id: str
    category: str
    remediation: str
    owasp: dict[str, object]
    engine_version: str
    api_symbol: str
    misuse_kind: str
    owasp_masvs: list[str]
    owasp_maswe: list[str]


class ManifestExposureMatch(DetectorMatchBase, total=False):
    component_name: str
    component_type: str
    export_reason: str
    required_permission: str | None


class CorrelatedRiskMatch(DetectorMatchBase, total=False):
    contributing_match_ids: list[str]
    correlation_reason: str
    supporting_locations: list[MatchLocation]


class PatternRuleMatch(DetectorMatchBase, total=False):
    rule_id: str
    category: str
    snippet: str
    remediation: str
    owasp: dict[str, object]
    component_name: str | None
    engine_version: str


class ManifestPolicyMatch(DetectorMatchBase, total=False):
    rule_id: str
    category: str
    snippet: str
    remediation: str
    owasp: dict[str, object]
    component_name: str | None
    engine_version: str


class SecretPatternMatch(DetectorMatchBase, total=False):
    rule_id: str
    description: str
    snippet: str
    owasp: dict[str, object]
    remediation_summary: str
    remediation_steps: list[str]
    artifact_id: str
    engine_version: str
    evidence_summary: str


class DetectorFamilyReport(TypedDict):
    family: str
    detector_ids: list[str]
    raw_match_count: int
    notes: NotRequired[str]