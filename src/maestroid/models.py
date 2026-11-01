from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, NotRequired, TypedDict


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class DetectorInfo(TypedDict):
    tool: str
    rule_id: str
    deterministic: Literal[True]
    engine_version: NotRequired[str]


class ComponentRef(TypedDict):
    name: str
    type: str


class FindingLocation(TypedDict):
    file_path: str
    class_name: str
    method_name: str
    line_start: int
    line_end: int


class DataflowLocation(TypedDict):
    file_path: str
    class_name: str
    method_name: str
    line_start: int
    line_end: int


class FindingEvidenceBase(TypedDict):
    summary: str
    artifact_refs: list[str]


class FindingEvidence(FindingEvidenceBase, total=False):
    code_snippet: str
    source: str
    sink: str
    path_summary: str
    taint_chain: list[str]


class OwaspMapping(TypedDict):
    masvs: list[str]
    maswe: list[str]
    mobile_top10: NotRequired[list[str]]
    cwe: NotRequired[list[str]]


class LLMAssist(TypedDict):
    # used is True only when an LLM really ran; with False, operations is empty.
    used: bool
    operations: list[str]
    notes: str


class Remediation(TypedDict):
    summary: str
    steps: list[str]
    references: list[str]


class Provenance(TypedDict):
    run_id: str
    skill: str
    artifact_id: str
    parent_artifacts: list[str]


class Exploitability(TypedDict):
    score: float
    tier: Literal["P1", "P2", "P3"]
    rationale: str
    factors: list[str]


class DetectorFinding(TypedDict):
    finding_id: str
    title: str
    description: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: float
    risk_score: float
    detector: DetectorInfo
    component: ComponentRef
    location: FindingLocation
    evidence: FindingEvidence
    owasp: OwaspMapping
    llm_assist: LLMAssist
    remediation: Remediation
    provenance: Provenance


class ScoredFinding(DetectorFinding):
    exploitability: Exploitability


class TriagedFinding(ScoredFinding):
    llm_assist: LLMAssist


ToolingMap = dict[str, dict[str, Any]]


class SigningInfo(TypedDict):
    cert_subject: str
    cert_issuer: str
    cert_sha256: str


class ApkUnpackPayload(TypedDict):
    package_name: str
    version_name: str
    version_code: str
    min_sdk: int
    target_sdk: int
    debuggable: bool | None
    allow_backup: bool | None
    signing: SigningInfo
    # verified, does_not_verify, unavailable or failed (see ApkUnpackSkill._verify_signature).
    signature_verification: NotRequired[str]
    # Per identity field: badging, file-name (package_name only) or unknown.
    field_sources: NotRequired[dict[str, str]]
    archive_file_count: int
    tooling: ToolingMap


class ManifestProvenance(TypedDict):
    source: str
    confidence: str
    mismatch: bool


class ManifestExportedComponent(TypedDict):
    component_type: str
    name: str
    exported: bool
    permission: str | None


class ManifestAnalysisPayload(TypedDict):
    exported_components: list[ManifestExportedComponent]
    component_details: list[dict[str, Any]]
    intent_filters: list[dict[str, Any]]
    deep_links: list[dict[str, Any]]
    custom_permissions: list[dict[str, Any]]
    provider_authorities: list[str]
    file_provider: dict[str, Any] | None
    queries_visibility: list[dict[str, Any]]
    cleartext_traffic_permitted: bool | None
    network_security_config: dict[str, Any] | None
    application: NotRequired[dict[str, Any]]
    provenance: ManifestProvenance
    # Package, versions, SDK levels and debuggable from the binary manifest, None when not stated or not
    # resolvable; present only when aapt badging did not supply every field (maestroid.analysis.app_identity).
    app_identity: NotRequired[dict[str, Any]]
    warnings: list[str]
    notes: str
    tooling: ToolingMap


class DecompileSourceIndexEntry(TypedDict):
    class_name: str
    file_path: str


class DecompilePackageRename(TypedDict):
    original: str
    renamed: str


class DecompileAnalysisPayload(TypedDict):
    decompiler: str
    status: str
    # What happened: executed, executed_with_errors, no_sources, timed_out, jadx_missing, launch_failed, failed_exit,
    # failed_policy. status says "partial" for the last four alike.
    outcome: NotRequired[str]
    source_root: str
    source_index: list[DecompileSourceIndexEntry]
    # Packages jadx --deobf renamed, from its map in the workspace; absent when no map was written.
    package_renames: NotRequired[list[DecompilePackageRename]]
    notes: str
    tooling: ToolingMap


class DataflowFlow(TypedDict, total=False):
    flow_id: str
    source: str
    sink: str
    path_summary: str
    confidence: float
    taint_chain: list[str]
    path_steps: list[str]
    barriers: list[str]
    source_location: DataflowLocation
    sink_location: DataflowLocation
    ownership: Literal["first_party", "third_party", "unknown"]
    confidence_basis: dict[str, Any]


class DataflowCoverage(TypedDict, total=False):
    scanned_files: int
    scanned_methods: int
    scanned_lines: int
    methods_with_sources: int
    methods_with_sinks: int
    candidate_flows: int
    retained_flows: int
    raw_candidate_flows: int
    first_party_candidate_flows: int
    mixed_ownership_candidate_flows: int
    ownership_excluded_flows: int
    source_family_counts: dict[str, int]
    sink_family_counts: dict[str, int]
    unsupported_constructs: list[str]


class DataflowProfileRef(TypedDict):
    profile_id: str
    profile_version: str
    profile_hash: str
    source_count: int
    sink_count: int
    profile_path: str


class DataflowAnalysisPayload(TypedDict):
    flows: list[DataflowFlow]
    sources: list[str]
    sinks: list[str]
    coverage: DataflowCoverage
    profile: DataflowProfileRef
    limitations: list[str]
    notes: str
    tooling: ToolingMap


class RuleMatch(TypedDict):
    title: str
    category: str
    severity: str
    confidence: float
    rule_id: str
    engine_version: str
    file_path: str
    class_name: str
    method_name: str
    line_number: int
    snippet: str
    component_name: str | None
    owasp: OwaspMapping
    remediation: str


class SecretMatch(TypedDict):
    title: str
    description: str
    severity: str
    confidence: float
    rule_id: str
    file_path: str
    class_name: str
    line_number: int
    snippet: str
    owasp: OwaspMapping
    remediation_summary: str
    remediation_steps: list[str]
    artifact_id: str
    engine_version: str
    evidence_summary: str


class RuleEnginePayload(TypedDict):
    matches: list[RuleMatch]
    ruleset: str


class SecretsScanPayload(TypedDict):
    matches: list[SecretMatch]
    ruleset: str
    notes: str
    tooling: ToolingMap


class FindingsNormalizerPayload(TypedDict):
    findings: list[DetectorFinding]
    attack_surface: ManifestAnalysisPayload


class RiskScorerPayload(TypedDict):
    findings: list[ScoredFinding]


class LLMTriagePayload(TypedDict):
    findings: list[TriagedFinding]


class ReportGeneratorPayload(TypedDict):
    findings_json: dict[str, Any]
    report_md: str
    overview_md: NotRequired[str]
    # run_manifest.json's completeness record (maestroid.completeness), computed once here.
    completeness: NotRequired[dict[str, Any]]


@dataclass
class Artifact:
    artifact_id: str
    name: str
    path: str
    digest: str


@dataclass
class SkillResult:
    status: str
    produced_artifact_refs: list[str] = field(default_factory=list)
    structured_payload: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunContext:
    run_id: str
    apk_sha256: str
    workspace: str
    output_dir: str
    allow_network: bool
    enable_dataflow: bool
    strict_tools: bool
    exploitability_profile: str = "default"
    dataflow_source_sink_profile: str = "android-default"
    exploitability_policy_path: str = "rules/exploitability-policy-v1.json"
    # run_manifest "input" block: what the CLI was given and which APK is analyzed (see maestroid.input_resolution).
    input_summary: dict[str, Any] | None = None
    # --keep-sources: the decompiled tree is copied to <output-dir>/decompiled/ (maestroid.kept_sources).
    keep_sources: bool = False
    # --enable-obfuscan-secrets, so completeness can tell a requested obfuscan run that left no record.
    enable_obfuscan_secrets: bool = False
    artifacts: dict[str, Artifact] = field(default_factory=dict)
    artifact_registry: dict[str, dict[str, Any]] = field(default_factory=dict)
    skill_runs: list[dict[str, Any]] = field(default_factory=list)
    payloads: dict[str, dict[str, Any]] = field(default_factory=dict)

