from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from maestroid.contracts import validate_detector_finding
from maestroid.models import DetectorFinding, OwaspMapping


DEFAULT_REFERENCES = ("https://mas.owasp.org/",)
PATH_SUMMARY_PATTERN = re.compile(r"^([^\[]+)\[(.+):(\d+)\s*->\s*(.+):(\d+)\]$")


@dataclass(frozen=True)
class RuleFindingInput:
    run_id: str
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
    owasp: OwaspMapping | dict
    remediation: str
    component_name: str | None = None
    artifact_id: str = "artifact:rule-engine:raw"


@dataclass(frozen=True)
class SecretFindingInput:
    run_id: str
    title: str
    description: str
    severity: str
    confidence: float
    rule_id: str
    file_path: str
    class_name: str
    line_number: int
    snippet: str
    owasp: OwaspMapping | dict
    remediation_summary: str
    remediation_steps: Sequence[str]
    artifact_id: str
    engine_version: str = "0.2.0"
    remediation_references: Sequence[str] = DEFAULT_REFERENCES
    evidence_summary: str | None = None


@dataclass(frozen=True)
class DataflowFindingInput:
    run_id: str
    source: str
    sink: str
    path_summary: str
    confidence: float
    taint_chain: Sequence[str] = field(default_factory=tuple)
    source_location: dict[str, object] | None = None
    sink_location: dict[str, object] | None = None
    artifact_id: str = "artifact:dataflow-analysis:raw"
    engine_version: str = "0.1.0"


def build_rule_finding(data: RuleFindingInput) -> DetectorFinding:
    component_name = data.component_name or data.class_name
    component_type = "manifest" if data.file_path == "AndroidManifest.xml" else "code"
    seed = f"{data.rule_id}:{data.file_path}:{data.line_number}:{data.snippet}"
    finding = _build_detector_finding(
        finding_id=_hashed_id("rule", seed),
        title=data.title,
        description=data.title,
        category=data.category,
        severity=data.severity,
        confidence=data.confidence,
        tool="rule-engine",
        rule_id=data.rule_id,
        engine_version=data.engine_version,
        component_name=component_name,
        component_type=component_type,
        file_path=data.file_path,
        class_name=data.class_name,
        method_name=data.method_name,
        line_start=data.line_number,
        line_end=data.line_number,
        evidence_summary=f"Pattern matched for {data.rule_id}.",
        artifact_refs=[data.artifact_id],
        code_snippet=data.snippet,
        owasp=data.owasp,
        remediation_summary=data.remediation,
        remediation_steps=[data.remediation],
        remediation_references=DEFAULT_REFERENCES,
        run_id=data.run_id,
        provenance_skill="rule-engine",
        artifact_id=data.artifact_id,
    )
    return finding


def build_secret_finding(data: SecretFindingInput) -> DetectorFinding:
    seed = f"{data.rule_id}:{data.file_path}:{data.line_number}:{data.snippet}"
    finding = _build_detector_finding(
        finding_id=_hashed_id("secret", seed),
        title=data.title,
        description=data.description,
        category="hardcoded-secrets",
        severity=data.severity,
        confidence=data.confidence,
        tool="secrets-scan",
        rule_id=data.rule_id,
        engine_version=data.engine_version,
        component_name=data.class_name,
        component_type="code",
        file_path=data.file_path,
        class_name=data.class_name,
        method_name="unknown",
        line_start=data.line_number,
        line_end=data.line_number,
        evidence_summary=data.evidence_summary or f"Pattern matched for {data.rule_id}.",
        artifact_refs=[data.artifact_id],
        code_snippet=data.snippet,
        owasp=data.owasp,
        remediation_summary=data.remediation_summary,
        remediation_steps=list(data.remediation_steps),
        remediation_references=data.remediation_references,
        run_id=data.run_id,
        provenance_skill="secrets-scan",
        artifact_id=data.artifact_id,
    )
    return finding


def build_dataflow_finding(data: DataflowFindingInput) -> DetectorFinding:
    class_name, method_name, file_path, line_start, line_end = _extract_location(data.path_summary)
    if data.source_location is not None and data.sink_location is not None:
        source_location = data.source_location
        sink_location = data.sink_location
        if _is_valid_flow_location(source_location) and _is_valid_flow_location(sink_location):
            class_name = str(source_location["class_name"])
            method_name = str(source_location["method_name"])
            file_path = str(source_location["file_path"])
            line_start = int(source_location["line_start"])
            line_end = int(sink_location["line_end"])
    confidence = max(0.0, min(1.0, float(data.confidence)))
    taint_chain = list(data.taint_chain)
    if not taint_chain:
        taint_chain = [f"source:{data.source}@{line_start}", f"sink:{data.sink}@{line_end}"]
    seed = f"{data.source}:{data.sink}:{data.path_summary}"
    finding = _build_detector_finding(
        finding_id=_hashed_id("dataflow", seed),
        title=f"Potential {data.source} to {data.sink} data flow",
        description="Deterministic static flow correlation found a potential source-to-sink path.",
        category="dataflow",
        severity=_severity_from_confidence(confidence),
        confidence=confidence,
        tool="dataflow-analysis",
        rule_id="MST-DATAFLOW-001",
        engine_version=data.engine_version,
        component_name=class_name,
        component_type="code",
        file_path=file_path,
        class_name=class_name,
        method_name=method_name,
        line_start=line_start,
        line_end=line_end,
        evidence_summary=f"Potential data flow detected from {data.source} to {data.sink}.",
        artifact_refs=[data.artifact_id],
        source=data.source,
        sink=data.sink,
        path_summary=data.path_summary,
        taint_chain=taint_chain,
        owasp={
            "masvs": ["MASVS-CODE"],
            "maswe": ["MASWE-0013"],
            "mobile_top10": ["M2"],
            "cwe": ["CWE-200"],
        },
        remediation_summary="Validate and constrain source-to-sink paths with input validation and output hardening.",
        remediation_steps=[
            "Confirm data sensitivity at source.",
            "Apply validation/sanitization and least-privilege sink handling.",
        ],
        remediation_references=DEFAULT_REFERENCES,
        run_id=data.run_id,
        provenance_skill="dataflow-analysis",
        artifact_id=data.artifact_id,
    )
    return finding


def _build_detector_finding(
    *,
    finding_id: str,
    title: str,
    description: str,
    category: str,
    severity: str,
    confidence: float,
    tool: str,
    rule_id: str,
    engine_version: str,
    component_name: str,
    component_type: str,
    file_path: str,
    class_name: str,
    method_name: str,
    line_start: int,
    line_end: int,
    evidence_summary: str,
    artifact_refs: Sequence[str],
    owasp: OwaspMapping | dict,
    remediation_summary: str,
    remediation_steps: Sequence[str],
    remediation_references: Sequence[str],
    run_id: str,
    provenance_skill: str,
    artifact_id: str,
    code_snippet: str | None = None,
    source: str | None = None,
    sink: str | None = None,
    path_summary: str | None = None,
    taint_chain: Sequence[str] | None = None,
) -> DetectorFinding:
    evidence = {
        "summary": evidence_summary,
        "artifact_refs": list(artifact_refs),
    }
    if code_snippet is not None:
        evidence["code_snippet"] = code_snippet
    if source is not None:
        evidence["source"] = source
    if sink is not None:
        evidence["sink"] = sink
    if path_summary is not None:
        evidence["path_summary"] = path_summary
    if taint_chain is not None:
        evidence["taint_chain"] = list(taint_chain)

    finding: DetectorFinding = {
        "finding_id": finding_id,
        "title": title,
        "description": description,
        "category": category,
        "severity": severity,
        "confidence": float(confidence),
        "risk_score": 0.0,
        "detector": {
            "tool": tool,
            "rule_id": rule_id,
            "deterministic": True,
            "engine_version": engine_version,
        },
        "component": {
            "name": component_name,
            "type": component_type,
        },
        "location": {
            "file_path": file_path,
            "class_name": class_name,
            "method_name": method_name,
            "line_start": max(1, int(line_start)),
            "line_end": max(int(line_start), int(line_end)),
        },
        "evidence": evidence,
        "owasp": {
            "masvs": list(owasp.get("masvs", [])),
            "maswe": list(owasp.get("maswe", [])),
            "mobile_top10": list(owasp.get("mobile_top10", [])),
            "cwe": list(owasp.get("cwe", [])),
        },
        "llm_assist": {
            "used": False,
            "operations": [],
            "notes": "",
        },
        "remediation": {
            "summary": remediation_summary,
            "steps": list(remediation_steps),
            "references": list(remediation_references),
        },
        "provenance": {
            "run_id": run_id,
            "skill": provenance_skill,
            "artifact_id": artifact_id,
            "parent_artifacts": list(artifact_refs),
        },
    }
    validate_detector_finding(finding)
    return finding


def _hashed_id(prefix: str, seed: str) -> str:
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _extract_location(path_summary: str) -> tuple[str, str, str, int, int]:
    match = PATH_SUMMARY_PATTERN.match(path_summary)
    if not match:
        return "unknown", "unknown", "unknown", 1, 1

    class_method = match.group(1).strip()
    file_path = match.group(2).strip()
    line_start = int(match.group(3))
    line_end = int(match.group(5))

    if "." in class_method:
        class_name, method_name = class_method.rsplit(".", 1)
    else:
        class_name, method_name = class_method, "unknown"

    return class_name or "unknown", method_name or "unknown", file_path or "unknown", max(1, line_start), max(1, line_end)


def _severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.7:
        return "medium"
    return "low"


def _is_valid_flow_location(location: dict[str, object]) -> bool:
    required = ["file_path", "class_name", "method_name", "line_start", "line_end"]
    if any(key not in location for key in required):
        return False
    return (
        isinstance(location["file_path"], str)
        and isinstance(location["class_name"], str)
        and isinstance(location["method_name"], str)
        and isinstance(location["line_start"], int)
        and isinstance(location["line_end"], int)
    )