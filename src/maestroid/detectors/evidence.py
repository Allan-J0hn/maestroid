from __future__ import annotations

from maestroid.detectors.contracts import ConfidenceBasis, EvidenceRef, MatchLocation


def make_evidence_ref(artifact_id: str, kind: EvidenceRef["kind"], key: str) -> EvidenceRef:
    return {
        "artifact_id": artifact_id,
        "kind": kind,
        "key": key,
    }


def make_location(
    file_path: str,
    class_name: str,
    method_name: str,
    line_start: int,
    line_end: int,
) -> MatchLocation:
    return {
        "file_path": file_path,
        "class_name": class_name,
        "method_name": method_name,
        "line_start": line_start,
        "line_end": line_end,
    }


def make_confidence_basis(
    ownership: ConfidenceBasis["ownership"],
    signals: list[str],
    penalties: list[str] | None = None,
) -> ConfidenceBasis:
    return {
        "signals": signals,
        "penalties": penalties or [],
        "ownership": ownership,
    }