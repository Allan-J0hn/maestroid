from __future__ import annotations

import re
from dataclasses import dataclass

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import SecretPatternMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: str
    confidence: float
    pattern: re.Pattern[str]
    cwe: list[str]


class SecretsRegexDetector:
    meta = DetectorMeta(
        detector_id="secrets.regex_scan",
        family=DetectorFamily.SECRETS,
        version="0.1.0",
        description="Deterministic regex-based secret detector over the shared text inventory.",
    )

    def __init__(self, rules: tuple[SecretRule, ...]) -> None:
        self.rules = rules

    def run(self, bundle: AnalysisBundle) -> tuple[SecretPatternMatch, ...]:
        matches: list[SecretPatternMatch] = []
        for text_file in bundle.text_inventory.files:
            lines = bundle.text_inventory.read_lines(text_file)
            ownership = bundle.ownership_index.for_class_name(text_file.class_name)
            for line_number, line in enumerate(lines, start=1):
                for rule in self.rules:
                    if not rule.pattern.search(line):
                        continue
                    matches.append(
                        {
                            "detector_id": self.meta.detector_id,
                            "detector_family": self.meta.family.value,
                            "title": rule.title,
                            "summary": rule.title,
                            "severity": rule.severity,
                            "confidence": rule.confidence,
                            "rule_id": rule.rule_id,
                            "description": rule.title,
                            "snippet": line.strip()[:300],
                            "owasp": {
                                "masvs": ["MASVS-STORAGE"],
                                "maswe": ["MASWE-0005"],
                                "mobile_top10": ["M2"],
                                "cwe": rule.cwe,
                            },
                            "remediation_summary": "Move secrets to a secure backend or runtime provisioning mechanism.",
                            "remediation_steps": [
                                "Remove hardcoded secret from source/bundle.",
                                "Rotate potentially exposed credentials.",
                            ],
                            "artifact_id": "artifact:secrets-scan:raw",
                            "engine_version": "0.2.0",
                            "evidence_summary": f"Pattern matched for {rule.rule_id}.",
                            "evidence_refs": [
                                make_evidence_ref(
                                    artifact_id="artifact:decompile-analysis:text-inventory",
                                    kind="snippet",
                                    key=f"{text_file.file_path}:{line_number}",
                                )
                            ],
                            "primary_location": make_location(
                                file_path=text_file.file_path,
                                class_name=text_file.class_name,
                                method_name="unknown",
                                line_start=line_number,
                                line_end=line_number,
                            ),
                            "confidence_basis": make_confidence_basis(
                                ownership=ownership.kind,
                                signals=["secrets:regex_match", f"ownership:{ownership.reason}"],
                            ),
                        }
                    )
        return tuple(matches)