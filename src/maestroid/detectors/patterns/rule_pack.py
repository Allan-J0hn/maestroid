from __future__ import annotations

import re
from dataclasses import dataclass

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import PatternRuleMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location


@dataclass(frozen=True)
class CodePatternRule:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: float
    pattern: re.Pattern[str]
    remediation: str
    owasp: dict[str, object]


class RulePackCodeDetector:
    meta = DetectorMeta(
        detector_id="patterns.rule_pack",
        family=DetectorFamily.PATTERNS,
        version="0.1.0",
        description="Rule-pack-backed code pattern detector over the shared code index.",
    )

    def __init__(self, rules: tuple[CodePatternRule, ...]) -> None:
        self.rules = rules

    def run(self, bundle: AnalysisBundle) -> tuple[PatternRuleMatch, ...]:
        matches: list[PatternRuleMatch] = []
        for code_file in bundle.code_index.files:
            source_text = bundle.code_index.read_text(code_file)
            ownership = bundle.ownership_index.for_class_name(code_file.class_name)
            for line_number, line in enumerate(source_text.splitlines(), start=1):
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
                            "category": rule.category,
                            "snippet": line.strip()[:300],
                            "remediation": rule.remediation,
                            "owasp": rule.owasp,
                            "component_name": None,
                            "engine_version": "0.2.0",
                            "evidence_refs": [
                                make_evidence_ref(
                                    artifact_id="artifact:decompile-analysis:source-index",
                                    kind="snippet",
                                    key=f"{code_file.file_path}:{line_number}",
                                )
                            ],
                            "primary_location": make_location(
                                file_path=code_file.file_path,
                                class_name=code_file.class_name,
                                method_name="unknown",
                                line_start=line_number,
                                line_end=line_number,
                            ),
                            "confidence_basis": make_confidence_basis(
                                ownership=ownership.kind,
                                signals=["rule_pack:regex_match", f"ownership:{ownership.reason}"],
                            ),
                        }
                    )
        return tuple(matches)