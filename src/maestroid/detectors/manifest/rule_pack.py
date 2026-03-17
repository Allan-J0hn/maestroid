from __future__ import annotations

from dataclasses import dataclass

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import ManifestPolicyMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location


@dataclass(frozen=True)
class ManifestRule:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: float
    remediation: str
    owasp: dict[str, object]


class RulePackManifestDetector:
    meta = DetectorMeta(
        detector_id="manifest.rule_pack",
        family=DetectorFamily.MANIFEST,
        version="0.1.0",
        description="Rule-pack-backed manifest detector over the shared manifest graph.",
    )

    def __init__(self, cleartext_rule: ManifestRule | None, exported_rule: ManifestRule | None) -> None:
        self.cleartext_rule = cleartext_rule
        self.exported_rule = exported_rule

    def run(self, bundle: AnalysisBundle) -> tuple[ManifestPolicyMatch, ...]:
        matches: list[ManifestPolicyMatch] = []

        if self.cleartext_rule and bundle.manifest_graph.cleartext_traffic_permitted is True:
            matches.append(
                self._build_match(
                    rule=self.cleartext_rule,
                    class_name="Application",
                    snippet='android:usesCleartextTraffic="true"',
                    component_name=None,
                )
            )

        if self.exported_rule:
            for component in bundle.manifest_graph.exported_without_permission():
                matches.append(
                    self._build_match(
                        rule=self.exported_rule,
                        class_name=component.name,
                        snippet=str(
                            {
                                "component_type": component.component_type,
                                "name": component.name,
                                "exported": component.exported,
                                "permission": component.permission,
                            }
                        ),
                        component_name=component.name,
                    )
                )

        return tuple(matches)

    def _build_match(
        self,
        rule: ManifestRule,
        class_name: str,
        snippet: str,
        component_name: str | None,
    ) -> ManifestPolicyMatch:
        return {
            "detector_id": self.meta.detector_id,
            "detector_family": self.meta.family.value,
            "title": rule.title,
            "summary": rule.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "rule_id": rule.rule_id,
            "category": rule.category,
            "snippet": snippet,
            "remediation": rule.remediation,
            "owasp": rule.owasp,
            "component_name": component_name,
            "engine_version": "0.2.0",
            "evidence_refs": [
                make_evidence_ref(
                    artifact_id="artifact:manifest-analysis:attack-surface",
                    kind="fact",
                    key=rule.rule_id,
                )
            ],
            "primary_location": make_location(
                file_path="AndroidManifest.xml",
                class_name=class_name,
                method_name="unknown",
                line_start=1,
                line_end=1,
            ),
            "confidence_basis": make_confidence_basis(
                ownership="first_party",
                signals=["manifest_graph:policy_match"],
            ),
        }