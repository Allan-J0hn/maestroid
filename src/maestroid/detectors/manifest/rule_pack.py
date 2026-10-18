from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.analysis.manifest_graph import IntentFilterSummary, ManifestComponent
from maestroid.detectors.base import DetectorFamily, DetectorMeta
from maestroid.detectors.contracts import ManifestPolicyMatch
from maestroid.detectors.evidence import make_confidence_basis, make_evidence_ref, make_location

SEVERITIES = ("info", "low", "medium", "high", "critical")
EXPOSURE_CLASSES = (
    "disabled",
    "provider",
    "browsable",
    "launcher",
    "no_intent_filter",
    "service",
    "receiver",
    "activity_intent_filter",
)
LAUNCHER_CATEGORIES = {"android.intent.category.LAUNCHER", "android.intent.category.LEANBACK_LAUNCHER"}


@dataclass(frozen=True)
class ExposureClassPolicy:
    severity: str
    title: str
    remediation: str


@dataclass(frozen=True)
class ManifestRule:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: float
    remediation: str
    owasp: dict[str, object]
    exposure_classes: dict[str, ExposureClassPolicy] = field(default_factory=dict)
    confidence_factors: dict[str, float] = field(default_factory=dict)


def parse_exposure_policy(rule_id: str, raw: Any) -> tuple[dict[str, ExposureClassPolicy], dict[str, float]]:
    """Validate a rule's exposure_policy block; a malformed policy is a configuration error."""
    if raw is None:
        return {}, {}
    if not isinstance(raw, dict):
        raise ValueError(f"{rule_id}: exposure_policy must be an object")
    classes: dict[str, ExposureClassPolicy] = {}
    for name, entry in (raw.get("classes") or {}).items():
        if name not in EXPOSURE_CLASSES:
            raise ValueError(f"{rule_id}: unknown exposure class '{name}'")
        if not isinstance(entry, dict) or entry.get("severity") not in SEVERITIES:
            raise ValueError(f"{rule_id}: exposure class '{name}' needs a severity in {SEVERITIES}")
        classes[name] = ExposureClassPolicy(
            severity=entry["severity"],
            title=str(entry["title"]),
            remediation=str(entry["remediation"]),
        )
    factors: dict[str, float] = {}
    for reason, factor in (raw.get("confidence_factors") or {}).items():
        if not isinstance(factor, (int, float)) or not 0.0 < float(factor) <= 1.0:
            raise ValueError(f"{rule_id}: confidence factor for '{reason}' must be in (0, 1]")
        factors[reason] = float(factor)
    return classes, factors


def classify_exposure(component: ManifestComponent) -> str | None:
    """Exposure class of an exported component, or None when the payload lacks the context to tell."""
    if not component.details_available:
        return None
    if not component.enabled:
        return "disabled"
    if component.component_type == "provider":
        return "provider"
    filters = component.intent_filters
    if component.component_type in {"activity", "activity-alias"}:
        # A browsable filter makes the component reachable from web content, whatever else it declares.
        if any(_is_browsable(item) for item in filters):
            return "browsable"
        if filters and all(_is_launcher(item) for item in filters):
            return "launcher"
        return "activity_intent_filter" if filters else "no_intent_filter"
    if not filters:
        return "no_intent_filter"
    return "service" if component.component_type == "service" else "receiver"


def _is_browsable(item: IntentFilterSummary) -> bool:
    # Browsers only dispatch intents carrying a URI, so a browsable filter without a scheme is unreachable from links.
    return (
        "android.intent.action.VIEW" in item.actions
        and "android.intent.category.BROWSABLE" in item.categories
        and bool(item.data_schemes)
    )


def _is_launcher(item: IntentFilterSummary) -> bool:
    return "android.intent.action.MAIN" in item.actions and bool(LAUNCHER_CATEGORIES.intersection(item.categories))


class RulePackManifestDetector:
    meta = DetectorMeta(
        detector_id="manifest.rule_pack",
        family=DetectorFamily.MANIFEST,
        version="0.2.0",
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
                matches.append(self._exported_match(self.exported_rule, component))

        return tuple(matches)

    def _exported_match(self, rule: ManifestRule, component: ManifestComponent) -> ManifestPolicyMatch:
        exposure_class = classify_exposure(component)
        policy = rule.exposure_classes.get(exposure_class) if exposure_class else None
        penalties: list[str] = []
        confidence = rule.confidence
        factor = rule.confidence_factors.get(component.exported_reason or "")
        if factor is not None:
            confidence = round(confidence * factor, 4)
            penalties.append(f"exported_reason:{component.exported_reason}")

        evidence = {
            "component_type": component.component_type,
            "name": component.name,
            "exported": component.exported,
            "permission": component.permission,
            "exposure_class": exposure_class or "unclassified",
            "exported_reason": component.exported_reason,
            "enabled": component.enabled,
            "intent_actions": sorted({action for item in component.intent_filters for action in item.actions}),
        }
        return self._build_match(
            rule=rule,
            class_name=component.name,
            snippet=str(evidence),
            component_name=component.name,
            title=policy.title if policy else None,
            severity=policy.severity if policy else None,
            remediation=policy.remediation if policy else None,
            confidence=confidence,
            signals=[f"exposure_class:{exposure_class or 'unclassified'}"],
            penalties=penalties,
        )

    def _build_match(
        self,
        rule: ManifestRule,
        class_name: str,
        snippet: str,
        component_name: str | None,
        title: str | None = None,
        severity: str | None = None,
        remediation: str | None = None,
        confidence: float | None = None,
        signals: list[str] | None = None,
        penalties: list[str] | None = None,
    ) -> ManifestPolicyMatch:
        return {
            "detector_id": self.meta.detector_id,
            "detector_family": self.meta.family.value,
            "title": title or rule.title,
            "summary": title or rule.title,
            "severity": severity or rule.severity,
            "confidence": rule.confidence if confidence is None else confidence,
            "rule_id": rule.rule_id,
            "category": rule.category,
            "snippet": snippet,
            "remediation": remediation or rule.remediation,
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
                signals=["manifest_graph:policy_match", *(signals or [])],
                penalties=penalties,
            ),
        }
