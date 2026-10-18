from __future__ import annotations

import json
from typing import Any, cast
from pathlib import Path

from maestroid.models import DetectorFinding, Exploitability, FindingsNormalizerPayload, ManifestAnalysisPayload, RiskScorerPayload, ScoredFinding, SkillResult
from maestroid.skills.base import Skill, SkillMeta


SEVERITY_TO_SCORE = {
    "info": 1.0,
    "low": 3.0,
    "medium": 5.5,
    "high": 8.0,
    "critical": 9.5,
}


class RiskScorerSkill(Skill):
    meta = SkillMeta(name="risk-scorer")

    DEFAULT_POLICY = {
        "weights": {
            "severity_weight": 0.45,
            "confidence_weight": 3.0,
            "evidence_artifact_refs": 0.25,
            "evidence_code_snippet": 0.2,
            "dataflow_source_sink_path": 1.4,
            "dataflow_taint_chain": 0.6,
            "secrets_hardcoded": 0.7,
            "secrets_private_key_material": 1.1,
            "attack_surface_exported_component": 1.2,
        },
        "thresholds": {
            "p1_min": 8.0,
            "p2_min": 5.0,
        },
    }

    def __init__(self, policy_path: Path | None = None) -> None:
        self.policy_path = policy_path
        self.policy = self._load_policy(policy_path)

    def run(self, context) -> SkillResult:
        normalized_payload = cast(FindingsNormalizerPayload, context.payloads["findings-normalizer"])
        detector_findings: list[DetectorFinding] = list(normalized_payload["findings"])
        attack_surface: ManifestAnalysisPayload = normalized_payload["attack_surface"]

        scored_findings: list[ScoredFinding] = []
        for finding in detector_findings:
            severity = finding.get("severity", "info")
            confidence = self._clamp(float(finding.get("confidence", 0.0)), 0.0, 1.0)
            base = SEVERITY_TO_SCORE.get(severity, 1.0)

            exploitability = self._compute_exploitability(finding, attack_surface, confidence)
            baseline = base * max(0.1, confidence)
            risk_score = max(baseline, exploitability["score"])

            scored_finding = cast(ScoredFinding, dict(finding))
            scored_finding["risk_score"] = round(self._clamp(risk_score, 0.0, 10.0), 2)
            scored_finding["exploitability"] = cast(Exploitability, {
                "score": round(exploitability["score"], 2),
                "tier": exploitability["tier"],
                "rationale": exploitability["rationale"],
                "factors": exploitability["factors"],
            })
            scored_findings.append(scored_finding)

        payload: RiskScorerPayload = {"findings": scored_findings}
        return SkillResult(
            status="success",
            produced_artifact_refs=["artifact:risk-scorer:scored"],
            structured_payload=payload,
            meta=self._meta("risk-score-v2"),
        )

    def _compute_exploitability(self, finding: DetectorFinding, attack_surface: ManifestAnalysisPayload, confidence: float) -> dict[str, Any]:
        severity = finding.get("severity", "info")
        base = SEVERITY_TO_SCORE.get(severity, 1.0)
        weights = self.policy["weights"]
        detector_tool = str(finding.get("detector", {}).get("tool", ""))
        category = str(finding.get("category", ""))
        title = str(finding.get("title", "")).lower()

        score = (base * float(weights["severity_weight"])) + (confidence * float(weights["confidence_weight"]))
        factors: list[str] = [
            f"severity={severity}",
            f"confidence={round(confidence, 2)}",
        ]

        evidence = finding.get("evidence", {})
        if evidence.get("artifact_refs"):
            score += float(weights["evidence_artifact_refs"])
            factors.append("evidence:artifact_refs")
        if evidence.get("code_snippet"):
            score += float(weights["evidence_code_snippet"])
            factors.append("evidence:code_snippet")

        if detector_tool == "dataflow-analysis":
            score += float(weights["dataflow_source_sink_path"])
            factors.append("dataflow:source_sink_path")
            taint_chain = evidence.get("taint_chain", [])
            if isinstance(taint_chain, list) and len(taint_chain) >= 3:
                score += float(weights["dataflow_taint_chain"])
                factors.append("dataflow:taint_chain")

        if category == "hardcoded-secrets":
            score += float(weights["secrets_hardcoded"])
            factors.append("secrets:hardcoded")
            if "private key" in title:
                score += float(weights["secrets_private_key_material"])
                factors.append("secrets:private_key_material")

        if self._is_externally_exposed(finding, attack_surface):
            score += float(weights["attack_surface_exported_component"])
            factors.append("attack_surface:exported_component")

        score = self._clamp(score, 0.0, 10.0)
        tier = self._tier_for_score(score)
        rationale = ", ".join(factors)
        return {
            "score": score,
            "tier": tier,
            "rationale": rationale,
            "factors": factors,
        }

    def _is_externally_exposed(self, finding: DetectorFinding, attack_surface: ManifestAnalysisPayload) -> bool:
        component_name = str(finding.get("component", {}).get("name", ""))
        class_name = str(finding.get("location", {}).get("class_name", ""))
        candidates = {component_name, class_name}
        exported_components = attack_surface.get("exported_components", [])
        if not isinstance(exported_components, list):
            return False

        for component in exported_components:
            if not isinstance(component, dict):
                continue
            if not component.get("exported"):
                continue
            name = str(component.get("name", ""))
            permission = component.get("permission")
            if name in candidates and (permission is None or permission == ""):
                return True
        return False

    def _tier_for_score(self, score: float) -> str:
        thresholds = self.policy["thresholds"]
        if score >= float(thresholds["p1_min"]):
            return "P1"
        if score >= float(thresholds["p2_min"]):
            return "P2"
        return "P3"

    def _clamp(self, value: float, minimum: float, maximum: float) -> float:
        return max(minimum, min(maximum, value))

    def _load_policy(self, policy_path: Path | None) -> dict[str, Any]:
        policy = {
            "weights": dict(self.DEFAULT_POLICY["weights"]),
            "thresholds": dict(self.DEFAULT_POLICY["thresholds"]),
        }

        if policy_path is None:
            return policy

        try:
            raw = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        except Exception:
            return policy

        weights = raw.get("weights", {}) if isinstance(raw, dict) else {}
        thresholds = raw.get("thresholds", {}) if isinstance(raw, dict) else {}

        for key, default_value in policy["weights"].items():
            value = weights.get(key, default_value)
            if isinstance(value, (int, float)):
                policy["weights"][key] = float(value)

        for key, default_value in policy["thresholds"].items():
            value = thresholds.get(key, default_value)
            if isinstance(value, (int, float)):
                policy["thresholds"][key] = float(value)

        p1_min = float(policy["thresholds"]["p1_min"])
        p2_min = float(policy["thresholds"]["p2_min"])
        if p2_min > p1_min:
            policy["thresholds"]["p2_min"] = p1_min

        return policy
