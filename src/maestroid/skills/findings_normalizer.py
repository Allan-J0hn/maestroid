from __future__ import annotations

from typing import cast

from maestroid.findings import DataflowFindingInput, RuleFindingInput, SecretFindingInput, build_dataflow_finding, build_rule_finding, build_secret_finding
from maestroid.models import DataflowAnalysisPayload, DataflowFlow, DetectorFinding, FindingsNormalizerPayload, ManifestAnalysisPayload, RuleEnginePayload, RuleMatch, SecretMatch, SecretsScanPayload, SkillResult
from maestroid.skills.base import Skill, SkillMeta


class FindingsNormalizerSkill(Skill):
    meta = SkillMeta(name="findings-normalizer")

    def run(self, context) -> SkillResult:
        rule_payload = cast(RuleEnginePayload, context.payloads["rule-engine"])
        secret_payload = cast(SecretsScanPayload, context.payloads["secrets-scan"])
        dataflow_payload = cast(DataflowAnalysisPayload | None, context.payloads.get("dataflow-analysis"))
        manifest_payload = cast(ManifestAnalysisPayload, context.payloads["manifest-analysis"])

        rule_matches: list[RuleMatch] = list(rule_payload["matches"])
        secret_matches: list[SecretMatch] = list(secret_payload["matches"])
        dataflow_flows: list[DataflowFlow] = list(dataflow_payload["flows"]) if dataflow_payload else []

        rule_findings: list[DetectorFinding] = []
        for match in rule_matches:
            if not isinstance(match, dict):
                continue
            rule_findings.append(
                build_rule_finding(
                    RuleFindingInput(
                        run_id=context.run_id,
                        title=str(match.get("title", "unknown")),
                        category=str(match.get("category", "unknown")),
                        severity=str(match.get("severity", "low")),
                        confidence=float(match.get("confidence", 0.5)),
                        rule_id=str(match.get("rule_id", "unknown")),
                        engine_version=str(match.get("engine_version", "0.2.0")),
                        file_path=str(match.get("file_path", "unknown")),
                        class_name=str(match.get("class_name", "unknown")),
                        method_name=str(match.get("method_name", "unknown")),
                        line_number=int(match.get("line_number", 1)),
                        snippet=str(match.get("snippet", "")),
                        owasp=match.get("owasp", {"masvs": [], "maswe": []}),
                        remediation=str(match.get("remediation", "Review and remediate.")),
                        component_name=match.get("component_name"),
                    )
                )
            )

        secret_findings: list[DetectorFinding] = []
        for match in secret_matches:
            if not isinstance(match, dict):
                continue
            secret_findings.append(
                build_secret_finding(
                    SecretFindingInput(
                        run_id=context.run_id,
                        title=str(match.get("title", "unknown")),
                        description=str(match.get("description", "unknown")),
                        severity=str(match.get("severity", "low")),
                        confidence=float(match.get("confidence", 0.5)),
                        rule_id=str(match.get("rule_id", "unknown")),
                        file_path=str(match.get("file_path", "unknown")),
                        class_name=str(match.get("class_name", "unknown")),
                        line_number=int(match.get("line_number", 1)),
                        snippet=str(match.get("snippet", "")),
                        owasp=match.get("owasp", {"masvs": [], "maswe": []}),
                        remediation_summary=str(match.get("remediation_summary", "Review and remediate.")),
                        remediation_steps=[str(step) for step in match.get("remediation_steps", [])] if isinstance(match.get("remediation_steps", []), list) else [],
                        artifact_id=str(match.get("artifact_id", "artifact:secrets-scan:raw")),
                        engine_version=str(match.get("engine_version", "0.2.0")),
                        evidence_summary=str(match.get("evidence_summary", "")) or None,
                    )
                )
            )

        dataflow_findings: list[DetectorFinding] = []
        for flow in dataflow_flows:
            if not isinstance(flow, dict):
                continue
            dataflow_findings.append(
                build_dataflow_finding(
                    DataflowFindingInput(
                        run_id=context.run_id,
                        source=str(flow.get("source", "unknown")),
                        sink=str(flow.get("sink", "unknown")),
                        path_summary=str(flow.get("path_summary", "unknown")),
                        confidence=float(flow.get("confidence", 0.5)),
                        taint_chain=[str(item) for item in flow.get("taint_chain", [])] if isinstance(flow.get("taint_chain", []), list) else [],
                        source_location=flow.get("source_location") if isinstance(flow.get("source_location"), dict) else None,
                        sink_location=flow.get("sink_location") if isinstance(flow.get("sink_location"), dict) else None,
                    )
                )
            )

        merged: list[DetectorFinding] = [*rule_findings, *secret_findings, *dataflow_findings]

        for finding in merged:
            refs = finding["evidence"].get("artifact_refs", [])
            if not refs:
                finding["evidence"]["artifact_refs"] = ["artifact:detector:raw"]
            finding["provenance"]["run_id"] = context.run_id

        payload: FindingsNormalizerPayload = {
            "findings": merged,
            "attack_surface": manifest_payload,
        }
        return SkillResult(
            status="success",
            produced_artifact_refs=["artifact:findings-normalizer:normalized"],
            structured_payload=payload,
            meta=self._meta("normalize-v1"),
        )
