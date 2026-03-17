from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, cast

from maestroid.models import ApkUnpackPayload, LLMTriagePayload, ManifestAnalysisPayload, ReportGeneratorPayload, SkillResult, TriagedFinding
from maestroid.skills.base import Skill, SkillMeta


class ReportGeneratorSkill(Skill):
    meta = SkillMeta(name="report-generator")

    def run(self, context) -> SkillResult:
        apk_payload = cast(ApkUnpackPayload, context.payloads["apk-unpack"])
        attack_surface_payload = cast(ManifestAnalysisPayload, context.payloads["manifest-analysis"])
        triage_payload = cast(LLMTriagePayload, context.payloads["llm-triage"])
        findings: list[TriagedFinding] = list(triage_payload["findings"])

        by_severity = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
        confidence_band = {"low": 0, "medium": 0, "high": 0}
        priority_band = {"P1": 0, "P2": 0, "P3": 0}
        for finding in findings:
            severity = finding.get("severity", "info")
            by_severity[severity] = by_severity.get(severity, 0) + 1
            confidence = float(finding.get("confidence", 0.0))
            if confidence < 0.4:
                confidence_band["low"] += 1
            elif confidence < 0.75:
                confidence_band["medium"] += 1
            else:
                confidence_band["high"] += 1

            priority = str(finding.get("exploitability", {}).get("tier", "P3"))
            if priority not in priority_band:
                priority = "P3"
            priority_band[priority] += 1

        findings_json: dict[str, Any] = {
            "schema_version": "1.0.0",
            "run": {
                "run_id": context.run_id,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "ended_at": datetime.now(timezone.utc).isoformat(),
                "status": "blocked_review_required",
                "failure_reasons": [],
                "exploitability_policy": {
                    "profile": context.exploitability_profile,
                    "path": context.exploitability_policy_path,
                },
            },
            "apk": {
                "sha256": context.apk_sha256,
                "package_name": apk_payload["package_name"],
                "version_name": apk_payload["version_name"],
                "version_code": apk_payload["version_code"],
                "min_sdk": int(apk_payload["min_sdk"]),
                "target_sdk": int(apk_payload["target_sdk"]),
                "debuggable": bool(apk_payload["debuggable"]),
                "allow_backup": bool(apk_payload["allow_backup"]),
                "signing": apk_payload["signing"],
            },
            "toolchain": [
                {"name": "maestroid", "version": "0.1.0", "config_digest": "scaffold"},
                {"name": "jadx", "version": "pinned-required", "config_digest": "pending"},
                {"name": "flowdroid", "version": "optional", "config_digest": "pending"},
            ],
            "attack_surface": attack_surface_payload,
            "findings": findings,
            "summary": {
                "total_findings": len(findings),
                "by_severity": by_severity,
                "by_confidence_band": confidence_band,
                "by_priority": priority_band,
            },
        }

        report_md = self._build_markdown(findings_json)
        payload: ReportGeneratorPayload = {
            "findings_json": findings_json,
            "report_md": report_md,
        }
        return SkillResult(
            status="success",
            structured_payload=payload,
            meta=self._meta("report-v1"),
        )

    def _build_markdown(self, findings_json: dict) -> str:
        apk = findings_json["apk"]
        summary = findings_json["summary"]
        lines = [
            "# Maestroid Static Security Report",
            "",
            "## Executive Summary",
            f"- Package: {apk['package_name']}",
            f"- SHA-256: {apk['sha256']}",
            f"- Total findings: {summary['total_findings']}",
            f"- Severity breakdown: {summary['by_severity']}",
            f"- Priority breakdown: {summary.get('by_priority', {'P1': 0, 'P2': 0, 'P3': 0})}",
            "",
            "## Technical Findings",
        ]
        if not findings_json["findings"]:
            lines.append("- No findings detected in scaffold run.")
        else:
            for finding in findings_json["findings"]:
                lines.extend(
                    [
                        f"### {finding['title']}",
                        f"- Severity: {finding['severity']}",
                        f"- Confidence: {finding['confidence']}",
                        f"- Priority: {finding.get('exploitability', {}).get('tier', 'P3')}",
                        f"- Exploitability: {finding.get('exploitability', {}).get('score', 0)}",
                        f"- Category: {finding['category']}",
                        f"- Evidence: {finding['evidence']['summary']}",
                        f"- Rationale: {finding.get('exploitability', {}).get('rationale', 'n/a')}",
                        "",
                    ]
                )

        lines.extend(
            [
                "## Remediation Guidance",
                "- Prioritize high-confidence, high-severity findings.",
                "- Validate manifest/network controls and exported component exposure.",
                "- Require human review before disclosure workflow progression.",
            ]
        )
        return "\n".join(lines) + "\n"
