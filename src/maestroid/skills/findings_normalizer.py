from __future__ import annotations

import hashlib
import re

from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class FindingsNormalizerSkill(Skill):
    meta = SkillMeta(name="findings-normalizer")

    def run(self, context) -> SkillResult:
        rule_findings = context.payloads.get("rule-engine", {}).get("findings", [])
        secret_findings = context.payloads.get("secrets-scan", {}).get("findings", [])
        dataflow_flows = context.payloads.get("dataflow-analysis", {}).get("flows", [])

        dataflow_findings = [
            self._build_dataflow_finding(context, flow)
            for flow in dataflow_flows
            if isinstance(flow, dict)
        ]

        merged = [*rule_findings, *secret_findings, *dataflow_findings]

        for finding in merged:
            refs = finding.get("evidence", {}).get("artifact_refs", [])
            if not refs:
                finding["evidence"]["artifact_refs"] = ["artifact:detector:raw"]
            finding["provenance"]["run_id"] = context.run_id

        payload = {
            "findings": merged,
            "attack_surface": context.payloads.get("manifest-analysis", {}),
        }
        return SkillResult(
            status="success",
            structured_payload=payload,
            meta=self._meta("normalize-v1"),
        )

    def _build_dataflow_finding(self, context, flow: dict) -> dict:
        source = str(flow.get("source", "unknown"))
        sink = str(flow.get("sink", "unknown"))
        path_summary = str(flow.get("path_summary", "unknown"))
        confidence = float(flow.get("confidence", 0.5))
        confidence = max(0.0, min(1.0, confidence))
        taint_chain = flow.get("taint_chain", [])
        if not isinstance(taint_chain, list):
            taint_chain = []
        taint_chain = [str(item) for item in taint_chain]

        class_name, method_name, file_path, line_start, line_end = self._extract_location(path_summary)
        severity = self._severity_from_confidence(confidence)

        seed = f"{source}:{sink}:{path_summary}"
        finding_id = f"dataflow-{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:12]}"

        return {
            "finding_id": finding_id,
            "title": f"Potential {source} to {sink} data flow",
            "description": "Deterministic static flow correlation found a potential source-to-sink path.",
            "category": "dataflow",
            "severity": severity,
            "confidence": confidence,
            "risk_score": 0.0,
            "detector": {
                "tool": "dataflow-analysis",
                "rule_id": "MST-DATAFLOW-001",
                "deterministic": True,
                "engine_version": "0.1.0",
            },
            "component": {
                "name": class_name,
                "type": "code",
            },
            "location": {
                "file_path": file_path,
                "class_name": class_name,
                "method_name": method_name,
                "line_start": line_start,
                "line_end": line_end,
            },
            "evidence": {
                "summary": f"Potential data flow detected from {source} to {sink}.",
                "artifact_refs": ["artifact:dataflow-analysis:raw"],
                "source": source,
                "sink": sink,
                "path_summary": path_summary,
                "taint_chain": taint_chain,
            },
            "owasp": {
                "masvs": ["MASVS-CODE"],
                "maswe": ["MASWE-0013"],
                "mobile_top10": ["M2"],
                "cwe": ["CWE-200"],
            },
            "llm_assist": {
                "used": False,
                "operations": [],
                "notes": "",
            },
            "remediation": {
                "summary": "Validate and constrain source-to-sink paths with input validation and output hardening.",
                "steps": [
                    "Confirm data sensitivity at source.",
                    "Apply validation/sanitization and least-privilege sink handling.",
                ],
                "references": ["https://mas.owasp.org/"],
            },
            "provenance": {
                "run_id": context.run_id,
                "skill": "dataflow-analysis",
                "artifact_id": "artifact:dataflow-analysis:raw",
                "parent_artifacts": [],
            },
        }

    def _extract_location(self, path_summary: str) -> tuple[str, str, str, int, int]:
        location_pattern = re.compile(r"^([^\[]+)\[(.+):(\d+)\s*->\s*(.+):(\d+)\]$")
        match = location_pattern.match(path_summary)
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

    def _severity_from_confidence(self, confidence: float) -> str:
        if confidence >= 0.85:
            return "high"
        if confidence >= 0.7:
            return "medium"
        return "low"
