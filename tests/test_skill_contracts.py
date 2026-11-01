from __future__ import annotations

import json
from pathlib import Path

import pytest

from maestroid.contracts import ContractValidationError, validate_dataflow_flow, validate_rule_match, validate_secret_match, validate_skill_inputs, validate_skill_output
from maestroid.models import RunContext, SkillResult
from maestroid.workflow_engine import WorkflowEngine, WorkflowError


class DummySkill:
    def __init__(self, payload: dict, produced_artifact_refs: list[str] | None = None) -> None:
        self.payload = payload
        self.produced_artifact_refs = produced_artifact_refs or []
        self.was_run = False

    def run(self, context: RunContext) -> SkillResult:
        self.was_run = True
        return SkillResult(status="success", produced_artifact_refs=list(self.produced_artifact_refs), structured_payload=self.payload)


def _make_context(workspace: Path) -> RunContext:
    return RunContext(
        run_id="run-test-contracts",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )


def _write_workflow(tmp_path: Path, skill_name: str) -> Path:
    workflow_path = tmp_path / f"{skill_name}.workflow.json"
    workflow = {
        "entry_state": "task_1",
        "states": [
            {
                "id": "task_1",
                "type": "task",
                "skill": skill_name,
                "on_success": "done",
                "on_failure": "failed",
            },
            {"id": "done", "type": "terminal", "status": "ok"},
            {"id": "failed", "type": "terminal", "status": "failed"},
        ],
    }
    workflow_path.write_text(json.dumps(workflow), encoding="utf-8")
    return workflow_path


def _base_detector_finding() -> dict:
    return {
        "finding_id": "finding-1",
        "title": "Potential issue",
        "description": "Potential issue detected",
        "category": "dataflow",
        "severity": "high",
        "confidence": 0.9,
        "risk_score": 0.0,
        "detector": {
            "tool": "dataflow-analysis",
            "rule_id": "MST-DATAFLOW-001",
            "deterministic": True,
            "engine_version": "0.1.0",
        },
        "component": {"name": "com.example.MainActivity", "type": "code"},
        "location": {
            "file_path": "com/example/MainActivity.java",
            "class_name": "com.example.MainActivity",
            "method_name": "sendData",
            "line_start": 10,
            "line_end": 18,
        },
        "evidence": {
            "summary": "Potential flow",
            "artifact_refs": ["artifact:dataflow-analysis:raw"],
            "source": "intent",
            "sink": "network",
            "path_summary": "com.example.MainActivity.sendData [com/example/MainActivity.java:10 -> com/example/MainActivity.java:18]",
            "taint_chain": ["source:intent@10", "assign:payload@12", "sink:network@18"],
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
            "summary": "Validate and constrain source-to-sink paths.",
            "steps": ["Confirm source sensitivity", "Harden sink handling"],
            "references": ["https://mas.owasp.org/"],
        },
        "provenance": {
            "run_id": "run-test-contracts",
            "skill": "dataflow-analysis",
            "artifact_id": "artifact:dataflow-analysis:raw",
            "parent_artifacts": ["artifact:dataflow-analysis:raw"],
        },
    }


def _scored_finding() -> dict:
    finding = _base_detector_finding()
    finding["risk_score"] = 8.4
    finding["exploitability"] = {
        "score": 8.4,
        "tier": "P1",
        "rationale": "severity=high, confidence=0.9",
        "factors": ["severity=high", "confidence=0.9"],
    }
    return finding


def _triaged_finding() -> dict:
    finding = _scored_finding()
    finding["llm_assist"] = {
        "used": True,
        "operations": [
            "deduplication",
            "triage",
            "confidence_refinement",
            "risk_contextualization",
            "remediation_guidance",
        ],
        "notes": "Constrained stage: no new finding creation allowed.",
    }
    return finding


def _base_rule_match() -> dict:
    return {
        "title": "Insecure WebView usage",
        "category": "webview",
        "severity": "high",
        "confidence": 0.9,
        "rule_id": "MST-WEBVIEW-001",
        "engine_version": "0.2.0",
        "file_path": "com/example/MainActivity.java",
        "class_name": "com.example.MainActivity",
        "method_name": "configure",
        "line_number": 12,
        "snippet": "webView.getSettings().setJavaScriptEnabled(true);",
        "component_name": None,
        "owasp": {
            "masvs": ["MASVS-PLATFORM"],
            "maswe": ["MASWE-0068"],
            "mobile_top10": ["M1"],
            "cwe": ["CWE-749"],
        },
        "remediation": "Disable JavaScript unless it is strictly required.",
    }


def _base_secret_match() -> dict:
    return {
        "title": "Potential AWS access key",
        "description": "Potential AWS access key",
        "severity": "high",
        "confidence": 0.95,
        "rule_id": "MST-SECRET-002",
        "file_path": "com/example/Secret.java",
        "class_name": "com.example.Secret",
        "line_number": 1,
        "snippet": "AKIAABCDEFGHIJKLMNOP",
        "owasp": {
            "masvs": ["MASVS-STORAGE"],
            "maswe": ["MASWE-0005"],
            "mobile_top10": ["M2"],
            "cwe": ["CWE-798"],
        },
        "remediation_summary": "Move secrets to a secure backend or runtime provisioning mechanism.",
        "remediation_steps": [
            "Remove hardcoded secret from source/bundle.",
            "Rotate potentially exposed credentials.",
        ],
        "artifact_id": "artifact:secrets-scan:raw",
        "engine_version": "0.2.0",
        "evidence_summary": "Pattern matched for MST-SECRET-002.",
    }


def _base_dataflow_flow() -> dict:
    return {
        "flow_id": "df-123456789abc",
        "source": "intent",
        "sink": "network",
        "path_summary": "com.example.MainActivity.sendData [com/example/MainActivity.java:10 -> com/example/MainActivity.java:18]",
        "confidence": 0.9,
        "taint_chain": ["source:intent@10", "assign:payload@12", "sink:network@18"],
        "source_location": {
            "file_path": "com/example/MainActivity.java",
            "class_name": "com.example.MainActivity",
            "method_name": "sendData",
            "line_start": 10,
            "line_end": 10,
        },
        "sink_location": {
            "file_path": "com/example/MainActivity.java",
            "class_name": "com.example.MainActivity",
            "method_name": "sendData",
            "line_start": 18,
            "line_end": 18,
        },
        "ownership": "first_party",
        "confidence_basis": {
            "profile_id": "android-default",
            "line_distance": 8,
            "reasons": ["source:intent", "sink:network", "ownership:first_party"],
        },
    }


def _base_dataflow_profile_ref() -> dict:
    return {
        "profile_id": "android-default",
        "profile_version": "1.0.0",
        "profile_hash": "a" * 64,
        "source_count": 5,
        "sink_count": 4,
        "profile_path": "rules/dataflow-profiles/android-default-v1.json",
    }


def _base_apk_unpack_payload() -> dict:
    return {
        "package_name": "com.example.app",
        "version_name": "1.0.0",
        "version_code": "100",
        "min_sdk": 24,
        "target_sdk": 34,
        "debuggable": False,
        "allow_backup": None,
        "signing": {
            "cert_subject": "CN=Example",
            "cert_issuer": "CN=Example",
            "cert_sha256": "a" * 64,
        },
        "archive_file_count": 42,
        "tooling": {"aapt": {"binary": "/usr/bin/aapt", "executed": True}},
    }


def _base_manifest_analysis_payload() -> dict:
    return {
        "exported_components": [
            {
                "component_type": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "permission": None,
            }
        ],
        "component_details": [],
        "intent_filters": [],
        "deep_links": [],
        "custom_permissions": [],
        "provider_authorities": [],
        "file_provider": None,
        "queries_visibility": [],
        "cleartext_traffic_permitted": None,
        "network_security_config": None,
        "provenance": {"source": "aapt-xmltree", "confidence": "high", "mismatch": False},
        "warnings": [],
        "notes": "ok",
        "tooling": {"aapt": {"binary": "/usr/bin/aapt", "executed": True}},
    }


def _base_decompile_analysis_payload() -> dict:
    return {
        "decompiler": "jadx",
        "status": "executed",
        "source_root": "/tmp/decompiled",
        "source_index": [{"class_name": "com.example.MainActivity", "file_path": "com/example/MainActivity.java"}],
        "notes": "ok",
        "tooling": {"jadx": {"binary": "/usr/bin/jadx", "executed": True}},
    }


def test_workflow_rejects_missing_required_input_payload_field(tmp_path: Path) -> None:
    workflow_path = _write_workflow(tmp_path, "dataflow-analysis")
    skill = DummySkill(
        {
            "flows": [],
            "sources": [],
            "sinks": [],
            "coverage": {
                "scanned_files": 0,
                "scanned_methods": 0,
                "scanned_lines": 0,
                "methods_with_sources": 0,
                "methods_with_sinks": 0,
                "candidate_flows": 0,
                "retained_flows": 0,
                "raw_candidate_flows": 0,
                "first_party_candidate_flows": 0,
                "mixed_ownership_candidate_flows": 0,
                "ownership_excluded_flows": 0,
                "source_family_counts": {},
                "sink_family_counts": {},
                "unsupported_constructs": [],
            },
            "profile": _base_dataflow_profile_ref(),
            "limitations": [],
            "notes": "ok",
            "tooling": {},
        }
    )

    context = _make_context(tmp_path)
    context.payloads["decompile-analysis"] = {
        "decompiler": "jadx",
        "status": "success",
        "source_index": [],
        "notes": "missing source_root",
        "tooling": {},
    }

    engine = WorkflowEngine(workflow_path, {"dataflow-analysis": skill})

    with pytest.raises(WorkflowError, match="source_root"):
        engine.run(context)

    assert skill.was_run is False


def test_workflow_rejects_invalid_skill_output_payload(tmp_path: Path) -> None:
    workflow_path = _write_workflow(tmp_path, "secrets-scan")
    skill = DummySkill(
        {
            "ruleset": "baseline-secrets-v2",
            "notes": "missing findings",
            "tooling": {},
        }
    )

    context = _make_context(tmp_path)
    context.payloads["decompile-analysis"] = {
        "source_root": str(tmp_path / "decompiled"),
    }

    engine = WorkflowEngine(workflow_path, {"secrets-scan": skill})

    with pytest.raises(WorkflowError, match="matches"):
        engine.run(context)

    assert skill.was_run is True


def test_workflow_records_skill_artifact_refs(tmp_path: Path) -> None:
    workflow_path = _write_workflow(tmp_path, "manifest-analysis")
    skill = DummySkill(_base_manifest_analysis_payload(), produced_artifact_refs=["artifact:manifest-analysis:attack-surface"])
    context = _make_context(tmp_path)
    context.payloads["apk-unpack"] = _base_apk_unpack_payload()
    engine = WorkflowEngine(workflow_path, {"manifest-analysis": skill})

    terminal_state = engine.run(context)

    assert terminal_state == "done"
    assert context.skill_runs == [
        {
            "skill": "manifest-analysis",
            "status": "success",
            "input_artifact_refs": [],
            "produced_artifact_refs": ["artifact:manifest-analysis:attack-surface"],
            "meta": {},
        }
    ]
    assert context.artifact_registry["artifact:manifest-analysis:attack-surface"] == {
        "artifact_id": "artifact:manifest-analysis:attack-surface",
        "producer_skill": "manifest-analysis",
        "persisted": False,
        "kind": "skill-output",
    }


def test_findings_normalizer_contract_allows_missing_optional_dataflow_payload() -> None:
    validate_skill_inputs(
        "findings-normalizer",
        {
            "rule-engine": {
                "matches": [],
            },
            "secrets-scan": {
                "matches": [],
            },
            "manifest-analysis": {
                "exported_components": [],
            },
        },
    )


def test_rule_engine_output_requires_valid_rule_matches() -> None:
    validate_skill_output(
        "rule-engine",
        {
            "matches": [_base_rule_match()],
            "ruleset": "rule-pack@v1",
        },
    )


def test_rule_engine_output_rejects_invalid_rule_match() -> None:
    invalid_match = _base_rule_match()
    invalid_match["severity"] = "severe"

    with pytest.raises(ContractValidationError, match="severity"):
        validate_skill_output(
            "rule-engine",
            {
                "matches": [invalid_match],
                "ruleset": "rule-pack@v1",
            },
        )


def test_rule_engine_output_rejects_missing_method_name() -> None:
    invalid_match = _base_rule_match()
    invalid_match.pop("method_name")

    with pytest.raises(ContractValidationError, match="method_name"):
        validate_skill_output(
            "rule-engine",
            {
                "matches": [invalid_match],
                "ruleset": "rule-pack@v1",
            },
        )


def test_secrets_scan_output_requires_valid_secret_matches() -> None:
    validate_skill_output(
        "secrets-scan",
        {
            "matches": [_base_secret_match()],
            "ruleset": "baseline-secrets-v2",
            "notes": "ok",
            "tooling": {},
        },
    )


def test_secrets_scan_output_rejects_invalid_secret_match() -> None:
    invalid_match = _base_secret_match()
    invalid_match["remediation_steps"] = []

    with pytest.raises(ContractValidationError, match="remediation_steps"):
        validate_skill_output(
            "secrets-scan",
            {
                "matches": [invalid_match],
                "ruleset": "baseline-secrets-v2",
                "notes": "ok",
                "tooling": {},
            },
        )


def test_dataflow_analysis_output_requires_valid_flows() -> None:
    validate_skill_output(
        "dataflow-analysis",
        {
            "flows": [_base_dataflow_flow()],
            "sources": ["intent"],
            "sinks": ["network"],
            "coverage": {
                "scanned_files": 1,
                "scanned_methods": 1,
                "scanned_lines": 10,
                "methods_with_sources": 1,
                "methods_with_sinks": 1,
                "candidate_flows": 1,
                "retained_flows": 1,
                "raw_candidate_flows": 1,
                "first_party_candidate_flows": 1,
                "mixed_ownership_candidate_flows": 0,
                "ownership_excluded_flows": 0,
                "source_family_counts": {"intent": 1},
                "sink_family_counts": {"network": 1},
                "unsupported_constructs": [],
            },
            "profile": _base_dataflow_profile_ref(),
            "limitations": ["method-local only"],
            "notes": "ok",
            "tooling": {},
        },
    )


def test_dataflow_analysis_output_rejects_invalid_flow() -> None:
    invalid_flow = _base_dataflow_flow()
    invalid_flow["confidence"] = 1.2

    with pytest.raises(ContractValidationError, match="confidence"):
        validate_skill_output(
            "dataflow-analysis",
            {
                "flows": [invalid_flow],
                "sources": ["intent"],
                "sinks": ["network"],
                "coverage": {
                    "scanned_files": 1,
                    "scanned_methods": 1,
                    "scanned_lines": 10,
                    "methods_with_sources": 1,
                    "methods_with_sinks": 1,
                    "candidate_flows": 1,
                    "retained_flows": 1,
                    "raw_candidate_flows": 1,
                    "first_party_candidate_flows": 1,
                    "mixed_ownership_candidate_flows": 0,
                    "ownership_excluded_flows": 0,
                    "source_family_counts": {"intent": 1},
                    "sink_family_counts": {"network": 1},
                    "unsupported_constructs": [],
                },
                "profile": _base_dataflow_profile_ref(),
                "limitations": ["method-local only"],
                "notes": "ok",
                "tooling": {},
            },
        )


def test_public_raw_match_validators_accept_valid_payloads() -> None:
    validate_rule_match(_base_rule_match())
    validate_secret_match(_base_secret_match())
    validate_dataflow_flow(_base_dataflow_flow())


def test_apk_unpack_output_requires_valid_payload() -> None:
    validate_skill_output(
        "apk-unpack",
        _base_apk_unpack_payload(),
    )


def test_apk_unpack_output_rejects_invalid_signing_digest() -> None:
    invalid_payload = _base_apk_unpack_payload()
    invalid_payload["signing"]["cert_sha256"] = "bad"

    with pytest.raises(ContractValidationError, match="cert_sha256"):
        validate_skill_output("apk-unpack", invalid_payload)


def test_manifest_analysis_output_requires_valid_payload() -> None:
    validate_skill_output(
        "manifest-analysis",
        _base_manifest_analysis_payload(),
    )


def test_manifest_analysis_output_rejects_invalid_component_type() -> None:
    invalid_payload = _base_manifest_analysis_payload()
    invalid_payload["exported_components"][0]["component_type"] = "widget"

    with pytest.raises(ContractValidationError, match="component_type"):
        validate_skill_output("manifest-analysis", invalid_payload)


def test_decompile_analysis_output_requires_valid_payload() -> None:
    validate_skill_output(
        "decompile-analysis",
        _base_decompile_analysis_payload(),
    )


def test_decompile_analysis_output_rejects_invalid_source_index_entry() -> None:
    invalid_payload = _base_decompile_analysis_payload()
    invalid_payload["source_index"][0]["file_path"] = ""

    with pytest.raises(ContractValidationError, match="file_path"):
        validate_skill_output("decompile-analysis", invalid_payload)


def test_findings_normalizer_output_requires_detector_findings() -> None:
    validate_skill_output(
        "findings-normalizer",
        {
            "findings": [_base_detector_finding()],
            "attack_surface": {"exported_components": []},
        },
    )


def test_risk_scorer_output_requires_scored_findings() -> None:
    validate_skill_output(
        "risk-scorer",
        {
            "findings": [_scored_finding()],
        },
    )


def test_risk_scorer_output_rejects_detector_findings_without_exploitability() -> None:
    with pytest.raises(ContractValidationError, match="exploitability"):
        validate_skill_output(
            "risk-scorer",
            {
                "findings": [_base_detector_finding()],
            },
        )


def test_llm_triage_output_requires_triaged_findings() -> None:
    # The shape a real LLM stage would emit stays valid.
    validate_skill_output(
        "llm-triage",
        {
            "findings": [_triaged_finding()],
        },
    )


def test_llm_triage_output_accepts_findings_without_llm_use() -> None:
    # What the stage emits today: no LLM ran, so used is False and no operations are listed.
    finding = _scored_finding()
    assert finding["llm_assist"] == {"used": False, "operations": [], "notes": ""}
    validate_skill_output("llm-triage", {"findings": [finding]})


def test_llm_triage_output_rejects_operations_without_llm_use() -> None:
    finding = _triaged_finding()
    finding["llm_assist"]["used"] = False
    with pytest.raises(ContractValidationError, match="operations must be empty when llm_assist.used is False"):
        validate_skill_output("llm-triage", {"findings": [finding]})


def test_llm_triage_output_rejects_llm_use_without_operations() -> None:
    finding = _triaged_finding()
    finding["llm_assist"]["operations"] = []
    with pytest.raises(ContractValidationError, match="operations must not be empty"):
        validate_skill_output("llm-triage", {"findings": [finding]})


def test_llm_triage_output_rejects_llm_use_without_notes() -> None:
    finding = _triaged_finding()
    finding["llm_assist"]["notes"] = " "
    with pytest.raises(ContractValidationError, match="notes must not be empty"):
        validate_skill_output("llm-triage", {"findings": [finding]})


def test_llm_triage_output_rejects_unsupported_llm_operations() -> None:
    finding = _triaged_finding()
    finding["llm_assist"]["operations"] = ["triage", "finding_creation"]
    with pytest.raises(ContractValidationError, match="unsupported values"):
        validate_skill_output("llm-triage", {"findings": [finding]})


def test_llm_triage_output_rejects_findings_without_exploitability() -> None:
    with pytest.raises(ContractValidationError, match="exploitability"):
        validate_skill_output("llm-triage", {"findings": [_base_detector_finding()]})