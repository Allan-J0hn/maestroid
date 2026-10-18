from __future__ import annotations

import json
from pathlib import Path
import sys

from maestroid.artifacts import write_json_artifact
from maestroid.cli import DEFAULT_SCHEMA_PATH, DEFAULT_WORKFLOW_PATH, REPO_ROOT, _build_artifact_loop, _parse_args, _register_persisted_artifact, _resolve_cli_path, _resolve_exploitability_policy_path, _validate_schema
from maestroid.models import RunContext


def test_cli_profile_resolves_default_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "default")
    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-v1.json"


def test_cli_profile_resolves_finance_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "finance")
    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-finance-v1.json"


def test_cli_explicit_policy_overrides_profile() -> None:
    explicit = Path("/tmp/custom-policy.json")
    resolved = _resolve_exploitability_policy_path(explicit, "social")
    assert resolved == explicit


def test_cli_parses_rule_family_selection(monkeypatch) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "maestroid",
            "sample.apk",
            "--rule-family",
            "webview-browser",
            "--rule-family",
            "network-trust",
        ],
    )

    args = _parse_args()

    assert args.rule_family == ["webview-browser", "network-trust"]


def test_cli_default_asset_paths_are_repo_relative() -> None:
    assert DEFAULT_WORKFLOW_PATH == REPO_ROOT / "workflows" / "maestroid.workflow.json"
    assert DEFAULT_SCHEMA_PATH == REPO_ROOT / "schemas" / "findings.schema.json"


def test_resolve_cli_path_prefers_existing_cwd_path(tmp_path: Path, monkeypatch) -> None:
    local_file = tmp_path / "custom.json"
    local_file.write_text("{}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    resolved = _resolve_cli_path(Path("custom.json"))

    assert resolved == local_file.resolve()


def test_resolve_cli_path_falls_back_to_repo_relative_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    resolved = _resolve_cli_path(Path("workflows/maestroid.workflow.json"))

    assert resolved == (REPO_ROOT / "workflows" / "maestroid.workflow.json").resolve()


def test_exploitability_policy_resolution_returns_repo_default() -> None:
    resolved = _resolve_exploitability_policy_path(None, "default")

    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-v1.json"


def test_findings_schema_accepts_activity_alias_exported_component() -> None:
    schema = json.loads(DEFAULT_SCHEMA_PATH.read_text(encoding="utf-8"))

    # Keep the published findings artifact aligned with the manifest-analysis contract.
    payload = {
        "schema_version": "1.0.0",
        "run": {
            "run_id": "run-test",
            "started_at": "2026-03-17T00:00:00+00:00",
            "ended_at": "2026-03-17T00:00:01+00:00",
            "status": "blocked_review_required",
            "failure_reasons": [],
            "exploitability_policy": {
                "profile": "default",
                "path": str(REPO_ROOT / "rules" / "exploitability-policy-v1.json"),
            },
        },
        "apk": {
            "sha256": "a" * 64,
            "package_name": "com.example.app",
            "version_name": "1.0.0",
            "version_code": "1",
            "min_sdk": 24,
            "target_sdk": 34,
            "debuggable": False,
            "allow_backup": False,
            "signing": {
                "cert_subject": "CN=Example",
                "cert_issuer": "CN=Example",
                "cert_sha256": "b" * 64,
            },
        },
        "toolchain": [
            {"name": "maestroid", "version": "0.1.0", "config_digest": "scaffold"},
        ],
        "attack_surface": {
            "exported_components": [
                {
                    "component_type": "activity-alias",
                    "name": "com.example.DeepLinkAlias",
                    "exported": True,
                    "permission": None,
                }
            ],
            "intent_filters": [],
            "deep_links": [],
            "custom_permissions": [],
            "provider_authorities": [],
            "file_provider": None,
            "queries_visibility": [],
            "cleartext_traffic_permitted": None,
            "network_security_config": None,
        },
        "findings": [],
        "summary": {
            "total_findings": 0,
            "by_severity": {
                "info": 0,
                "low": 0,
                "medium": 0,
                "high": 0,
                "critical": 0,
            },
            "by_confidence_band": {
                "low": 0,
                "medium": 0,
                "high": 0,
            },
        },
    }

    _validate_schema(payload, schema)


def test_cli_artifact_loop_resolves_finding_refs(tmp_path: Path) -> None:
    context = RunContext(
        run_id="run-test",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )
    context.artifact_registry["artifact:rule-engine:raw"] = {
        "artifact_id": "artifact:rule-engine:raw",
        "producer_skill": "rule-engine",
        "persisted": False,
        "kind": "skill-output",
    }
    context.skill_runs.append(
        {
            "skill": "rule-engine",
            "status": "success",
            "input_artifact_refs": [],
            "produced_artifact_refs": ["artifact:rule-engine:raw"],
            "meta": {},
        }
    )
    findings_artifact = write_json_artifact(tmp_path / "out", "findings.json", {"findings": []})
    _register_persisted_artifact(
        context,
        artifact_ref="artifact:report-generator:findings-json",
        artifact=findings_artifact,
        producer_skill="report-generator",
    )

    findings_payload = {
        "findings": [
            {
                "finding_id": "finding-1",
                "evidence": {"artifact_refs": ["artifact:rule-engine:raw"]},
                "provenance": {
                    "artifact_id": "artifact:rule-engine:raw",
                    "parent_artifacts": ["artifact:rule-engine:raw"],
                },
            }
        ]
    }

    artifact_loop = _build_artifact_loop(context, findings_payload)

    assert artifact_loop["artifact_registry"]["artifact:rule-engine:raw"]["producer_skill"] == "rule-engine"
    assert artifact_loop["artifact_registry"]["artifact:report-generator:findings-json"]["name"] == "findings.json"
    assert artifact_loop["evidence_coverage"]["unresolved_artifact_refs"] == []
    assert artifact_loop["evidence_coverage"]["findings_with_unresolved_artifact_refs"] == []


def test_cli_artifact_loop_tracks_unresolved_finding_refs(tmp_path: Path) -> None:
    context = RunContext(
        run_id="run-test",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )

    artifact_loop = _build_artifact_loop(
        context,
        {
            "findings": [
                {
                    "finding_id": "finding-unresolved",
                    "evidence": {"artifact_refs": ["artifact:missing"]},
                    "provenance": {
                        "artifact_id": "artifact:missing",
                        "parent_artifacts": ["artifact:missing"],
                    },
                }
            ]
        },
    )

    assert artifact_loop["evidence_coverage"]["unresolved_artifact_refs"] == ["artifact:missing"]
    assert artifact_loop["evidence_coverage"]["findings_with_unresolved_artifact_refs"] == ["finding-unresolved"]
