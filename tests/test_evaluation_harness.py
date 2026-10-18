from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def _load_eval_module():
    repo_root = Path(__file__).resolve().parents[1]
    module_path = repo_root / "scripts" / "evaluate_findings.py"
    spec = importlib.util.spec_from_file_location("evaluate_findings", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load evaluate_findings module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_score_case_computes_expected_metrics(tmp_path: Path) -> None:
    module = _load_eval_module()

    findings_path = tmp_path / "case-findings.json"
    findings_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "detector": {"rule_id": "MST-ONE"},
                        "location": {
                            "file_path": "src/A.java",
                            "class_name": "pkg.A",
                            "line_start": 10,
                        },
                    },
                    {
                        "detector": {"rule_id": "MST-TWO"},
                        "location": {
                            "file_path": "src/B.java",
                            "class_name": "pkg.B",
                            "line_start": 20,
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    case = {
        "id": "metrics-case",
        "findings_path": findings_path.name,
        "expected": {
            "findings": [
                {
                    "rule_id": "MST-ONE",
                    "file_path": "src/A.java",
                    "class_name": "pkg.A",
                    "line_start": 10,
                },
                {
                    "rule_id": "MST-MISSING",
                    "file_path": "src/C.java",
                    "class_name": "pkg.C",
                    "line_start": 30,
                },
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["skipped"] is False
    assert result["tp"] == 1
    assert result["fp"] == 1
    assert result["fn"] == 1
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["f1"] == 0.5
    assert result["artifact_provenance"]["available"] is False


def test_score_case_warn_continue_on_missing_findings_path(tmp_path: Path) -> None:
    module = _load_eval_module()

    case = {
        "id": "missing-file-case",
        "findings_path": "missing.json",
        "expected": {"findings": []},
    }
    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["skipped"] is True
    assert result["skip_reason"] == "missing-findings-path"
    assert result["tp"] == 0 and result["fp"] == 0 and result["fn"] == 0
    assert any("findings path not found" in warning for warning in result["warnings"])


def test_score_case_warns_when_expected_tier_missing_in_actual(tmp_path: Path) -> None:
    module = _load_eval_module()

    findings_path = tmp_path / "tier-findings.json"
    findings_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "detector": {"rule_id": "MST-DATAFLOW-001"},
                        "location": {
                            "file_path": "src/F.java",
                            "class_name": "pkg.F",
                            "line_start": 7,
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    case = {
        "id": "tier-warning-case",
        "findings_path": findings_path.name,
        "expected": {
            "findings": [
                {
                    "rule_id": "MST-DATAFLOW-001",
                    "file_path": "src/F.java",
                    "class_name": "pkg.F",
                    "line_start": 7,
                    "exploitability_tier": "P1",
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["tp"] == 1
    assert result["tier_expected"] == 1
    assert result["tier_matched"] == 0
    assert result["tier_accuracy"] == 0.0
    assert any("missing exploitability.tier" in warning for warning in result["warnings"])


def test_score_case_warns_when_expected_method_name_mismatches(tmp_path: Path) -> None:
    module = _load_eval_module()

    findings_path = tmp_path / "method-findings.json"
    findings_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "detector": {"rule_id": "MST-WEBVIEW-001"},
                        "location": {
                            "file_path": "src/F.java",
                            "class_name": "pkg.F",
                            "method_name": "configure",
                            "line_start": 7,
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    case = {
        "id": "method-warning-case",
        "findings_path": findings_path.name,
        "expected": {
            "findings": [
                {
                    "rule_id": "MST-WEBVIEW-001",
                    "file_path": "src/F.java",
                    "class_name": "pkg.F",
                    "line_start": 7,
                    "method_name": "wrongMethod",
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["tp"] == 1
    assert result["method_expected"] == 1
    assert result["method_matched"] == 0
    assert result["method_accuracy"] == 0.0
    assert any("method_name mismatch" in warning for warning in result["warnings"])


def test_score_case_loads_legacy_run_manifest_provenance(tmp_path: Path) -> None:
    module = _load_eval_module()

    findings_dir = tmp_path / "case-output"
    findings_dir.mkdir(parents=True, exist_ok=True)
    findings_path = findings_dir / "findings.json"
    findings_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "detector": {"rule_id": "MST-ONE"},
                        "location": {
                            "file_path": "src/A.java",
                            "class_name": "pkg.A",
                            "line_start": 10,
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (findings_dir / "run_manifest.json").write_text(
        json.dumps(
            {
                "run_id": "run-123",
                "terminal_state": "completed_review_required",
                "artifacts": {
                    "findings": {
                        "artifact_id": "artifact:findings.json:abc123",
                        "path": "case-output/findings.json",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    case = {
        "id": "legacy-provenance-case",
        "findings_path": "case-output/findings.json",
        "expected": {
            "findings": [
                {
                    "rule_id": "MST-ONE",
                    "file_path": "src/A.java",
                    "class_name": "pkg.A",
                    "line_start": 10,
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["artifact_provenance"]["available"] is True
    assert result["artifact_provenance"]["run_id"] == "run-123"
    assert result["artifact_provenance"]["artifact_loop_available"] is False
    assert result["artifact_provenance"]["findings_artifact_id"] == "artifact:findings.json:abc123"


def test_score_case_loads_artifact_loop_provenance(tmp_path: Path) -> None:
    module = _load_eval_module()

    findings_dir = tmp_path / "case-loop"
    findings_dir.mkdir(parents=True, exist_ok=True)
    findings_path = findings_dir / "findings.json"
    findings_path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "detector": {"rule_id": "MST-ONE"},
                        "location": {
                            "file_path": "src/A.java",
                            "class_name": "pkg.A",
                            "line_start": 10,
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (findings_dir / "run_manifest.json").write_text(
        json.dumps(
            {
                "run_id": "run-loop",
                "terminal_state": "completed_review_required",
                "artifacts": {
                    "findings": {
                        "artifact_id": "artifact:findings.json:def456",
                        "path": "case-loop/findings.json",
                    }
                },
                "artifact_loop": {
                    "evidence_coverage": {
                        "resolved_artifact_refs": ["artifact:rule-engine:raw"],
                        "unresolved_artifact_refs": ["artifact:missing"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    case = {
        "id": "artifact-loop-case",
        "findings_path": "case-loop/findings.json",
        "expected": {
            "findings": [
                {
                    "rule_id": "MST-ONE",
                    "file_path": "src/A.java",
                    "class_name": "pkg.A",
                    "line_start": 10,
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["artifact_provenance"]["artifact_loop_available"] is True
    assert result["artifact_provenance"]["resolved_artifact_refs"] == ["artifact:rule-engine:raw"]
    assert result["artifact_provenance"]["unresolved_artifact_refs"] == ["artifact:missing"]


def test_aggregate_uses_only_scored_cases() -> None:
    module = _load_eval_module()

    aggregate = module._aggregate(
        [
            {
                "skipped": False,
                "tp": 2,
                "fp": 1,
                "fn": 1,
                "tier_expected": 1,
                "tier_matched": 1,
                "method_expected": 1,
                "method_matched": 1,
                "artifact_provenance": {
                    "available": True,
                    "artifact_loop_available": True,
                    "unresolved_artifact_refs": [],
                },
            },
            {
                "skipped": True,
                "tp": 0,
                "fp": 10,
                "fn": 10,
                "tier_expected": 0,
                "tier_matched": 0,
                "method_expected": 0,
                "method_matched": 0,
                "artifact_provenance": {
                    "available": False,
                    "artifact_loop_available": False,
                    "unresolved_artifact_refs": [],
                },
            },
        ]
    )

    assert aggregate["cases_total"] == 2
    assert aggregate["cases_scored"] == 1
    assert aggregate["cases_skipped"] == 1
    assert aggregate["tp"] == 2
    assert aggregate["fp"] == 1
    assert aggregate["fn"] == 1
    assert aggregate["precision"] == 0.666667
    assert aggregate["recall"] == 0.666667
    assert aggregate["f1"] == 0.666667
    assert aggregate["cases_with_run_manifest"] == 1
    assert aggregate["cases_with_artifact_loop"] == 1
    assert aggregate["cases_with_unresolved_artifact_refs"] == 0
    assert aggregate["method_expected"] == 1
    assert aggregate["method_matched"] == 1
    assert aggregate["method_accuracy"] == 1.0


def test_policy_failures_require_tier_matches() -> None:
    module = _load_eval_module()

    failures = module._policy_failures(
        {"policy": {"exploitability_tier": "required", "strictness": "warn-continue"}},
        {"tier_expected": 2, "tier_matched": 1},
        [],
    )

    assert failures == ["exploitability tier assertions failed (1/2 matched)"]


def test_policy_failures_can_fail_on_warnings() -> None:
    module = _load_eval_module()

    failures = module._policy_failures(
        {"policy": {"exploitability_tier": "optional-warning", "strictness": "fail-on-warning"}},
        {"tier_expected": 0, "tier_matched": 0},
        ["warning-1", "warning-2"],
    )

    assert failures == ["strict warning policy violated (2 warning(s))"]