from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_eval_module():
    repo_root = Path(__file__).resolve().parents[1]
    module_path = repo_root / "scripts" / "evaluate_detectors.py"
    spec = importlib.util.spec_from_file_location("evaluate_detectors", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load evaluate_detectors module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_detector_score_case_computes_expected_metrics() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    family_index = module.build_static_rule_family_index(repo_root / "rules" / "static-rule-families-v1.json")
    case = {
        "id": "patterns-webview-positive",
        "family": "patterns",
        "fixture_dir": "testdata/detectors/patterns/webview-positive",
        "apk": {"package_name": "com.example.app"},
        "manifest": {"cleartext_traffic_permitted": False, "exported_components": []},
        "expected": {
            "matches": [
                {
                    "rule_id": "MST-WEBVIEW-001",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 3,
                    "ownership": "first_party",
                    "severity": "medium",
                },
                {
                    "rule_id": "MST-WEBVIEW-002",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 4,
                    "ownership": "first_party",
                    "severity": "high",
                },
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings, family_index)

    assert result["skipped"] is False
    assert result["tp"] == 2
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["ownership_expected"] == 2
    assert result["ownership_matched"] == 2
    assert result["severity_expected"] == 2
    assert result["severity_matched"] == 2
    assert result["severity_accuracy"] == 1.0
    assert result["rule_families"]["webview-browser"]["tp"] == 2
    assert len(result["true_positive_matches"]) == 2
    assert result["false_positive_matches"] == []
    assert result["false_negative_matches"] == []


def test_detector_score_case_supports_manifest_benchmarks() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    family_index = module.build_static_rule_family_index(repo_root / "rules" / "static-rule-families-v1.json")
    case = {
        "id": "manifest-cleartext-positive",
        "family": "manifest",
        "fixture_dir": "testdata/detectors/manifest/cleartext-positive",
        "apk": {"package_name": "com.example.app"},
        "manifest": {"cleartext_traffic_permitted": True, "exported_components": []},
        "expected": {
            "matches": [
                {
                    "rule_id": "MST-NET-001",
                    "file_path": "AndroidManifest.xml",
                    "class_name": "Application",
                    "line_start": 1,
                    "ownership": "first_party",
                    "severity": "medium",
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings, family_index)

    assert result["skipped"] is False
    assert result["tp"] == 1
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["rule_families"]["network-trust"]["tp"] == 1
    assert result["severity_accuracy"] == 1.0


def test_detector_score_case_warns_on_severity_mismatch() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    family_index = module.build_static_rule_family_index(repo_root / "rules" / "static-rule-families-v1.json")
    case = {
        "id": "patterns-webview-severity-mismatch",
        "family": "patterns",
        "fixture_dir": "testdata/detectors/patterns/webview-positive",
        "apk": {"package_name": "com.example.app"},
        "manifest": {"cleartext_traffic_permitted": False, "exported_components": []},
        "expected": {
            "matches": [
                {
                    "rule_id": "MST-WEBVIEW-001",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 3,
                    "severity": "critical",
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings, family_index)

    assert result["skipped"] is False
    assert result["tp"] == 1
    assert result["severity_expected"] == 1
    assert result["severity_matched"] == 0
    assert result["severity_accuracy"] == 0.0
    assert any("severity mismatch" in warning for warning in result["warnings"])


def test_detector_score_case_warns_on_missing_fixture(tmp_path: Path) -> None:
    module = _load_eval_module()
    case = {
        "id": "missing-fixture",
        "family": "secrets",
        "fixture_dir": "does/not/exist",
        "expected": {"matches": []},
    }

    warnings: list[str] = []
    result = module._score_case(case, tmp_path, warnings)

    assert result["skipped"] is True
    assert result["skip_reason"] == "missing-fixture"
    assert any("fixture directory not found" in warning for warning in result["warnings"])


def test_detector_score_case_supports_api_misuse_benchmarks() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    family_index = module.build_static_rule_family_index(repo_root / "rules" / "static-rule-families-v1.json")
    case = {
        "id": "api-misuse-webview-positive",
        "family": "api_misuse",
        "fixture_dir": "testdata/detectors/api-misuse/webview-positive",
        "apk": {"package_name": "com.example.app"},
        "manifest": {"cleartext_traffic_permitted": False, "exported_components": []},
        "expected": {
            "matches": [
                {
                    "rule_id": "MST-WEBVIEW-001",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 3,
                    "ownership": "first_party",
                    "severity": "medium",
                    "method_name": "configure",
                    "api_symbol": "WebSettings.setJavaScriptEnabled",
                    "misuse_kind": "webview_javascript_enabled",
                },
                {
                    "rule_id": "MST-WEBVIEW-002",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 4,
                    "ownership": "first_party",
                    "severity": "high",
                    "method_name": "configure",
                    "api_symbol": "WebView.addJavascriptInterface",
                    "misuse_kind": "javascript_bridge_exposed",
                },
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings, family_index)

    assert result["skipped"] is False
    assert result["tp"] == 2
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["ownership_accuracy"] == 1.0
    assert result["severity_accuracy"] == 1.0
    assert result["method_expected"] == 2
    assert result["method_matched"] == 2
    assert result["method_accuracy"] == 1.0
    assert result["metadata_expected"] == 4
    assert result["metadata_matched"] == 4
    assert result["metadata_accuracy"] == 1.0
    assert result["rule_families"]["webview-browser"]["tp"] == 2


def test_detector_score_case_warns_on_api_misuse_contract_mismatch() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    family_index = module.build_static_rule_family_index(repo_root / "rules" / "static-rule-families-v1.json")
    case = {
        "id": "api-misuse-contract-mismatch",
        "family": "api_misuse",
        "fixture_dir": "testdata/detectors/api-misuse/webview-positive",
        "apk": {"package_name": "com.example.app"},
        "manifest": {"cleartext_traffic_permitted": False, "exported_components": []},
        "expected": {
            "matches": [
                {
                    "rule_id": "MST-WEBVIEW-001",
                    "file_path": "sources/com/example/app/WebActivity.java",
                    "class_name": "com.example.app.WebActivity",
                    "line_start": 3,
                    "method_name": "wrongMethod",
                    "api_symbol": "Wrong.api",
                    "misuse_kind": "wrong_kind",
                }
            ]
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings, family_index)

    assert result["skipped"] is False
    assert result["tp"] == 1
    assert result["method_expected"] == 1
    assert result["method_matched"] == 0
    assert result["method_accuracy"] == 0.0
    assert result["metadata_expected"] == 2
    assert result["metadata_matched"] == 0
    assert result["metadata_accuracy"] == 0.0
    assert any("method_name mismatch" in warning for warning in result["warnings"])
    assert any("api_symbol mismatch" in warning for warning in result["warnings"])


def test_detector_aggregate_groups_by_family() -> None:
    module = _load_eval_module()
    aggregate = module._aggregate(
        [
            {
                "family": "patterns",
                "skipped": False,
                "tp": 2,
                "fp": 0,
                "fn": 1,
                "ownership_expected": 1,
                "ownership_matched": 1,
                "severity_expected": 1,
                "severity_matched": 1,
                "method_expected": 1,
                "method_matched": 1,
                "metadata_expected": 2,
                "metadata_matched": 2,
                "rule_families": {
                    "webview-browser": {"tp": 1, "fp": 0, "fn": 0},
                    "crypto-randomness": {"tp": 1, "fp": 0, "fn": 1},
                },
            },
            {
                "family": "secrets",
                "skipped": False,
                "tp": 1,
                "fp": 1,
                "fn": 0,
                "ownership_expected": 1,
                "ownership_matched": 1,
                "severity_expected": 1,
                "severity_matched": 0,
                "method_expected": 0,
                "method_matched": 0,
                "metadata_expected": 0,
                "metadata_matched": 0,
                "rule_families": {
                    "storage-secrets": {"tp": 1, "fp": 1, "fn": 0},
                },
            },
            {
                "family": "patterns",
                "skipped": True,
                "tp": 0,
                "fp": 9,
                "fn": 9,
                "ownership_expected": 0,
                "ownership_matched": 0,
                "severity_expected": 0,
                "severity_matched": 0,
                "method_expected": 0,
                "method_matched": 0,
                "metadata_expected": 0,
                "metadata_matched": 0,
                "rule_families": {},
            },
        ]
    )

    assert aggregate["cases_total"] == 3
    assert aggregate["cases_scored"] == 2
    assert aggregate["cases_skipped"] == 1
    assert aggregate["by_family"]["patterns"]["tp"] == 2
    assert aggregate["by_family"]["patterns"]["fn"] == 1
    assert aggregate["by_family"]["secrets"]["fp"] == 1
    assert aggregate["severity_expected"] == 2
    assert aggregate["severity_matched"] == 1
    assert aggregate["severity_accuracy"] == 0.5
    assert aggregate["method_expected"] == 1
    assert aggregate["method_matched"] == 1
    assert aggregate["method_accuracy"] == 1.0
    assert aggregate["metadata_expected"] == 2
    assert aggregate["metadata_matched"] == 2
    assert aggregate["metadata_accuracy"] == 1.0
    assert aggregate["by_family"]["patterns"]["severity_accuracy"] == 1.0
    assert aggregate["by_family"]["secrets"]["severity_accuracy"] == 0.0
    assert aggregate["by_family"]["patterns"]["method_accuracy"] == 1.0
    assert aggregate["by_family"]["patterns"]["metadata_accuracy"] == 1.0
    assert aggregate["by_rule_family"]["webview-browser"]["tp"] == 1
    assert aggregate["by_rule_family"]["crypto-randomness"]["fn"] == 1
    assert aggregate["by_rule_family"]["storage-secrets"]["fp"] == 1