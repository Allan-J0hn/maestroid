from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_eval_module():
    repo_root = Path(__file__).resolve().parents[1]
    module_path = repo_root / "scripts" / "evaluate_dataflow.py"
    spec = importlib.util.spec_from_file_location("evaluate_dataflow", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load evaluate_dataflow module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dataflow_score_case_tracks_path_expectations() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    case = {
        "id": "helper-return",
        "fixture_dir": "testdata/dataflow/helper-return",
        "apk": {"package_name": "com.example.app"},
        "profile_id": "android-default",
        "expected": {
            "flows": [
                {
                    "source": "intent",
                    "sink": "logs",
                    "ownership": "first_party",
                        "path_steps_contains": ["call_return:readIntent@10"],
                    "source_location": {
                        "file_path": "sources/com/example/app/HelperReturn.java",
                        "class_name": "com.example.app.HelperReturn",
                        "method_name": "readIntent",
                            "line_start": 5,
                    },
                    "sink_location": {
                        "file_path": "sources/com/example/app/HelperReturn.java",
                        "class_name": "com.example.app.HelperReturn",
                        "method_name": "flow",
                            "line_start": 11,
                    },
                }
            ],
            "coverage": {"candidate_flows": 1},
            "unsupported_contains": [],
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings)

    assert result["skipped"] is False
    assert result["tp"] == 1
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["path_expected"] == 1
    assert result["path_matched"] == 1
    assert result["coverage_expected"] == 1
    assert result["coverage_matched"] == 1
    assert result["profile_matched"] == 1


def test_dataflow_score_case_tracks_unsupported_constructs() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    case = {
        "id": "unsupported-positive",
        "fixture_dir": "testdata/dataflow/unsupported-positive",
        "apk": {"package_name": "com.example.app"},
        "profile_id": "android-default",
        "expected": {
            "flows": [
                {
                    "source": "intent",
                    "sink": "logs",
                    "ownership": "first_party",
                    "source_location": {
                        "file_path": "sources/com/example/app/Unsupported.java",
                        "class_name": "com.example.app.Unsupported",
                        "method_name": "flow",
                        "line_start": 5,
                    },
                    "sink_location": {
                        "file_path": "sources/com/example/app/Unsupported.java",
                        "class_name": "com.example.app.Unsupported",
                        "method_name": "flow",
                        "line_start": 7,
                    },
                }
            ],
            "coverage": {"candidate_flows": 1},
            "unsupported_contains": ["reflection:com.example.app.Unsupported.flow@6"],
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings)

    assert result["tp"] == 1
    assert result["coverage_expected"] == 2
    assert result["coverage_matched"] == 2
    assert result["warnings"] == []


def test_dataflow_score_case_supports_negative_fixture() -> None:
    module = _load_eval_module()
    repo_root = Path(__file__).resolve().parents[1]
    case = {
        "id": "sanitized-negative",
        "fixture_dir": "testdata/dataflow/sanitized-negative",
        "apk": {"package_name": "com.example.app"},
        "profile_id": "android-default",
        "expected": {
            "flows": [],
            "coverage": {"candidate_flows": 0, "retained_flows": 0},
            "unsupported_contains": [],
        },
    }

    warnings: list[str] = []
    result = module._score_case(case, repo_root, warnings)

    assert result["tp"] == 0
    assert result["fp"] == 0
    assert result["fn"] == 0
    assert result["actual_count"] == 0
    assert result["coverage_expected"] == 2
    assert result["coverage_matched"] == 2


def test_dataflow_aggregate_summarizes_accuracy_metrics() -> None:
    module = _load_eval_module()
    aggregate = module._aggregate(
        [
            {
                "skipped": False,
                "tp": 2,
                "fp": 1,
                "fn": 0,
                "ownership_expected": 2,
                "ownership_matched": 2,
                "path_expected": 1,
                "path_matched": 1,
                "coverage_expected": 3,
                "coverage_matched": 2,
                "profile_expected": 1,
                "profile_matched": 1,
            },
            {
                "skipped": True,
                "tp": 0,
                "fp": 4,
                "fn": 4,
                "ownership_expected": 0,
                "ownership_matched": 0,
                "path_expected": 0,
                "path_matched": 0,
                "coverage_expected": 0,
                "coverage_matched": 0,
                "profile_expected": 0,
                "profile_matched": 0,
            },
        ]
    )

    assert aggregate["cases_total"] == 2
    assert aggregate["cases_scored"] == 1
    assert aggregate["tp"] == 2
    assert aggregate["fp"] == 1
    assert aggregate["fn"] == 0
    assert aggregate["precision"] == 0.666667
    assert aggregate["recall"] == 1.0
    assert aggregate["f1"] == 0.8
    assert aggregate["ownership_accuracy"] == 1.0
    assert aggregate["path_accuracy"] == 1.0
    assert aggregate["coverage_accuracy"] == 0.666667
    assert aggregate["profile_accuracy"] == 1.0