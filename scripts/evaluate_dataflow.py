#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from maestroid.models import RunContext
from maestroid.skills.dataflow_analysis import DataflowAnalysisSkill


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "testdata/dataflow/benchmark.json"
DEFAULT_JSON_OUT = ROOT / "out-eval/dataflow-summary.json"
DEFAULT_MD_OUT = ROOT / "out-eval/dataflow-report.md"


def _safe_div(numerator: float, denominator: float) -> float:
    if denominator <= 0:
        return 0.0
    return numerator / denominator


def _compute_f1(precision: float, recall: float) -> float:
    if precision <= 0.0 and recall <= 0.0:
        return 0.0
    return (2.0 * precision * recall) / (precision + recall)


def _warn(target: list[str], message: str) -> None:
    target.append(message)


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_manifest(path: Path) -> dict[str, Any]:
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise ValueError("Dataflow benchmark manifest root must be a JSON object")
    cases = payload.get("cases")
    if not isinstance(cases, list):
        raise ValueError("Dataflow benchmark manifest must include a list key 'cases'")
    return payload


def _normalize_location(location: dict[str, Any]) -> tuple[str, str, str, int]:
    return (
        str(location["file_path"]).strip(),
        str(location["class_name"]).strip(),
        str(location["method_name"]).strip(),
        int(location["line_start"]),
    )


def _extract_actual_flow_key(flow: dict[str, Any]) -> tuple[str, str, str, str, str, int, str, str, str, int] | None:
    source = flow.get("source")
    sink = flow.get("sink")
    source_location = flow.get("source_location", {})
    sink_location = flow.get("sink_location", {})
    if not isinstance(source, str) or not isinstance(sink, str):
        return None
    if not isinstance(source_location, dict) or not isinstance(sink_location, dict):
        return None
    required = {"file_path", "class_name", "method_name", "line_start"}
    if not required.issubset(source_location.keys()) or not required.issubset(sink_location.keys()):
        return None
    normalized_source = _normalize_location(source_location)
    normalized_sink = _normalize_location(sink_location)
    return (
        source.strip(),
        sink.strip(),
        normalized_source[0],
        normalized_source[1],
        normalized_source[2],
        normalized_source[3],
        normalized_sink[0],
        normalized_sink[1],
        normalized_sink[2],
        normalized_sink[3],
    )


def _extract_expected_flow_key(expected_flow: dict[str, Any]) -> tuple[str, str, str, str, str, int, str, str, str, int]:
    source_location = expected_flow["source_location"]
    sink_location = expected_flow["sink_location"]
    normalized_source = _normalize_location(source_location)
    normalized_sink = _normalize_location(sink_location)
    return (
        str(expected_flow["source"]).strip(),
        str(expected_flow["sink"]).strip(),
        normalized_source[0],
        normalized_source[1],
        normalized_source[2],
        normalized_source[3],
        normalized_sink[0],
        normalized_sink[1],
        normalized_sink[2],
        normalized_sink[3],
    )


def _serialize_flow_key(key: tuple[str, str, str, str, str, int, str, str, str, int]) -> dict[str, Any]:
    return {
        "source": key[0],
        "sink": key[1],
        "source_location": {
            "file_path": key[2],
            "class_name": key[3],
            "method_name": key[4],
            "line_start": key[5],
        },
        "sink_location": {
            "file_path": key[6],
            "class_name": key[7],
            "method_name": key[8],
            "line_start": key[9],
        },
    }


def _detail_from_actual_flow(key: tuple[str, str, str, str, str, int, str, str, str, int], flow: dict[str, Any]) -> dict[str, Any]:
    detail = _serialize_flow_key(key)
    detail["ownership"] = flow.get("ownership")
    detail["confidence"] = flow.get("confidence")
    detail["path_steps"] = list(flow.get("path_steps", [])) if isinstance(flow.get("path_steps", []), list) else []
    return detail


def _detail_from_expected_flow(key: tuple[str, str, str, str, str, int, str, str, str, int], flow: dict[str, Any]) -> dict[str, Any]:
    detail = _serialize_flow_key(key)
    detail["ownership"] = flow.get("ownership")
    detail["path_steps_contains"] = list(flow.get("path_steps_contains", [])) if isinstance(flow.get("path_steps_contains", []), list) else []
    return detail


def _validate_case_shape(case: Any, case_index: int, warnings: list[str]) -> dict[str, Any] | None:
    if not isinstance(case, dict):
        _warn(warnings, f"case[{case_index}]: expected object, skipping case")
        return None

    case_id = case.get("id")
    fixture_dir = case.get("fixture_dir")
    if not isinstance(case_id, str) or not case_id.strip():
        _warn(warnings, f"case[{case_index}]: missing/invalid 'id', skipping case")
        return None
    if not isinstance(fixture_dir, str) or not fixture_dir.strip():
        _warn(warnings, f"case[{case_id}]: missing/invalid 'fixture_dir', skipping case")
        return None

    expected = case.get("expected", {})
    if not isinstance(expected, dict):
        _warn(warnings, f"case[{case_id}]: expected must be object, defaulting to empty expected set")
        expected = {}

    expected_flows = expected.get("flows", [])
    if not isinstance(expected_flows, list):
        _warn(warnings, f"case[{case_id}]: expected.flows must be list, defaulting to empty")
        expected_flows = []

    coverage = expected.get("coverage", {})
    if not isinstance(coverage, dict):
        _warn(warnings, f"case[{case_id}]: expected.coverage must be object, defaulting to empty")
        coverage = {}

    unsupported_contains = expected.get("unsupported_contains", [])
    if not isinstance(unsupported_contains, list):
        _warn(warnings, f"case[{case_id}]: expected.unsupported_contains must be list, defaulting to empty")
        unsupported_contains = []

    return {
        "id": case_id,
        "fixture_dir": fixture_dir,
        "apk": case.get("apk", {}),
        "profile_id": str(case.get("profile_id", "android-default")),
        "profiles_dir": case.get("profiles_dir"),
        "expected": {
            "flows": expected_flows,
            "coverage": coverage,
            "unsupported_contains": unsupported_contains,
        },
    }


def _build_context(case: dict[str, Any], fixture_root: Path) -> RunContext:
    apk = case.get("apk", {}) if isinstance(case.get("apk", {}), dict) else {}
    # Fixtures use jadx's output layout: the root holds sources/ (and resources/), as in a real run.
    source_root = fixture_root
    context = RunContext(
        run_id=f"dataflow-benchmark-{case['id']}",
        apk_sha256="0" * 64,
        workspace=str(ROOT),
        output_dir=str(ROOT / "out-eval"),
        allow_network=False,
        enable_dataflow=True,
        strict_tools=False,
        dataflow_source_sink_profile=str(case.get("profile_id", "android-default")),
    )
    context.payloads["apk-unpack"] = {
        "package_name": str(apk.get("package_name", "")),
        "version_name": str(apk.get("version_name", "1.0")),
        "version_code": str(apk.get("version_code", "1")),
        "min_sdk": int(apk.get("min_sdk", 24)),
        "target_sdk": int(apk.get("target_sdk", 34)),
        "debuggable": False,
        "allow_backup": False,
        "signing": {
            "cert_subject": "CN=Benchmark",
            "cert_issuer": "CN=Benchmark",
            "cert_sha256": "a" * 64,
        },
        "archive_file_count": 0,
        "tooling": {},
    }
    context.payloads["decompile-analysis"] = {
        "decompiler": "jadx",
        "status": "success",
        "source_root": str(source_root),
        "source_index": [],
        "notes": "dataflow benchmark fixture",
        "tooling": {},
    }
    return context


def _score_case(case: dict[str, Any], root_dir: Path, warnings: list[str]) -> dict[str, Any]:
    case_id = str(case.get("id", "unknown-case"))
    fixture_dir = root_dir / str(case.get("fixture_dir", ""))
    source_root = fixture_dir / "sources"
    profiles_dir_value = case.get("profiles_dir")
    profiles_dir = root_dir / str(profiles_dir_value) if isinstance(profiles_dir_value, str) and profiles_dir_value.strip() else None

    if not fixture_dir.exists() or not source_root.exists():
        _warn(warnings, f"case[{case_id}]: fixture directory not found or missing sources: {fixture_dir}")
        return _skipped_case_result(case_id, fixture_dir, "missing-fixture", warnings)

    context = _build_context(case, fixture_dir)
    skill = DataflowAnalysisSkill(profile_id=str(case.get("profile_id", "android-default")), profiles_dir=profiles_dir)
    result = skill.run(context)
    payload = result.structured_payload

    actual_flow_to_item: dict[tuple[str, str, str, str, str, int, str, str, str, int], dict[str, Any]] = {}
    for flow_index, raw_flow in enumerate(payload.get("flows", [])):
        if not isinstance(raw_flow, dict):
            _warn(warnings, f"case[{case_id}]: actual flow[{flow_index}] not an object, skipping item")
            continue
        key = _extract_actual_flow_key(raw_flow)
        if key is None:
            _warn(warnings, f"case[{case_id}]: actual flow[{flow_index}] missing structured locations, skipping item")
            continue
        actual_flow_to_item.setdefault(key, raw_flow)

    expected_flows: list[dict[str, Any]] = []
    expected_keys_set: set[tuple[str, str, str, str, str, int, str, str, str, int]] = set()
    for expected_index, item in enumerate(case.get("expected", {}).get("flows", [])):
        if not isinstance(item, dict):
            _warn(warnings, f"case[{case_id}]: expected.flows[{expected_index}] not an object, skipping item")
            continue
        missing = [field for field in ["source", "sink", "source_location", "sink_location"] if field not in item]
        if missing:
            _warn(warnings, f"case[{case_id}]: expected.flows[{expected_index}] missing fields {missing}, skipping item")
            continue
        try:
            key = _extract_expected_flow_key(item)
        except Exception as exc:
            _warn(warnings, f"case[{case_id}]: expected.flows[{expected_index}] invalid ({exc}), skipping item")
            continue
        expected_flows.append(item)
        expected_keys_set.add(key)

    actual_key_set = set(actual_flow_to_item.keys())
    tp_keys = sorted(expected_keys_set.intersection(actual_key_set))
    fp_keys = sorted(actual_key_set.difference(expected_keys_set))
    fn_keys = sorted(expected_keys_set.difference(actual_key_set))

    ownership_expected = 0
    ownership_matched = 0
    path_expected = 0
    path_matched = 0
    for expected_flow in expected_flows:
        key = _extract_expected_flow_key(expected_flow)
        actual_flow = actual_flow_to_item.get(key)

        expected_ownership = expected_flow.get("ownership")
        if isinstance(expected_ownership, str):
            ownership_expected += 1
            if not isinstance(actual_flow, dict):
                _warn(warnings, f"case[{case_id}]: expected ownership for flow {key[0]}->{key[1]} has no matching flow")
            elif actual_flow.get("ownership") == expected_ownership:
                ownership_matched += 1
            else:
                _warn(
                    warnings,
                    f"case[{case_id}]: ownership mismatch for flow {key[0]}->{key[1]} expected={expected_ownership} actual={actual_flow.get('ownership')}",
                )

        path_steps_contains = expected_flow.get("path_steps_contains")
        if isinstance(path_steps_contains, list) and path_steps_contains:
            path_expected += 1
            if not isinstance(actual_flow, dict):
                _warn(warnings, f"case[{case_id}]: expected path steps for flow {key[0]}->{key[1]} has no matching flow")
            else:
                actual_steps = [str(item) for item in actual_flow.get("path_steps", [])] if isinstance(actual_flow.get("path_steps", []), list) else []
                if all(any(str(fragment) in step for step in actual_steps) for fragment in path_steps_contains):
                    path_matched += 1
                else:
                    _warn(warnings, f"case[{case_id}]: path step expectation failed for flow {key[0]}->{key[1]}")

    coverage_expected = 0
    coverage_matched = 0
    coverage = payload.get("coverage", {}) if isinstance(payload.get("coverage", {}), dict) else {}
    for coverage_key, expected_value in case.get("expected", {}).get("coverage", {}).items():
        coverage_expected += 1
        if coverage.get(coverage_key) == expected_value:
            coverage_matched += 1
        else:
            _warn(
                warnings,
                f"case[{case_id}]: coverage mismatch for {coverage_key} expected={expected_value} actual={coverage.get(coverage_key)}",
            )

    unsupported_constructs = [str(item) for item in coverage.get("unsupported_constructs", [])] if isinstance(coverage.get("unsupported_constructs", []), list) else []
    for expected_item in case.get("expected", {}).get("unsupported_contains", []):
        coverage_expected += 1
        if str(expected_item) in unsupported_constructs:
            coverage_matched += 1
        else:
            _warn(warnings, f"case[{case_id}]: missing unsupported construct marker {expected_item}")

    profile_expected = 1 if isinstance(case.get("profile_id"), str) and str(case.get("profile_id")) else 0
    profile_matched = 0
    profile = payload.get("profile", {}) if isinstance(payload.get("profile", {}), dict) else {}
    if profile_expected:
        if profile.get("profile_id") == case.get("profile_id"):
            profile_matched = 1
        else:
            _warn(
                warnings,
                f"case[{case_id}]: profile mismatch expected={case.get('profile_id')} actual={profile.get('profile_id')}",
            )

    tp = len(tp_keys)
    fp = len(fp_keys)
    fn = len(fn_keys)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _compute_f1(precision, recall)

    return {
        "case_id": case_id,
        "fixture_dir": str(Path(case.get("fixture_dir", ""))),
        "skill_status": result.status,
        "skipped": False,
        "skip_reason": "",
        "warnings": list(warnings),
        "expected_count": len(expected_keys_set),
        "actual_count": len(actual_key_set),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "ownership_expected": ownership_expected,
        "ownership_matched": ownership_matched,
        "ownership_accuracy": round(_safe_div(ownership_matched, ownership_expected), 6),
        "path_expected": path_expected,
        "path_matched": path_matched,
        "path_accuracy": round(_safe_div(path_matched, path_expected), 6),
        "coverage_expected": coverage_expected,
        "coverage_matched": coverage_matched,
        "coverage_accuracy": round(_safe_div(coverage_matched, coverage_expected), 6),
        "profile_expected": profile_expected,
        "profile_matched": profile_matched,
        "profile_accuracy": round(_safe_div(profile_matched, profile_expected), 6),
        "true_positive_flows": [_detail_from_actual_flow(key, actual_flow_to_item[key]) for key in tp_keys],
        "false_positive_flows": [_detail_from_actual_flow(key, actual_flow_to_item[key]) for key in fp_keys],
        "false_negative_flows": [
            _detail_from_expected_flow(key, next(flow for flow in expected_flows if _extract_expected_flow_key(flow) == key))
            for key in fn_keys
        ],
    }


def _skipped_case_result(case_id: str, fixture_dir: Path, skip_reason: str, warnings: list[str]) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "fixture_dir": str(fixture_dir),
        "skill_status": "skipped",
        "skipped": True,
        "skip_reason": skip_reason,
        "warnings": list(warnings),
        "expected_count": 0,
        "actual_count": 0,
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
        "ownership_expected": 0,
        "ownership_matched": 0,
        "ownership_accuracy": 0.0,
        "path_expected": 0,
        "path_matched": 0,
        "path_accuracy": 0.0,
        "coverage_expected": 0,
        "coverage_matched": 0,
        "coverage_accuracy": 0.0,
        "profile_expected": 0,
        "profile_matched": 0,
        "profile_accuracy": 0.0,
        "true_positive_flows": [],
        "false_positive_flows": [],
        "false_negative_flows": [],
    }


def _aggregate(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    scored_cases = [item for item in case_results if not bool(item.get("skipped", False))]
    total_tp = sum(int(item["tp"]) for item in scored_cases)
    total_fp = sum(int(item["fp"]) for item in scored_cases)
    total_fn = sum(int(item["fn"]) for item in scored_cases)
    total_ownership_expected = sum(int(item.get("ownership_expected", 0)) for item in scored_cases)
    total_ownership_matched = sum(int(item.get("ownership_matched", 0)) for item in scored_cases)
    total_path_expected = sum(int(item.get("path_expected", 0)) for item in scored_cases)
    total_path_matched = sum(int(item.get("path_matched", 0)) for item in scored_cases)
    total_coverage_expected = sum(int(item.get("coverage_expected", 0)) for item in scored_cases)
    total_coverage_matched = sum(int(item.get("coverage_matched", 0)) for item in scored_cases)
    total_profile_expected = sum(int(item.get("profile_expected", 0)) for item in scored_cases)
    total_profile_matched = sum(int(item.get("profile_matched", 0)) for item in scored_cases)

    precision = _safe_div(total_tp, total_tp + total_fp)
    recall = _safe_div(total_tp, total_tp + total_fn)
    f1 = _compute_f1(precision, recall)
    return {
        "cases_total": len(case_results),
        "cases_scored": len(scored_cases),
        "cases_skipped": len(case_results) - len(scored_cases),
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "ownership_expected": total_ownership_expected,
        "ownership_matched": total_ownership_matched,
        "ownership_accuracy": round(_safe_div(total_ownership_matched, total_ownership_expected), 6),
        "path_expected": total_path_expected,
        "path_matched": total_path_matched,
        "path_accuracy": round(_safe_div(total_path_matched, total_path_expected), 6),
        "coverage_expected": total_coverage_expected,
        "coverage_matched": total_coverage_matched,
        "coverage_accuracy": round(_safe_div(total_coverage_matched, total_coverage_expected), 6),
        "profile_expected": total_profile_expected,
        "profile_matched": total_profile_matched,
        "profile_accuracy": round(_safe_div(total_profile_matched, total_profile_expected), 6),
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    aggregate = summary["aggregate"]
    lines = [
        "# Maestroid Raw Dataflow Evaluation Report",
        "",
        "## Aggregate",
        f"- Cases (total/scored/skipped): {aggregate['cases_total']}/{aggregate['cases_scored']}/{aggregate['cases_skipped']}",
        f"- TP/FP/FN: {aggregate['tp']}/{aggregate['fp']}/{aggregate['fn']}",
        f"- Precision: {aggregate['precision']}",
        f"- Recall: {aggregate['recall']}",
        f"- F1: {aggregate['f1']}",
        f"- Ownership Accuracy: {aggregate['ownership_accuracy']} ({aggregate['ownership_matched']}/{aggregate['ownership_expected']})",
        f"- Path Accuracy: {aggregate['path_accuracy']} ({aggregate['path_matched']}/{aggregate['path_expected']})",
        f"- Coverage Accuracy: {aggregate['coverage_accuracy']} ({aggregate['coverage_matched']}/{aggregate['coverage_expected']})",
        f"- Profile Accuracy: {aggregate['profile_accuracy']} ({aggregate['profile_matched']}/{aggregate['profile_expected']})",
        "",
        "## Case Results",
        "",
        "| Case | Skipped | Expected | Actual | TP | FP | FN | Precision | Recall | F1 | Ownership Accuracy | Path Accuracy | Coverage Accuracy | Profile Accuracy | Warnings |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for case in summary["cases"]:
        ownership_text = "n/a"
        if int(case.get("ownership_expected", 0)) > 0:
            ownership_text = f"{case['ownership_accuracy']} ({case['ownership_matched']}/{case['ownership_expected']})"
        path_text = "n/a"
        if int(case.get("path_expected", 0)) > 0:
            path_text = f"{case['path_accuracy']} ({case['path_matched']}/{case['path_expected']})"
        coverage_text = "n/a"
        if int(case.get("coverage_expected", 0)) > 0:
            coverage_text = f"{case['coverage_accuracy']} ({case['coverage_matched']}/{case['coverage_expected']})"
        profile_text = "n/a"
        if int(case.get("profile_expected", 0)) > 0:
            profile_text = f"{case['profile_accuracy']} ({case['profile_matched']}/{case['profile_expected']})"
        lines.append(
            f"| {case['case_id']} | {str(bool(case.get('skipped', False))).lower()} | {case['expected_count']} | {case['actual_count']} | {case['tp']} | {case['fp']} | {case['fn']} | {case['precision']} | {case['recall']} | {case['f1']} | {ownership_text} | {path_text} | {coverage_text} | {profile_text} | {len(case.get('warnings', []))} |"
        )

    warnings = summary.get("warnings", [])
    if warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in warnings:
            lines.append(f"- {warning}")

    lines.append("")
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate raw dataflow-analysis outputs against synthetic benchmark fixtures")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Dataflow benchmark manifest JSON path")
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT, help="Summary JSON output path")
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT, help="Summary Markdown output path")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    manifest_path = args.manifest if args.manifest.is_absolute() else (ROOT / args.manifest)
    manifest = _load_manifest(manifest_path)

    global_warnings: list[str] = []
    case_results: list[dict[str, Any]] = []
    for case_index, raw_case in enumerate(manifest["cases"]):
        case_warnings: list[str] = []
        case = _validate_case_shape(raw_case, case_index, case_warnings)
        if case is None:
            case_results.append(_skipped_case_result(f"invalid-case-{case_index}", ROOT, "invalid-case-shape", case_warnings))
            global_warnings.extend(case_warnings)
            continue
        case_result = _score_case(case, ROOT, case_warnings)
        case_results.append(case_result)
        global_warnings.extend(case_result.get("warnings", []))

    aggregate = _aggregate(case_results)
    summary = {
        "manifest": str(manifest_path.relative_to(ROOT)),
        "matching": manifest.get("matching", {}),
        "aggregate": aggregate,
        "cases": case_results,
        "warnings": global_warnings,
    }

    json_out = args.json_out if args.json_out.is_absolute() else (ROOT / args.json_out)
    md_out = args.md_out if args.md_out.is_absolute() else (ROOT / args.md_out)
    json_out.parent.mkdir(parents=True, exist_ok=True)
    md_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    md_out.write_text(_render_markdown(summary), encoding="utf-8")

    print(f"Wrote dataflow evaluation summary JSON: {json_out}")
    print(f"Wrote dataflow evaluation report Markdown: {md_out}")
    print(f"Aggregate raw dataflow metrics (precision={aggregate['precision']}, recall={aggregate['recall']}, f1={aggregate['f1']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())