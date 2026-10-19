#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from maestroid.analysis import AnalysisBundle
from maestroid.detectors import DetectorFamily, DetectorRuntime, build_registry_for_family, build_static_rule_family_index
from maestroid.detectors.patterns.android_api import AndroidApiPatternDetector
from maestroid.detectors.registry import DetectorRegistry
from maestroid.models import RunContext


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "testdata/detectors/benchmark.json"
DEFAULT_JSON_OUT = ROOT / "out-eval/detectors-summary.json"
DEFAULT_MD_OUT = ROOT / "out-eval/detectors-report.md"
DEFAULT_RULE_FAMILY_MATRIX = ROOT / "rules/static-rule-families-v1.json"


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
        raise ValueError("Detector benchmark manifest root must be a JSON object")
    cases = payload.get("cases")
    if not isinstance(cases, list):
        raise ValueError("Detector benchmark manifest must include a list key 'cases'")
    return payload


def _normalize_location(file_path: str, class_name: str, line_start: int) -> tuple[str, str, int]:
    return (file_path.strip(), class_name.strip(), int(line_start))


def _extract_actual_match_key(match: dict[str, Any]) -> tuple[str, str, str, int] | None:
    rule_id = match.get("rule_id")
    location = match.get("primary_location", {})
    if not isinstance(rule_id, str) or not isinstance(location, dict):
        return None
    file_path = location.get("file_path")
    class_name = location.get("class_name")
    line_start = location.get("line_start")
    if not isinstance(file_path, str) or not isinstance(class_name, str) or not isinstance(line_start, int):
        return None
    normalized = _normalize_location(file_path, class_name, line_start)
    return (rule_id.strip(), normalized[0], normalized[1], normalized[2])


def _extract_expected_match_key(expected_match: dict[str, Any]) -> tuple[str, str, str, int]:
    rule_id = str(expected_match["rule_id"]).strip()
    file_path = str(expected_match["file_path"])
    class_name = str(expected_match["class_name"])
    line_start = int(expected_match["line_start"])
    normalized = _normalize_location(file_path, class_name, line_start)
    return (rule_id, normalized[0], normalized[1], normalized[2])


def _serialize_match_key(key: tuple[str, str, str, int]) -> dict[str, Any]:
    return {
        "rule_id": key[0],
        "file_path": key[1],
        "class_name": key[2],
        "line_start": key[3],
    }


def _detail_from_actual_match(key: tuple[str, str, str, int], match: dict[str, Any]) -> dict[str, Any]:
    detail = _serialize_match_key(key)
    detail["severity"] = match.get("severity")
    detail["ownership"] = match.get("confidence_basis", {}).get("ownership")
    detail["confidence"] = match.get("confidence")
    detail["detector_id"] = match.get("detector_id")
    detail["method_name"] = match.get("primary_location", {}).get("method_name")
    detail["api_symbol"] = match.get("api_symbol")
    detail["misuse_kind"] = match.get("misuse_kind")
    return detail


def _detail_from_expected_match(key: tuple[str, str, str, int], expected_match: dict[str, Any]) -> dict[str, Any]:
    detail = _serialize_match_key(key)
    detail["severity"] = expected_match.get("severity")
    detail["ownership"] = expected_match.get("ownership")
    detail["method_name"] = expected_match.get("method_name")
    detail["api_symbol"] = expected_match.get("api_symbol")
    detail["misuse_kind"] = expected_match.get("misuse_kind")
    return detail


def _rule_family_for_rule_id(rule_id: str, family_index: dict[str, Any]) -> str:
    mapping = family_index.get("rule_to_family", {})
    family_id = mapping.get(rule_id)
    if isinstance(family_id, str) and family_id:
        return family_id
    return "unmapped"


def _summarize_rule_families(
    tp_keys: list[tuple[str, str, str, int]],
    fp_keys: list[tuple[str, str, str, int]],
    fn_keys: list[tuple[str, str, str, int]],
    family_index: dict[str, Any],
) -> dict[str, dict[str, int]]:
    summary: dict[str, dict[str, int]] = {}
    for bucket_name, keys in (("tp", tp_keys), ("fp", fp_keys), ("fn", fn_keys)):
        for key in keys:
            family_id = _rule_family_for_rule_id(key[0], family_index)
            bucket = summary.setdefault(family_id, {"tp": 0, "fp": 0, "fn": 0})
            bucket[bucket_name] += 1
    return summary


def _validate_case_shape(case: Any, case_index: int, warnings: list[str]) -> dict[str, Any] | None:
    if not isinstance(case, dict):
        _warn(warnings, f"case[{case_index}]: expected object, skipping case")
        return None

    case_id = case.get("id")
    family = case.get("family")
    fixture_dir = case.get("fixture_dir")
    if not isinstance(case_id, str) or not case_id.strip():
        _warn(warnings, f"case[{case_index}]: missing/invalid 'id', skipping case")
        return None
    if not isinstance(family, str) or not family.strip():
        _warn(warnings, f"case[{case_id}]: missing/invalid 'family', skipping case")
        return None
    if not isinstance(fixture_dir, str) or not fixture_dir.strip():
        _warn(warnings, f"case[{case_id}]: missing/invalid 'fixture_dir', skipping case")
        return None

    expected = case.get("expected", {})
    if not isinstance(expected, dict):
        _warn(warnings, f"case[{case_id}]: expected must be object, defaulting to empty expected set")
        expected = {}

    expected_matches = expected.get("matches", [])
    if not isinstance(expected_matches, list):
        _warn(warnings, f"case[{case_id}]: expected.matches must be list, defaulting to empty")
        expected_matches = []

    return {
        "id": case_id,
        "family": family,
        "fixture_dir": fixture_dir,
        "apk": case.get("apk", {}),
        "manifest": case.get("manifest", {}),
        "expected": {"matches": expected_matches},
    }


def _build_context(case: dict[str, Any], fixture_root: Path) -> RunContext:
    apk = case.get("apk", {}) if isinstance(case.get("apk", {}), dict) else {}
    manifest = case.get("manifest", {}) if isinstance(case.get("manifest", {}), dict) else {}
    # Fixtures use jadx's output layout: the root holds sources/ (and resources/), as in a real run.
    source_root = fixture_root

    context = RunContext(
        run_id=f"detector-benchmark-{case['id']}",
        apk_sha256="0" * 64,
        workspace=str(ROOT),
        output_dir=str(ROOT / "out-eval"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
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
        "notes": "detector benchmark fixture",
        "tooling": {},
    }
    context.payloads["manifest-analysis"] = {
        "exported_components": list(manifest.get("exported_components", [])),
        "component_details": [],
        "intent_filters": [],
        "deep_links": [],
        "custom_permissions": [],
        "provider_authorities": [],
        "file_provider": None,
        "queries_visibility": [],
        "cleartext_traffic_permitted": manifest.get("cleartext_traffic_permitted"),
        "network_security_config": None,
        "provenance": {
            "source": "AndroidManifest.xml",
            "confidence": "high",
            "mismatch": False,
        },
        "warnings": [],
        "notes": "detector benchmark fixture",
        "tooling": {},
    }
    return context


def _build_registry_for_benchmark_family(family: DetectorFamily) -> tuple[DetectorRegistry, dict[str, Any]]:
    if family == DetectorFamily.API_MISUSE:
        registry = DetectorRegistry()
        registry.register(AndroidApiPatternDetector())
        return registry, {"mode": "experimental-benchmark"}
    return build_registry_for_family(family)


def _validate_expected_string_field(
    *,
    case_id: str,
    key: tuple[str, str, str, int],
    warnings: list[str],
    actual_match: dict[str, Any] | None,
    expected_value: Any,
    label: str,
    actual_value: Any,
) -> tuple[int, int]:
    if not isinstance(expected_value, str):
        return 0, 0
    if not isinstance(actual_match, dict):
        _warn(warnings, f"case[{case_id}]: expected {label} for key {key[0]}@{key[1]}:{key[3]} has no matching detector match")
        return 1, 0
    if actual_value == expected_value:
        return 1, 1
    _warn(
        warnings,
        f"case[{case_id}]: {label} mismatch for key {key[0]}@{key[1]}:{key[3]} expected={expected_value} actual={actual_value}",
    )
    return 1, 0


def _score_case(case: dict[str, Any], root_dir: Path, warnings: list[str], family_index: dict[str, Any] | None = None) -> dict[str, Any]:
    case_id = str(case.get("id", "unknown-case"))
    family_name = str(case.get("family", ""))
    fixture_dir = root_dir / str(case.get("fixture_dir", ""))
    source_root = fixture_dir / "sources"
    rule_family_index = family_index or build_static_rule_family_index()

    if not fixture_dir.exists() or not source_root.exists():
        _warn(warnings, f"case[{case_id}]: fixture directory not found or missing sources: {fixture_dir}")
        return _skipped_case_result(case_id, family_name, fixture_dir, "missing-fixture", warnings)

    try:
        family = DetectorFamily(family_name)
    except ValueError:
        _warn(warnings, f"case[{case_id}]: unsupported detector family '{family_name}'")
        return _skipped_case_result(case_id, family_name, fixture_dir, "unsupported-family", warnings)

    context = _build_context(case, fixture_dir)
    bundle = AnalysisBundle.from_context(context)
    registry, _metadata = _build_registry_for_benchmark_family(family)
    runtime = DetectorRuntime(registry)
    execution = runtime.run_family(bundle, family)

    actual_key_to_match: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for match_index, raw_match in enumerate(execution.matches):
        match = dict(raw_match)
        key = _extract_actual_match_key(match)
        if key is None:
            _warn(warnings, f"case[{case_id}]: actual match[{match_index}] missing rule_id/location fields, skipping item")
            continue
        actual_key_to_match.setdefault(key, match)

    expected_matches_raw = case.get("expected", {}).get("matches", [])
    expected_matches: list[dict[str, Any]] = []
    expected_keys_set: set[tuple[str, str, str, int]] = set()
    for expected_index, item in enumerate(expected_matches_raw):
        if not isinstance(item, dict):
            _warn(warnings, f"case[{case_id}]: expected.matches[{expected_index}] not an object, skipping item")
            continue
        missing = [field for field in ["rule_id", "file_path", "class_name", "line_start"] if field not in item]
        if missing:
            _warn(warnings, f"case[{case_id}]: expected.matches[{expected_index}] missing fields {missing}, skipping item")
            continue
        try:
            key = _extract_expected_match_key(item)
        except Exception as exc:
            _warn(warnings, f"case[{case_id}]: expected.matches[{expected_index}] invalid ({exc}), skipping item")
            continue
        expected_matches.append(item)
        expected_keys_set.add(key)

    actual_key_set = set(actual_key_to_match.keys())
    tp_keys = sorted(expected_keys_set.intersection(actual_key_set))
    fp_keys = sorted(actual_key_set.difference(expected_keys_set))
    fn_keys = sorted(expected_keys_set.difference(actual_key_set))

    ownership_expected = 0
    ownership_matched = 0
    severity_expected = 0
    severity_matched = 0
    method_expected = 0
    method_matched = 0
    metadata_expected = 0
    metadata_matched = 0
    for expected_match in expected_matches:
        expected_ownership = expected_match.get("ownership")
        expected_severity = expected_match.get("severity")
        key = _extract_expected_match_key(expected_match)
        actual_match = actual_key_to_match.get(key)

        if isinstance(expected_ownership, str):
            ownership_expected += 1
            if not isinstance(actual_match, dict):
                _warn(warnings, f"case[{case_id}]: expected ownership for key {key[0]}@{key[1]}:{key[3]} has no matching detector match")
            else:
                actual_ownership = actual_match.get("confidence_basis", {}).get("ownership")
                if actual_ownership == expected_ownership:
                    ownership_matched += 1
                else:
                    _warn(
                        warnings,
                        f"case[{case_id}]: ownership mismatch for key {key[0]}@{key[1]}:{key[3]} expected={expected_ownership} actual={actual_ownership}",
                    )

        if isinstance(expected_severity, str):
            severity_expected += 1
            if not isinstance(actual_match, dict):
                _warn(warnings, f"case[{case_id}]: expected severity for key {key[0]}@{key[1]}:{key[3]} has no matching detector match")
            else:
                actual_severity = actual_match.get("severity")
                if actual_severity == expected_severity:
                    severity_matched += 1
                else:
                    _warn(
                        warnings,
                        f"case[{case_id}]: severity mismatch for key {key[0]}@{key[1]}:{key[3]} expected={expected_severity} actual={actual_severity}",
                    )

        field_expected, field_matched = _validate_expected_string_field(
            case_id=case_id,
            key=key,
            warnings=warnings,
            actual_match=actual_match,
            expected_value=expected_match.get("method_name"),
            label="method_name",
            actual_value=(actual_match or {}).get("primary_location", {}).get("method_name") if isinstance(actual_match, dict) else None,
        )
        method_expected += field_expected
        method_matched += field_matched

        for field_name in ("api_symbol", "misuse_kind"):
            field_expected, field_matched = _validate_expected_string_field(
                case_id=case_id,
                key=key,
                warnings=warnings,
                actual_match=actual_match,
                expected_value=expected_match.get(field_name),
                label=field_name,
                actual_value=(actual_match or {}).get(field_name) if isinstance(actual_match, dict) else None,
            )
            metadata_expected += field_expected
            metadata_matched += field_matched

    tp = len(tp_keys)
    fp = len(fp_keys)
    fn = len(fn_keys)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _compute_f1(precision, recall)
    ownership_accuracy = _safe_div(ownership_matched, ownership_expected)
    severity_accuracy = _safe_div(severity_matched, severity_expected)
    method_accuracy = _safe_div(method_matched, method_expected)
    metadata_accuracy = _safe_div(metadata_matched, metadata_expected)

    false_positive_matches = [_detail_from_actual_match(key, actual_key_to_match[key]) for key in fp_keys]
    false_negative_matches = [
        _detail_from_expected_match(key, next(match for match in expected_matches if _extract_expected_match_key(match) == key))
        for key in fn_keys
    ]
    true_positive_matches = [
        {
            **_detail_from_actual_match(key, actual_key_to_match[key]),
            "expected_severity": next(match.get("severity") for match in expected_matches if _extract_expected_match_key(match) == key),
            "expected_ownership": next(match.get("ownership") for match in expected_matches if _extract_expected_match_key(match) == key),
        }
        for key in tp_keys
    ]

    return {
        "case_id": case_id,
        "family": family.value,
        "fixture_dir": str(Path(case.get("fixture_dir", ""))),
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
        "ownership_accuracy": round(ownership_accuracy, 6),
        "severity_expected": severity_expected,
        "severity_matched": severity_matched,
        "severity_accuracy": round(severity_accuracy, 6),
        "method_expected": method_expected,
        "method_matched": method_matched,
        "method_accuracy": round(method_accuracy, 6),
        "metadata_expected": metadata_expected,
        "metadata_matched": metadata_matched,
        "metadata_accuracy": round(metadata_accuracy, 6),
        "detector_count": execution.detector_count,
        "rule_families": _summarize_rule_families(tp_keys, fp_keys, fn_keys, rule_family_index),
        "true_positive_matches": true_positive_matches,
        "false_positive_matches": false_positive_matches,
        "false_negative_matches": false_negative_matches,
    }


def _skipped_case_result(case_id: str, family_name: str, fixture_dir: Path, skip_reason: str, warnings: list[str]) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "family": family_name,
        "fixture_dir": str(fixture_dir),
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
        "severity_expected": 0,
        "severity_matched": 0,
        "severity_accuracy": 0.0,
        "method_expected": 0,
        "method_matched": 0,
        "method_accuracy": 0.0,
        "metadata_expected": 0,
        "metadata_matched": 0,
        "metadata_accuracy": 0.0,
        "detector_count": 0,
        "true_positive_matches": [],
        "false_positive_matches": [],
        "false_negative_matches": [],
    }


def _aggregate(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    scored_cases = [item for item in case_results if not bool(item.get("skipped", False))]
    total_tp = sum(int(item["tp"]) for item in scored_cases)
    total_fp = sum(int(item["fp"]) for item in scored_cases)
    total_fn = sum(int(item["fn"]) for item in scored_cases)
    total_ownership_expected = sum(int(item.get("ownership_expected", 0)) for item in scored_cases)
    total_ownership_matched = sum(int(item.get("ownership_matched", 0)) for item in scored_cases)
    total_severity_expected = sum(int(item.get("severity_expected", 0)) for item in scored_cases)
    total_severity_matched = sum(int(item.get("severity_matched", 0)) for item in scored_cases)
    total_method_expected = sum(int(item.get("method_expected", 0)) for item in scored_cases)
    total_method_matched = sum(int(item.get("method_matched", 0)) for item in scored_cases)
    total_metadata_expected = sum(int(item.get("metadata_expected", 0)) for item in scored_cases)
    total_metadata_matched = sum(int(item.get("metadata_matched", 0)) for item in scored_cases)
    precision = _safe_div(total_tp, total_tp + total_fp)
    recall = _safe_div(total_tp, total_tp + total_fn)
    f1 = _compute_f1(precision, recall)
    ownership_accuracy = _safe_div(total_ownership_matched, total_ownership_expected)
    severity_accuracy = _safe_div(total_severity_matched, total_severity_expected)
    method_accuracy = _safe_div(total_method_matched, total_method_expected)
    metadata_accuracy = _safe_div(total_metadata_matched, total_metadata_expected)

    by_family: dict[str, dict[str, Any]] = {}
    by_rule_family: dict[str, dict[str, Any]] = {}
    for case in scored_cases:
        family = str(case.get("family", "unknown"))
        bucket = by_family.setdefault(
            family,
            {
                "cases": 0,
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "ownership_expected": 0,
                "ownership_matched": 0,
                "severity_expected": 0,
                "severity_matched": 0,
                "method_expected": 0,
                "method_matched": 0,
                "metadata_expected": 0,
                "metadata_matched": 0,
            },
        )
        bucket["cases"] += 1
        bucket["tp"] += int(case["tp"])
        bucket["fp"] += int(case["fp"])
        bucket["fn"] += int(case["fn"])
        bucket["ownership_expected"] += int(case.get("ownership_expected", 0))
        bucket["ownership_matched"] += int(case.get("ownership_matched", 0))
        bucket["severity_expected"] += int(case.get("severity_expected", 0))
        bucket["severity_matched"] += int(case.get("severity_matched", 0))
        bucket["method_expected"] += int(case.get("method_expected", 0))
        bucket["method_matched"] += int(case.get("method_matched", 0))
        bucket["metadata_expected"] += int(case.get("metadata_expected", 0))
        bucket["metadata_matched"] += int(case.get("metadata_matched", 0))

        for rule_family, counts in case.get("rule_families", {}).items():
            if not isinstance(counts, dict):
                continue
            rule_bucket = by_rule_family.setdefault(
                str(rule_family),
                {
                    "cases": 0,
                    "tp": 0,
                    "fp": 0,
                    "fn": 0,
                },
            )
            rule_bucket["cases"] += 1
            rule_bucket["tp"] += int(counts.get("tp", 0))
            rule_bucket["fp"] += int(counts.get("fp", 0))
            rule_bucket["fn"] += int(counts.get("fn", 0))

    for bucket in by_family.values():
        bucket_precision = _safe_div(bucket["tp"], bucket["tp"] + bucket["fp"])
        bucket_recall = _safe_div(bucket["tp"], bucket["tp"] + bucket["fn"])
        bucket["precision"] = round(bucket_precision, 6)
        bucket["recall"] = round(bucket_recall, 6)
        bucket["f1"] = round(_compute_f1(bucket_precision, bucket_recall), 6)
        bucket["ownership_accuracy"] = round(_safe_div(bucket["ownership_matched"], bucket["ownership_expected"]), 6)
        bucket["severity_accuracy"] = round(_safe_div(bucket["severity_matched"], bucket["severity_expected"]), 6)
        bucket["method_accuracy"] = round(_safe_div(bucket["method_matched"], bucket["method_expected"]), 6)
        bucket["metadata_accuracy"] = round(_safe_div(bucket["metadata_matched"], bucket["metadata_expected"]), 6)

    for bucket in by_rule_family.values():
        bucket_precision = _safe_div(bucket["tp"], bucket["tp"] + bucket["fp"])
        bucket_recall = _safe_div(bucket["tp"], bucket["tp"] + bucket["fn"])
        bucket["precision"] = round(bucket_precision, 6)
        bucket["recall"] = round(bucket_recall, 6)
        bucket["f1"] = round(_compute_f1(bucket_precision, bucket_recall), 6)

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
        "ownership_accuracy": round(ownership_accuracy, 6),
        "severity_expected": total_severity_expected,
        "severity_matched": total_severity_matched,
        "severity_accuracy": round(severity_accuracy, 6),
        "method_expected": total_method_expected,
        "method_matched": total_method_matched,
        "method_accuracy": round(method_accuracy, 6),
        "metadata_expected": total_metadata_expected,
        "metadata_matched": total_metadata_matched,
        "metadata_accuracy": round(metadata_accuracy, 6),
        "by_family": by_family,
        "by_rule_family": by_rule_family,
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    aggregate = summary["aggregate"]
    lines = [
        "# Maestroid Detector Evaluation Report",
        "",
        "## Aggregate",
        f"- Cases (total/scored/skipped): {aggregate['cases_total']}/{aggregate['cases_scored']}/{aggregate['cases_skipped']}",
        f"- TP/FP/FN: {aggregate['tp']}/{aggregate['fp']}/{aggregate['fn']}",
        f"- Precision: {aggregate['precision']}",
        f"- Recall: {aggregate['recall']}",
        f"- F1: {aggregate['f1']}",
        f"- Ownership Accuracy: {aggregate['ownership_accuracy']} ({aggregate['ownership_matched']}/{aggregate['ownership_expected']})",
        f"- Severity Accuracy: {aggregate['severity_accuracy']} ({aggregate['severity_matched']}/{aggregate['severity_expected']})",
        f"- Method Accuracy: {aggregate['method_accuracy']} ({aggregate['method_matched']}/{aggregate['method_expected']})",
        f"- Contract Metadata Accuracy: {aggregate['metadata_accuracy']} ({aggregate['metadata_matched']}/{aggregate['metadata_expected']})",
        "",
        "## By Detector Family",
        "",
        "| Family | Cases | TP | FP | FN | Precision | Recall | F1 | Ownership Accuracy | Severity Accuracy | Method Accuracy | Metadata Accuracy |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for family, bucket in sorted(aggregate.get("by_family", {}).items()):
        lines.append(
            f"| {family} | {bucket['cases']} | {bucket['tp']} | {bucket['fp']} | {bucket['fn']} | {bucket['precision']} | {bucket['recall']} | {bucket['f1']} | {bucket['ownership_accuracy']} | {bucket['severity_accuracy']} | {bucket['method_accuracy']} | {bucket['metadata_accuracy']} |"
        )

    lines.extend(
        [
            "",
            "## By Static Rule Family",
            "",
            "| Rule Family | Cases | TP | FP | FN | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for family, bucket in sorted(aggregate.get("by_rule_family", {}).items()):
        lines.append(
            f"| {family} | {bucket['cases']} | {bucket['tp']} | {bucket['fp']} | {bucket['fn']} | {bucket['precision']} | {bucket['recall']} | {bucket['f1']} |"
        )

    lines.extend(
        [
            "",
            "## Case Results",
            "",
            "| Case | Family | Skipped | Expected | Actual | TP | FP | FN | Precision | Recall | F1 | Ownership Accuracy | Severity Accuracy | Method Accuracy | Metadata Accuracy | Warnings |",
            "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for case in summary["cases"]:
        ownership_expected = int(case.get("ownership_expected", 0))
        ownership_matched = int(case.get("ownership_matched", 0))
        ownership_text = "n/a"
        if ownership_expected > 0:
            ownership_text = f"{case['ownership_accuracy']} ({ownership_matched}/{ownership_expected})"
        severity_expected = int(case.get("severity_expected", 0))
        severity_matched = int(case.get("severity_matched", 0))
        severity_text = "n/a"
        if severity_expected > 0:
            severity_text = f"{case['severity_accuracy']} ({severity_matched}/{severity_expected})"
        method_expected = int(case.get("method_expected", 0))
        method_matched = int(case.get("method_matched", 0))
        method_text = "n/a"
        if method_expected > 0:
            method_text = f"{case['method_accuracy']} ({method_matched}/{method_expected})"
        metadata_expected = int(case.get("metadata_expected", 0))
        metadata_matched = int(case.get("metadata_matched", 0))
        metadata_text = "n/a"
        if metadata_expected > 0:
            metadata_text = f"{case['metadata_accuracy']} ({metadata_matched}/{metadata_expected})"
        lines.append(
            f"| {case['case_id']} | {case['family']} | {str(bool(case.get('skipped', False))).lower()} | {case['expected_count']} | {case['actual_count']} | {case['tp']} | {case['fp']} | {case['fn']} | {case['precision']} | {case['recall']} | {case['f1']} | {ownership_text} | {severity_text} | {method_text} | {metadata_text} | {len(case.get('warnings', []))} |"
        )

    warnings = summary.get("warnings", [])
    if warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in warnings:
            lines.append(f"- {warning}")

    lines.append("")
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate detector families against fixture-based benchmark manifest")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Detector benchmark manifest JSON path")
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT, help="Summary JSON output path")
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT, help="Summary Markdown output path")
    parser.add_argument("--rule-family-matrix", type=Path, default=DEFAULT_RULE_FAMILY_MATRIX, help="Static rule family matrix JSON path")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    manifest_path = args.manifest if args.manifest.is_absolute() else (ROOT / args.manifest)
    manifest = _load_manifest(manifest_path)
    matrix_path = args.rule_family_matrix if args.rule_family_matrix.is_absolute() else (ROOT / args.rule_family_matrix)
    rule_family_index = build_static_rule_family_index(matrix_path)

    global_warnings: list[str] = []
    case_results: list[dict[str, Any]] = []
    for case_index, raw_case in enumerate(manifest["cases"]):
        case_warnings: list[str] = []
        case = _validate_case_shape(raw_case, case_index, case_warnings)
        if case is None:
            case_results.append(_skipped_case_result(f"invalid-case-{case_index}", "unknown", ROOT, "invalid-case-shape", case_warnings))
            global_warnings.extend(case_warnings)
            continue
        case_result = _score_case(case, ROOT, case_warnings, rule_family_index)
        case_results.append(case_result)
        global_warnings.extend(case_result.get("warnings", []))

    aggregate = _aggregate(case_results)
    summary = {
        "manifest": str(manifest_path.relative_to(ROOT)),
        "rule_family_matrix": str(matrix_path.relative_to(ROOT)),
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

    print(f"Wrote detector evaluation summary JSON: {json_out}")
    print(f"Wrote detector evaluation report Markdown: {md_out}")
    print(f"Aggregate detector metrics (precision={aggregate['precision']}, recall={aggregate['recall']}, f1={aggregate['f1']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())