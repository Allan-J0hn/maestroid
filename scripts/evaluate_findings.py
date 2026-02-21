#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "testdata/evaluation-benchmark.json"
DEFAULT_JSON_OUT = ROOT / "out-eval/summary.json"
DEFAULT_MD_OUT = ROOT / "out-eval/report.md"


def _safe_div(numerator: float, denominator: float) -> float:
    if denominator <= 0:
        return 0.0
    return numerator / denominator


def _compute_f1(precision: float, recall: float) -> float:
    if precision <= 0.0 and recall <= 0.0:
        return 0.0
    return (2.0 * precision * recall) / (precision + recall)


def _normalize_location(file_path: str, class_name: str, line_start: int) -> tuple[str, str, int]:
    return (file_path.strip(), class_name.strip(), int(line_start))


def _extract_actual_match_key(finding: dict[str, Any]) -> tuple[str, str, str, int] | None:
    detector = finding.get("detector", {})
    location = finding.get("location", {})
    if not isinstance(detector, dict) or not isinstance(location, dict):
        return None

    rule_id = detector.get("rule_id")
    file_path = location.get("file_path")
    class_name = location.get("class_name")
    line_start = location.get("line_start")
    if not isinstance(rule_id, str):
        return None
    if not isinstance(file_path, str) or not isinstance(class_name, str):
        return None
    if not isinstance(line_start, int):
        return None

    normalized = _normalize_location(file_path, class_name, line_start)
    return (rule_id.strip(), normalized[0], normalized[1], normalized[2])


def _extract_expected_match_key(expected_finding: dict[str, Any]) -> tuple[str, str, str, int]:
    rule_id = str(expected_finding["rule_id"]).strip()
    file_path = str(expected_finding["file_path"])
    class_name = str(expected_finding["class_name"])
    line_start = int(expected_finding["line_start"])
    normalized = _normalize_location(file_path, class_name, line_start)
    return (rule_id, normalized[0], normalized[1], normalized[2])


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _warn(target: list[str], message: str) -> None:
    target.append(message)


def _load_manifest(path: Path) -> dict[str, Any]:
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise ValueError("Benchmark manifest root must be a JSON object")

    cases = payload.get("cases")
    if not isinstance(cases, list):
        raise ValueError("Benchmark manifest must include a list key 'cases'")

    return payload


def _validate_case_shape(case: Any, case_index: int, warnings: list[str]) -> dict[str, Any] | None:
    if not isinstance(case, dict):
        _warn(warnings, f"case[{case_index}]: expected object, skipping case")
        return None

    case_id = case.get("id")
    findings_path = case.get("findings_path")
    if not isinstance(case_id, str) or not case_id.strip():
        _warn(warnings, f"case[{case_index}]: missing/invalid 'id', skipping case")
        return None
    if not isinstance(findings_path, str) or not findings_path.strip():
        _warn(warnings, f"case[{case_id}]: missing/invalid 'findings_path', skipping case")
        return None

    expected = case.get("expected", {})
    if not isinstance(expected, dict):
        _warn(warnings, f"case[{case_id}]: expected must be object, defaulting to empty expected set")
        expected = {}

    expected_findings = expected.get("findings", [])
    if not isinstance(expected_findings, list):
        _warn(warnings, f"case[{case_id}]: expected.findings must be list, defaulting to empty")
        expected_findings = []

    return {
        "id": case_id,
        "description": case.get("description", ""),
        "findings_path": findings_path,
        "expected": {"findings": expected_findings},
    }


def _score_case(case: dict[str, Any], root_dir: Path, warnings: list[str]) -> dict[str, Any]:
    case_id = str(case.get("id", "unknown-case"))
    findings_path = root_dir / str(case.get("findings_path", ""))
    if not findings_path.exists():
        _warn(warnings, f"case[{case_id}]: findings path not found: {findings_path.relative_to(root_dir)}")
        return {
            "case_id": case_id,
            "findings_path": str(case.get("findings_path", "")),
            "skipped": True,
            "skip_reason": "missing-findings-path",
            "warnings": list(warnings),
            "expected_count": 0,
            "actual_count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "tier_expected": 0,
            "tier_matched": 0,
            "tier_accuracy": 0.0,
        }

    try:
        findings_doc = _load_json(findings_path)
    except Exception as exc:
        _warn(warnings, f"case[{case_id}]: could not parse findings JSON ({exc}), skipping case")
        return {
            "case_id": case_id,
            "findings_path": str(case.get("findings_path", "")),
            "skipped": True,
            "skip_reason": "invalid-findings-json",
            "warnings": list(warnings),
            "expected_count": 0,
            "actual_count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "tier_expected": 0,
            "tier_matched": 0,
            "tier_accuracy": 0.0,
        }

    findings = findings_doc.get("findings", []) if isinstance(findings_doc, dict) else []
    if not isinstance(findings, list):
        _warn(warnings, f"case[{case_id}]: findings.json missing list key 'findings', skipping case")
        return {
            "case_id": case_id,
            "findings_path": str(case.get("findings_path", "")),
            "skipped": True,
            "skip_reason": "invalid-findings-structure",
            "warnings": list(warnings),
            "expected_count": 0,
            "actual_count": 0,
            "tp": 0,
            "fp": 0,
            "fn": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "tier_expected": 0,
            "tier_matched": 0,
            "tier_accuracy": 0.0,
        }

    expected_findings_raw = case.get("expected", {}).get("findings", [])
    expected_findings: list[dict[str, Any]] = []
    expected_keys_set: set[tuple[str, str, str, int]] = set()
    for expected_index, item in enumerate(expected_findings_raw):
        if not isinstance(item, dict):
            _warn(warnings, f"case[{case_id}]: expected.findings[{expected_index}] not an object, skipping item")
            continue
        required_fields = ["rule_id", "file_path", "class_name", "line_start"]
        missing = [field for field in required_fields if field not in item]
        if missing:
            _warn(
                warnings,
                f"case[{case_id}]: expected.findings[{expected_index}] missing fields {missing}, skipping item",
            )
            continue
        try:
            key = _extract_expected_match_key(item)
        except Exception as exc:
            _warn(warnings, f"case[{case_id}]: expected.findings[{expected_index}] invalid ({exc}), skipping item")
            continue
        expected_findings.append(item)
        expected_keys_set.add(key)

    expected_keys = sorted(expected_keys_set)

    actual_key_to_finding: dict[tuple[str, str, str, int], dict[str, Any]] = {}
    for finding_index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            _warn(warnings, f"case[{case_id}]: actual finding[{finding_index}] not an object, skipping item")
            continue
        key = _extract_actual_match_key(finding)
        if key is None:
            _warn(
                warnings,
                f"case[{case_id}]: actual finding[{finding_index}] missing rule_id/location fields, skipping item",
            )
            continue
        if key not in actual_key_to_finding:
            actual_key_to_finding[key] = finding

    expected_key_set = set(expected_keys)
    actual_key_set = set(actual_key_to_finding.keys())

    tp_keys = sorted(expected_key_set.intersection(actual_key_set))
    fp_keys = sorted(actual_key_set.difference(expected_key_set))
    fn_keys = sorted(expected_key_set.difference(actual_key_set))

    tp = len(tp_keys)
    fp = len(fp_keys)
    fn = len(fn_keys)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _compute_f1(precision, recall)

    tier_expected = 0
    tier_matched = 0
    for expected_finding in expected_findings:
        expected_tier = expected_finding.get("exploitability_tier")
        if not isinstance(expected_tier, str):
            continue
        key = _extract_expected_match_key(expected_finding)
        actual_finding = actual_key_to_finding.get(key)
        tier_expected += 1
        if not isinstance(actual_finding, dict):
            _warn(
                warnings,
                f"case[{case_id}]: expected tier for key {key[0]}@{key[1]}:{key[3]} has no matching finding",
            )
            continue
        actual_tier = actual_finding.get("exploitability", {}).get("tier")
        if not isinstance(actual_tier, str):
            _warn(
                warnings,
                f"case[{case_id}]: missing exploitability.tier for matched key {key[0]}@{key[1]}:{key[3]}",
            )
            continue
        if actual_tier == expected_tier:
            tier_matched += 1
        else:
            _warn(
                warnings,
                f"case[{case_id}]: tier mismatch for key {key[0]}@{key[1]}:{key[3]} expected={expected_tier} actual={actual_tier}",
            )

    tier_accuracy = _safe_div(tier_matched, tier_expected)
    return {
        "case_id": case_id,
        "findings_path": str(case.get("findings_path", "")),
        "skipped": False,
        "skip_reason": "",
        "warnings": list(warnings),
        "expected_count": len(expected_key_set),
        "actual_count": len(actual_key_set),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "tier_expected": tier_expected,
        "tier_matched": tier_matched,
        "tier_accuracy": round(tier_accuracy, 6),
    }


def _aggregate(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    scored_cases = [item for item in case_results if not bool(item.get("skipped", False))]
    total_tp = sum(int(item["tp"]) for item in scored_cases)
    total_fp = sum(int(item["fp"]) for item in scored_cases)
    total_fn = sum(int(item["fn"]) for item in scored_cases)
    total_tier_expected = sum(int(item.get("tier_expected", 0)) for item in scored_cases)
    total_tier_matched = sum(int(item.get("tier_matched", 0)) for item in scored_cases)

    precision = _safe_div(total_tp, total_tp + total_fp)
    recall = _safe_div(total_tp, total_tp + total_fn)
    f1 = _compute_f1(precision, recall)
    tier_accuracy = _safe_div(total_tier_matched, total_tier_expected)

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
        "tier_expected": total_tier_expected,
        "tier_matched": total_tier_matched,
        "tier_accuracy": round(tier_accuracy, 6),
    }


def _render_markdown(summary: dict[str, Any]) -> str:
    aggregate = summary["aggregate"]
    case_results = summary["cases"]
    warnings = summary.get("warnings", [])
    lines = [
        "# Maestroid Evaluation Report",
        "",
        "## Aggregate",
        f"- Cases (total/scored/skipped): {aggregate['cases_total']}/{aggregate['cases_scored']}/{aggregate['cases_skipped']}",
        f"- TP/FP/FN: {aggregate['tp']}/{aggregate['fp']}/{aggregate['fn']}",
        f"- Precision: {aggregate['precision']}",
        f"- Recall: {aggregate['recall']}",
        f"- F1: {aggregate['f1']}",
        f"- Tier Accuracy: {aggregate['tier_accuracy']} ({aggregate['tier_matched']}/{aggregate['tier_expected']})",
        "",
        "## Case Results",
        "",
        "| Case | Skipped | Expected | Actual | TP | FP | FN | Precision | Recall | F1 | Tier Accuracy | Warnings |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for case_result in case_results:
        tier_expected = int(case_result.get("tier_expected", 0))
        tier_matched = int(case_result.get("tier_matched", 0))
        if tier_expected > 0:
            tier_text = f"{case_result['tier_accuracy']} ({tier_matched}/{tier_expected})"
        else:
            tier_text = "n/a"
        lines.append(
            "| "
            f"{case_result['case_id']} | {str(bool(case_result.get('skipped', False))).lower()} | "
            f"{case_result['expected_count']} | {case_result['actual_count']} | "
            f"{case_result['tp']} | {case_result['fp']} | {case_result['fn']} | "
            f"{case_result['precision']} | {case_result['recall']} | {case_result['f1']} | {tier_text} | "
            f"{len(case_result.get('warnings', []))} |"
        )

    if warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in warnings:
            lines.append(f"- {warning}")

    lines.append("")
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate findings.json artifacts against benchmark manifest")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST, help="Benchmark manifest JSON path")
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT, help="Summary JSON output path")
    parser.add_argument("--md-out", type=Path, default=DEFAULT_MD_OUT, help="Summary Markdown output path")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    manifest_path = args.manifest if args.manifest.is_absolute() else (ROOT / args.manifest)
    manifest = _load_manifest(manifest_path)

    global_warnings: list[str] = []
    cases = manifest["cases"]
    case_results: list[dict[str, Any]] = []
    for case_index, raw_case in enumerate(cases):
        case_warnings: list[str] = []
        case = _validate_case_shape(raw_case, case_index, case_warnings)
        if case is None:
            case_results.append(
                {
                    "case_id": f"invalid-case-{case_index}",
                    "findings_path": "",
                    "skipped": True,
                    "skip_reason": "invalid-case-shape",
                    "warnings": list(case_warnings),
                    "expected_count": 0,
                    "actual_count": 0,
                    "tp": 0,
                    "fp": 0,
                    "fn": 0,
                    "precision": 0.0,
                    "recall": 0.0,
                    "f1": 0.0,
                    "tier_expected": 0,
                    "tier_matched": 0,
                    "tier_accuracy": 0.0,
                }
            )
            global_warnings.extend(case_warnings)
            continue

        case_result = _score_case(case, ROOT, case_warnings)
        case_results.append(case_result)
        global_warnings.extend(case_result.get("warnings", []))

    aggregate = _aggregate(case_results)
    summary = {
        "manifest": str(manifest_path.relative_to(ROOT)),
        "matching": manifest.get("matching", {}),
        "policy": manifest.get("policy", {}),
        "aggregate": aggregate,
        "cases": case_results,
        "warnings": global_warnings,
    }

    md_report = _render_markdown(summary)

    json_out = args.json_out if args.json_out.is_absolute() else (ROOT / args.json_out)
    md_out = args.md_out if args.md_out.is_absolute() else (ROOT / args.md_out)
    json_out.parent.mkdir(parents=True, exist_ok=True)
    md_out.parent.mkdir(parents=True, exist_ok=True)

    json_out.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    md_out.write_text(md_report, encoding="utf-8")

    print(f"Wrote evaluation summary JSON: {json_out}")
    print(f"Wrote evaluation report Markdown: {md_out}")
    print(
        "Aggregate metrics "
        f"(precision={aggregate['precision']}, recall={aggregate['recall']}, f1={aggregate['f1']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())