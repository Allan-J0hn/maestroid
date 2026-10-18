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


def _validate_expected_string_field(
    *,
    case_id: str,
    key: tuple[str, str, str, int],
    warnings: list[str],
    actual_finding: dict[str, Any] | None,
    expected_value: Any,
    label: str,
    actual_value: Any,
) -> tuple[int, int]:
    if not isinstance(expected_value, str):
        return 0, 0
    if not isinstance(actual_finding, dict):
        _warn(warnings, f"case[{case_id}]: expected {label} for key {key[0]}@{key[1]}:{key[3]} has no matching finding")
        return 1, 0
    if actual_value == expected_value:
        return 1, 1
    _warn(
        warnings,
        f"case[{case_id}]: {label} mismatch for key {key[0]}@{key[1]}:{key[3]} expected={expected_value} actual={actual_value}",
    )
    return 1, 0


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _warn(target: list[str], message: str) -> None:
    target.append(message)


def _to_relative_path(path: Path, root_dir: Path) -> str:
    try:
        return str(path.relative_to(root_dir))
    except ValueError:
        return str(path)


def _load_artifact_provenance(findings_path: Path, root_dir: Path, case_id: str, warnings: list[str]) -> dict[str, Any]:
    run_manifest_path = findings_path.parent / "run_manifest.json"
    if not run_manifest_path.exists():
        return {
            "available": False,
            "run_manifest_path": None,
            "run_id": None,
            "terminal_state": None,
            "findings_artifact_id": None,
            "findings_artifact_path": _to_relative_path(findings_path, root_dir),
            "artifact_loop_available": False,
            "resolved_artifact_refs": [],
            "unresolved_artifact_refs": [],
        }

    try:
        manifest = _load_json(run_manifest_path)
    except Exception as exc:
        _warn(warnings, f"case[{case_id}]: could not parse run_manifest.json ({exc}), continuing without artifact provenance")
        return {
            "available": False,
            "run_manifest_path": _to_relative_path(run_manifest_path, root_dir),
            "run_id": None,
            "terminal_state": None,
            "findings_artifact_id": None,
            "findings_artifact_path": _to_relative_path(findings_path, root_dir),
            "artifact_loop_available": False,
            "resolved_artifact_refs": [],
            "unresolved_artifact_refs": [],
        }

    if not isinstance(manifest, dict):
        _warn(warnings, f"case[{case_id}]: run_manifest.json root is not an object, continuing without artifact provenance")
        return {
            "available": False,
            "run_manifest_path": _to_relative_path(run_manifest_path, root_dir),
            "run_id": None,
            "terminal_state": None,
            "findings_artifact_id": None,
            "findings_artifact_path": _to_relative_path(findings_path, root_dir),
            "artifact_loop_available": False,
            "resolved_artifact_refs": [],
            "unresolved_artifact_refs": [],
        }

    findings_artifact = manifest.get("artifacts", {}).get("findings", {}) if isinstance(manifest.get("artifacts", {}), dict) else {}
    artifact_loop = manifest.get("artifact_loop", {}) if isinstance(manifest.get("artifact_loop", {}), dict) else {}
    evidence_coverage = artifact_loop.get("evidence_coverage", {}) if isinstance(artifact_loop.get("evidence_coverage", {}), dict) else {}

    resolved_refs = evidence_coverage.get("resolved_artifact_refs", []) if isinstance(evidence_coverage.get("resolved_artifact_refs", []), list) else []
    unresolved_refs = evidence_coverage.get("unresolved_artifact_refs", []) if isinstance(evidence_coverage.get("unresolved_artifact_refs", []), list) else []

    return {
        "available": True,
        "run_manifest_path": _to_relative_path(run_manifest_path, root_dir),
        "run_id": manifest.get("run_id") if isinstance(manifest.get("run_id"), str) else None,
        "terminal_state": manifest.get("terminal_state") if isinstance(manifest.get("terminal_state"), str) else None,
        "findings_artifact_id": findings_artifact.get("artifact_id") if isinstance(findings_artifact.get("artifact_id"), str) else None,
        "findings_artifact_path": findings_artifact.get("path") if isinstance(findings_artifact.get("path"), str) else _to_relative_path(findings_path, root_dir),
        "artifact_loop_available": bool(artifact_loop),
        "resolved_artifact_refs": [str(item) for item in resolved_refs if isinstance(item, str)],
        "unresolved_artifact_refs": [str(item) for item in unresolved_refs if isinstance(item, str)],
    }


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
            "artifact_provenance": {
                "available": False,
                "run_manifest_path": None,
                "run_id": None,
                "terminal_state": None,
                "findings_artifact_id": None,
                "findings_artifact_path": str(case.get("findings_path", "")),
                "artifact_loop_available": False,
                "resolved_artifact_refs": [],
                "unresolved_artifact_refs": [],
            },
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
            "artifact_provenance": _load_artifact_provenance(findings_path, root_dir, case_id, warnings),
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
            "artifact_provenance": _load_artifact_provenance(findings_path, root_dir, case_id, warnings),
        }

    artifact_provenance = _load_artifact_provenance(findings_path, root_dir, case_id, warnings)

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
    method_expected = 0
    method_matched = 0
    for expected_finding in expected_findings:
        key = _extract_expected_match_key(expected_finding)
        actual_finding = actual_key_to_finding.get(key)
        field_expected, field_matched = _validate_expected_string_field(
            case_id=case_id,
            key=key,
            warnings=warnings,
            actual_finding=actual_finding,
            expected_value=expected_finding.get("method_name"),
            label="method_name",
            actual_value=(actual_finding or {}).get("location", {}).get("method_name") if isinstance(actual_finding, dict) else None,
        )
        method_expected += field_expected
        method_matched += field_matched

        expected_tier = expected_finding.get("exploitability_tier")
        if not isinstance(expected_tier, str):
            continue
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
    method_accuracy = _safe_div(method_matched, method_expected)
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
        "method_expected": method_expected,
        "method_matched": method_matched,
        "method_accuracy": round(method_accuracy, 6),
        "artifact_provenance": artifact_provenance,
    }


def _aggregate(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    scored_cases = [item for item in case_results if not bool(item.get("skipped", False))]
    total_tp = sum(int(item["tp"]) for item in scored_cases)
    total_fp = sum(int(item["fp"]) for item in scored_cases)
    total_fn = sum(int(item["fn"]) for item in scored_cases)
    total_tier_expected = sum(int(item.get("tier_expected", 0)) for item in scored_cases)
    total_tier_matched = sum(int(item.get("tier_matched", 0)) for item in scored_cases)
    total_method_expected = sum(int(item.get("method_expected", 0)) for item in scored_cases)
    total_method_matched = sum(int(item.get("method_matched", 0)) for item in scored_cases)
    cases_with_run_manifest = sum(1 for item in scored_cases if bool(item.get("artifact_provenance", {}).get("available", False)))
    cases_with_artifact_loop = sum(1 for item in scored_cases if bool(item.get("artifact_provenance", {}).get("artifact_loop_available", False)))
    cases_with_unresolved_artifact_refs = sum(
        1 for item in scored_cases if bool(item.get("artifact_provenance", {}).get("unresolved_artifact_refs", []))
    )

    precision = _safe_div(total_tp, total_tp + total_fp)
    recall = _safe_div(total_tp, total_tp + total_fn)
    f1 = _compute_f1(precision, recall)
    tier_accuracy = _safe_div(total_tier_matched, total_tier_expected)
    method_accuracy = _safe_div(total_method_matched, total_method_expected)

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
        "method_expected": total_method_expected,
        "method_matched": total_method_matched,
        "method_accuracy": round(method_accuracy, 6),
        "cases_with_run_manifest": cases_with_run_manifest,
        "cases_with_artifact_loop": cases_with_artifact_loop,
        "cases_with_unresolved_artifact_refs": cases_with_unresolved_artifact_refs,
    }


def _policy_failures(manifest: dict[str, Any], aggregate: dict[str, Any], warnings: list[str]) -> list[str]:
    policy = manifest.get("policy", {}) if isinstance(manifest.get("policy", {}), dict) else {}
    failures: list[str] = []

    if policy.get("exploitability_tier") == "required" and int(aggregate.get("tier_expected", 0)) != int(aggregate.get("tier_matched", 0)):
        failures.append(
            "exploitability tier assertions failed "
            f"({aggregate.get('tier_matched', 0)}/{aggregate.get('tier_expected', 0)} matched)"
        )

    if policy.get("strictness") == "fail-on-warning" and warnings:
        failures.append(f"strict warning policy violated ({len(warnings)} warning(s))")

    return failures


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
        f"- Method Accuracy: {aggregate['method_accuracy']} ({aggregate['method_matched']}/{aggregate['method_expected']})",
        f"- Cases With run_manifest.json: {aggregate['cases_with_run_manifest']}",
        f"- Cases With artifact_loop: {aggregate['cases_with_artifact_loop']}",
        f"- Cases With Unresolved Artifact Refs: {aggregate['cases_with_unresolved_artifact_refs']}",
        "",
        "## Case Results",
        "",
        "| Case | Skipped | Expected | Actual | TP | FP | FN | Precision | Recall | F1 | Tier Accuracy | Method Accuracy | Artifact Provenance | Warnings |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|",
    ]

    for case_result in case_results:
        tier_expected = int(case_result.get("tier_expected", 0))
        tier_matched = int(case_result.get("tier_matched", 0))
        if tier_expected > 0:
            tier_text = f"{case_result['tier_accuracy']} ({tier_matched}/{tier_expected})"
        else:
            tier_text = "n/a"
        method_expected = int(case_result.get("method_expected", 0))
        method_matched = int(case_result.get("method_matched", 0))
        if method_expected > 0:
            method_text = f"{case_result['method_accuracy']} ({method_matched}/{method_expected})"
        else:
            method_text = "n/a"
        provenance = case_result.get("artifact_provenance", {}) if isinstance(case_result.get("artifact_provenance", {}), dict) else {}
        if not provenance.get("available", False):
            provenance_text = "missing"
        elif provenance.get("artifact_loop_available", False):
            unresolved_count = len(provenance.get("unresolved_artifact_refs", [])) if isinstance(provenance.get("unresolved_artifact_refs", []), list) else 0
            provenance_text = f"artifact_loop ({unresolved_count} unresolved)"
        else:
            provenance_text = "legacy-manifest"
        lines.append(
            "| "
            f"{case_result['case_id']} | {str(bool(case_result.get('skipped', False))).lower()} | "
            f"{case_result['expected_count']} | {case_result['actual_count']} | "
            f"{case_result['tp']} | {case_result['fp']} | {case_result['fn']} | "
            f"{case_result['precision']} | {case_result['recall']} | {case_result['f1']} | {tier_text} | {method_text} | {provenance_text} | "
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
                    "method_expected": 0,
                    "method_matched": 0,
                    "method_accuracy": 0.0,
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
    policy_failures = _policy_failures(manifest, aggregate, global_warnings)
    if policy_failures:
        summary["policy_failures"] = policy_failures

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
    for failure in policy_failures:
        print(f"Policy failure: {failure}")
    if policy_failures:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())