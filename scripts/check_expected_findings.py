#!/usr/bin/env python3
"""Check a maestroid scan of the test app against its expectations file.

Reads findings.json and run_manifest.json from the scan's output directory, and checks that the files there match
the digests run_manifest.json recorded. Standard library only, so it runs in the strict container. Exit codes:
0 pass, 1 violations, 2 refused input (usage, unreadable files or a scan that does not meet the preconditions, such
as another APK, a run without dataflow or files from another run).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXPECTED = ROOT / "testdata" / "apps" / "maestroid-testapp.expected.json"
MANIFEST_FILE = "AndroidManifest.xml"
DATAFLOW_RULE = "MST-DATAFLOW-001"
# The source tree hash covers what the APK is built from; docs and local build state are left out.
SOURCE_HASH_EXCLUDED_DIRS = {"build", ".gradle", ".kotlin", ".idea"}
SOURCE_HASH_EXCLUDED_NAMES = {"README.md", "local.properties"}


class Refused(Exception):
    """The scan or the expectations cannot be checked (exit code 2)."""


def normalize_class(name: str) -> str:
    # jadx output used to be named relative to its root, so older scans carry a "sources." prefix.
    return name.removeprefix("sources.")


def finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    rule_id = finding["detector"]["rule_id"]
    if finding["location"]["file_path"] == MANIFEST_FILE:
        return rule_id, finding["component"]["name"]
    return rule_id, normalize_class(finding["location"]["class_name"])


def expected_key(entry: dict[str, Any]) -> tuple[str, str]:
    return entry["rule_id"], entry.get("component") or entry["class_name"]


def snippet(finding: dict[str, Any]) -> str:
    return str(finding.get("evidence", {}).get("code_snippet", ""))


def flow_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    evidence = finding.get("evidence", {})
    return normalize_class(finding["location"]["class_name"]), str(evidence.get("source")), str(evidence.get("sink"))


def in_packages(name: str, packages: list[str]) -> bool:
    return any(name == package or name.startswith(f"{package}.") for package in packages)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def source_tree_files(app_dir: Path) -> list[str]:
    """Relative paths of the app's source files: git's view when available, else a filtered walk."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(app_dir), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
            capture_output=True,
            check=True,
        )
        paths = [path for path in completed.stdout.decode("utf-8").split("\0") if path]
    except (OSError, subprocess.CalledProcessError):
        paths = []
        for directory, dirnames, filenames in os.walk(app_dir):
            dirnames[:] = [name for name in dirnames if name not in SOURCE_HASH_EXCLUDED_DIRS]
            for filename in filenames:
                paths.append((Path(directory) / filename).relative_to(app_dir).as_posix())
    return sorted(
        path
        for path in paths
        if Path(path).name not in SOURCE_HASH_EXCLUDED_NAMES
        and not path.endswith(".jobf")
        and (app_dir / path).is_file()
    )


def source_tree_sha256(app_dir: Path) -> str:
    digest = hashlib.sha256()
    for path in source_tree_files(app_dir):
        digest.update(f"{path}\0{sha256_file(app_dir / path)}\n".encode("utf-8"))
    return digest.hexdigest()


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"cannot read {path}: {error}") from error


def _check_preconditions(expected: dict[str, Any], findings_doc: dict[str, Any], manifest: dict[str, Any], apk_path: Path) -> None:
    if expected.get("schema_version") != 1:
        raise Refused("expectations schema_version must be 1")
    apk_sha = expected["apk"]["sha256"]
    if not apk_path.is_file():
        raise Refused(f"APK not found: {apk_path}")
    if sha256_file(apk_path) != apk_sha:
        raise Refused(f"{apk_path} does not match the expectations (sha256 {apk_sha}); rescan and rebaseline together")
    if manifest.get("apk_sha256") != apk_sha or findings_doc.get("apk", {}).get("sha256") != apk_sha:
        raise Refused("the scan is not of the expected APK (apk sha256 differs)")
    # An .xapk scan analyzes its base APK; the container must be the expected one too.
    scan_input = manifest.get("input") or {"kind": "apk"}
    if scan_input.get("kind") == "xapk":
        xapk = expected.get("xapk")
        if not xapk or scan_input.get("sha256") != xapk["sha256"]:
            raise Refused("the scan is not of the expected .xapk (input sha256 differs)")
    elif scan_input.get("kind") != "apk":
        raise Refused(f"unexpected input kind {scan_input.get('kind')!r}")
    if manifest.get("strict_tools") is not True:
        raise Refused("the scan must run with --strict-tools")
    if manifest.get("dataflow_enabled") is not True:
        raise Refused("the scan must run with --enable-dataflow")
    scan = expected["scan"]
    if manifest.get("exploitability_policy", {}).get("profile") != scan["exploitability_profile"]:
        raise Refused(f"the scan must use exploitability profile '{scan['exploitability_profile']}'")
    if manifest.get("dataflow_source_sink_profile") != scan["dataflow_profile"]:
        raise Refused(f"the scan must use dataflow profile '{scan['dataflow_profile']}'")
    jadx_version = manifest.get("tooling", {}).get("jadx", {}).get("version")
    if jadx_version != scan["jadx_version"]:
        raise Refused(f"the scan must use jadx {scan['jadx_version']} (found {jadx_version})")
    runs = {run.get("skill"): run for run in manifest.get("artifact_loop", {}).get("skill_runs", [])}
    missing = sorted(set(expected["run"]["skill_runs"]) - set(runs))
    if missing:
        raise Refused(f"skills missing from the scan: {', '.join(missing)} (run with --enable-dataflow)")


def _check_run(expected: dict[str, Any], manifest: dict[str, Any], errors: list[str], warnings: list[str]) -> None:
    run = expected["run"]
    if manifest.get("terminal_state") != run["terminal_state"]:
        errors.append(f"run: terminal_state {manifest.get('terminal_state')!r}, expected {run['terminal_state']!r}")
    runs = {item.get("skill"): item for item in manifest["artifact_loop"]["skill_runs"]}
    for skill, want in sorted(run["skill_runs"].items()):
        got = runs[skill]
        if got.get("status") != want["status"]:
            errors.append(f"run: {skill} status {got.get('status')!r}, expected {want['status']!r}")
        signature = want.get("command_signature")
        allowed = signature if isinstance(signature, list) else [signature]
        actual = got.get("meta", {}).get("command_signature")
        if signature is not None and actual not in allowed:
            errors.append(f"run: {skill} command_signature {actual!r}, expected one of {allowed}")

    decompile = run["decompile"]
    jadx = manifest["tooling"]["skill_payloads"]["decompile-analysis"]["jadx"]
    for field in ("exit_code", "java_files", "load_errors_count"):
        if jadx.get(field) != decompile[field]:
            errors.append(f"decompile: {field} {jadx.get(field)!r}, expected {decompile[field]!r}")
    # The executed command is [jadx, *flags, "-d", <workspace>/decompiled, <apk>]; run_manifest's snapshot records the
    # same flags with the workspace written as "<workspace>".
    command = list(jadx.get("command") or [])
    workspace = str(Path(command[-2]).parent) if len(command) >= 4 else ""
    executed = [flag.replace(workspace, "<workspace>") if workspace else flag for flag in command[1:-3]]
    recorded = list(manifest["tooling"].get("jadx", {}).get("commands", {}).get("decompile") or [])[:-3]
    for label, flags in (("executed", executed), ("recorded", recorded)):
        if flags != decompile["jadx_flags"]:
            errors.append(f"decompile: {label} jadx flags {flags!r}, expected {decompile['jadx_flags']!r}")
    first_party = expected["dataflow"]["first_party_packages"]
    failed = list(jadx.get("failed_nodes", []))
    for node in sorted(failed):
        if in_packages(node.split(": ", 1)[-1], first_party):
            errors.append(f"decompile: first-party node failed to decompile: {node}")
    # Third-party failures have been stable locally but are unconfirmed on other JDKs and CPU counts.
    for node in sorted(set(failed) - set(decompile["failed_nodes"])):
        warnings.append(f"decompile: unexpected failed node: {node}")
    for node in sorted(set(decompile["failed_nodes"]) - set(failed)):
        warnings.append(f"decompile: expected failed node now decompiles: {node}")


def _badging_tool(manifest: dict[str, Any]) -> str:
    binary = manifest["tooling"]["skill_payloads"]["apk-unpack"].get("aapt", {}).get("binary") or ""
    return Path(binary).name


def _check_apk(expected: dict[str, Any], findings_doc: dict[str, Any], manifest: dict[str, Any], errors: list[str]) -> None:
    apk = findings_doc["apk"]
    known = {issue["field"]: issue for issue in expected["pipeline_known_issues"]}
    for field, want in sorted(expected["apk"].items()):
        if field in {"path", "sha256", "size_bytes", "signing"} or f"apk.{field}" in known:
            continue
        if apk.get(field) != want:
            errors.append(f"apk: {field} {apk.get(field)!r}, expected {want!r}")
    signing = expected["apk"]["signing"]
    for field in ("cert_sha256", "cert_subject"):
        if apk.get("signing", {}).get(field) != signing[field]:
            errors.append(f"apk: signing.{field} {apk.get('signing', {}).get(field)!r}, expected {signing[field]!r}")
    for field, issue in sorted(known.items()):
        value = apk.get(field.removeprefix("apk."))
        badging_tool = issue.get("condition", {}).get("badging_tool")
        if badging_tool is not None and badging_tool != _badging_tool(manifest):
            if value != issue["correct"]:
                errors.append(f"apk: {field.removeprefix('apk.')} {value!r}, expected {issue['correct']!r}")
        elif value == issue["correct"] and value != issue["observed"]:
            errors.append(f"pipeline known issue fixed, update expectations: {issue['id']} ({field} is now {value!r})")
        elif value != issue["observed"]:
            errors.append(f"apk: {field.removeprefix('apk.')} {value!r}, known issue {issue['id']} expected {issue['observed']!r}")


def _check_manifest_facts(expected: dict[str, Any], findings_doc: dict[str, Any], errors: list[str]) -> None:
    facts = expected["manifest_facts"]
    surface = findings_doc["attack_surface"]
    if surface.get("provenance", {}).get("source") not in expected["scan"]["manifest_sources"]:
        errors.append(f"manifest: provenance.source {surface.get('provenance', {}).get('source')!r} not in {expected['scan']['manifest_sources']}")
    if surface.get("provenance", {}).get("reference_resolution") != facts["reference_resolution"]:
        errors.append(f"manifest: reference_resolution {surface.get('provenance', {}).get('reference_resolution')!r}")
    if surface.get("warnings") != facts["warnings"]:
        errors.append(f"manifest: warnings {surface.get('warnings')!r}, expected {facts['warnings']!r}")
    if surface.get("cleartext_traffic_permitted") != facts["cleartext_traffic_permitted"]:
        errors.append(f"manifest: cleartext_traffic_permitted {surface.get('cleartext_traffic_permitted')!r}")
    for field, want in sorted(facts["application"].items()):
        if surface.get("application", {}).get(field) != want:
            errors.append(f"manifest: application.{field} {surface.get('application', {}).get(field)!r}, expected {want!r}")
    details = surface.get("component_details", [])
    names = Counter(item.get("class_name") for item in details)
    for name, count in sorted(names.items()):
        if count > 1:
            errors.append(f"manifest: component {name} listed {count} times")
    by_name = {item.get("class_name"): item for item in details}
    for name in sorted(set(by_name) - set(facts["components"])):
        errors.append(f"manifest: unexpected component {name}")
    for name, want in sorted(facts["components"].items()):
        got = by_name.get(name)
        if got is None:
            errors.append(f"manifest: missing component {name}")
            continue
        observed = {
            "type": got.get("component_type"),
            "exported": got.get("exported"),
            "exported_reason": got.get("exported_reason"),
            "enabled": got.get("enabled"),
            "permission": got.get("permission"),
        }
        for field, value in sorted(want.items()):
            if observed[field] != value:
                errors.append(f"manifest: {name} {field} {observed[field]!r}, expected {value!r}")


def _check_xapk_inventory(expected: dict[str, Any], manifest: dict[str, Any], errors: list[str]) -> None:
    scan_input = manifest.get("input") or {}
    if scan_input.get("kind") != "xapk":
        return
    xapk = scan_input.get("xapk") or {}
    if xapk.get("base", {}).get("file") != expected["xapk"]["base_file"]:
        errors.append(f"xapk: base file {xapk.get('base', {}).get('file')!r}, expected {expected['xapk']['base_file']!r}")
    got = [{"id": s.get("id"), "kind": s.get("kind"), "native_abis": s.get("native_abis")} for s in xapk.get("splits", [])]
    if got != expected["xapk"]["splits"]:
        errors.append(f"xapk: splits {got!r}, expected {expected['xapk']['splits']!r}")
    for split in xapk.get("splits", []):
        if split.get("signed_by_base_certificate") is False:
            errors.append(f"xapk: split {split.get('id')!r} is not signed with the base certificate")


def _check_findings(expected: dict[str, Any], findings: list[dict[str, Any]], errors: list[str]) -> None:
    entries = expected["findings"] + expected["third_party_findings"]
    actual = [finding for finding in findings if finding["detector"]["rule_id"] != DATAFLOW_RULE]
    got = Counter(finding_key(finding) for finding in actual)
    want: Counter[tuple[str, str]] = Counter()
    for entry in entries:
        want[expected_key(entry)] += entry["count"]
    for key, count in sorted((want - got).items()):
        errors.append(f"missing finding: {key[0]} {key[1]} (expected {want[key]}, found {got[key]})")
    for key, count in sorted((got - want).items()):
        errors.append(f"unexpected finding: {key[0]} {key[1]} (expected {want[key]}, found {got[key]})")
    slots_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for entry in entries:
        slots_by_key.setdefault(expected_key(entry), []).extend([entry] * entry["count"])
    for key, slots in sorted(slots_by_key.items()):
        label = f"{key[0]} {key[1]}"
        # One rule can fire several times in one class; markers tell those findings apart, one expected slot each.
        slots = sorted(slots, key=lambda entry: not entry.get("marker"))
        for finding in (item for item in actual if finding_key(item) == key):
            entry = next((slot for slot in slots if not slot.get("marker") or slot["marker"] in snippet(finding)), None)
            if entry is None:
                markers = " or ".join(repr(slot["marker"]) for slot in slots) or "an expected marker"
                errors.append(f"finding {label}: snippet lacks {markers}")
                continue
            slots.remove(entry)
            if finding["severity"] != entry["severity"]:
                errors.append(f"finding {label}: severity {finding['severity']!r}, expected {entry['severity']!r}")
            if finding["title"] != entry["title"]:
                errors.append(f"finding {label}: title {finding['title']!r}, expected {entry['title']!r}")
            if "confidence" in entry and not math.isclose(finding["confidence"], entry["confidence"], abs_tol=1e-9):
                errors.append(f"finding {label}: confidence {finding['confidence']!r}, expected {entry['confidence']!r}")


def _check_dataflow(expected: dict[str, Any], findings: list[dict[str, Any]], errors: list[str], warnings: list[str]) -> None:
    dataflow = expected["dataflow"]
    got = Counter(flow_key(finding) for finding in findings if finding["detector"]["rule_id"] == DATAFLOW_RULE)
    want = Counter({(flow["class_name"], flow["source"], flow["sink"]): flow["count"] for flow in dataflow["expected_flows"]})
    for key, count in sorted((want - got).items()):
        errors.append(f"missing flow: {key[1]} -> {key[2]} in {key[0]} (expected {want[key]}, found {got[key]})")
    for key, count in sorted((got - want).items()):
        message = f"flow: {key[1]} -> {key[2]} in {key[0]} ({count} more than expected)"
        if in_packages(key[0], dataflow["first_party_packages"]):
            errors.append(f"unexpected first-party {message}")
        else:
            warnings.append(f"unexpected third-party {message}")


def _matches(entry: dict[str, Any], finding: dict[str, Any]) -> bool:
    if finding["detector"]["rule_id"] != entry["rule_id"]:
        return False
    if "component" in entry or "class_name" in entry:
        if finding_key(finding)[1] != (entry.get("component") or entry["class_name"]):
            return False
    if "marker" in entry and entry["marker"] not in snippet(finding):
        return False
    if "source" in entry and flow_key(finding)[1:] != (entry["source"], entry["sink"]):
        return False
    return True


def _check_controls_and_gaps(expected: dict[str, Any], findings: list[dict[str, Any]], errors: list[str]) -> None:
    for control in expected["negative_controls"]:
        target = control.get("component") or control.get("class_name") or control.get("marker") or "any location"
        for finding in findings:
            if _matches(control, finding):
                errors.append(f"negative control hit: {control['rule_id']} {target} ({control['reason']})")
    for gap in expected["known_gaps"]:
        if any(_matches(gap, finding) for finding in findings):
            errors.append(f"known gap now detected, update expectations: {gap['id']} ({gap['rule_id']})")


def check_artifact_digests(manifest: dict[str, Any], output_dir: Path) -> None:
    """Refuse output files that are not the ones run_manifest.json recorded (another run's, or edited)."""
    artifacts = manifest.get("artifacts") or {}
    for key in ("findings", "report", "apk_overview"):
        artifact = artifacts.get(key)
        if not isinstance(artifact, dict) or not artifact.get("name"):
            raise Refused(f"run_manifest.json records no {key} artifact")
        # Resolve under the output directory: the recorded path is absolute and goes stale when outputs move.
        path = output_dir / str(artifact["name"])
        if not path.is_file() or sha256_file(path) != artifact.get("digest"):
            raise Refused(f"{artifact['name']} does not match the digest recorded in run_manifest.json")


def check(expected: dict[str, Any], findings_doc: dict[str, Any], manifest: dict[str, Any], apk_path: Path) -> tuple[list[str], list[str]]:
    """Errors and warnings for one scan; raises Refused when the scan cannot be checked."""
    _check_preconditions(expected, findings_doc, manifest, apk_path)
    errors: list[str] = []
    warnings: list[str] = []
    findings = findings_doc.get("findings", [])
    _check_run(expected, manifest, errors, warnings)
    _check_apk(expected, findings_doc, manifest, errors)
    _check_manifest_facts(expected, findings_doc, errors)
    _check_xapk_inventory(expected, manifest, errors)
    _check_findings(expected, findings, errors)
    _check_dataflow(expected, findings, errors, warnings)
    _check_controls_and_gaps(expected, findings, errors)
    if findings_doc.get("summary", {}).get("total_findings") != len(findings):
        errors.append("summary: total_findings does not match the findings list")
    return sorted(errors), sorted(warnings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--expected", type=Path, default=DEFAULT_EXPECTED, help="expectations file")
    parser.add_argument("--output-dir", type=Path, help="maestroid output directory to check")
    parser.add_argument("--apk", type=Path, help="APK that was scanned (default: the path in the expectations)")
    parser.add_argument(
        "--print-source-tree-sha256",
        action="store_true",
        help="print the hash of the app source tree recorded as source_tree_sha256, and exit",
    )
    args = parser.parse_args(argv)
    try:
        expected = _load_json(args.expected)
        if args.print_source_tree_sha256:
            print(source_tree_sha256(ROOT / expected["build"]["source_dir"]))
            return 0
        if args.output_dir is None:
            raise Refused("--output-dir is required")
        findings_doc = _load_json(args.output_dir / "findings.json")
        manifest = _load_json(args.output_dir / "run_manifest.json")
        check_artifact_digests(manifest, args.output_dir)
        apk_path = args.apk or ROOT / expected["apk"]["path"]
        errors, warnings = check(expected, findings_doc, manifest, apk_path)
    except Refused as error:
        print(f"REFUSED: {error}")
        return 2
    except (KeyError, TypeError) as error:
        print(f"REFUSED: unexpected scan or expectations layout ({error!r})")
        return 2
    for warning in warnings:
        print(f"WARNING: {warning}")
    for error in errors:
        print(f"FAIL: {error}")
    if errors:
        print(f"{len(errors)} violation(s) in {args.output_dir}")
        return 1
    print(f"OK: {args.output_dir} matches {args.expected.name} ({len(findings_doc['findings'])} findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
