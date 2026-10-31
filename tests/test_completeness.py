from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from maestroid.completeness import assess_completeness, gap_strings, report_block, stderr_line
from maestroid.input_resolution import EXIT_INCOMPLETE, EXIT_INPUT_REJECTED, EXIT_OUTPUT_CONFLICT

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APK = REPO_ROOT / "sample.apk"
TEST_APK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.apk"
TEST_XAPK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.xapk"
TOOL_VARS = {"AAPT_BIN", "AAPT2_BIN", "APKANALYZER_BIN", "APKSIGNER_BIN", "JADX_BIN"}
ANALYSIS_SKILLS = ["rule-engine", "secrets-scan"]
TAIL_SKILLS = ["findings-normalizer", "risk-scorer", "llm-triage"]


BADGING_IDENTITY = {"package_name": "com.example.app", "version_name": "2.12", "version_code": "28", "min_sdk": 21,
                    "target_sdk": 35, "debuggable": False}


def _runs(statuses: dict[str, str]) -> list[dict[str, Any]]:
    return [{"skill": skill, "status": status} for skill, status in statuses.items()]


def _complete_inputs(dataflow: bool = True) -> tuple[dict[str, str], dict[str, Any]]:
    statuses = {"apk-unpack": "success", "manifest-analysis": "success", "decompile-analysis": "success",
                **{skill: "success" for skill in ANALYSIS_SKILLS}, **({"dataflow-analysis": "success"} if dataflow else {}),
                **{skill: "success" for skill in TAIL_SKILLS}}
    payloads = {
        "apk-unpack": {"signature_verification": "verified", **BADGING_IDENTITY,
                       "field_sources": {field: "badging" for field in BADGING_IDENTITY}},
        "manifest-analysis": {"provenance": {"source": "aapt-xmltree",
                                             "reference_resolution": {"references_unresolved": 0, "resource_table_loaded": True}}},
        "decompile-analysis": {"outcome": "executed_with_errors", "tooling": {"jadx": {"java_files": 764, "timeout_seconds": 1800}}},
        "secrets-scan": {"tooling": {}},
    }
    return statuses, payloads


def _assess(statuses: dict[str, str], payloads: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    options = {"enable_dataflow": True, "enable_obfuscan": False, **kwargs}
    return assess_completeness(_runs(statuses), payloads, **options)


def _codes(record: dict[str, Any]) -> list[str]:
    return gap_strings(record)


# The rules, without tools.


def test_a_complete_run_has_no_gaps_and_executed_with_errors_is_complete() -> None:
    statuses, payloads = _complete_inputs()
    record = _assess(statuses, payloads)
    assert record == {"complete": True, "gaps": [], "not_requested": []}
    assert report_block(record) == [] and stderr_line(record) is None


def test_dataflow_not_requested_is_not_a_gap() -> None:
    statuses, payloads = _complete_inputs(dataflow=False)
    assert _assess(statuses, payloads, enable_dataflow=False) == {"complete": True, "gaps": [], "not_requested": ["dataflow-analysis"]}


@pytest.mark.parametrize(
    ("outcome", "code"),
    [("jadx_missing", "jadx_unavailable"), ("launch_failed", "jadx_launch_failed"), ("failed_exit", "jadx_failed"),
     ("no_sources", "jadx_no_sources"), ("failed_policy", "jadx_rejected_by_policy")],
)
def test_each_decompile_outcome_is_a_gap_and_explains_downstream_partials(outcome: str, code: str) -> None:
    statuses, payloads = _complete_inputs()
    statuses.update({"decompile-analysis": "partial", "rule-engine": "partial", "secrets-scan": "partial", "dataflow-analysis": "partial"})
    payloads["decompile-analysis"] = {"outcome": outcome, "tooling": {"jadx": {"java_files": 0}}}
    record = _assess(statuses, payloads)
    assert _codes(record) == ["dataflow-analysis:no_sources", f"decompile-analysis:{code}", "rule-engine:no_sources", "secrets-scan:no_sources"]
    assert {gap.get("caused_by") for gap in record["gaps"] if gap["skill"] != "decompile-analysis"} == {"decompile-analysis"}
    # Downstream gaps are folded into the cause's line.
    block = report_block(record)
    assert len([line for line in block if line.startswith("> - ")]) == 1
    assert "code findings, dataflow findings, secret findings" in block[1]


def test_a_timeout_with_a_partial_tree_says_subset_and_adds_no_downstream_gaps() -> None:
    statuses, payloads = _complete_inputs()
    statuses["decompile-analysis"] = "partial"
    payloads["decompile-analysis"] = {"outcome": "timed_out", "tooling": {"jadx": {"java_files": 312, "timeout_seconds": 1800}}}
    record = _assess(statuses, payloads)
    assert _codes(record) == ["decompile-analysis:jadx_timed_out"]
    assert record["gaps"][0]["reason"] == "jadx timed out after 1800 s; analyses cover only the 312 source files written before it stopped"


def test_a_timeout_without_sources_says_so() -> None:
    statuses, payloads = _complete_inputs()
    statuses.update({"decompile-analysis": "partial", "rule-engine": "partial", "secrets-scan": "partial", "dataflow-analysis": "partial"})
    payloads["decompile-analysis"] = {"outcome": "timed_out", "tooling": {"jadx": {"java_files": 0, "timeout_seconds": 1}}}
    gap = next(gap for gap in _assess(statuses, payloads)["gaps"] if gap["skill"] == "decompile-analysis")
    assert gap["reason"] == "jadx timed out after 1 s; no source files were written"


@pytest.mark.parametrize(("verification", "gap"), [("verified", False), ("does_not_verify", False), ("unavailable", True), ("failed", True)])
def test_only_an_apksigner_that_did_not_run_is_a_signing_gap(verification: str, gap: bool) -> None:
    statuses, payloads = _complete_inputs()
    payloads["apk-unpack"]["signature_verification"] = verification
    record = _assess(statuses, payloads)
    assert _codes(record) == (["apk-unpack:signing_unknown"] if gap else [])
    if gap:
        assert report_block(record)[1].startswith("> - Signature: apksigner ")


def _badging_failed(payloads: dict[str, Any], package_from_file: str = "renamed") -> None:
    payloads["apk-unpack"].update(package_name=package_from_file, version_name="unknown", version_code="unknown",
                                  min_sdk=0, target_sdk=0, debuggable=None,
                                  field_sources={**{field: "unknown" for field in BADGING_IDENTITY}, "package_name": "file-name"})


def test_badging_without_output_is_an_identity_gap_listing_each_field() -> None:
    statuses, payloads = _complete_inputs()
    statuses["apk-unpack"] = "partial"
    _badging_failed(payloads)
    record = _assess(statuses, payloads)
    assert _codes(record) == ["apk-unpack:app_identity_unknown"]
    assert record["gaps"][0]["reason"] == (
        "neither aapt badging nor the binary manifest gave: debuggable, min_sdk, package_name, target_sdk, version_code, version_name"
    )
    assert record["gaps"][0]["affects"] == ["first-party attribution"]
    assert record["field_sources"]["package_name"] == "file-name"


def test_badging_without_output_is_complete_when_the_binary_manifest_states_every_field() -> None:
    statuses, payloads = _complete_inputs()
    statuses["apk-unpack"] = "partial"
    _badging_failed(payloads)
    payloads["manifest-analysis"]["app_identity"] = dict(BADGING_IDENTITY)
    record = _assess(statuses, payloads)
    assert record["complete"] is True
    assert set(record["field_sources"].values()) == {"binary-manifest"}


def test_a_field_the_binary_manifest_lacks_stays_a_gap_and_apkanalyzer_does_not_count() -> None:
    statuses, payloads = _complete_inputs()
    statuses["apk-unpack"] = "partial"
    _badging_failed(payloads)
    payloads["manifest-analysis"]["app_identity"] = {**BADGING_IDENTITY, "min_sdk": None, "target_sdk": None}
    assert _assess(statuses, payloads)["gaps"][0]["reason"].endswith("gave: min_sdk, target_sdk")
    payloads["manifest-analysis"]["provenance"]["source"] = "apkanalyzer-manifest-print"
    assert any("package_name" in gap["reason"] for gap in _assess(statuses, payloads)["gaps"])


@pytest.mark.parametrize(
    ("provenance", "status", "codes"),
    [
        ({"source": "none"}, "partial", ["manifest-analysis:manifest_unavailable"]),
        ({}, "partial", ["manifest-analysis:manifest_unavailable"]),
        ({"source": "apkanalyzer-manifest-print"}, "partial", ["manifest-analysis:manifest_bound_by_name"]),
        ({"source": "aapt-xmltree", "reference_resolution": {"references_unresolved": 3, "resource_table_loaded": False}},
         "success", ["manifest-analysis:manifest_references_unresolved"]),
        # Unresolved references with a loaded table are facts of the APK (e.g. a value only in a split), not a gap.
        ({"source": "aapt-xmltree", "reference_resolution": {"references_unresolved": 3, "resource_table_loaded": True}},
         "success", []),
    ],
)
def test_manifest_gaps(provenance: dict, status: str, codes: list[str]) -> None:
    statuses, payloads = _complete_inputs()
    statuses["manifest-analysis"] = status
    payloads["manifest-analysis"] = {"provenance": provenance}
    assert _codes(_assess(statuses, payloads)) == codes


@pytest.mark.parametrize(("obfuscan", "codes"), [(None, ["secrets-scan:obfuscan_failed"]), ({"status": "error"}, ["secrets-scan:obfuscan_failed"]),
                                                 ({"status": "success"}, [])])
def test_a_requested_obfuscan_run_must_have_succeeded(obfuscan: dict | None, codes: list[str]) -> None:
    statuses, payloads = _complete_inputs()
    payloads["secrets-scan"] = {"tooling": {"obfuscan": obfuscan} if obfuscan else {}}
    assert _codes(_assess(statuses, payloads, enable_obfuscan=True)) == codes
    assert _codes(_assess(statuses, payloads, enable_obfuscan=False)) == []


def test_requested_dataflow_that_failed_or_is_missing_is_a_gap() -> None:
    statuses, payloads = _complete_inputs()
    assert _codes(_assess({**statuses, "dataflow-analysis": "failed"}, payloads)) == ["dataflow-analysis:dataflow_failed"]
    del statuses["dataflow-analysis"]
    assert _codes(_assess(statuses, payloads)) == ["dataflow-analysis:dataflow_failed"]


def test_catch_all_for_skills_without_a_rule() -> None:
    statuses, payloads = _complete_inputs()
    statuses.update({"llm-triage": "failed", "rule-engine": "failed", "future-skill": "partial"})
    assert _codes(_assess(statuses, payloads)) == ["future-skill:skill_partial", "llm-triage:skill_failed", "rule-engine:skill_failed"]


def test_every_workflow_skill_is_covered() -> None:
    # A skill in the workflow that reports partial or failed must produce a gap, whatever its name.
    workflow = json.loads((REPO_ROOT / "workflows" / "maestroid.workflow.json").read_text(encoding="utf-8"))
    skills = sorted({state["skill"] for state in workflow["states"] if "skill" in state} |
                    {branch["skill"] for state in workflow["states"] for branch in state.get("branches", [])})
    for skill in skills:
        for status in ("partial", "failed"):
            statuses, payloads = _complete_inputs()
            statuses[skill] = status
            record = _assess(statuses, payloads)
            assert any(gap["skill"] == skill for gap in record["gaps"]), (skill, status)


def test_failed_runs_never_raise() -> None:
    # Input rejected: nothing ran.
    record = assess_completeness([], {}, enable_dataflow=True, enable_obfuscan=True, run_failed=True)
    assert _codes(record) == ["run:run_failed"]
    # --strict-tools rejected jadx: the workflow stopped at decompile.
    record = assess_completeness(
        _runs({"apk-unpack": "success", "manifest-analysis": "success", "decompile-analysis": "failed"}),
        {"decompile-analysis": {"outcome": "failed_policy"}, "apk-unpack": None, "manifest-analysis": "garbage"},
        enable_dataflow=True, enable_obfuscan=False, run_failed=True,
    )
    assert "decompile-analysis:jadx_rejected_by_policy" in _codes(record) and "run:run_failed" in _codes(record)


def test_reasons_never_carry_tool_output_or_paths() -> None:
    # Every string a tool could have put in a payload is poisoned; none of it may reach a reason or the report.
    leak = "/tmp/maestroid-LEAK jadx location of your Java installation LEAK"
    statuses, _ = _complete_inputs()
    statuses.update({skill: "partial" for skill in statuses})
    poisoned = {
        "apk-unpack": {"signature_verification": "failed", "package_name": leak, "tooling": {"apksigner": {"stderr": leak}}},
        "manifest-analysis": {"provenance": {"source": "apkanalyzer-manifest-print", "notes": leak,
                                             "reference_resolution": {"references_unresolved": 2, "resource_table_loaded": False}}},
        "decompile-analysis": {"outcome": "timed_out", "notes": leak, "source_root": leak,
                               "tooling": {"jadx": {"version": leak, "binary": leak, "java_files": 5, "timeout_seconds": 9}}},
        "secrets-scan": {"tooling": {"obfuscan": {"status": "error", "stderr": leak}}},
    }
    record = _assess(statuses, poisoned, enable_obfuscan=True)
    text = json.dumps(record) + "\n".join(report_block(record)) + (stderr_line(record) or "")
    assert record["gaps"] and "LEAK" not in text and "/tmp" not in text


def test_the_record_is_sorted_and_independent_of_input_order() -> None:
    statuses, payloads = _complete_inputs()
    statuses.update({"decompile-analysis": "partial", "rule-engine": "partial", "secrets-scan": "partial", "llm-triage": "failed"})
    payloads["decompile-analysis"] = {"outcome": "jadx_missing"}
    forward = assess_completeness(_runs(statuses), payloads, enable_dataflow=True, enable_obfuscan=False)
    backward = assess_completeness(list(reversed(_runs(statuses))), payloads, enable_dataflow=True, enable_obfuscan=False)
    assert forward == backward
    assert [(gap["skill"], gap["code"]) for gap in forward["gaps"]] == sorted((gap["skill"], gap["code"]) for gap in forward["gaps"])


def test_the_record_does_not_depend_on_the_hash_seed() -> None:
    script = (
        "import json; from maestroid.completeness import assess_completeness as a;"
        "runs=[{'skill':s,'status':'partial'} for s in ('decompile-analysis','rule-engine','secrets-scan','dataflow-analysis','x','y')];"
        "print(json.dumps(a(runs,{'decompile-analysis':{'outcome':'jadx_missing'}},enable_dataflow=True,enable_obfuscan=True)))"
    )
    outputs = set()
    for seed in ("1", "2"):
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO_ROOT / "src")}
        outputs.add(subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True).stdout)
    assert len(outputs) == 1


# End to end without real tools: a fake jadx for each outcome.

FAKE_JADX = r"""#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "${FAKE_JADX_VERSION:-1.5.6}"; exit 0; fi
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-d" ]; then out="$2"; shift; fi
  shift
done
case "$FAKE_JADX_MODE" in
  sources) mkdir -p "$out/sources/com/example"; printf 'package com.example;\nclass Main {}\n' > "$out/sources/com/example/Main.java"; exit 0 ;;
  no_sources) mkdir -p "$out/resources"; printf '<manifest/>\n' > "$out/resources/AndroidManifest.xml"; exit 0 ;;
  sleep) sleep 5; exit 0 ;;
esac
"""


def _cli(tmp_path: Path, *args: str, mode: str | None = None, version: str = "1.5.6", **env_extra: str) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update(PATH="/usr/bin:/bin", PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="0", **env_extra)
    if mode:
        fake = tmp_path / "bin" / "jadx"
        fake.parent.mkdir(exist_ok=True)
        fake.write_text(FAKE_JADX, encoding="utf-8")
        fake.chmod(0o755)
        env.update(JADX_BIN=str(fake), FAKE_JADX_MODE=mode, FAKE_JADX_VERSION=version)
    return subprocess.run([sys.executable, "-m", "maestroid.cli", *args], cwd=tmp_path, env=env, capture_output=True, text=True, check=False)


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _checker():
    spec = importlib.util.spec_from_file_location("checker", REPO_ROOT / "scripts" / "check_expected_findings.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _assert_one_record(out: Path) -> dict[str, Any]:
    manifest, findings = _load(out / "run_manifest.json"), _load(out / "findings.json")
    record = manifest["completeness"]
    assert findings["run"]["failure_reasons"] == gap_strings(record)
    report, overview = (out / "report.md").read_text(), (out / "apk-overview.md").read_text()
    block = "\n".join(report_block(record))
    assert block in report and block in overview
    return record


@pytest.mark.parametrize(("mode", "env_extra", "code"), [
    (None, {}, "decompile-analysis:jadx_unavailable"),
    ("sleep", {"MAESTROID_JADX_TIMEOUT_SECONDS": "1"}, "decompile-analysis:jadx_timed_out"),
    ("no_sources", {}, "decompile-analysis:jadx_no_sources"),
])
def test_degraded_decompilation_is_reported_everywhere(tmp_path: Path, mode: str | None, env_extra: dict, code: str) -> None:
    completed = _cli(tmp_path, str(SAMPLE_APK), "--enable-dataflow", "--output-dir", "out", mode=mode, **env_extra)
    assert completed.returncode == 0, completed.stderr
    record = _assert_one_record(tmp_path / "out")
    # Without tools other gaps appear too (no aapt, no apksigner); only the decompile gap is pinned.
    assert record["complete"] is False and code in gap_strings(record)
    assert "Warning: incomplete run:" in completed.stderr and code in completed.stderr
    report = (tmp_path / "out" / "report.md").read_text()
    assert report.index("> **Incomplete run.**") < report.index("## Executive Summary")


def test_require_complete_writes_everything_then_exits_5(tmp_path: Path) -> None:
    completed = _cli(tmp_path, str(SAMPLE_APK), "--require-complete", "--output-dir", "out")
    assert completed.returncode == EXIT_INCOMPLETE == 5
    assert EXIT_INCOMPLETE not in {0, 1, 2, EXIT_INPUT_REJECTED, EXIT_OUTPUT_CONFLICT}
    out = tmp_path / "out"
    manifest = _load(out / "run_manifest.json")
    _checker().check_artifact_digests(manifest, out)
    assert manifest["completeness"]["complete"] is False and manifest["terminal_state"] == "completed_review_required"


def test_policy_rejection_appears_in_the_failed_manifest(tmp_path: Path) -> None:
    completed = _cli(tmp_path, str(SAMPLE_APK), "--strict-tools", "--output-dir", "out", mode="sources", version="1.4.7")
    assert completed.returncode == 1
    record = _load(tmp_path / "out" / "run_manifest.json")["completeness"]
    assert {"decompile-analysis:jadx_rejected_by_policy", "run:run_failed"} <= set(gap_strings(record))


def test_rejected_input_has_a_run_failed_record(tmp_path: Path) -> None:
    bad = tmp_path / "bad.apk"
    with zipfile.ZipFile(bad, "w") as archive:
        archive.writestr("readme.txt", "not an apk")
    completed = _cli(tmp_path, str(bad), "--output-dir", "out")
    assert completed.returncode == EXIT_INPUT_REJECTED
    assert _load(tmp_path / "out" / "run_manifest.json")["completeness"] == {
        "complete": False, "gaps": [{"skill": "run", "code": "run_failed", "reason": "the run stopped before writing findings", "affects": []}],
        "not_requested": ["dataflow-analysis"],
    }


# Live tools: the oracle. Every degraded case is incomplete; a full run of the test app is complete.


def _resolve_tool(env_name: str, names: list[str]) -> str | None:
    value = os.environ.get(env_name)
    if value and Path(value).is_file():
        return value
    return next((found for found in map(shutil.which, names) if found), None)


@pytest.fixture(scope="module")
def scan_tools() -> dict[str, str]:
    tools = {
        "AAPT_BIN": _resolve_tool("AAPT_BIN", ["aapt"]) or _resolve_tool("AAPT2_BIN", ["aapt2"]),
        "APKSIGNER_BIN": _resolve_tool("APKSIGNER_BIN", ["apksigner"]),
        "JADX_BIN": _resolve_tool("JADX_BIN", ["jadx"]),
    }
    missing = sorted(name for name, value in tools.items() if value is None)
    if missing:
        pytest.skip(f"live scan needs {', '.join(missing)} (set them or put the tools on PATH)")
    return {name: str(value) for name, value in tools.items()}


def _live(tmp_path: Path, apk: Path, tools: dict[str, str], *flags: str, drop: tuple[str, ...] = (), **extra: str) -> tuple[int, dict]:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update({name: value for name, value in tools.items() if name not in drop}, PYTHONPATH=str(REPO_ROOT / "src"), **extra)
    # Tools dropped from the environment must not be found on PATH either.
    env["PATH"] = os.pathsep.join(entry for entry in env.get("PATH", "").split(os.pathsep)
                                  if not any((Path(entry) / name).exists() for name in ("jadx", "aapt", "aapt2", "apksigner", "apkanalyzer")))
    out = tmp_path / "out"
    completed = subprocess.run([sys.executable, "-m", "maestroid.cli", str(apk), "--enable-dataflow", *flags, "--output-dir", str(out)],
                               cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False)
    return completed.returncode, _load(out / "run_manifest.json")["completeness"]


@pytest.mark.parametrize("apk", [TEST_APK, TEST_XAPK], ids=["apk", "xapk"])
def test_live_full_run_is_complete(scan_tools: dict[str, str], tmp_path: Path, apk: Path) -> None:
    code, record = _live(tmp_path, apk, scan_tools, "--strict-tools", "--require-complete")
    assert code == 0 and record == {"complete": True, "gaps": [], "not_requested": []}


@pytest.mark.parametrize(("case", "drop", "extra", "expected"), [
    ("jadx-not-found", ("JADX_BIN",), {}, "decompile-analysis:jadx_unavailable"),
    ("jadx-timeout", (), {"MAESTROID_JADX_TIMEOUT_SECONDS": "1"}, "decompile-analysis:jadx_timed_out"),
    ("no-aapt", ("AAPT_BIN",), {}, "manifest-analysis:manifest_unavailable"),
    ("no-apksigner", ("APKSIGNER_BIN",), {}, "apk-unpack:signing_unknown"),
])
def test_live_degraded_runs_are_incomplete(scan_tools: dict[str, str], tmp_path: Path, case: str, drop: tuple, extra: dict, expected: str) -> None:
    code, record = _live(tmp_path, TEST_APK, scan_tools, "--require-complete", drop=drop, **extra)
    assert code == EXIT_INCOMPLETE and record["complete"] is False and expected in gap_strings(record), (case, record)


# A *_BIN pointing at a missing file: warned about, never a crash, and the manifest names the binary that ran.


def _missing_tool_cli(tmp_path: Path, path_dir: Path | None, **env_extra: str) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update(PATH=os.pathsep.join(filter(None, [str(path_dir) if path_dir else "", "/usr/bin", "/bin"])),
               PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="0", FAKE_JADX_MODE="sources", **env_extra)
    return subprocess.run([sys.executable, "-m", "maestroid.cli", str(SAMPLE_APK), "--output-dir", "out"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, check=False)


def test_missing_jadx_path_without_jadx_on_path_is_a_gap_not_a_crash(tmp_path: Path) -> None:
    completed = _missing_tool_cli(tmp_path, None, JADX_BIN="/nonexistent/jadx")
    assert completed.returncode == 0, completed.stderr
    assert "Traceback" not in completed.stderr
    assert "Warning: JADX_BIN=/nonexistent/jadx does not exist; the tool is looked up on PATH instead." in completed.stderr
    manifest = _load(tmp_path / "out" / "run_manifest.json")
    assert manifest["tooling"]["jadx"]["binary"] is None and manifest["tooling"]["jadx"]["version"] is None
    assert "decompile-analysis:jadx_unavailable" in gap_strings(manifest["completeness"])


def test_missing_jadx_path_with_jadx_on_path_records_the_jadx_that_ran(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "jadx"
    fake.write_text(FAKE_JADX, encoding="utf-8")
    fake.chmod(0o755)
    completed = _missing_tool_cli(tmp_path, bin_dir, JADX_BIN="/nonexistent/jadx")
    assert completed.returncode == 0, completed.stderr
    assert "Warning: JADX_BIN=/nonexistent/jadx does not exist" in completed.stderr
    manifest = _load(tmp_path / "out" / "run_manifest.json")
    assert manifest["tooling"]["jadx"]["binary"] == str(fake) and manifest["tooling"]["jadx"]["version"] == "1.5.6"
    # The fallback jadx ran, so decompilation is not a gap.
    assert not [gap for gap in manifest["completeness"]["gaps"] if gap["skill"] == "decompile-analysis"]


def test_missing_aapt_and_apksigner_paths_do_not_crash(tmp_path: Path) -> None:
    completed = _missing_tool_cli(tmp_path, None, AAPT_BIN="/nonexistent/aapt", APKSIGNER_BIN="/nonexistent/apksigner")
    assert completed.returncode == 0, completed.stderr
    assert "Traceback" not in completed.stderr
    for name in ("AAPT_BIN", "APKSIGNER_BIN"):
        assert f"Warning: {name}=/nonexistent/" in completed.stderr
    manifest = _load(tmp_path / "out" / "run_manifest.json")
    assert manifest["tooling"]["apksigner"]["binary"] is None
    assert "apk-unpack:signing_unknown" in gap_strings(manifest["completeness"])
