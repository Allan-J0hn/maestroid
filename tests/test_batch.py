from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from maestroid import batch
from maestroid.completeness import gap_strings
from maestroid.input_resolution import EXIT_INCOMPLETE, EXIT_INPUT_REJECTED, EXIT_OUTPUT_CONFLICT

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_APK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.apk"
TEST_XAPK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.xapk"
TOOL_VARS = {"AAPT_BIN", "AAPT2_BIN", "APKANALYZER_BIN", "APKSIGNER_BIN", "JADX_BIN"}

# Stands in for maestroid.cli. The input file is a JSON directive saying how the run ends; the outputs it writes have
# the shape of the single-app CLI's (run_manifest.json last, findings.json digest in the manifest), only smaller.
STUB_CLI = r'''
import hashlib, json, os, signal, sys, time
args = sys.argv[1:]
apk, out = args[0], args[args.index("--output-dir") + 1]
data = open(apk, "rb").read()
sha = hashlib.sha256(data).hexdigest()
try:
    directive = json.loads(data)
except ValueError:
    directive = {"mode": "rejected"}
mode = directive.get("mode", "complete")
marker = directive.get("once")
if marker:
    if os.path.exists(marker):
        mode = directive.get("then", "complete")
    else:
        open(marker, "w").close()
calls = os.environ.get("STUB_CALLS")
if calls:
    with open(calls, "a") as log:
        log.write(json.dumps({"apk": apk, "out": out, "args": args}) + "\n")
os.makedirs(out, exist_ok=True)

def write(name, payload):
    blob = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode()
    open(os.path.join(out, name), "wb").write(blob)
    return {"name": name, "digest": hashlib.sha256(blob).hexdigest()}

flags = set(args)
manifest = {"terminal_state": "completed_review_required", "input": {"sha256": sha}, "artifacts": {},
            "dataflow_enabled": "--enable-dataflow" in flags, "strict_tools": "--strict-tools" in flags,
            "completeness": {"complete": True, "gaps": [], "not_requested": []}}
run_failed = {"skill": "run", "code": "run_failed", "reason": "the run stopped before writing findings", "affects": []}
if mode == "killed":
    open(os.path.join(out, "findings.json"), "w").write("{")
    os.kill(os.getpid(), signal.SIGKILL)
if mode == "sleep":
    open(os.path.join(out, "stub.pid"), "w").write(str(os.getpid()))
    time.sleep(120)
if mode == "crash":
    raise RuntimeError("stub crash")
if mode in {"rejected", "failed", "blocked"}:
    manifest.update(terminal_state="blocked_policy_violation" if mode == "blocked" else "failed", completeness={"complete": False, "gaps": [run_failed], "not_requested": []},
                    failure_reason="input_rejected: not a readable zip archive" if mode == "rejected" else "Workflow did not produce findings payload")
    write("run_manifest.json", manifest)
    sys.exit(3 if mode == "rejected" else 1)
findings = []
for index, item in enumerate(directive.get("findings", [])):
    tier, severity, rule, path, line = item[:5]
    exploitability = {"tier": tier, "rationale": ""}
    if len(item) < 6 or item[5] != "absent":
        exploitability["score"] = item[5] if len(item) > 5 else 1.0
    findings.append({"finding_id": f"f-{index}", "title": f"Title {rule}", "severity": severity,
                     "exploitability": exploitability, "detector": {"rule_id": rule},
                     "location": {"file_path": path, "line_start": line, "class_name": "x", "method_name": "y"},
                     "provenance": {"artifact_id": directive.get("artifact", "artifact:rule-engine:raw")}})
apk_block = {"package_name": directive.get("package", "com.example"), "version_name": "1.0", "version_code": "7"}
manifest["artifacts"]["findings"] = write("findings.json", {"apk": apk_block, "findings": findings})
manifest["artifacts"]["report"] = {"name": "report.md"}
if "--keep-sources" in flags:
    os.makedirs(os.path.join(out, "decompiled"))
    manifest["decompiled_sources"] = {"path": "decompiled", "complete": True}
if mode == "incomplete":
    gap = {"skill": "decompile-analysis", "code": "jadx_unavailable", "reason": "jadx was not found", "affects": []}
    manifest["completeness"] = {"complete": False, "gaps": [gap], "not_requested": []}
write("run_manifest.json", manifest)
if mode == "incomplete" and "--require-complete" in flags:
    sys.exit(5)
'''


@pytest.fixture
def stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    script = tmp_path / "stub_cli.py"
    script.write_text(STUB_CLI, encoding="utf-8")
    calls = tmp_path / "calls.jsonl"
    monkeypatch.setattr(batch, "CHILD_COMMAND", (sys.executable, str(script)))
    monkeypatch.setenv("STUB_CALLS", str(calls))
    return calls


def _apk(folder: Path, name: str, mode: str = "complete", **directive: Any) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(json.dumps({"mode": mode, "name": name, **directive}), encoding="utf-8")
    return path


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _calls(calls: Path) -> list[dict]:
    return [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []


def _summary_bytes(out: Path) -> dict[str, bytes]:
    return {name: (out / name).read_bytes() for name in (batch.SUMMARY_JSON, batch.SUMMARY_MD, batch.FINDINGS_CSV)}


# Directory names.


@pytest.mark.parametrize(("file_name", "expected"), [
    ("com.x8bit.bitwarden.xapk", "com.x8bit.bitwarden"),
    ("app.apk", "app"),
    ("APP.APK", "APP"),
    ("app.xapk", "app"),
    ("app.tar", "app.tar"),
    ("..apk", "app"),
    ("...xapk", "app"),
    ("..", "app"),
    (".hidden.apk", "hidden"),
    ("-rf.apk", "rf"),
    ("a..b.apk", "a.b"),
    ("a/b", "a_b"),
    ("a\nb\x00c\x1b[31m.apk", "a_b_c__31m"),
    ("\u202ekpa.exe.apk", "_kpa.exe"),
    ("café.apk", "caf_"),
    ("bad\udcff.apk", "bad_"),
    ("a|b`c*d.apk", "a_b_c_d"),
    ("trailing...apk", "trailing"),
    ("x" * 300 + ".apk", "x" * 100),
    ("~interrupted-1.apk", "_interrupted-1"),
])
def test_dir_names_are_safe(file_name: str, expected: str) -> None:
    name = batch.base_dir_name(file_name)
    assert name == expected
    assert re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", name) and ".." not in name and len(name) <= 100


def test_collisions_and_reserved_names_are_disambiguated_in_input_order(tmp_path: Path) -> None:
    names = ["App.apk", "app-2.apk", "app.apk", "app.xapk", "summary.md.apk", "batch.log.xapk", "findings.csv.apk"]
    inputs = sorted(str(tmp_path / "in" / name) for name in names)
    slots = batch.assign_dirs(inputs, tmp_path / "out")
    assert {Path(slot["input"]).name: slot["dir"] for slot in slots} == {
        "App.apk": "App", "app-2.apk": "app-2", "app.apk": "app-3", "app.xapk": "app-4",
        "batch.log.xapk": "batch.log-2", "findings.csv.apk": "findings.csv-2", "summary.md.apk": "summary.md-2",
    }
    assert all(slot["state"] == "free" for slot in slots)
    assert batch.assign_dirs(list(reversed(inputs)), tmp_path / "out") != slots  # order matters, so inputs are sorted


def test_folder_scan_is_non_recursive_and_counts_what_it_skips(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "b.apk")
    _apk(folder, "a.XAPK")
    (folder / "notes.txt").write_text("x")
    (folder / "nested").mkdir()
    _apk(folder / "nested", "deep.apk")
    (folder / "link.apk").symlink_to(folder / "b.apk")
    (folder / "dangling.apk").symlink_to(folder / "missing.apk")
    os.mkfifo(folder / "fifo.apk")
    explicit = _apk(tmp_path / "other", "explicit.bin")

    code = batch.main([str(folder), str(explicit), str(folder), "--output-dir", str(tmp_path / "out")])
    assert code == 0
    summary = _load(tmp_path / "out" / "summary.json")
    assert sorted((row["input"], row["dir"]) for row in summary["apps"]) == [("a.XAPK", "a"), ("b.apk", "b"), ("explicit.bin", "explicit.bin")]
    assert summary["skipped_inputs"] == [{"folder": str(folder), "symlinks": 2, "not_regular": 2, "other_files": 1}]
    assert [Path(call["apk"]).name for call in _calls(stub)] == ["a.XAPK", "b.apk", "explicit.bin"]
    assert "2 symlinks, 2 other entries, 1 files not named" in (tmp_path / "out" / "summary.md").read_text()


def test_missing_or_non_regular_inputs_are_usage_errors_and_write_nothing(tmp_path: Path, stub: Path) -> None:
    os.mkfifo(tmp_path / "fifo.apk")
    for argument in (tmp_path / "missing.apk", tmp_path / "fifo.apk", tmp_path / "empty"):
        if argument.name == "empty":
            argument.mkdir()
        assert batch.main([str(argument), "--output-dir", str(tmp_path / "out")]) == batch.EXIT_USAGE
    assert not (tmp_path / "out").exists() and not _calls(stub)


def test_hostile_file_names_stay_inside_the_batch_dir_and_out_of_the_markup(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    hostile = ["..apk", ".hidden.apk", "-rf.apk", "a\nb|c.apk", "\u202ekpa.exe.apk", "=HYPERLINK(1).apk", "x" * 240 + ".apk"]
    for name in hostile:
        _apk(folder, name)
    out = tmp_path / "out"
    assert batch.main([str(folder), "--output-dir", str(out)]) == 0
    dirs = sorted(path.name for path in out.iterdir() if path.is_dir())
    assert dirs == sorted(slot["dir"] for slot in _load(out / "summary.json")["apps"]) and len(dirs) == len(hostile)
    assert all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", name) for name in dirs)
    assert {Path(call["out"]).parent for call in _calls(stub)} == {out}
    markdown = (out / "summary.md").read_text()
    assert "\u202e" not in markdown and "\\u202e" in markdown
    assert "a\\\\x0ab\\|c.apk" in markdown  # newline escaped, pipe escaped: the row stays one table row
    table = [line for line in markdown.splitlines() if line.startswith("| ")]
    assert len({line.count(" | ") for line in table[: len(hostile) + 1]}) == 1
    summary_inputs = {row["input"] for row in _load(out / "summary.json")["apps"]}
    assert set(hostile) == summary_inputs  # the JSON keeps the real names


def test_csv_cells_cannot_start_formulas(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "=cmd.apk", findings=[["P1", "high", "R-1", "-sources/x.java", 3]])
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == 0
    row = next(csv.DictReader(io.StringIO((out / "findings.csv").read_text())))
    assert row["input"] == "'=cmd.apk" and row["location"] == "'-sources/x.java:3"


# Outcomes, rows and exit codes.


FINDINGS = [["P2", "medium", "MST-NET-001", "AndroidManifest.xml", 1], ["P1", "high", "MST-DATAFLOW-001", "sources/a/B.java", 10],
            ["P3", "low", "MST-RANDOM-001", "resources/res/x.xml", 4], ["P2", "high", "MST-LOG-001", "sources/../../etc/passwd", 1]]


def test_rows_come_from_the_manifest_and_findings(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "good.apk", findings=FINDINGS, package="com.good")
    _apk(folder, "partial.apk", "incomplete", findings=FINDINGS[:1])
    _apk(folder, "obfuscan.apk", findings=[["P2", "high", "OBS-SECRET-KEY", "sources/a/K.java", 2]], artifact="artifact:obfuscan-secrets:raw")
    out = tmp_path / "out"
    assert batch.main([str(folder), "--keep-sources", "--output-dir", str(out)]) == 0
    summary = _load(out / "summary.json")
    rows = {row["dir"]: row for row in summary["apps"]}
    assert [row["dir"] for row in summary["apps"]] == ["partial", "good", "obfuscan"]  # incomplete first
    good = rows["good"]
    assert good == {
        "input": "good.apk", "input_path": str(folder / "good.apk"), "dir": "good", "status": "complete", "exit_code": 0,
        "options": ["--keep-sources"],
        "terminal_state": "completed_review_required", "complete": True, "gaps": [], "failure_reason": None,
        "package": "com.good", "version_name": "1.0", "version_code": "7", "dataflow_enabled": False, "strict_tools": False,
        "sources_kept": True, "report": "good/report.md", "findings_total": 4,
        "by_priority": {"P1": 1, "P2": 2, "P3": 1}, "by_severity": {"critical": 0, "high": 2, "medium": 1, "low": 1, "info": 0},
    }
    assert rows["partial"]["status"] == "incomplete" and rows["partial"]["gaps"] == ["decompile-analysis:jadx_unavailable"]
    locations = {(item["app"], item["rule_id"]): item["location"] for item in summary["findings"]}
    assert locations == {
        ("good", "MST-DATAFLOW-001"): "good/decompiled/sources/a/B.java:10",
        ("good", "MST-NET-001"): "AndroidManifest.xml:1",  # aapt's line, not the kept tree's
        ("good", "MST-RANDOM-001"): "good/decompiled/resources/res/x.xml:4",
        ("good", "MST-LOG-001"): "sources/../../etc/passwd:1",  # never points outside the kept tree
        ("partial", "MST-NET-001"): "AndroidManifest.xml:1",
        ("obfuscan", "OBS-SECRET-KEY"): "sources/a/K.java:2",  # apk-obfuscan paths are its own
    }
    # Equal scores: severity, then app and rule.
    assert [(item["priority"], item["app"], item["rule_id"]) for item in summary["findings"]] == [
        ("P1", "good", "MST-DATAFLOW-001"), ("P2", "good", "MST-LOG-001"), ("P2", "obfuscan", "OBS-SECRET-KEY"),
        ("P2", "good", "MST-NET-001"), ("P2", "partial", "MST-NET-001"), ("P3", "good", "MST-RANDOM-001"),
    ]


def test_findings_are_ordered_by_tier_then_score_then_severity_across_apps(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "aaa.apk", findings=[["P2", "critical", "R-LOW", "sources/A.java", 1, 3.5],
                                      ["P2", "info", "R-TIE", "sources/A.java", 2, 6.0],
                                      ["P1", "low", "R-P1", "sources/A.java", 3, 2.0],
                                      ["P2", "high", "R-NONE", "sources/A.java", 4, "absent"],
                                      ["P2", "high", "R-NAN", "sources/A.java", 5, float("nan")]])
    _apk(folder, "zzz.apk", findings=[["P2", "low", "R-HIGH", "sources/Z.java", 1, 9.25],
                                      ["P2", "medium", "R-TIE", "sources/Z.java", 2, 6.0],
                                      ["P3", "critical", "R-P3", "sources/Z.java", 3, 9.9]])
    out = tmp_path / "out"
    assert batch.main([str(folder), "--output-dir", str(out)]) == 0
    summary = _load(out / "summary.json")
    expected = [
        ("P1", 2.0, "aaa", "R-P1"),
        ("P2", 9.25, "zzz", "R-HIGH"),  # the higher score wins over the alphabetically first app
        ("P2", 6.0, "zzz", "R-TIE"),    # equal scores: medium before info
        ("P2", 6.0, "aaa", "R-TIE"),
        ("P2", 3.5, "aaa", "R-LOW"),
        ("P2", None, "aaa", "R-NAN"),   # no usable score: last in its tier
        ("P2", None, "aaa", "R-NONE"),
        ("P3", 9.9, "zzz", "R-P3"),     # a tier is never crossed
    ]
    assert [(item["priority"], item["score"], item["app"], item["rule_id"]) for item in summary["findings"]] == expected
    rows = list(csv.DictReader(io.StringIO((out / "findings.csv").read_text())))
    assert [(row["priority"], row["score"], row["app"], row["rule_id"]) for row in rows] == [
        (tier, "" if score is None else str(score), app, rule) for tier, score, app, rule in expected]
    table = [line for line in (out / "summary.md").read_text().splitlines() if re.match(r"\| P\d \|", line)]
    assert [line.split(" | ")[1] for line in table] == ["2.0", "9.25", "6.0", "6.0", "3.5", "–", "–", "9.9"]
    assert [line.split(" | ")[4] for line in table] == [rule for *_, rule in expected]


def test_without_kept_sources_locations_are_the_findings_paths(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "good.apk", findings=FINDINGS)
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(tmp_path / "out")]) == 0
    summary = _load(tmp_path / "out" / "summary.json")
    assert summary["apps"][0]["sources_kept"] is False
    assert sorted(item["location"] for item in summary["findings"]) == sorted(f"{path}:{line}" for *_, path, line in FINDINGS)


def test_a_killed_app_gets_a_row_and_the_batch_goes_on(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "a-killed.apk", "killed")
    _apk(folder, "b-crash.apk", "crash")
    _apk(folder, "c-good.apk", findings=FINDINGS[:1])
    out = tmp_path / "out"
    assert batch.main([str(folder), "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    rows = {row["dir"]: row for row in _load(out / "summary.json")["apps"]}
    assert rows["a-killed"]["status"] == "no_manifest" and rows["a-killed"]["exit_code"] == -signal.SIGKILL
    assert rows["a-killed"]["findings_total"] is None and rows["a-killed"]["terminal_state"] is None
    assert rows["b-crash"]["status"] == "no_manifest" and rows["b-crash"]["exit_code"] == 1
    assert "RuntimeError: stub crash" in (out / "b-crash" / batch.CLI_LOG).read_text()
    assert rows["c-good"]["status"] == "complete"
    markdown = (out / "summary.md").read_text()
    assert markdown.splitlines()[2].startswith("**2 of 3 apps need attention: 2 without run_manifest.json.**")
    assert "| **NO MANIFEST** | a-killed |" in markdown and "killed by signal 9" not in markdown
    assert "a-killed: no readable run_manifest.json (exit code -9)" in markdown


@pytest.mark.parametrize(("modes", "flags", "expected"), [
    (["complete", "incomplete"], [], 0),
    (["complete", "incomplete"], ["--require-complete"], batch.EXIT_BATCH_INCOMPLETE),
    (["complete", "complete"], ["--require-complete"], 0),
    (["complete", "failed"], [], batch.EXIT_BATCH_FAILED),
    (["complete", "rejected"], [], batch.EXIT_BATCH_FAILED),
    (["complete", "killed"], [], batch.EXIT_BATCH_FAILED),
    (["incomplete", "failed"], ["--require-complete"], batch.EXIT_BATCH_FAILED),
])
def test_batch_exit_codes(tmp_path: Path, stub: Path, modes: list[str], flags: list[str], expected: int) -> None:
    for index, mode in enumerate(modes):
        _apk(tmp_path / "in", f"app{index}.apk", mode)
    assert batch.main([str(tmp_path / "in"), *flags, "--output-dir", str(tmp_path / "out")]) == expected


def test_exit_codes_are_distinct_from_the_single_app_codes() -> None:
    single = {0, 1, 2, EXIT_INPUT_REJECTED, EXIT_OUTPUT_CONFLICT, EXIT_INCOMPLETE}
    assert batch.EXIT_BATCH_FAILED not in single and batch.EXIT_BATCH_INCOMPLETE not in single
    assert (batch.EXIT_BATCH_FAILED, batch.EXIT_BATCH_INCOMPLETE) == (6, 7)


def test_failed_and_rejected_rows_and_the_require_complete_child_code(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "f.apk", "failed")
    _apk(folder, "r.apk", "rejected")
    _apk(folder, "i.apk", "incomplete")
    out = tmp_path / "out"
    assert batch.main([str(folder), "--require-complete", "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    rows = {row["dir"]: row for row in _load(out / "summary.json")["apps"]}
    assert (rows["f"]["status"], rows["f"]["exit_code"], rows["f"]["gaps"]) == ("failed", 1, ["run:run_failed"])
    assert (rows["r"]["status"], rows["r"]["exit_code"]) == ("rejected", 3)
    assert (rows["i"]["status"], rows["i"]["exit_code"]) == ("incomplete", 5)
    assert [row["dir"] for row in _load(out / "summary.json")["apps"]] == ["f", "r", "i"]


def test_findings_that_do_not_match_the_manifest_digest_are_not_read(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "a.apk", findings=FINDINGS)
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == 0
    findings = out / "a" / "findings.json"
    findings.write_text(findings.read_text().replace("MST-NET-001", "MST-NET-999"))
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    summary = _load(out / "summary.json")
    assert summary["apps"][0]["status"] == "findings_unreadable" and summary["findings"] == []


def test_options_pass_through_and_the_batch_owns_output_dir(tmp_path: Path, stub: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _apk(tmp_path / "in", "a.apk")
    monkeypatch.chdir(tmp_path)  # rules/... resolves against the checkout, as in the CLI
    out = tmp_path / "out"
    flags = ["--enable-dataflow", "--strict-tools", "--keep-sources", "--require-complete", "--profile", "finance",
             "--rule-family", "crypto", "--rule-family", "network", "--rule-pack", "rules/rule-pack-v1.json",
             "--dataflow-source-sink-profile=-odd"]
    assert batch.main([str(tmp_path / "in" / "a.apk"), *flags, "--output-dir", str(out)]) == 0
    (call,) = _calls(stub)
    assert call["args"] == [
        str(tmp_path / "in" / "a.apk"), "--output-dir", str(out / "a"),
        f"--rule-pack={REPO_ROOT / 'rules' / 'rule-pack-v1.json'}", "--profile=finance", "--dataflow-source-sink-profile=-odd",
        "--rule-family=crypto", "--rule-family=network",
        "--enable-dataflow", "--strict-tools", "--keep-sources", "--require-complete",
    ]
    assert _load(out / "summary.json")["options"] == call["args"][3:] == _load(out / "a" / batch.RUN_RECORD)["options"]


def test_path_options_that_resolve_nowhere_are_usage_errors(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "a.apk")
    for flag in ("--rule-pack", "--exploitability-policy", "--workflow", "--schema"):
        code = batch.main([str(tmp_path / "in"), flag, str(tmp_path / "nope.json"), "--output-dir", str(tmp_path / "out")])
        assert code == batch.EXIT_USAGE
    assert not (tmp_path / "out").exists() and not _calls(stub)


def test_relative_inputs_are_passed_as_absolute_paths(tmp_path: Path, stub: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _apk(tmp_path, "-dash.apk")
    monkeypatch.chdir(tmp_path)
    assert batch.main(["./-dash.apk", "--output-dir", "out"]) == 0
    assert _calls(stub)[0]["apk"] == str(tmp_path / "-dash.apk")


def test_every_single_app_option_is_passed_through_or_owned() -> None:
    def options(module: str) -> set[str]:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "COLUMNS": "400"}
        text = subprocess.run([sys.executable, "-m", module, "--help"], env=env, capture_output=True, text=True, check=True).stdout
        return set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", text))

    # --obfuscan-command takes any number of tokens, which would swallow the batch's inputs.
    assert options("maestroid.cli") - {"--obfuscan-command"} == options("maestroid.batch")


def test_profiles_match_the_cli() -> None:
    from maestroid.cli import PROFILE_TO_POLICY

    assert tuple(sorted(PROFILE_TO_POLICY)) == batch.PROFILES


def test_the_batch_does_not_import_the_pipeline() -> None:
    script = "import json, sys, maestroid.batch; print(json.dumps(sorted(m for m in sys.modules if m.startswith('maestroid'))))"
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    loaded = json.loads(subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True).stdout)
    assert not [name for name in loaded if name.startswith(("maestroid.skills", "maestroid.cli", "maestroid.workflow_engine", "maestroid.registry"))]


# Resume.


def test_resume_skips_finished_apps_and_reruns_interrupted_ones(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    _apk(folder, "a.apk", findings=FINDINGS[:2])
    _apk(folder, "b.apk", "killed", once=str(tmp_path / "b-once"), then="complete")
    _apk(folder, "c.apk", "incomplete")
    out = tmp_path / "out"
    assert batch.main([str(folder), "--keep-sources", "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    first_a = (out / "a" / "run_manifest.json").stat().st_mtime_ns
    assert not (out / "b" / "run_manifest.json").exists() and (out / "b" / "findings.json").read_text() == "{"
    assert len(_calls(stub)) == 3

    assert batch.main([str(folder), "--keep-sources", "--output-dir", str(out)]) == 0
    assert [Path(call["apk"]).name for call in _calls(stub)[3:]] == ["b.apk"]  # a and c skipped, b rerun
    assert (out / "a" / "run_manifest.json").stat().st_mtime_ns == first_a
    aside = out / "b~interrupted-1"
    assert (aside / "findings.json").read_text() == "{"
    assert _load(aside / batch.RUN_RECORD) == {"exit_code": -9, "options": ["--keep-sources"]}
    assert (out / "b" / "decompiled").is_dir()  # --keep-sources into a fresh directory: no exit-4 refusal
    summary = _load(out / "summary.json")
    assert {row["dir"]: row["status"] for row in summary["apps"]} == {"a": "complete", "b": "complete", "c": "incomplete"}
    assert {row["dir"]: row["exit_code"] for row in summary["apps"]} == {"a": 0, "b": 0, "c": 0}
    assert "b~interrupted-1" not in json.dumps(summary)

    # Nothing left to run: the same summary, byte for byte.
    before = _summary_bytes(out)
    assert batch.main([str(folder), "--keep-sources", "--output-dir", str(out)]) == 0
    assert len(_calls(stub)) == 4 and _summary_bytes(out) == before
    log = (out / batch.BATCH_LOG).read_text()
    assert "a (a.apk): already ran (complete), skipped" in log and "moved it aside to b~interrupted-1" in log


def test_a_second_interruption_gets_the_next_suffix(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "a.apk", "killed")
    out = tmp_path / "out"
    for _ in range(3):
        assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    assert sorted(path.name for path in out.iterdir() if path.is_dir()) == ["a", "a~interrupted-1", "a~interrupted-2"]


def test_resume_never_takes_another_files_results(tmp_path: Path, stub: Path) -> None:
    out = tmp_path / "out"
    first = _apk(tmp_path / "one", "app.apk", package="com.one")
    assert batch.main([str(first), "--output-dir", str(out)]) == 0
    # Another file with the same name, and the first file updated in place: neither reuses app/.
    second = _apk(tmp_path / "two", "app.apk", package="com.two")
    assert batch.main([str(second), "--output-dir", str(out)]) == 0
    assert _load(out / "summary.json")["apps"][0]["dir"] == "app-2"
    _apk(tmp_path / "one", "app.apk", package="com.one.updated")
    assert batch.main([str(first), "--output-dir", str(out)]) == 0
    row = _load(out / "summary.json")["apps"][0]
    assert (row["dir"], row["package"]) == ("app-3", "com.one.updated")
    assert _load(out / "app" / "findings.json")["apk"]["package_name"] == "com.one"
    # A file where the directory would go, or a folder the batch did not create, is left alone.
    (out / "other").write_text("mine")
    (out / "unpacked").mkdir()
    (out / "unpacked" / "notes.txt").write_text("mine")
    _apk(tmp_path / "three", "other.apk")
    _apk(tmp_path / "three", "unpacked.xapk")
    assert batch.main([str(tmp_path / "three"), "--output-dir", str(out)]) == 0
    assert (out / "other").read_text() == "mine" and (out / "other-2" / "run_manifest.json").exists()
    assert (out / "unpacked" / "notes.txt").read_text() == "mine" and (out / "unpacked-2" / "run_manifest.json").exists()
    assert not list(out.glob("*~interrupted-*"))


def test_resuming_with_other_options_warns_and_records_them(tmp_path: Path, stub: Path, capsys: pytest.CaptureFixture,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    _apk(tmp_path / "in", "a.apk")
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--profile", "default", "--output-dir", str(out)]) == 0
    capsys.readouterr()
    assert batch.main([str(tmp_path / "in"), "--profile", "finance", "--rule-family", "crypto", "--output-dir", str(out)]) == 0
    assert "Warning: a ran with options: --profile=default; move it out of the batch directory" in capsys.readouterr().err
    summary = _load(out / "summary.json")
    assert summary["options"] == ["--profile=finance", "--rule-family=crypto"] and summary["apps"][0]["options"] == ["--profile=default"]
    assert "- Warning: 1 apps ran with other options in an earlier invocation: a;" in (out / "summary.md").read_text()

    # --require-complete changes only the exit code; a path given another way is the same file. Neither is a mismatch.
    rules = tmp_path / "rules.json"
    rules.write_text("{}")
    _apk(tmp_path / "in2", "b.apk")
    monkeypatch.chdir(tmp_path)
    assert batch.main([str(tmp_path / "in2"), "--rule-pack", "rules.json", "--output-dir", str(tmp_path / "out2")]) == 0
    capsys.readouterr()
    assert batch.main([str(tmp_path / "in2"), "--rule-pack", str(rules), "--require-complete", "--output-dir", str(tmp_path / "out2")]) == 0
    assert "Warning" not in capsys.readouterr().err and "Warning" not in (tmp_path / "out2" / "summary.md").read_text()


def test_a_failure_reason_marks_a_failed_run_whatever_the_terminal_state(tmp_path: Path, stub: Path) -> None:
    _apk(tmp_path / "in", "a.apk", "blocked")
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == batch.EXIT_BATCH_FAILED
    row = _load(out / "summary.json")["apps"][0]
    assert (row["status"], row["terminal_state"]) == ("failed", "blocked_policy_violation")
    assert "Workflow did not produce findings payload. Move a out of the batch directory to rerun it." in (out / "summary.md").read_text()


def test_names_of_the_batch_files_and_their_partial_copies_never_break_the_summary(tmp_path: Path, stub: Path) -> None:
    names = ["summary.json.apk", "summary.json.partial.apk", "summary.json~partial.apk", "findings.csv.partial.apk",
             "summary.md.partial.xapk", "SUMMARY.MD.apk", ".batch.lock.apk"]
    for name in names:
        _apk(tmp_path / "in", name)
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == 0
    dirs = {row["input"]: row["dir"] for row in _load(out / "summary.json")["apps"]}
    assert dirs["SUMMARY.MD.apk"] == "SUMMARY.MD-2" and dirs[".batch.lock.apk"] == "batch.lock"
    assert dirs["summary.json~partial.apk"] == "summary.json_partial"
    assert all((out / name).is_file() for name in (batch.SUMMARY_JSON, batch.SUMMARY_MD, batch.FINDINGS_CSV, batch.LOCK_NAME))


def test_a_second_invocation_is_refused_while_the_batch_dir_is_in_use(tmp_path: Path, stub: Path) -> None:
    import fcntl

    _apk(tmp_path / "in", "a.apk")
    out = tmp_path / "out"
    out.mkdir()
    with open(out / batch.LOCK_NAME, "w") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX)
        assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == batch.EXIT_USAGE
    assert not _calls(stub) and not (out / "a").exists()
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == 0



def _sleeping_batch(tmp_path: Path, ignore: tuple[int, ...]) -> tuple[subprocess.Popen, str, Path, int]:
    script = tmp_path / "stub_cli.py"
    script.write_text(STUB_CLI, encoding="utf-8")
    _apk(tmp_path / "in", "a.apk", "sleep", once=str(tmp_path / "a-once"), then="complete")
    out = tmp_path / "out"
    runner = (f"import sys; from maestroid import batch; batch.CHILD_COMMAND = (sys.executable, {str(script)!r}); "
              f"sys.exit(batch.main([{str(tmp_path / 'in')!r}, '--output-dir', {str(out)!r}]))")

    def ignored() -> None:
        for sig in ignore:
            signal.signal(sig, signal.SIG_IGN)

    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    process = subprocess.Popen([sys.executable, "-c", runner], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, preexec_fn=ignored)
    pid_file = out / "a" / "stub.pid"
    deadline = time.monotonic() + 30
    while not pid_file.exists() or not pid_file.read_text():
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    return process, runner, out, int(pid_file.read_text())


def test_under_nohup_a_hangup_does_not_stop_the_batch(tmp_path: Path) -> None:
    process, _, out, child = _sleeping_batch(tmp_path, (signal.SIGHUP,))
    process.send_signal(signal.SIGHUP)
    time.sleep(1)
    assert process.poll() is None
    os.kill(child, 0)  # the app run goes on too
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=50) == batch.EXIT_INTERRUPTED


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP], ids=["SIGTERM", "SIGHUP"])
def test_a_stop_signal_stops_the_running_app_and_resume_finishes_it(tmp_path: Path, sig: int) -> None:
    # Started with SIGINT ignored, as a script's "cmd &" does: the app run must still get a working SIGINT.
    process, runner, out, child = _sleeping_batch(tmp_path, (signal.SIGINT,))
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    sent = time.monotonic()
    process.send_signal(sig)
    assert process.wait(timeout=50) == batch.EXIT_INTERRUPTED
    assert time.monotonic() - sent < 20  # stopped by SIGINT, not the SIGKILL after the 60 s grace
    stderr = process.stderr.read()
    assert "Stopping the run in a (up to 60 s)" in stderr and "batch interrupted; run the same command again to resume" in stderr
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)
    assert not (out / "summary.json").exists() and not (out / "a" / batch.RUN_RECORD).exists()

    resumed = subprocess.run([sys.executable, "-c", runner], env=env, capture_output=True, text=True, timeout=60)
    assert resumed.returncode == 0, resumed.stderr
    assert (out / "a~interrupted-1" / "stub.pid").exists()
    assert _load(out / "summary.json")["apps"][0]["status"] == "complete"


# Determinism.


def test_summary_is_byte_identical_under_any_hash_seed(tmp_path: Path, stub: Path) -> None:
    folder = tmp_path / "in"
    for index in range(6):
        findings = [[tier, severity, f"MST-{rule}-00{index % 3}", f"sources/p{index}/C{n}.java", n + 1, 5.0 + (index * n % 3) / 4]
                    for n, (tier, severity, rule) in enumerate([("P2", "high", "B"), ("P1", "low", "A"), ("P2", "high", "A"), ("P3", "info", "C")])]
        _apk(folder, f"app{index}.apk", "incomplete" if index % 2 else "complete", findings=findings)
    _apk(folder, "dead.apk", "killed")
    _apk(folder, "rej.apk", "rejected")
    out = tmp_path / "out"
    batch.main([str(folder), "--keep-sources", "--output-dir", str(out)])
    outputs = []
    for seed in ("0", "1", "4242"):
        # Resuming into the same directory: everything that ran is skipped, the summary is rebuilt from disk. The
        # killed app reruns (and dies again), which must not change the summary either.
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "PYTHONHASHSEED": seed}
        runner = (f"import sys; from maestroid import batch; batch.CHILD_COMMAND = (sys.executable, {str(tmp_path / 'stub_cli.py')!r}); "
                  f"sys.exit(batch.main([{str(folder)!r}, '--keep-sources', '--output-dir', {str(out)!r}]))")
        completed = subprocess.run([sys.executable, "-c", runner], env=env, capture_output=True, text=True, check=False)
        assert completed.returncode == batch.EXIT_BATCH_FAILED, completed.stderr
        outputs.append(_summary_bytes(out))
    assert outputs[0] == outputs[1] == outputs[2]
    summary = _load(out / "summary.json")
    assert len(summary["findings"]) == 24
    assert not re.search(rb"\d{4}-\d\d-\d\dT\d\d:\d\d|\d+\.\ds\b", b"".join(outputs[0].values()))


def test_summary_md_shows_the_first_50_findings(tmp_path: Path, stub: Path) -> None:
    findings = [["P2", "medium", f"MST-R-{n:03d}", f"sources/C{n}.java", 1] for n in range(60)]
    _apk(tmp_path / "in", "big.apk", findings=findings)
    out = tmp_path / "out"
    assert batch.main([str(tmp_path / "in"), "--output-dir", str(out)]) == 0
    markdown = (out / "summary.md").read_text()
    assert "The first 50 of 60 findings, by priority, then exploitability score and severity" in markdown
    assert "MST-R-049" in markdown and "MST-R-050" not in markdown
    assert len(list(csv.DictReader(io.StringIO((out / "findings.csv").read_text())))) == 60
    assert len(_load(out / "summary.json")["findings"]) == 60


def test_render_is_a_pure_function_of_the_rows() -> None:
    row = {"input": "a.apk", "input_path": "/x/a.apk", "dir": "a", "status": "complete", "exit_code": 0,
           "terminal_state": "completed_review_required", "complete": True, "gaps": [], "failure_reason": None,
           "options": [], "package": "com.a", "version_name": "1", "version_code": "1", "dataflow_enabled": True, "strict_tools": False,
           "sources_kept": False, "report": "a/report.md", "findings_total": 0,
           "by_priority": {"P1": 0, "P2": 0, "P3": 0}, "by_severity": {name: 0 for name in batch.SEVERITIES}}
    summary = batch.build_summary([row], [], [], [])
    assert batch.render_markdown(summary).splitlines()[2] == "All 1 apps ran completely."
    assert batch.render_json(summary) == batch.render_json(batch.build_summary([dict(row)], [], [], []))


# The real CLI without external tools, so CI checks what the batch reads from it.


def _tool_free_batch(tmp_path: Path, *args: str) -> tuple[subprocess.CompletedProcess, Path]:
    # Every tool at a missing path and an empty PATH, so no distro-packaged aapt, apksigner or jadx is found.
    empty = tmp_path / "empty-path"
    empty.mkdir(exist_ok=True)
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update({name: str(tmp_path / "missing" / name) for name in TOOL_VARS},
               PATH=str(empty), PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="0")
    out = tmp_path / "out"
    completed = subprocess.run([sys.executable, "-m", "maestroid.batch", *args, "--output-dir", str(out)],
                               cwd=tmp_path, env=env, capture_output=True, text=True, check=False)
    return completed, out


def test_real_cli_rejected_input_and_tool_free_incomplete_run(tmp_path: Path) -> None:
    notes = tmp_path / "in" / "notes.apk"
    notes.parent.mkdir()
    notes.write_text("not an apk\n")
    shutil.copyfile(REPO_ROOT / "sample.apk", tmp_path / "in" / "sample.apk")
    completed, out = _tool_free_batch(tmp_path, str(tmp_path / "in"), "--enable-dataflow")
    assert completed.returncode == batch.EXIT_BATCH_FAILED, completed.stderr
    rows = {row["dir"]: row for row in _load(out / "summary.json")["apps"]}
    assert (rows["notes"]["status"], rows["notes"]["exit_code"]) == ("rejected", EXIT_INPUT_REJECTED)
    assert rows["notes"]["failure_reason"].startswith("input_rejected:") and rows["notes"]["gaps"] == ["run:run_failed"]
    sample = rows["sample"]
    manifest = _load(out / "sample" / "run_manifest.json")
    assert (sample["status"], sample["exit_code"], sample["complete"]) == ("incomplete", 0, False)
    assert "decompile-analysis:jadx_unavailable" in sample["gaps"] and sample["gaps"] == gap_strings(manifest["completeness"])
    assert sample["findings_total"] == _load(out / "sample" / "findings.json")["summary"]["total_findings"]
    assert sample["dataflow_enabled"] is True and sample["options"] == ["--enable-dataflow"]

    before = _summary_bytes(out)
    again, _ = _tool_free_batch(tmp_path, str(tmp_path / "in"), "--enable-dataflow")
    assert again.returncode == batch.EXIT_BATCH_FAILED
    assert "already ran (incomplete), skipped" in again.stderr and "already ran (rejected), skipped" in again.stderr
    assert _summary_bytes(out) == before


# Live tools: the real CLI on the test app.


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
        pytest.skip(f"live batch needs {', '.join(missing)} (set them or put the tools on PATH)")
    return {name: str(value) for name, value in tools.items()}


def _live_batch(tmp_path: Path, tools: dict[str, str], *args: str, drop: tuple[str, ...] = ()) -> tuple[subprocess.CompletedProcess, Path]:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update({name: value for name, value in tools.items() if name not in drop}, PYTHONPATH=str(REPO_ROOT / "src"))
    env["PATH"] = os.pathsep.join(entry for entry in env.get("PATH", "").split(os.pathsep)
                                  if not any((Path(entry) / name).exists() for name in ("jadx", "aapt", "aapt2", "apksigner", "apkanalyzer")))
    if "JADX_BIN" in drop:
        env["JADX_BIN"] = str(tmp_path / "missing" / "jadx")
    out = tmp_path / "out"
    completed = subprocess.run([sys.executable, "-m", "maestroid.batch", *args, "--output-dir", str(out)],
                               cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False)
    return completed, out


def test_live_batch_of_the_test_app_apk_and_xapk(scan_tools: dict[str, str], tmp_path: Path) -> None:
    completed, out = _live_batch(tmp_path, scan_tools, str(TEST_APK), str(TEST_XAPK), "--enable-dataflow", "--strict-tools",
                                 "--keep-sources", "--require-complete")
    assert completed.returncode == 0, completed.stderr
    summary = _load(out / "summary.json")
    rows = {row["dir"]: row for row in summary["apps"]}
    assert {name: row["input"] for name, row in rows.items()} == {"maestroid-testapp": TEST_APK.name, "maestroid-testapp-2": TEST_XAPK.name}
    for name, row in rows.items():
        findings = _load(out / name / "findings.json")
        assert (row["status"], row["exit_code"], row["complete"], row["sources_kept"]) == ("complete", 0, True, True)
        assert row["package"] == findings["apk"]["package_name"] == "com.maestroid.testapp"
        assert row["findings_total"] == findings["summary"]["total_findings"] > 0
        assert row["by_priority"] == findings["summary"]["by_priority"] and row["by_severity"] == {
            key: findings["summary"]["by_severity"][key] for key in batch.SEVERITIES}
    kept = [item for item in summary["findings"] if item["in_kept_sources"]]
    assert len(kept) >= 26  # 13 per app resolve in the kept tree (test_keep_sources)
    for item in kept:
        assert (out / item["location"].rsplit(":", 1)[0]).is_file(), item
    assert all(item["location"].startswith("AndroidManifest.xml:") for item in summary["findings"] if not item["in_kept_sources"])
    # Within a tier, the real exploitability scores never increase.
    for before, after in zip(summary["findings"], summary["findings"][1:]):
        if before["priority"] == after["priority"]:
            assert before["score"] >= after["score"], (before, after)
    assert "All 2 apps ran completely." in (out / "summary.md").read_text()
    assert re.search(r"\[1/2\] maestroid-testapp \(maestroid-testapp\.apk\): complete, exit 0, \d+ findings, \d+\.\ds", completed.stderr)


def test_live_rejected_input(scan_tools: dict[str, str], tmp_path: Path) -> None:
    notes = tmp_path / "notes.apk"
    notes.write_text("not an apk\n")
    completed, out = _live_batch(tmp_path, scan_tools, str(notes))
    assert completed.returncode == batch.EXIT_BATCH_FAILED, completed.stderr
    (row,) = _load(out / "summary.json")["apps"]
    assert (row["status"], row["exit_code"], row["terminal_state"]) == ("rejected", EXIT_INPUT_REJECTED, "failed")
    assert row["failure_reason"].startswith("input_rejected:")
    assert "**1 of 1 apps need attention: 1 rejected.**" in (out / "summary.md").read_text()


@pytest.mark.parametrize(("flags", "expected_exit", "child_exit"), [([], 0, 0), (["--require-complete"], batch.EXIT_BATCH_INCOMPLETE, EXIT_INCOMPLETE)])
def test_live_degraded_run_is_incomplete(scan_tools: dict[str, str], tmp_path: Path, flags: list[str], expected_exit: int, child_exit: int) -> None:
    completed, out = _live_batch(tmp_path, scan_tools, str(TEST_APK), *flags, drop=("JADX_BIN",))
    assert completed.returncode == expected_exit, completed.stderr
    (row,) = _load(out / "summary.json")["apps"]
    assert (row["status"], row["exit_code"], row["complete"]) == ("incomplete", child_exit, False)
    assert "decompile-analysis:jadx_unavailable" in row["gaps"]
    assert row["gaps"] == gap_strings(_load(out / "maestroid-testapp" / "run_manifest.json")["completeness"])
    assert "**1 of 1 apps need attention: 1 incomplete.**" in (out / "summary.md").read_text()
