"""Scan several APKs with the single-app CLI and summarize the results (`maestroid-batch`).

Every input runs `python -m maestroid.cli` in its own subprocess, one after another (jadx can use most of system
memory on a large app), so a crash, an out-of-memory kill or a jadx timeout ends only that app's process and every app
gets a fresh process and jadx run. The pipeline is never imported here.

Layout of the batch output directory:

    <batch-out>/<app>/          the single-app outputs, plus cli-output.log (the CLI's stdout and stderr) and
                                batch-run.json (its exit code)
    <batch-out>/summary.md      apps table and the top findings
    <batch-out>/summary.json    every app, every finding, the input to directory mapping
    <batch-out>/findings.csv    every finding
    <batch-out>/batch.log       per-app wall time, appended by every invocation

The summary is built only from each app's run_manifest.json and findings.json and the CLI's exit code, never from
report.md or stderr, and holds no timestamps or durations: the same per-app outputs give the same bytes. A per-app
directory with a run_manifest.json for the same input file (by SHA-256) is skipped when the batch runs again; one
the batch created (it holds cli-output.log) without a manifest is an interrupted run, renamed aside and run again.
Nothing is deleted. A lock on <batch-out>/.batch.lock, held by the batch and the app run it started, keeps a second
invocation, or a rerun while an orphaned app run still writes, out of the directory.
"""

from __future__ import annotations

import argparse
import csv
import fcntl
import hashlib
import io
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from maestroid.completeness import gap_strings
from maestroid.kept_sources import KEPT_DIR_NAME, git_ignore_warning

EXIT_USAGE = 2
# After 5 (EXIT_INCOMPLETE), the last single-app code.
EXIT_BATCH_FAILED = 6
EXIT_BATCH_INCOMPLETE = 7
EXIT_INTERRUPTED = 130

# The single-app CLI. -P keeps the current directory off sys.path. Tests replace it with a stub.
CHILD_COMMAND: tuple[str, ...] = (sys.executable, "-P", "-m", "maestroid.cli")
# Kept in step with cli.PROFILE_TO_POLICY (tests compare them); importing cli would import the pipeline.
PROFILES = ("default", "finance", "healthcare", "social")

INPUT_SUFFIXES = (".xapk", ".apk")
SUMMARY_MD = "summary.md"
SUMMARY_JSON = "summary.json"
FINDINGS_CSV = "findings.csv"
BATCH_LOG = "batch.log"
RUN_RECORD = "batch-run.json"
CLI_LOG = "cli-output.log"
# Derived names never start with a dot, so the lock cannot collide with an app directory.
LOCK_NAME = ".batch.lock"
RESERVED_NAMES = frozenset(name.lower() for name in (SUMMARY_MD, SUMMARY_JSON, FINDINGS_CSV, BATCH_LOG))
# Derived names use only these characters, so "~" in a renamed-aside directory or a partial summary can never be a
# derived name.
_UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_MAX_NAME_LENGTH = 100
_ASIDE_MARK = "~interrupted-"
_PARTIAL_MARK = "~partial"
# The CLI's own default paths resolve against its checkout; this module sits at the same depth.
REPO_ROOT = Path(__file__).resolve().parents[2]
_PATH_OPTIONS = ("workflow", "schema", "rule_pack", "exploitability_policy")
_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
_STOP_GRACE_SECONDS = 60
SUMMARY_TOP_FINDINGS = 50
SUMMARY_VERSION = 1
_OBFUSCAN_ARTIFACT = "artifact:obfuscan-secrets:raw"

# Problems first, so they head the apps table.
STATUSES = ("no_manifest", "failed", "rejected", "findings_unreadable", "incomplete", "complete")
RAN_STATUSES = frozenset({"complete", "incomplete"})
_STATUS_LABELS = {
    "no_manifest": "**NO MANIFEST**",
    "failed": "**FAILED**",
    "rejected": "**REJECTED**",
    "findings_unreadable": "**UNREADABLE**",
    "incomplete": "**INCOMPLETE**",
    "complete": "complete",
}
_STATUS_PHRASES = {
    "no_manifest": "without run_manifest.json",
    "failed": "failed",
    "rejected": "rejected",
    "findings_unreadable": "with unreadable findings.json",
    "incomplete": "incomplete",
}
PRIORITIES = ("P1", "P2", "P3")
SEVERITIES = ("critical", "high", "medium", "low", "info")


class _Interrupted(Exception):
    """SIGTERM or SIGHUP to the batch: stop the running app and exit like Ctrl-C."""


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="maestroid-batch",
        description="Run maestroid on several APKs, one subprocess per app, and summarize the results",
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="APK or .xapk files, or folders scanned (not recursively) for regular *.apk and *.xapk files",
    )
    parser.add_argument("--output-dir", type=Path, required=True, help="Batch output directory (one subdirectory per app)")
    passthrough = parser.add_argument_group("single-app options, passed to every run")
    passthrough.add_argument("--workflow", type=Path, default=None)
    passthrough.add_argument("--schema", type=Path, default=None)
    passthrough.add_argument("--rule-pack", type=Path, default=None)
    passthrough.add_argument("--rule-family", action="append", default=None)
    passthrough.add_argument("--exploitability-policy", type=Path, default=None)
    passthrough.add_argument("--profile", choices=PROFILES, default=None)
    passthrough.add_argument("--dataflow-source-sink-profile", default=None)
    for flag in ("--enable-dataflow", "--enable-obfuscan-secrets", "--allow-network", "--strict-tools", "--keep-sources", "--require-complete"):
        passthrough.add_argument(flag, action="store_true")
    return parser.parse_args(argv)


def passthrough_args(args: argparse.Namespace) -> list[str]:
    """The single-app arguments every run gets, in a fixed order. Values as --flag=value, so none is read as an option;
    paths resolved as the CLI resolves them, so the options an app ran with compare across invocations."""
    result: list[str] = []
    for flag, value in (
        ("--workflow", _resolved(args.workflow)),
        ("--schema", _resolved(args.schema)),
        ("--rule-pack", _resolved(args.rule_pack)),
        ("--exploitability-policy", _resolved(args.exploitability_policy)),
        ("--profile", args.profile),
        ("--dataflow-source-sink-profile", args.dataflow_source_sink_profile),
    ):
        if value is not None:
            result.append(f"{flag}={value}")
    for family in args.rule_family or []:
        result.append(f"--rule-family={family}")
    for flag, enabled in (
        ("--enable-dataflow", args.enable_dataflow),
        ("--enable-obfuscan-secrets", args.enable_obfuscan_secrets),
        ("--allow-network", args.allow_network),
        ("--strict-tools", args.strict_tools),
        ("--keep-sources", args.keep_sources),
        ("--require-complete", args.require_complete),
    ):
        if enabled:
            result.append(flag)
    return result


def comparable_options(options: list[str]) -> list[str]:
    """Options that change an app's outputs: --require-complete changes only the CLI's exit code."""
    return [option for option in options if option != "--require-complete"]


def _resolved(path: Path | None) -> Path | None:
    # cli._resolve_cli_path: as given (against the current directory), else against the checkout.
    if path is None or path.is_absolute():
        return path
    return (Path.cwd() / path).resolve() if (Path.cwd() / path).exists() else (REPO_ROOT / path).resolve()


def missing_option_paths(args: argparse.Namespace) -> list[str]:
    """Path options that resolve nowhere, as the CLI resolves them (as given, then against its checkout); checked up
    front, since some are only read after jadx ran."""
    missing = []
    for name in _PATH_OPTIONS:
        value = getattr(args, name)
        if value is not None and not value.exists() and (value.is_absolute() or not (REPO_ROOT / value).exists()):
            missing.append(f"--{name.replace('_', '-')} {_visible(str(value))}")
    return missing


# Inputs and per-app directory names.


def collect_inputs(paths: list[Path]) -> tuple[list[str], list[dict[str, Any]]]:
    """Absolute input paths, sorted and unique, and per folder what was skipped. Raises FileNotFoundError."""
    inputs: list[str] = []
    skipped: dict[str, dict[str, Any]] = {}
    for path in paths:
        if not os.path.exists(path):
            raise FileNotFoundError(f"input not found: {_visible(str(path))}")
        if not os.path.isdir(path):
            # Explicit files are taken as given: any name, symlinks followed; but a FIFO or device would hang the run.
            if not os.path.isfile(path):
                raise FileNotFoundError(f"input is neither a regular file nor a folder: {_visible(str(path))}")
            inputs.append(os.path.abspath(path))
            continue
        folder = os.path.abspath(path)
        if folder in skipped:
            continue
        counts = {"folder": folder, "symlinks": 0, "not_regular": 0, "other_files": 0}
        with os.scandir(folder) as entries:
            for entry in sorted(entries, key=lambda item: item.name):
                if entry.is_symlink():
                    counts["symlinks"] += 1
                elif not entry.is_file(follow_symlinks=False):
                    counts["not_regular"] += 1
                elif not entry.name.lower().endswith(INPUT_SUFFIXES):
                    counts["other_files"] += 1
                else:
                    inputs.append(os.path.join(folder, entry.name))
        skipped[folder] = counts
    return sorted(set(inputs)), [skipped[folder] for folder in sorted(skipped)]


def base_dir_name(file_name: str) -> str:
    """A directory name derived from an untrusted file name: [A-Za-z0-9._-] only, no leading dot or dash, no "..",
    at most 100 characters, never empty."""
    stem = file_name
    for suffix in INPUT_SUFFIXES:
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    name = re.sub(r"\.{2,}", ".", _UNSAFE_NAME_CHARS.sub("_", stem))
    name = name.lstrip(".-")[:_MAX_NAME_LENGTH].rstrip(".")
    return name or "app"


def assign_dirs(inputs: list[str], batch_out: Path) -> list[dict[str, str]]:
    """One directory per input, in input order: `{"input", "dir", "state"}` with state free, done or interrupted.

    Collisions (compared case-insensitively, so they also hold on case-insensitive volumes) and reserved names get
    -2, -3, ... in input order. A candidate already on disk is this input's when its run_manifest.json records this
    file's SHA-256 (done), or when the batch created it (cli-output.log) and it has no readable manifest (an
    interrupted run, moved aside before the rerun). One holding another file's run, a directory the batch did not
    create, or anything but a directory is left alone. So a changed input set or an updated APK never reuses another
    file's results, and a folder of the user's is never moved.
    """
    taken: set[str] = set()
    slots = []
    for input_path in inputs:
        base = base_dir_name(os.path.basename(input_path))
        digest: list[str | None] = []
        index = 1
        while True:
            candidate = base if index == 1 else f"{base}-{index}"
            index += 1
            if candidate.lower() in taken or candidate.lower() in RESERVED_NAMES:
                continue
            state = _dir_state(batch_out / candidate, input_path, digest)
            if state != "foreign":
                break
        taken.add(candidate.lower())
        slots.append({"input": input_path, "dir": candidate, "state": state})
    return slots


def _dir_state(path: Path, input_path: str, digest: list[str | None]) -> str:
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return "free"
    if not stat.S_ISDIR(mode):
        return "foreign"
    manifest = _read_json(path / "run_manifest.json")
    if not isinstance(manifest, dict):
        return "interrupted" if _is_regular(path / CLI_LOG) else "foreign"
    if not digest:
        digest.append(_sha256(input_path))
    recorded = (manifest.get("input") or {}).get("sha256") if isinstance(manifest.get("input"), dict) else None
    return "done" if digest[0] is not None and recorded == digest[0] else "foreign"


def move_aside(path: Path) -> str:
    """Rename an interrupted run's directory to <name>~interrupted-<n>, the lowest n free; returns the new name."""
    index = 1
    while os.path.lexists(path.with_name(f"{path.name}{_ASIDE_MARK}{index}")):
        index += 1
    target = path.with_name(f"{path.name}{_ASIDE_MARK}{index}")
    os.rename(path, target)
    return target.name


# Running one app.


def run_app(input_path: str, app_dir: Path, passthrough: list[str], lock_fd: int) -> int:
    """Run the single-app CLI on one input into a new directory; its exit code (negative: killed by that signal)."""
    app_dir.mkdir()
    # An absolute input path never starts with "-", so it cannot be taken for an option; no shell is involved.
    command = [*CHILD_COMMAND, input_path, "--output-dir", str(app_dir), *passthrough]
    with (app_dir / CLI_LOG).open("xb") as log:
        # Its own session: Ctrl-C reaches only the batch, which stops the run itself (below). The lock goes with it,
        # so an orphaned run (the batch killed or hung up) still keeps a rerun out of its directory.
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            pass_fds=(lock_fd,), preexec_fn=_default_sigint,
        )
        try:
            returncode = process.wait()
        except BaseException:
            print(f"Stopping the run in {app_dir.name} (up to {_STOP_GRACE_SECONDS} s)...", file=sys.stderr, flush=True)
            _stop(process)
            raise
    _write_new_json(app_dir / RUN_RECORD, {"exit_code": returncode, "options": passthrough})
    return returncode


def _default_sigint() -> None:
    # A batch started with SIGINT ignored (a script's "cmd &") would pass that on, and _stop's SIGINT would do nothing.
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def _stop(process: subprocess.Popen) -> None:
    # SIGINT first: the CLI's subprocess calls kill jadx and its temporary workspace is removed. Then the whole group.
    # A second Ctrl-C or SIGTERM meanwhile must not cut this short and leave the run orphaned.
    previous = {sig: signal.signal(sig, signal.SIG_IGN) for sig in _STOP_SIGNALS}
    try:
        for sig, grace in ((signal.SIGINT, _STOP_GRACE_SECONDS), (signal.SIGKILL, None)):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                return
            try:
                process.wait(timeout=grace)
                return
            except subprocess.TimeoutExpired:
                continue
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


# Reading one app's outputs.


def read_app(batch_out: Path, input_path: str, dir_name: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The app's summary row and finding rows, from run_manifest.json, findings.json and batch-run.json only."""
    app_dir = batch_out / dir_name
    record = _read_json(app_dir / RUN_RECORD)
    record = record if isinstance(record, dict) else {}
    exit_code = record.get("exit_code")
    options = record.get("options")
    row: dict[str, Any] = {
        "input": os.path.basename(input_path),
        "input_path": input_path,
        "dir": dir_name,
        "status": "no_manifest",
        "exit_code": exit_code if isinstance(exit_code, int) and not isinstance(exit_code, bool) else None,
        # The single-app options it ran with, from batch-run.json; a resumed app keeps those of its own invocation.
        "options": options if isinstance(options, list) and all(isinstance(item, str) for item in options) else None,
        "terminal_state": None,
        "complete": None,
        "gaps": [],
        "failure_reason": None,
        "package": None,
        "version_name": None,
        "version_code": None,
        "dataflow_enabled": None,
        "strict_tools": None,
        "sources_kept": False,
        "report": None,
        "findings_total": None,
        "by_priority": None,
        "by_severity": None,
    }
    manifest = _read_json(app_dir / "run_manifest.json")
    if not isinstance(manifest, dict):
        return row, []
    completeness = manifest.get("completeness") if isinstance(manifest.get("completeness"), dict) else {}
    kept = manifest.get("decompiled_sources")
    row.update(
        terminal_state=_str_or_none(manifest.get("terminal_state")),
        complete=completeness.get("complete") if isinstance(completeness.get("complete"), bool) else None,
        gaps=gap_strings(completeness) if _valid_gaps(completeness) else [],
        failure_reason=_str_or_none(manifest.get("failure_reason")),
        dataflow_enabled=_bool_or_none(manifest.get("dataflow_enabled")),
        strict_tools=_bool_or_none(manifest.get("strict_tools")),
        sources_kept=isinstance(kept, dict) and kept.get("complete") is True and kept.get("path") == KEPT_DIR_NAME,
    )
    artifacts = manifest.get("artifacts") if isinstance(manifest.get("artifacts"), dict) else {}
    if isinstance(artifacts.get("report"), dict):
        row["report"] = f"{dir_name}/report.md"
    # Any failure_reason is a failed manifest, whatever terminal state the workflow ended in.
    if row["terminal_state"] == "failed" or row["failure_reason"] is not None:
        row["status"] = "rejected" if (row["failure_reason"] or "").startswith("input_rejected") else "failed"
        return row, []

    findings_payload = _read_findings(app_dir, artifacts.get("findings"))
    if findings_payload is None:
        row["status"] = "findings_unreadable"
        return row, []
    row["status"] = "complete" if row["complete"] is True else "incomplete"
    apk = findings_payload.get("apk") if isinstance(findings_payload.get("apk"), dict) else {}
    row.update(
        package=_str_or_none(apk.get("package_name")),
        version_name=_str_or_none(apk.get("version_name")),
        version_code=_str_or_none(apk.get("version_code")),
    )
    finding_rows = [_finding_row(finding, dir_name, row["sources_kept"]) for finding in findings_payload["findings"] if isinstance(finding, dict)]
    row["findings_total"] = len(finding_rows)
    row["by_priority"] = _counts([item["priority"] for item in finding_rows], PRIORITIES)
    row["by_severity"] = _counts([item["severity"] for item in finding_rows], SEVERITIES)
    return row, finding_rows


def _read_findings(app_dir: Path, artifact: Any) -> dict[str, Any] | None:
    # Only the findings.json this run's manifest names, by digest: anything else would not be this run's findings.
    if not isinstance(artifact, dict) or not isinstance(artifact.get("digest"), str):
        return None
    data = _read_regular(app_dir / "findings.json")
    if data is None or hashlib.sha256(data).hexdigest() != artifact["digest"]:
        return None
    try:
        payload = json.loads(data)
    except ValueError:
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        return None
    return payload


def _finding_row(finding: dict[str, Any], dir_name: str, sources_kept: bool) -> dict[str, Any]:
    exploitability = _dict(finding.get("exploitability"))
    location = _dict(finding.get("location"))
    file_path = _str_or_none(location.get("file_path")) or ""
    line = location.get("line_start")
    line = line if isinstance(line, int) and not isinstance(line, bool) else None
    in_kept = sources_kept and _in_kept_tree(file_path, finding)
    display = f"{dir_name}/{KEPT_DIR_NAME}/{file_path}" if in_kept else file_path
    if line is not None:
        display += f":{line}"
    return {
        "app": dir_name,
        "priority": _str_or_none(exploitability.get("tier")) or "unknown",
        "score": _score(exploitability.get("score")),
        "severity": _str_or_none(finding.get("severity")) or "unknown",
        "rule_id": _str_or_none(_dict(finding.get("detector")).get("rule_id")) or "unknown",
        "title": _str_or_none(finding.get("title")) or "",
        "location": display,
        "file_path": file_path,
        "line_start": line,
        "in_kept_sources": in_kept,
        "finding_id": _str_or_none(finding.get("finding_id")) or "",
    }


def _in_kept_tree(file_path: str, finding: dict[str, Any]) -> bool:
    # Code, rule-engine secret and dataflow findings cite jadx's tree (sources/ or resources/). Manifest findings cite
    # AndroidManifest.xml with aapt's lines and apk-obfuscan reports its own paths; neither resolves in decompiled/.
    if _dict(finding.get("provenance")).get("artifact_id") == _OBFUSCAN_ARTIFACT:
        return False
    parts = PurePosixPath(file_path).parts
    return bool(parts) and parts[0] in {"sources", "resources"} and ".." not in parts and len(parts) > 1


_PRIORITY_RANK = {name: rank for rank, name in enumerate(PRIORITIES)}
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_STATUS_RANK = {name: rank for rank, name in enumerate(STATUSES)}


def _finding_order(item: dict[str, Any]) -> tuple:
    # Priority tier, then exploitability score (highest first; none last), then severity, so the top of the list is
    # the riskiest findings of all apps, not the alphabetically first app's. App, rule, location and finding_id only
    # break ties deterministically.
    score = item["score"]
    return (
        _PRIORITY_RANK.get(item["priority"], len(PRIORITIES)), item["priority"],
        (0, -score) if score is not None else (1, 0.0),
        _SEVERITY_RANK.get(item["severity"], len(SEVERITIES)), item["severity"],
        item["app"], item["rule_id"], item["location"], item["finding_id"], item["title"],
    )


def _score(value: Any) -> float | None:
    # A number from findings.json; NaN or infinity (which json accepts) would make the order undefined.
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return float(value)
    return None


def build_summary(rows: list[dict[str, Any]], finding_rows: list[dict[str, Any]], options: list[str],
                  skipped: list[dict[str, Any]]) -> dict[str, Any]:
    apps = sorted(rows, key=lambda row: (_STATUS_RANK[row["status"]], row["dir"]))
    findings = sorted(finding_rows, key=_finding_order)
    by_status = {status: sum(1 for row in apps if row["status"] == status) for status in STATUSES}
    return {
        "summary_version": SUMMARY_VERSION,
        "options": options,
        "counts": {
            "apps": len(apps),
            "by_status": by_status,
            "findings": len(findings),
            "by_priority": _counts([item["priority"] for item in findings], PRIORITIES),
        },
        "apps": apps,
        "findings": findings,
        "skipped_inputs": skipped,
    }


def batch_exit_code(summary: dict[str, Any], require_complete: bool) -> int:
    statuses = [row["status"] for row in summary["apps"]]
    if any(status not in RAN_STATUSES for status in statuses):
        return EXIT_BATCH_FAILED
    if require_complete and "incomplete" in statuses:
        return EXIT_BATCH_INCOMPLETE
    return 0


# Rendering.


def render_json(summary: dict[str, Any]) -> str:
    return json.dumps(summary, indent=2, sort_keys=True) + "\n"


CSV_COLUMNS = ("priority", "score", "severity", "app", "rule_id", "title", "location", "finding_id", "input")


def render_csv(summary: dict[str, Any]) -> str:
    inputs = {row["dir"]: row["input"] for row in summary["apps"]}
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for item in summary["findings"]:
        values = {**item, "input": inputs.get(item["app"], "")}
        writer.writerow([_csv_cell(values[column]) for column in CSV_COLUMNS])
    return buffer.getvalue()


def render_markdown(summary: dict[str, Any]) -> str:
    counts, apps, findings = summary["counts"], summary["apps"], summary["findings"]
    by_status = counts["by_status"]
    total = counts["apps"]
    attention = total - by_status["complete"]
    lines = ["# maestroid batch summary", ""]
    if attention:
        parts = [f"{by_status[status]} {_STATUS_PHRASES[status]}" for status in STATUSES if status != "complete" and by_status[status]]
        lines.append(f"**{attention} of {total} apps need attention: {', '.join(parts)}.** "
                     "Missing findings in these apps are not evidence of absence.")
    else:
        lines.append(f"All {total} apps ran completely.")
    priorities = ", ".join(f"{name} {counts['by_priority'][name]}" for name in counts["by_priority"])
    lines += [
        "",
        f"- Apps: {total} ({', '.join(f'{by_status[status]} {status}' for status in reversed(STATUSES) if by_status[status])})",
        f"- Findings: {counts['findings']} ({priorities})",
        f"- Options: {_md(' '.join(summary['options'])) if summary['options'] else 'none'}",
    ]
    skipped = [_skipped_line(item) for item in summary["skipped_inputs"]]
    lines += [line for line in skipped if line]
    mixed = [key for key in ("dataflow_enabled", "strict_tools") if len({row[key] for row in apps if row["status"] != "no_manifest"}) > 1]
    if mixed:
        lines.append(f"- Warning: apps ran with different settings ({', '.join(mixed)}); see summary.json.")
    current = comparable_options(summary["options"])
    other = [row["dir"] for row in apps if row["options"] is not None and comparable_options(row["options"]) != current]
    if other:
        lines.append(f"- Warning: {len(other)} apps ran with other options in an earlier invocation: "
                     f"{', '.join(_md(name) for name in other)}; see options in summary.json.")
    header = ["Status", "App", "Input", "Package", "Version", "Exit", "Terminal state", "Complete", "Gaps", "Findings",
              *PRIORITIES, *(name.capitalize() for name in SEVERITIES), "Sources kept"]
    lines += ["", "## Apps", "", "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in apps:
        app = f"[{_md(row['dir'])}]({row['report']})" if row["report"] else _md(row["dir"])
        version = " ".join(filter(None, [_md(row["version_name"] or ""), f"({_md(row['version_code'])})" if row["version_code"] else ""]))
        cells = [
            _STATUS_LABELS[row["status"]], app, _md(row["input"]), _md(row["package"] or ""), version,
            _cell(row["exit_code"]), _md(row["terminal_state"] or ""), _yes_no(row["complete"]),
            "<br>".join(_md(gap) for gap in row["gaps"]), _cell(row["findings_total"]),
            *(_cell((row["by_priority"] or {}).get(name)) for name in PRIORITIES),
            *(_cell((row["by_severity"] or {}).get(name)) for name in SEVERITIES),
            "yes" if row["sources_kept"] else "no",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    troubled = [row for row in apps if row["status"] in {"no_manifest", "failed", "rejected", "findings_unreadable"}]
    if troubled:
        lines += ["", "## Failed runs", ""]
        for row in troubled:
            lines.append(f"- {_md(row['dir'])}: {_failure_text(row)}")
    shown = findings[:SUMMARY_TOP_FINDINGS]
    lines += ["", "## Top findings", "",
              f"The first {len(shown)} of {len(findings)} findings, by priority, then exploitability score and severity; "
              f"all of them are in {SUMMARY_JSON} and {FINDINGS_CSV}.", ""]
    if shown:
        lines += ["| Priority | Score | Severity | App | Rule | Title | Location |", "|---|---|---|---|---|---|---|"]
        for item in shown:
            cells = [_md(item["priority"]), _cell(item["score"]), _md(item["severity"]), _md(item["app"]), _md(item["rule_id"]), _md(item["title"]), _md(item["location"])]
            lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def _failure_text(row: dict[str, Any]) -> str:
    if row["status"] == "no_manifest":
        return (f"no readable run_manifest.json (exit code {_cell(row['exit_code'])}); "
                f"see {_md(row['dir'])}/{CLI_LOG}. Rerun the batch to retry it.")
    if row["status"] == "findings_unreadable":
        return "findings.json is missing, unreadable or does not match the digest in run_manifest.json."
    return (_md(row["failure_reason"] or "no failure_reason recorded")
            + f". Move {_md(row['dir'])} out of the batch directory to rerun it.")


def _skipped_line(item: dict[str, Any]) -> str | None:
    parts = [f"{item[key]} {label}" for key, label in (("symlinks", "symlinks"), ("not_regular", "other entries"),
                                                         ("other_files", "files not named *.apk or *.xapk")) if item[key]]
    return f"- Skipped in {_md(item['folder'])}: {', '.join(parts)}" if parts else None


def _md(text: str) -> str:
    # Untrusted text (file names, paths, package names) in a table cell: control and format characters escaped, then
    # Markdown punctuation, so a name can neither break the table nor format or hide text. An underscore between two
    # letters or digits starts no emphasis (GFM) and stays as it is, so run_failed reads as it is.
    return re.sub(r"([\\`*\[\]<>|~&#]|(?<![A-Za-z0-9])_|_(?![A-Za-z0-9]))", r"\\\1", _visible(text))


def _visible(text: str) -> str:
    """Control, format (bidi), separator and surrogate characters as \\x.. escapes; backslash doubled."""
    out = []
    for char in text:
        category = unicodedata.category(char)
        if char == "\\":
            out.append("\\\\")
        elif category[0] == "C" or category in {"Zl", "Zp"}:
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        else:
            out.append(char)
    return "".join(out)


def _csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    # Spreadsheets evaluate cells starting with these as formulas; file names and paths come from untrusted APKs.
    return f"'{text}" if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


def _cell(value: Any) -> str:
    return "–" if value is None else str(value)


def _yes_no(value: bool | None) -> str:
    return "–" if value is None else "yes" if value else "no"


# Small helpers.


def _counts(values: list[str], keys: tuple[str, ...]) -> dict[str, int]:
    counts = {key: 0 for key in keys}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return {key: counts[key] for key in [*keys, *sorted(set(counts) - set(keys))]}


def _valid_gaps(completeness: dict[str, Any]) -> bool:
    gaps = completeness.get("gaps")
    return isinstance(gaps, list) and all(isinstance(gap, dict) and "skill" in gap and "code" in gap for gap in gaps)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else str(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _bool_or_none(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _is_regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _read_regular(path: Path) -> bytes | None:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        return path.read_bytes()
    except OSError:
        return None


def _read_json(path: Path) -> Any:
    data = _read_regular(path)
    if data is None:
        return None
    try:
        return json.loads(data)
    except ValueError:
        return None


def _sha256(path: str) -> str | None:
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as reader:
            for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest()


def _write_new_json(path: Path, payload: dict[str, Any]) -> None:
    with path.open("x", encoding="utf-8") as writer:
        writer.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _replace_text(path: Path, text: str) -> None:
    # Regenerated on every invocation; written next to it and renamed, so a reader never sees half a summary.
    partial = path.with_name(path.name + _PARTIAL_MARK)
    with partial.open("w", encoding="utf-8", errors="backslashreplace", newline="") as writer:
        writer.write(text)
    os.replace(partial, path)


class _Log:
    """Progress on stderr and in batch.log; the only place wall-clock values go."""

    def __init__(self, path: Path) -> None:
        self._file = path.open("a", encoding="utf-8", errors="backslashreplace")

    def __call__(self, message: str) -> None:
        print(message, file=sys.stderr, flush=True)
        self._file.write(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {message}\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()


def _raise_interrupted(signum, frame) -> None:
    raise _Interrupted()


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        inputs, skipped = collect_inputs(args.inputs)
    except (FileNotFoundError, NotADirectoryError, PermissionError) as error:
        print(f"maestroid-batch: {error}", file=sys.stderr)
        return EXIT_USAGE
    if not inputs:
        print("maestroid-batch: no *.apk or *.xapk inputs found", file=sys.stderr)
        return EXIT_USAGE
    missing = missing_option_paths(args)
    if missing:
        print(f"maestroid-batch: not found: {', '.join(missing)}", file=sys.stderr)
        return EXIT_USAGE
    batch_out = Path(os.path.abspath(args.output_dir))
    try:
        batch_out.mkdir(parents=True, exist_ok=True)
        lock_fd = _lock(batch_out)
    except OSError as error:
        print(f"maestroid-batch: cannot use {_visible(str(batch_out))}: {error}", file=sys.stderr)
        return EXIT_USAGE
    if lock_fd is None:
        print(f"maestroid-batch: {_visible(str(batch_out))} is in use by another maestroid-batch or an app run it "
              "started; wait for it to finish (see batch.log)", file=sys.stderr)
        return EXIT_USAGE
    passthrough = passthrough_args(args)
    log = _Log(batch_out / BATCH_LOG)
    # A signal someone chose to ignore stays ignored: under nohup, logging out must not stop the batch.
    previous = {sig: signal.signal(sig, _raise_interrupted) for sig in (signal.SIGTERM, signal.SIGHUP)
                if signal.getsignal(sig) is not signal.SIG_IGN}
    try:
        slots = assign_dirs(inputs, batch_out)
        log(f"batch: {len(slots)} inputs, options: {' '.join(passthrough) or 'none'}")
        to_run = [slot for slot in slots if slot["state"] != "done"]
        if args.keep_sources and to_run:
            # The first per-app tree; every app's decompiled/ sits beside it in the batch directory.
            warning = git_ignore_warning(batch_out / to_run[0]["dir"], shutil.which("git"))
            if warning:
                log(warning)
        for number, slot in enumerate(slots, start=1):
            _process(slot, number, len(slots), batch_out, passthrough, args, log, lock_fd)

        rows, finding_rows = [], []
        for slot in slots:
            row, app_findings = read_app(batch_out, slot["input"], slot["dir"])
            rows.append(row)
            finding_rows += app_findings
        summary = build_summary(rows, finding_rows, passthrough, skipped)
        _replace_text(batch_out / SUMMARY_JSON, render_json(summary))
        _replace_text(batch_out / FINDINGS_CSV, render_csv(summary))
        _replace_text(batch_out / SUMMARY_MD, render_markdown(summary))
    except (KeyboardInterrupt, _Interrupted):
        log("batch interrupted; run the same command again to resume (finished apps are skipped)")
        return EXIT_INTERRUPTED
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        log.close()
        os.close(lock_fd)
    code = batch_exit_code(summary, args.require_complete)
    by_status = summary["counts"]["by_status"]
    print(f"Summary: {batch_out / SUMMARY_MD}")
    print("Apps: " + ", ".join(f"{by_status[status]} {status}" for status in reversed(STATUSES) if by_status[status]))
    print(f"Batch exit code: {code}")
    return code


def _lock(batch_out: Path) -> int | None:
    """An exclusive lock on <batch-out>/.batch.lock, or None when another process holds it."""
    fd = os.open(batch_out / LOCK_NAME, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def _process(slot: dict[str, str], number: int, total: int, batch_out: Path, passthrough: list[str],
             args: argparse.Namespace, log: _Log, lock_fd: int) -> None:
    prefix = f"[{number}/{total}] {slot['dir']} ({_visible(os.path.basename(slot['input']))})"
    app_dir = batch_out / slot["dir"]
    if slot["state"] == "done":
        row, _ = read_app(batch_out, slot["input"], slot["dir"])
        log(f"{prefix}: already ran ({row['status']}), skipped")
        rerun = "move it out of the batch directory to rerun it with this batch's options"
        if row["options"] is not None:
            if comparable_options(row["options"]) != comparable_options(passthrough):
                log(f"Warning: {slot['dir']} ran with options: {' '.join(row['options']) or 'none'}; {rerun}.")
        elif row["dataflow_enabled"] is not None and row["dataflow_enabled"] != args.enable_dataflow:
            log(f"Warning: {slot['dir']} ran {'with' if row['dataflow_enabled'] else 'without'} --enable-dataflow; {rerun}.")
        elif args.keep_sources and not row["sources_kept"] and row["status"] in RAN_STATUSES:
            log(f"Warning: {slot['dir']} ran without --keep-sources; its findings point at no kept tree.")
        return
    if slot["state"] == "interrupted":
        try:
            log(f"{prefix}: no run_manifest.json from an earlier run; moved it aside to {move_aside(app_dir)}")
        except OSError as error:
            log(f"{prefix}: could not move the earlier run aside: {error}")
            return
    log(f"{prefix}: running")
    started = time.monotonic()
    try:
        returncode = run_app(slot["input"], app_dir, passthrough, lock_fd)
    except OSError as error:
        # The directory or the log could not be created, or the CLI could not start: the row says no manifest.
        log(f"{prefix}: could not run: {error}")
        return
    elapsed = time.monotonic() - started
    row, _ = read_app(batch_out, slot["input"], slot["dir"])
    exit_text = f"killed by signal {-returncode}" if returncode < 0 else f"exit {returncode}"
    findings = "" if row["findings_total"] is None else f", {row['findings_total']} findings"
    log(f"{prefix}: {row['status']}, {exit_text}{findings}, {elapsed:.1f}s")


if __name__ == "__main__":
    sys.exit(main())
