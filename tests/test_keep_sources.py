from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from maestroid import cli, kept_sources
from maestroid.input_resolution import EXIT_INPUT_REJECTED, EXIT_OUTPUT_CONFLICT
from maestroid.kept_sources import KeepSourcesFailed, git_ignore_warning, keep_decompiled_sources
from maestroid.skills.report_generator import KEPT_SOURCES_LINE

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APK = REPO_ROOT / "sample.apk"
TEST_APK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.apk"
TEST_XAPK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.xapk"
TOOL_VARS = {"AAPT_BIN", "AAPT2_BIN", "APKANALYZER_BIN", "APKSIGNER_BIN", "JADX_BIN"}

# Writes a small jadx-like tree, with the entries an untrusted APK could put in it: symlinks to a file, a directory
# and nowhere, and an empty directory. Also writes the rename map where -d and --deobf-cfg-file say.
FAKE_JADX = r"""#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "1.5.6"; exit 0; fi
out=""; map=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-d" ]; then out="$2"; shift; fi
  if [ "$1" = "--deobf-cfg-file" ]; then map="$2"; shift; fi
  shift
done
mkdir -p "$out/sources/com/example" "$out/resources/res/empty"
printf 'package com.example;\n\nclass Main {\n    String key = "x";\n}\n' > "$out/sources/com/example/Main.java"
printf '<manifest/>\n' > "$out/resources/AndroidManifest.xml"
ln -s /etc/hostname "$out/sources/com/example/Link.java"
ln -s /etc "$out/sources/linkdir"
ln -s "$out/missing" "$out/resources/dangling"
printf 'p kotlin.io = p000io\n' > "$map"
exit 0
"""


def _fake_jadx(tmp_path: Path) -> Path:
    path = tmp_path / "bin" / "jadx"
    path.parent.mkdir(exist_ok=True)
    path.write_text(FAKE_JADX, encoding="utf-8")
    path.chmod(0o755)
    return path


def _cli(cwd: Path, *args: str, jadx: Path | None = None) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update(PATH="/usr/bin:/bin", PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="0",
               JADX_BIN=str(jadx or _fake_jadx(cwd)))
    return subprocess.run([sys.executable, "-m", "maestroid.cli", str(SAMPLE_APK), *args], cwd=cwd, env=env,
                          capture_output=True, text=True, check=False)


def _determinism():
    spec = importlib.util.spec_from_file_location("determinism_rules", REPO_ROOT / "tests" / "test_determinism.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _comparable(payload: Any) -> str:
    text = json.dumps(_determinism()._canonicalize_payload(payload), sort_keys=True)
    return re.sub(re.escape(tempfile.gettempdir()) + r"/maestroid-[^/\s\"]+", "<workspace>", text)


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _snapshot(root: Path) -> dict[str, tuple[int, bytes | str]]:
    snapshot = {}
    for path in sorted(root.rglob("*")):
        stat = path.lstat()
        content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else b""
        snapshot[str(path.relative_to(root))] = (stat.st_mtime_ns, content)
    return snapshot


# End to end without real tools.


def test_kept_tree_layout_manifest_and_report(tmp_path: Path) -> None:
    completed = _cli(tmp_path, "--keep-sources", "--output-dir", "out")
    assert completed.returncode == 0, completed.stderr
    out = tmp_path / "out"
    kept = out / "decompiled"
    files = sorted(str(p.relative_to(kept)) for p in kept.rglob("*") if not p.is_dir())
    assert files == ["jadx.jobf", "resources/AndroidManifest.xml", "sources/com/example/Main.java"]
    assert (kept / "resources" / "res" / "empty").is_dir()
    assert not any(p.is_symlink() for p in kept.rglob("*"))
    assert (kept / "jadx.jobf").read_text() == "p kotlin.io = p000io\n"
    assert not list(out.glob("decompiled.incomplete-*"))

    manifest = _load(out / "run_manifest.json")
    expected_bytes = sum((kept / name).stat().st_size for name in files if name != "jadx.jobf")
    assert manifest["decompiled_sources"] == {
        "path": "decompiled", "complete": True, "files": 2, "bytes": expected_bytes,
        "skipped_non_regular": 3, "deobf_map": "decompiled/jadx.jobf",
    }
    assert manifest["workspace_ephemeral"] is True
    assert "Kept decompiled sources in" in completed.stderr

    # sample.apk is a plain APK: no Input line, the sources line follows the SHA-256 line.
    lines = (out / "report.md").read_text().splitlines()
    sha_index = next(i for i, line in enumerate(lines) if line.startswith("- SHA-256:"))
    assert lines[sha_index + 1] == f"- Decompiled sources: {KEPT_SOURCES_LINE}"
    assert "Decompiled sources" not in (out / "apk-overview.md").read_text()


def test_flag_adds_only_the_tree_the_manifest_key_and_the_report_line(tmp_path: Path) -> None:
    plain, kept = tmp_path / "plain", tmp_path / "kept"
    plain.mkdir(), kept.mkdir()
    jadx = _fake_jadx(tmp_path)
    assert _cli(plain, "--output-dir", "out", jadx=jadx).returncode == 0
    assert _cli(kept, "--keep-sources", "--output-dir", "out", jadx=jadx).returncode == 0
    plain_out, kept_out = plain / "out", kept / "out"

    assert sorted(p.name for p in plain_out.iterdir()) == ["apk-overview.md", "findings.json", "report.md", "run_manifest.json"]
    plain_manifest, kept_manifest = _load(plain_out / "run_manifest.json"), _load(kept_out / "run_manifest.json")
    assert "decompiled_sources" not in plain_manifest
    kept_manifest.pop("decompiled_sources")
    assert _comparable(plain_manifest) == _comparable(kept_manifest)
    assert _comparable(_load(plain_out / "findings.json")) == _comparable(_load(kept_out / "findings.json"))
    plain_report = (plain_out / "report.md").read_text()
    kept_report = (kept_out / "report.md").read_text().replace(f"- Decompiled sources: {KEPT_SOURCES_LINE}\n", "")
    assert "Decompiled sources" not in plain_report
    assert plain_report == kept_report
    assert (plain_out / "apk-overview.md").read_bytes() == (kept_out / "apk-overview.md").read_bytes()


@pytest.mark.parametrize("kind", ["dir", "file", "dangling-symlink"])
def test_existing_decompiled_refuses_and_leaves_everything_as_it_was(tmp_path: Path, kind: str) -> None:
    out = tmp_path / "out"
    out.mkdir()
    for name in ("findings.json", "report.md", "run_manifest.json"):
        (out / name).write_text(f"previous {name}\n")
    if kind == "dir":
        (out / "decompiled" / "sources").mkdir(parents=True)
        (out / "decompiled" / "sources" / "Old.java").write_text("class Old {}\n")
    elif kind == "file":
        (out / "decompiled").write_text("not a tree\n")
    else:
        (out / "decompiled").symlink_to(tmp_path / "nowhere")
    before = _snapshot(out)

    completed = _cli(tmp_path, "--keep-sources", "--output-dir", "out")
    assert completed.returncode == EXIT_OUTPUT_CONFLICT == 4
    assert EXIT_OUTPUT_CONFLICT not in {0, 1, 2, EXIT_INPUT_REJECTED}
    assert "Refusing --keep-sources" in completed.stderr and "Traceback" not in completed.stderr
    assert _snapshot(out) == before


def test_refused_run_creates_no_folders(tmp_path: Path) -> None:
    # The output directory exists (it holds decompiled/), but nothing else may appear, here or in the workspace parent.
    (tmp_path / "out" / "decompiled").mkdir(parents=True)
    _fake_jadx(tmp_path)
    before = sorted(str(p) for p in tmp_path.rglob("*"))
    assert _cli(tmp_path, "--keep-sources", "--output-dir", "out").returncode == EXIT_OUTPUT_CONFLICT
    assert sorted(str(p) for p in tmp_path.rglob("*")) == before


def test_flag_off_warns_about_an_existing_tree_and_leaves_it(tmp_path: Path) -> None:
    old = tmp_path / "out" / "decompiled" / "sources" / "Old.java"
    old.parent.mkdir(parents=True)
    old.write_text("class Old {}\n")
    completed = _cli(tmp_path, "--output-dir", "out")
    assert completed.returncode == 0, completed.stderr
    assert "is from another run and does not match this run's findings or report" in completed.stderr
    assert old.read_text() == "class Old {}\n"
    assert "decompiled_sources" not in _load(tmp_path / "out" / "run_manifest.json")


# Copy failures, in process.


def _run_main(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, out: Path) -> None:
    for name in TOOL_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("JADX_BIN", str(_fake_jadx(tmp_path)))
    monkeypatch.setenv("MAESTROID_STRICT_TOOLS", "0")
    monkeypatch.setattr(sys, "argv", ["maestroid", str(SAMPLE_APK), "--keep-sources", "--output-dir", str(out)])
    cli.main()


def _fail_second_file(monkeypatch: pytest.MonkeyPatch) -> None:
    real_copy = kept_sources._copy_file
    calls = []

    def flaky_copy(source: Path, destination: Path) -> int:
        calls.append(source)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        return real_copy(source, destination)

    monkeypatch.setattr(kept_sources, "_copy_file", flaky_copy)


def test_copy_failure_fails_the_run_and_keeps_the_partial_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _fail_second_file(monkeypatch)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as raised:
        _run_main(monkeypatch, tmp_path, out)
    assert raised.value.code == 1
    assert "Keeping decompiled sources failed: [Errno 28] No space left on device" in capsys.readouterr().err

    incomplete = list(out.glob("decompiled.incomplete-run-*"))
    assert len(incomplete) == 1 and incomplete[0].is_dir()
    assert sorted(p.name for p in out.iterdir()) == [incomplete[0].name, "run_manifest.json"]
    manifest = _load(out / "run_manifest.json")
    assert manifest["terminal_state"] == "failed"
    assert manifest["failure_reason"] == "keep_sources_failed: [Errno 28] No space left on device"
    assert manifest["decompiled_sources"] == {"path": incomplete[0].name, "complete": False}
    assert "run:run_failed" in [f"{gap['skill']}:{gap['code']}" for gap in manifest["completeness"]["gaps"]]
    assert manifest["artifacts"] == {}


def test_failed_manifest_write_after_copy_failure_exits_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _fail_second_file(monkeypatch)

    def no_space(output_dir: Path, name: str, payload: dict):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(cli, "write_json_artifact", no_space)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as raised:
        _run_main(monkeypatch, tmp_path, out)
    assert raised.value.code == 1
    err = capsys.readouterr().err
    assert "writing run_manifest.json failed too" in err and "decompiled.incomplete-run-" in err
    assert len(list(out.glob("decompiled.incomplete-run-*"))) == 1
    assert not (out / "run_manifest.json").exists()


def test_name_collision_fails_instead_of_overwriting(tmp_path: Path) -> None:
    # On a case-insensitive volume Foo.java and foo.java collide; jadx.jobf in the tree root collides the same way.
    workspace = tmp_path / "workspace"
    (workspace / "decompiled").mkdir(parents=True)
    (workspace / "decompiled" / "jadx.jobf").write_text("from the tree\n")
    (workspace / "jadx.jobf").write_text("the map\n")
    with pytest.raises(KeepSourcesFailed, match="File exists") as raised:
        keep_decompiled_sources(workspace, tmp_path / "out", "run-1")
    assert raised.value.incomplete_path == "decompiled.incomplete-run-1"
    assert (tmp_path / "out" / "decompiled.incomplete-run-1" / "jadx.jobf").read_text() == "from the tree\n"
    assert not (tmp_path / "out" / "decompiled").exists()


def test_tree_appearing_during_the_run_fails_the_copy(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "decompiled").mkdir(parents=True)
    (tmp_path / "out" / "decompiled").mkdir(parents=True)
    with pytest.raises(KeepSourcesFailed, match="appeared during the run"):
        keep_decompiled_sources(workspace, tmp_path / "out", "run-1")


# Git warning matrix, with temporary repositories.


def _git_repo(root: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text("out/\nout-*/\n")
    return root


GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="git not installed")


@needs_git
def test_no_warning_for_an_ignored_output_dir_that_does_not_exist_yet(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    assert git_ignore_warning(repo / "out", GIT) is None
    assert git_ignore_warning(repo / "out-batch" / "app1", GIT) is None


@needs_git
def test_no_warning_for_an_ignored_output_dir_that_exists(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    (repo / "out").mkdir()
    assert git_ignore_warning(repo / "out", GIT) is None


@needs_git
def test_warning_for_an_output_dir_that_is_not_ignored(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    warning = git_ignore_warning(repo / "results", GIT)
    assert warning and "not git-ignored" in warning and "never commit it" in warning


def test_no_warning_outside_any_repository(tmp_path: Path) -> None:
    assert git_ignore_warning(tmp_path / "out", GIT) is None
    assert git_ignore_warning(tmp_path / "out", None) is None


@needs_git
def test_unknown_ignore_status_when_git_is_missing(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    warning = git_ignore_warning(repo / "out", None)
    assert warning and "ignore status is unknown (git not found)" in warning


def test_unknown_ignore_status_when_git_errors(tmp_path: Path) -> None:
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    broken = tmp_path / "git"
    broken.write_text("#!/bin/sh\necho 'fatal: broken' >&2\nexit 128\n")
    broken.chmod(0o755)
    warning = git_ignore_warning(tmp_path / "repo" / "out", str(broken))
    assert warning and "ignore status is unknown (git rev-parse exited 128)" in warning


@needs_git
def test_cli_prints_the_warning_for_a_non_ignored_output_dir(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path / "repo")
    completed = _cli(repo, "--keep-sources", "--output-dir", "results")
    assert completed.returncode == 0, completed.stderr
    assert "not git-ignored" in completed.stderr
    assert "git" not in json.dumps(_load(repo / "results" / "run_manifest.json").get("decompiled_sources"))


# Live tools: every code, secret and dataflow finding opens on its code.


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


def _live_scan(apk: Path, out: Path, tools: dict[str, str], *flags: str) -> None:
    env = {key: value for key, value in os.environ.items() if key not in TOOL_VARS}
    env.update(tools, PYTHONPATH=str(REPO_ROOT / "src"))
    completed = subprocess.run(
        [sys.executable, "-m", "maestroid.cli", str(apk), "--enable-dataflow", *flags, "--output-dir", str(out)],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr


def _unresolved(out: Path) -> tuple[list[str], int]:
    """Findings whose decompiled/<file_path>:<line_start> does not show the finding's code, and how many were checked.

    Code and secret findings: the line holds the snippet, or matches the rule's pattern (some detectors put a
    description in code_snippet). Dataflow: line_start matches the profile's source pattern and the taint chain's
    sink line its sink pattern. Manifest findings cite aapt's line numbers and are not checked.
    """
    rules = {rule["rule_id"]: rule for rule in _load(REPO_ROOT / "rules" / "rule-pack-v1.json")["rules"]}
    profile = _load(REPO_ROOT / "rules" / "dataflow-profiles" / "android-default-v1.json")
    flow = {(kind, item["id"]): item["pattern"] for kind in ("sources", "sinks") for item in profile[kind]}

    def line_at(path: str, number: int) -> str | None:
        target = out / "decompiled" / path
        if Path(path).is_absolute() or not target.is_file():
            return None
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[number - 1] if 1 <= number <= len(lines) else None

    unresolved, checked = [], 0
    for finding in _load(out / "findings.json")["findings"]:
        location, evidence = finding["location"], finding["evidence"]
        if location["file_path"] == "AndroidManifest.xml":
            continue
        checked += 1
        line = line_at(location["file_path"], location["line_start"])
        if line is None:
            ok = False
        elif finding["provenance"]["skill"] == "dataflow-analysis":
            sink_line = next(int(step.split("@")[1]) for step in evidence["taint_chain"] if step.startswith("sink:"))
            ok = bool(re.search(flow[("sources", evidence["source"])], line)) and bool(
                re.search(flow[("sinks", evidence["sink"])], line_at(location["file_path"], sink_line) or "")
            )
        else:
            snippet = (evidence.get("code_snippet") or "").strip()
            pattern = rules.get(finding["detector"]["rule_id"], {}).get("pattern")
            ok = bool(snippet and snippet in line) or bool(pattern and re.search(pattern, line))
        if not ok:
            unresolved.append(f"{finding['finding_id']} {location['file_path']}:{location['line_start']}")
    return unresolved, checked


@pytest.mark.parametrize("apk", [TEST_APK, TEST_XAPK], ids=["apk", "xapk"])
def test_live_findings_open_in_the_kept_tree(scan_tools: dict[str, str], tmp_path: Path, apk: Path) -> None:
    _live_scan(apk, tmp_path / "kept", scan_tools, "--keep-sources")
    _live_scan(apk, tmp_path / "plain", scan_tools)
    unresolved, checked = _unresolved(tmp_path / "kept")
    assert checked >= 13 and unresolved == []
    findings = _load(tmp_path / "kept" / "findings.json")["findings"]
    assert not any(Path(f["location"]["file_path"]).is_absolute() for f in findings)
    assert _comparable(_load(tmp_path / "kept" / "findings.json")) == _comparable(_load(tmp_path / "plain" / "findings.json"))
    # Only the decompiled tree is kept: never the APK or the .xapk's base.
    kept = tmp_path / "kept" / "decompiled"
    assert sorted(p.name for p in kept.iterdir()) == ["jadx.jobf", "resources", "sources"]
    assert not list(kept.rglob("*.apk"))
