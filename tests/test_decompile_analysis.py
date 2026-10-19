from __future__ import annotations

import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from maestroid.cli import _collect_tooling_snapshot
from maestroid.contracts import validate_skill_output
from maestroid.models import RunContext
from maestroid.skills.decompile_analysis import DecompileAnalysisSkill

# Mimics jadx 1.5.6 output: progress records overwritten with '\r', then the error report.
FAKE_JADX = r"""#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "${FAKE_JADX_VERSION:-1.5.6}"; exit 0; fi
out=""
map=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-d" ]; then out="$2"; shift; fi
  if [ "$1" = "--deobf-cfg-file" ]; then map="$2"; shift; fi
  shift
done
write_sources() {
  mkdir -p "$out/sources/com/example" "$out/resources"
  echo "class Main {}" > "$out/sources/com/example/Main.java"
  echo "class Helper {}" > "$out/sources/com/example/Helper.java"
}
case "$FAKE_JADX_MODE" in
  ok)
    write_sources; printf 'INFO  - progress: 0 of 2 (0%%)\rINFO  - progress: 2 of 2 (100%%)\n'; exit 0 ;;
  errors)
    write_sources
    printf 'INFO  - progress: 1 of 2 (50%%)\rERROR - JadxOverflowException in pass: RegionMakerVisitor\n'
    printf 'INFO  - progress: 2 of 2 (100%%)          ERROR - 2 errors occurred in following nodes:\n'
    printf 'ERROR -   Method: com.example.Main.parse(byte[]):int\n'
    printf 'ERROR -   Class: com.example.Helper\n'
    printf 'ERROR - finished with errors, count: 2\n'
    exit 3 ;;
  empty)
    mkdir -p "$out/resources"; printf 'WARN  - No classes to decompile; decoding resources only\n'; exit 0 ;;
  crash)
    printf 'ERROR - Process error:\n'; exit 1 ;;
  renames)
    # Package lines of the map jadx 1.5.6 writes for testdata/apps/maestroid-testapp.apk.
    write_sources
    printf 'c kotlin.io.ConsoleKt$1 = C00001\np kotlin.io.encoding = kotlin.p000io.encoding\np kotlin.io.path = kotlin.p000io.path\np kotlin.js = p001js\n' > "$map"
    exit 0 ;;
  slow)
    write_sources; sleep 5; exit 0 ;;
  mixed)
    write_sources; mkdir -p "$out/resources/x"; echo "class Shipped {}" > "$out/resources/x/Shipped.java"; exit 0 ;;
  flat)
    # Not jadx 1.5.6 output: a layout without sources/, to exercise the layout note.
    mkdir -p "$out/com/example"; echo "class Main {}" > "$out/com/example/Main.java"; exit 0 ;;
esac
"""


def _install_fake_jadx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, version: str = "1.5.6") -> None:
    script = tmp_path / "fake-jadx"
    script.write_text(FAKE_JADX, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("JADX_BIN", str(script))
    monkeypatch.setenv("FAKE_JADX_MODE", mode)
    monkeypatch.setenv("FAKE_JADX_VERSION", version)


def _run(tmp_path: Path, strict: bool = False):
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    context = RunContext(
        run_id="run-decompile",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=strict,
    )
    result = DecompileAnalysisSkill(tmp_path / "app.apk").run(context)
    validate_skill_output("decompile-analysis", result.structured_payload)
    return result, result.structured_payload["tooling"]["jadx"]


def test_exit_code_3_is_a_completed_decompilation_with_recorded_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "errors")
    result, jadx = _run(tmp_path)

    assert result.status == "success"
    assert result.structured_payload["status"] == "executed_with_errors"
    assert result.structured_payload["source_index"] == [
        {"class_name": "com.example.Helper", "file_path": "sources/com/example/Helper.java"},
        {"class_name": "com.example.Main", "file_path": "sources/com/example/Main.java"},
    ]
    assert (jadx["exit_code"], jadx["executed"], jadx["errors_count"]) == (3, True, 2)
    assert jadx["failed_nodes"] == ["Method: com.example.Main.parse(byte[]):int", "Class: com.example.Helper"]
    assert jadx["version_matches_lock"] is True
    assert jadx["command"][jadx["command"].index("--log-level") + 1] == "error"
    # A .jobf map next to the APK would rename classes: jadx must never read one, and saves its own to the workspace.
    command = jadx["command"]
    assert command[command.index("--deobf-cfg-file-mode") + 1] == "overwrite"
    workspace = tmp_path / "workspace"
    assert command[command.index("--deobf-cfg-file") + 1] == str(workspace / "jadx.jobf")
    assert command[command.index("-d") + 1] == str(workspace / "decompiled")


def test_run_manifest_records_the_jadx_flags_that_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "ok")
    _, jadx = _run(tmp_path)

    recorded = _collect_tooling_snapshot(SimpleNamespace(payloads={}))["jadx"]["commands"]["decompile"]
    workspace = str(tmp_path / "workspace")
    executed = [flag.replace(workspace, "<workspace>") for flag in jadx["command"][1:-3]]
    assert recorded == [*executed, "-d", "<out_dir>", "<apk>"]


def test_package_renames_come_from_the_map_jadx_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "renames")
    result, jadx = _run(tmp_path)

    assert result.structured_payload["package_renames"] == [
        {"original": "kotlin.io", "renamed": "kotlin.p000io"},
        {"original": "kotlin.io.encoding", "renamed": "kotlin.p000io.encoding"},
        {"original": "kotlin.io.path", "renamed": "kotlin.p000io.path"},
        {"original": "kotlin.js", "renamed": "kotlin.p001js"},
    ]
    map_path = tmp_path / "workspace" / "jadx.jobf"
    assert jadx["deobf_map"] == {"path": str(map_path), "written": True, "package_renames": 4}
    assert not list((tmp_path / "workspace" / "decompiled").rglob("*.jobf"))


def test_no_map_means_no_package_renames(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "ok")
    result, jadx = _run(tmp_path)

    assert result.structured_payload["package_renames"] == []
    assert jadx["deobf_map"]["written"] is False


def test_clean_exit_is_executed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "ok")
    result, jadx = _run(tmp_path)

    assert (result.status, result.structured_payload["status"]) == ("success", "executed")
    assert (jadx["errors_count"], jadx["failed_nodes"]) == (0, [])


def test_successful_exit_without_sources_is_not_a_clean_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "empty")
    result, jadx = _run(tmp_path)

    assert (result.status, result.structured_payload["status"]) == ("partial", "no_sources")
    assert (jadx["exit_code"], jadx["executed"], jadx["java_files"]) == (0, False, 0)


def test_layout_without_sources_dir_is_noted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "flat")
    result, _ = _run(tmp_path)

    assert result.structured_payload["source_index"] == [
        {"class_name": "com/example/Main.java", "file_path": "com/example/Main.java"}
    ]
    assert result.structured_payload["notes"].endswith(
        "No source files are under sources/, so files are named by path and attributed unknown."
    )


@pytest.mark.parametrize("mode", ["ok", "mixed"])
def test_notes_do_not_mention_layout_when_sources_dir_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, mode)
    result, _ = _run(tmp_path)

    assert result.structured_payload["notes"] == "Jadx completed successfully."


def test_crash_is_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "crash")
    result, jadx = _run(tmp_path)

    assert (result.status, result.structured_payload["status"]) == ("partial", "partial")
    assert (jadx["exit_code"], jadx["executed"]) == (1, False)


def test_timeout_is_reported_and_not_trusted_as_complete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "slow")
    monkeypatch.setenv("MAESTROID_JADX_TIMEOUT_SECONDS", "1")
    result, jadx = _run(tmp_path)

    assert (result.status, result.structured_payload["status"]) == ("partial", "timed_out")
    assert (jadx["timed_out"], jadx["executed"], jadx["timeout_seconds"]) == (True, False, 1)


def test_strict_mode_rejects_versions_other_than_the_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "ok", version="1.5.0")
    result, jadx = _run(tmp_path, strict=True)

    assert (result.status, result.structured_payload["status"]) == ("failed", "failed_policy")
    assert jadx["policy_violation"] == "JADX_VERSION_MISMATCH"
    assert jadx["version_matches_lock"] is False


def test_version_mismatch_outside_strict_mode_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "ok", version="1.5.0")
    result, jadx = _run(tmp_path)

    assert result.structured_payload["status"] == "executed"
    assert jadx["version_matches_lock"] is False


def test_strict_mode_accepts_the_locked_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_jadx(tmp_path, monkeypatch, "errors", version="1.5.6")
    result, _ = _run(tmp_path, strict=True)

    assert (result.status, result.structured_payload["status"]) == ("success", "executed_with_errors")
