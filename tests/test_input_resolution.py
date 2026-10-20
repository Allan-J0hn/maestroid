from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import struct
import subprocess
import sys
import warnings
import zipfile
from pathlib import Path
from typing import Any

import pytest

from maestroid.artifacts import sha256_file
from maestroid import input_resolution
from maestroid.input_resolution import EXIT_INPUT_REJECTED, InputRejected, resolve_input

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_APK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.apk"
TEST_XAPK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.xapk"
EXPECTED = json.loads((REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.expected.json").read_text(encoding="utf-8"))
SAMPLE_APK = REPO_ROOT / "sample.apk"


def _resolve(path: Path, workspace: Path) -> input_resolution.ResolvedInput:
    return resolve_input(path, sha256_file(path), workspace, None)


def _xapk_parts() -> dict[str, bytes]:
    with zipfile.ZipFile(TEST_XAPK) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _write_zip(path: Path, members: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members:
            archive.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), data)
    return path


def _xapk(path: Path, manifest_changes: dict[str, Any] | None = None, extra: list[tuple[str, bytes]] | None = None,
          drop: tuple[str, ...] = ()) -> Path:
    parts = _xapk_parts()
    manifest = json.loads(parts.pop("manifest.json"))
    manifest.update(manifest_changes or {})
    members = [(name, data) for name, data in sorted(parts.items()) if name not in drop]
    members += extra or []
    members.append(("manifest.json", json.dumps(manifest).encode()))
    return _write_zip(path, members)


def _patch_member(path: Path, name: str, *, flag: int = 0, method: int | None = None) -> None:
    """Set flag bits and/or the compression method of one member in its local header and central directory entry."""
    data = bytearray(path.read_bytes())
    encoded = name.encode()
    with zipfile.ZipFile(path) as archive:
        local = archive.getinfo(name).header_offset
    central = data.index(b"PK\x01\x02")
    while True:
        name_length = struct.unpack_from("<H", data, central + 28)[0]
        if bytes(data[central + 46:central + 46 + name_length]) == encoded:
            break
        extra_length, comment_length = struct.unpack_from("<HH", data, central + 30)
        central = data.index(b"PK\x01\x02", central + 46 + name_length + extra_length + comment_length)
    for flags_at, method_at in ((local + 6, local + 8), (central + 8, central + 10)):
        struct.pack_into("<H", data, flags_at, struct.unpack_from("<H", data, flags_at)[0] | flag)
        if method is not None:
            struct.pack_into("<H", data, method_at, method)
    path.write_bytes(bytes(data))


def _hostile_apk(tmp_path: Path) -> Path:
    # The test-app APK with anti-analysis tricks on members other than the manifest: one member flagged as
    # encrypted, one with an unknown compression method. zipfile can no longer read their data.
    hostile = tmp_path / "hostile.apk"
    hostile.write_bytes(TEST_APK.read_bytes())
    _patch_member(hostile, "kotlin/kotlin.kotlin_builtins", flag=0x1)
    _patch_member(hostile, "kotlin/ranges/ranges.kotlin_builtins", method=99)
    return hostile


# Classification: an APK takes today's path, whatever its members hide.


def test_apk_input_is_analyzed_as_is(tmp_path: Path) -> None:
    resolved = _resolve(TEST_APK, tmp_path)
    assert resolved.analyzed_path == TEST_APK
    assert resolved.summary == {"kind": "apk", "sha256": EXPECTED["apk"]["sha256"], "analyzed_apk_sha256": EXPECTED["apk"]["sha256"]}
    assert not (tmp_path / "input").exists()


def test_sample_apk_without_manifest_is_still_an_apk(tmp_path: Path) -> None:
    assert _resolve(SAMPLE_APK, tmp_path).summary["kind"] == "apk"


def test_hostile_apk_members_are_never_read(tmp_path: Path) -> None:
    hostile = _hostile_apk(tmp_path)
    with zipfile.ZipFile(hostile) as archive:
        with pytest.raises(RuntimeError):
            archive.read("kotlin/kotlin.kotlin_builtins")
        with pytest.raises(NotImplementedError):
            archive.read("kotlin/ranges/ranges.kotlin_builtins")
    resolved = _resolve(hostile, tmp_path / "workspace")
    assert (resolved.analyzed_path, resolved.summary["kind"]) == (hostile, "apk")


@pytest.mark.parametrize(
    "members",
    [
        # A root manifest.json does not turn an APK into a container.
        [("AndroidManifest.xml", b"axml"), ("classes.dex", b"dex"), ("manifest.json", b"{}")],
        # Unsafe and duplicate names are tolerated in APKs: maestroid never extracts them.
        [("AndroidManifest.xml", b"axml"), ("../evil.so", b"x"), ("classes.dex", b"a"), ("classes.dex", b"b")],
    ],
)
def test_odd_apks_are_not_rejected(tmp_path: Path, members: list[tuple[str, bytes]]) -> None:
    with pytest.warns(UserWarning) if len({name for name, _ in members}) < len(members) else contextlib.nullcontext():
        path = _write_zip(tmp_path / "odd.apk", members)
    assert _resolve(path, tmp_path / "workspace").summary["kind"] == "apk"


# .xapk containers


def test_xapk_fixture_resolves_to_the_committed_apk(tmp_path: Path) -> None:
    resolved = _resolve(TEST_XAPK, tmp_path)
    assert resolved.analyzed_path == tmp_path / "input" / "maestroid-testapp.apk"
    assert resolved.analyzed_path.read_bytes() == TEST_APK.read_bytes()
    summary = resolved.summary
    assert (summary["kind"], summary["sha256"], summary["analyzed_apk_sha256"]) == (
        "xapk", EXPECTED["xapk"]["sha256"], EXPECTED["apk"]["sha256"]
    )
    splits = [{"id": s["id"], "kind": s["kind"], "native_abis": s["native_abis"]} for s in summary["xapk"]["splits"]]
    assert splits == EXPECTED["xapk"]["splits"]
    assert all(split["signed_by_base_certificate"] is None for split in summary["xapk"]["splits"])
    assert summary["warnings"] == ["apksigner unavailable: split signatures were not compared with the base APK"]
    # Splits are written under index names only; no archive name becomes a path.
    assert sorted(p.name for p in (tmp_path / "input").iterdir()) == ["maestroid-testapp.apk", "split-0.apk", "split-1.apk", "split-2.apk"]


def test_xapk_fixture_matches_expectations() -> None:
    assert TEST_XAPK.stat().st_size == EXPECTED["xapk"]["size_bytes"]
    assert sha256_file(TEST_XAPK) == EXPECTED["xapk"]["sha256"]
    # A rebuilt test-app APK must come with a rebuilt .xapk (scripts/build_test_app_xapk.py).
    assert _xapk_parts()[EXPECTED["xapk"]["base_file"]] == TEST_APK.read_bytes()


def _dex_split() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as split:
        split.writestr("AndroidManifest.xml", b"axml")
        split.writestr("classes.dex", b"dex")
    return buffer.getvalue()


@pytest.mark.parametrize(
    ("build", "reason"),
    [
        (lambda p: (p.write_bytes(b"not a zip"), p)[1], "not a readable zip archive"),
        (lambda p: _write_zip(p, [("readme.txt", b"x")]), "neither an APK"),
        (lambda p: _write_zip(p, [("toc.pb", b""), ("splits/base-master.apk", b"")]), ".apks archives are not supported"),
        (lambda p: _xapk(p, {"xapk_version": 1}), "unsupported xapk_version 1"),
        (lambda p: _xapk(p, {"split_apks": [{"file": "config.fr.apk", "id": "config.fr"}]}, drop=("com.maestroid.testapp.apk",)),
         "exactly one base APK (found 0)"),
        (lambda p: _xapk(p, {"split_apks": [{"file": "com.maestroid.testapp.apk", "id": "base"},
                                            {"file": "config.fr.apk", "id": "base"}]}), "lists a split id or file twice"),
        (lambda p: _xapk(p, {"split_apks": [{"file": "com.maestroid.testapp.apk", "id": "base"},
                                            {"file": "config.fr.apk", "id": "split_feature"}]}), "only config splits are supported"),
        (lambda p: _xapk(p, drop=("config.fr.apk",)), "which is not a root .apk member"),
        (lambda p: _xapk(p, extra=[("feature.apk", b"x")]), "unlisted APK, dex or OBB members: feature.apk"),
        (lambda p: _xapk(p, extra=[("../evil.png", b"x")]), "unsafe entry names: ../evil.png"),
        (lambda p: _xapk(p, extra=[("icon.png", b"a"), ("icon.png", b"b")]), "duplicate entries: icon.png"),
        (lambda p: _xapk(p, {"split_apks": [{"file": "com.maestroid.testapp.apk", "id": "base"},
                                            {"file": "config.dex.apk", "id": "config.dex"}]},
                         extra=[("config.dex.apk", _dex_split())],
                         drop=("config.fr.apk", "config.x86_64.apk", "config.xxhdpi.apk")), "contains dex"),
    ],
)
def test_xapk_refusals(tmp_path: Path, build, reason: str) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        path = build(tmp_path / "input.xapk")
    with pytest.raises(InputRejected, match=re.escape(reason)):
        _resolve(path, tmp_path / "workspace")


def test_xapk_manifest_json_must_be_valid(tmp_path: Path) -> None:
    parts = _xapk_parts()
    members = [(name, data) for name, data in sorted(parts.items()) if name != "manifest.json"] + [("manifest.json", b"{not json")]
    with pytest.raises(InputRejected, match="manifest.json is not valid JSON"):
        _resolve(_write_zip(tmp_path / "bad.xapk", members), tmp_path / "workspace")


def test_xapk_read_errors_are_rejections(tmp_path: Path) -> None:
    # Inside a container, member tricks are refused: the base would have to be extracted through them.
    path = _xapk(tmp_path / "tricked.xapk")
    _patch_member(path, "com.maestroid.testapp.apk", method=99)
    with pytest.raises(InputRejected, match="container could not be read"):
        _resolve(path, tmp_path / "workspace")


def test_xapk_size_limit_is_enforced_on_bytes_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(input_resolution, "MAX_MEMBER_BYTES", 100_000)
    with pytest.raises(InputRejected, match="com.maestroid.testapp.apk exceeds 100000 bytes"):
        _resolve(TEST_XAPK, tmp_path)


# End to end without tools (CI Tests has none): today's path for a hostile APK, determinism for xapk and refusals.


def _cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items()
           if key not in {"AAPT_BIN", "AAPT2_BIN", "APKANALYZER_BIN", "APKSIGNER_BIN", "JADX_BIN"}}
    env.update(PATH="/usr/bin:/bin", PYTHONPATH=str(REPO_ROOT / "src"), MAESTROID_STRICT_TOOLS="0")
    return subprocess.run([sys.executable, "-m", "maestroid.cli", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, check=False)


def _canonical(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("determinism_rules", REPO_ROOT / "tests" / "test_determinism.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module._canonicalize_payload(json.loads(path.read_text(encoding="utf-8")))


def test_hostile_apk_runs_like_any_apk(tmp_path: Path) -> None:
    hostile = _hostile_apk(tmp_path)
    completed = _cli([str(hostile), "--output-dir", str(tmp_path / "out")], REPO_ROOT)
    assert completed.returncode == 0, completed.stderr
    manifest = json.loads((tmp_path / "out" / "run_manifest.json").read_text())
    assert manifest["input"]["kind"] == "apk"
    assert manifest["apk_sha256"] == manifest["input"]["sha256"] == sha256_file(hostile)


def test_xapk_run_replays_and_names_the_package_without_aapt(tmp_path: Path) -> None:
    for run in ("run1", "run2"):
        completed = _cli([str(TEST_XAPK), "--output-dir", str(tmp_path / run)], REPO_ROOT)
        assert completed.returncode == 0, completed.stderr
    findings = json.loads((tmp_path / "run1" / "findings.json").read_text())
    # Without aapt the package falls back to the input file's stem, never to an archive name.
    assert findings["apk"]["package_name"] == "maestroid-testapp"
    assert findings["apk"]["sha256"] == EXPECTED["apk"]["sha256"]
    for name in ("findings.json", "run_manifest.json"):
        assert _canonical(tmp_path / "run1" / name) == _canonical(tmp_path / "run2" / name)


def test_rejected_input_writes_a_failed_manifest_and_exit_code(tmp_path: Path) -> None:
    bad = _xapk(tmp_path / "bad.xapk", {"xapk_version": 3})
    manifests = []
    for run in ("run1", "run2"):
        completed = _cli([str(bad), "--output-dir", str(tmp_path / run)], REPO_ROOT)
        assert completed.returncode == EXIT_INPUT_REJECTED
        assert "Input rejected: unsupported xapk_version 3" in completed.stderr
        assert sorted(p.name for p in (tmp_path / run).iterdir()) == ["run_manifest.json"]
        manifests.append(json.loads((tmp_path / run / "run_manifest.json").read_text()))
    assert manifests[0]["terminal_state"] == "failed"
    assert manifests[0]["apk_sha256"] is None
    assert manifests[0]["input"] == {"kind": None, "sha256": sha256_file(bad), "analyzed_apk_sha256": None}
    assert manifests[0]["failure_reason"].startswith("input_rejected: unsupported xapk_version 3")
    assert _canonical(tmp_path / "run1" / "run_manifest.json") == _canonical(tmp_path / "run2" / "run_manifest.json")
