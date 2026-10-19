from __future__ import annotations

import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from maestroid.skills.apk_unpack import ApkUnpackSkill

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_APP_APK = REPO_ROOT / "testdata" / "apps" / "maestroid-testapp.apk"
# What aapt and aapt2 (build-tools 36.0.0) print for `dump badging` on the test app; they differ only in the
# minimum SDK line (sdkVersion:'24' vs minSdkVersion:'24').
BADGING = REPO_ROOT / "testdata" / "badging"


def _run_with_badging(monkeypatch: pytest.MonkeyPatch, binary: str, badging: str) -> dict:
    monkeypatch.setattr(ApkUnpackSkill, "_resolve_bin", lambda self, env, names: binary if env == "AAPT_BIN" else None)
    monkeypatch.setattr(ApkUnpackSkill, "_run_optional_command", lambda self, candidates: badging if candidates else "")
    return ApkUnpackSkill(TEST_APP_APK).run(SimpleNamespace()).structured_payload


@pytest.mark.parametrize("dialect", ["aapt", "aapt2"])
def test_badging_fields_from_aapt_and_aapt2(monkeypatch: pytest.MonkeyPatch, dialect: str) -> None:
    badging = (BADGING / f"maestroid-testapp.{dialect}.txt").read_text(encoding="utf-8")
    payload = _run_with_badging(monkeypatch, f"/sdk/build-tools/{dialect}", badging)

    assert payload["package_name"] == "com.maestroid.testapp"
    assert (payload["version_code"], payload["version_name"]) == ("1", "1.0-fixture")
    assert (payload["min_sdk"], payload["target_sdk"]) == (24, 37)
    assert payload["debuggable"] is False


def _real_aapt_binaries() -> list[str]:
    candidates = [os.getenv("AAPT_BIN"), os.getenv("AAPT2_BIN"), shutil.which("aapt"), shutil.which("aapt2")]
    return sorted({binary for binary in candidates if binary and Path(binary).exists()})


@pytest.mark.skipif(not _real_aapt_binaries(), reason="no aapt/aapt2 binary available (set AAPT_BIN or AAPT2_BIN)")
def test_live_badging_min_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    for binary in _real_aapt_binaries():
        monkeypatch.setenv("AAPT_BIN", binary)
        payload = ApkUnpackSkill(TEST_APP_APK).run(SimpleNamespace()).structured_payload
        assert (payload["min_sdk"], payload["target_sdk"]) == (24, 37), binary
