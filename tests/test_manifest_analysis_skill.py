from __future__ import annotations

import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from maestroid.android.resources import parse_resource_dump
from maestroid.contracts import validate_skill_output
from maestroid.skills import manifest_analysis
from maestroid.skills.manifest_analysis import AaptTool, ManifestAnalysisSkill

GENERATED = Path(__file__).resolve().parents[1] / "testdata" / "manifest_fixtures" / "generated"
AAPT = AaptTool(binary="/sdk/aapt", dialect="aapt", version="Android Asset Packaging Tool, v0.2-1")
AAPT2 = AaptTool(binary="/sdk/aapt2", dialect="aapt2", version="Android Asset Packaging Tool (aapt) 2.20-1")


def _context() -> SimpleNamespace:
    return SimpleNamespace(payloads={"apk-unpack": {"min_sdk": 24, "target_sdk": 34}})


def _fake_tools(monkeypatch: pytest.MonkeyPatch, fixture: str, tools: list[AaptTool], failing: set[str]) -> None:
    def fake_run(command: list[str], timeout: int) -> tuple[int | None, str, str]:
        binary = command[0]
        if binary in failing:
            return 1, "", "ERROR: dump failed"
        dialect = "aapt2" if binary.endswith("aapt2") else "aapt"
        return 0, (GENERATED / fixture / f"{dialect}.xmltree.txt").read_text(encoding="utf-8"), ""

    def fake_stream(command: list[str], dialect: str, timeout: int):
        lines = (GENERATED / fixture / f"{dialect}.resources.txt").read_text(encoding="utf-8").splitlines()
        return parse_resource_dump(lines, dialect), 0, ""

    monkeypatch.setattr(ManifestAnalysisSkill, "_discover_aapt_tools", lambda self: list(tools))
    monkeypatch.setattr(manifest_analysis, "_run", fake_run)
    monkeypatch.setattr(manifest_analysis, "_stream_resource_dump", fake_stream)


def test_skill_uses_aapt_and_validates_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, "semantics", [AAPT, AAPT2], failing=set())
    result = ManifestAnalysisSkill(Path("fixture.apk")).run(_context())

    assert result.status == "success"
    payload = result.structured_payload
    validate_skill_output("manifest-analysis", payload)
    assert payload["provenance"]["source"] == "aapt-xmltree"
    assert payload["provenance"]["confidence"] == "high"
    assert payload["provenance"]["mismatch"] is False
    assert payload["provenance"]["reference_resolution"]["references_unresolved"] == 0
    assert payload["tooling"]["xmltree"]["dialect"] == "aapt"
    assert payload["tooling"]["resources"]["executed"] is True
    assert "apkanalyzer" not in payload["tooling"]


def test_skill_falls_back_to_aapt2_when_aapt_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, "semantics", [AAPT, AAPT2], failing={AAPT.binary})
    result = ManifestAnalysisSkill(Path("fixture.apk")).run(_context())

    assert result.status == "success"
    payload = result.structured_payload
    assert payload["provenance"]["source"] == "aapt2-xmltree"
    attempts = payload["tooling"]["xmltree"]["attempts"]
    assert [(item["dialect"], item["parsed"]) for item in attempts] == [("aapt", False), ("aapt2", True)]


def test_skill_reports_obfuscation_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, "semantics_obfuscated", [AAPT], failing=set())
    payload = ManifestAnalysisSkill(Path("fixture.apk")).run(_context()).structured_payload

    anomalies = payload["provenance"]["attribute_name_anomalies"]
    assert anomalies["stripped_attribute_names"] > 0
    assert any("manifest obfuscation" in warning for warning in payload["warnings"])


def test_skill_flags_sdk_mismatch_against_badging(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_tools(monkeypatch, "semantics", [AAPT], failing=set())
    context = SimpleNamespace(payloads={"apk-unpack": {"min_sdk": 24, "target_sdk": 30}})
    payload = ManifestAnalysisSkill(Path("fixture.apk")).run(context).structured_payload

    assert payload["provenance"]["mismatch"] is True
    assert payload["application"]["target_sdk"] == 34


def test_skill_is_partial_without_any_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ManifestAnalysisSkill, "_discover_aapt_tools", lambda self: [])
    monkeypatch.delenv("APKANALYZER_BIN", raising=False)
    monkeypatch.setattr(manifest_analysis.shutil, "which", lambda name: None)
    result = ManifestAnalysisSkill(Path("fixture.apk")).run(_context())

    assert result.status == "partial"
    validate_skill_output("manifest-analysis", result.structured_payload)
    assert result.structured_payload["exported_components"] == []


def test_skill_survives_malformed_apkanalyzer_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ManifestAnalysisSkill, "_discover_aapt_tools", lambda self: [])
    monkeypatch.setenv("APKANALYZER_BIN", "/sdk/apkanalyzer")
    monkeypatch.setattr(manifest_analysis, "_resolve_configured", lambda value: value)
    monkeypatch.setattr(
        manifest_analysis, "_run", lambda command, timeout: (0, '<manifest\n    ="10.6.0"\n    package="com.example"/>', "")
    )
    result = ManifestAnalysisSkill(Path("fixture.apk")).run(_context())

    assert result.status == "partial"
    assert result.structured_payload["tooling"]["apkanalyzer"]["parsed"] is False


def _real_aapt_binaries() -> list[str]:
    candidates = [os.getenv("AAPT_BIN"), os.getenv("AAPT2_BIN"), shutil.which("aapt"), shutil.which("aapt2")]
    return [binary for binary in candidates if binary and Path(binary).exists()]


@pytest.mark.skipif(not _real_aapt_binaries(), reason="no aapt/aapt2 binary available (set AAPT_BIN or AAPT2_BIN)")
@pytest.mark.parametrize("fixture", ["semantics", "semantics_obfuscated", "app_permission", "legacy_provider"])
def test_live_tools_match_committed_dumps(fixture: str) -> None:
    from maestroid.android.manifest import build_manifest_payload
    from maestroid.android.xmltree import parse_xmltree

    result = ManifestAnalysisSkill(GENERATED / fixture / "fixture.apk").run(SimpleNamespace(payloads={}))
    assert result.status == "success"
    dialect = result.structured_payload["tooling"]["xmltree"]["dialect"]
    document = parse_xmltree((GENERATED / fixture / f"{dialect}.xmltree.txt").read_text(encoding="utf-8"), dialect)
    table = parse_resource_dump((GENERATED / fixture / f"{dialect}.resources.txt").read_text(encoding="utf-8").splitlines(), dialect)
    expected = build_manifest_payload(document, table_loader=lambda: table)
    for key in ("exported_components", "component_details", "deep_links", "custom_permissions", "application"):
        assert result.structured_payload[key] == expected[key]
