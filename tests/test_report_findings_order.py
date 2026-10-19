from __future__ import annotations

from maestroid.analysis.ownership import OwnershipContext
from maestroid.skills.report_generator import ReportGeneratorSkill

APK = {
    "package_name": "com.example",
    "sha256": "a" * 64,
    "version_name": "1.0",
    "version_code": "1",
    "min_sdk": 24,
    "target_sdk": 34,
}
MANIFEST = {
    "exported_components": [],
    "component_details": [],
    "deep_links": [],
    "queries_visibility": [],
    "custom_permissions": [],
    "provider_authorities": [],
    "cleartext_traffic_permitted": None,
    "network_security_config": None,
    "file_provider": None,
    "warnings": [],
}


def _finding(finding_id: str, title: str, severity: str, tier: str, score: float, class_name: str) -> dict:
    return {
        "finding_id": finding_id,
        "title": title,
        "severity": severity,
        "confidence": 0.86,
        "category": "component-exposure",
        "evidence": {"summary": "Pattern matched for MST-EXPORT-001."},
        "exploitability": {"tier": tier, "score": score, "rationale": "n/a"},
        "location": {"class_name": class_name, "file_path": "AndroidManifest.xml", "line_start": 1},
        "remediation": {"summary": f"Fix {class_name}."},
    }


def test_report_lists_findings_by_priority_with_location_and_remediation() -> None:
    findings = [
        _finding("rule-0001", "Launcher activity exported without permission (expected)", "info", "P3", 4.68, "com.example.Main"),
        _finding("rule-0002", "Exported content provider without permission", "high", "P2", 7.1, "com.example.DataProvider"),
        _finding("rule-0003", "Component exported without intent filter or permission", "medium", "P2", 6.2, "com.vendor.Helper"),
    ]
    skill = ReportGeneratorSkill()
    overview = skill._build_overview(APK, MANIFEST, None, OwnershipContext.from_payloads({"apk-unpack": APK}))  # type: ignore[arg-type]
    findings_json = {"apk": APK, "summary": {"total_findings": 3, "by_severity": {}}, "findings": findings}

    markdown = skill._build_markdown(findings_json, overview)

    positions = [markdown.index(f"- Location: {name} ") for name in ("com.example.DataProvider", "com.vendor.Helper", "com.example.Main")]
    assert positions == sorted(positions)
    assert "- Location: com.example.DataProvider (AndroidManifest.xml:1)" in markdown
    assert "- Remediation: Fix com.vendor.Helper." in markdown


def test_report_states_decompilation_failures_next_to_the_footprint() -> None:
    skill = ReportGeneratorSkill()
    decompile = {
        "decompiler": "jadx",
        "status": "executed_with_errors",
        "source_root": "/nonexistent",
        "source_index": [],
        "notes": "",
        "tooling": {"jadx": {"version": "1.5.6", "errors_count": 486}},
    }
    overview = skill._build_overview(APK, MANIFEST, decompile, OwnershipContext.from_payloads({"apk-unpack": APK}))  # type: ignore[arg-type]
    findings_json = {"apk": APK, "summary": {"total_findings": 0, "by_severity": {}}, "findings": []}

    expected = "- Decompilation: executed_with_errors (jadx 1.5.6); 486 classes or methods failed to decompile and were not analyzed"
    assert expected in skill._build_markdown(findings_json, overview)
    assert expected in skill._build_overview_markdown(APK, overview)
