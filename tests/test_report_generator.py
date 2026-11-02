from __future__ import annotations

from pathlib import Path

from maestroid.models import RunContext
from maestroid.skills.report_generator import DEEP_LINKS_SHOWN_PER_COMPONENT, ReportGeneratorSkill, _deep_links_line


def test_report_generator_adds_apk_technical_overview(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    app_dir = source_root / "sources" / "com" / "example"
    lib_dir = source_root / "sources" / "com" / "google"
    app_dir.mkdir(parents=True)
    lib_dir.mkdir(parents=True)
    (app_dir / "MainActivity.java").write_text(
        "package com.example;\npublic class MainActivity {\n  public void onCreate() {\n  }\n}\n",
        encoding="utf-8",
    )
    (lib_dir / "Sdk.java").write_text(
        "package com.google;\npublic class Sdk {\n  public void init() {\n  }\n}\n",
        encoding="utf-8",
    )

    context = RunContext(
        run_id="run-report-overview",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )
    context.payloads = {
        "apk-unpack": {
            "package_name": "com.example",
            "version_name": "1.2.3",
            "version_code": "123",
            "min_sdk": 24,
            "target_sdk": 34,
            "debuggable": False,
            "allow_backup": False,
            "signing": {
                "cert_subject": "CN=Example",
                "cert_issuer": "CN=Example",
                "cert_sha256": "b" * 64,
            },
            "archive_file_count": 10,
            "tooling": {},
        },
        "manifest-analysis": {
            "exported_components": [
                {
                    "component_type": "activity",
                    "name": "com.example.MainActivity",
                    "exported": True,
                    "permission": None,
                }
            ],
            "component_details": [
                {
                    "component_type": "activity",
                    "class_name": "com.example.MainActivity",
                    "target_activity": None,
                    "exported": True,
                    "exported_reason": "intent-filter",
                    "enabled": True,
                    "enabled_reason": "default",
                    "permission": None,
                    "read_permission": None,
                    "write_permission": None,
                    "process": None,
                    "warnings": [],
                }
            ],
            "intent_filters": [
                {
                    "component": "com.example.MainActivity",
                    "index": 0,
                    "actions": ["android.intent.action.VIEW"],
                    "categories": ["android.intent.category.BROWSABLE"],
                    "data": [],
                    "auto_verify": True,
                }
            ],
            "deep_links": [
                {
                    "component": "com.example.MainActivity",
                    "scheme": "https",
                    "host": "example.com",
                    "port": None,
                    "path": None,
                    "path_prefix": "/open",
                    "path_pattern": None,
                    "path_kind": "prefix",
                    "path_value": "/open",
                    "auto_verify": True,
                    "uri_pattern": "https://example.com/open*",
                }
            ],
            "custom_permissions": [],
            "provider_authorities": [],
            "file_provider": None,
            "queries_visibility": [{"package": "com.android.vending"}],
            "cleartext_traffic_permitted": False,
            "network_security_config": {"resource": "@xml/network_security_config"},
            "provenance": {
                "source": "aapt-xmltree",
                "confidence": "high",
                "mismatch": False,
            },
            "warnings": [],
            "notes": "Parsed with aapt xmltree adapter.",
            "tooling": {},
        },
        "decompile-analysis": {
            "decompiler": "jadx",
            "status": "executed",
            "source_root": str(source_root),
            "source_index": [
                {
                    "class_name": "com.example.MainActivity",
                    "file_path": "sources/com/example/MainActivity.java",
                },
                {
                    "class_name": "com.google.Sdk",
                    "file_path": "sources/com/google/Sdk.java",
                },
            ],
            "notes": "Jadx completed successfully.",
            "tooling": {},
        },
        "llm-triage": {
            "findings": [],
        },
    }

    result = ReportGeneratorSkill().run(context)

    assert result.status == "success"
    assert "overview_md" in result.structured_payload
    assert result.produced_artifact_refs[-1] == "artifact:report-generator:overview-md"
    assert result.structured_payload["overview_md"].startswith("# APK Technical Overview")
    assert "## Declared Interaction Points" in result.structured_payload["overview_md"]
    assert "## APK Technical Overview" in result.structured_payload["report_md"]
    assert "Manifest components backed by decompiled code" in result.structured_payload["report_md"]
    assert "com.example.MainActivity" in result.structured_payload["report_md"]
    assert "Ownership mix" in result.structured_payload["report_md"]
    assert "Deep link URIs: 1" in result.structured_payload["report_md"]
    assert "  deep_links=['https://example.com/open*']\n" in result.structured_payload["overview_md"]


def test_deep_links_line_shows_the_first_patterns_and_counts_the_rest() -> None:
    patterns = [f"https://example.com/p{number:02d}" for number in range(DEEP_LINKS_SHOWN_PER_COMPONENT + 3)]

    assert _deep_links_line(patterns) == f"  deep_links={patterns[:DEEP_LINKS_SHOWN_PER_COMPONENT]} (+3 more)"
    assert _deep_links_line(patterns[:2]) == f"  deep_links={patterns[:2]}"
