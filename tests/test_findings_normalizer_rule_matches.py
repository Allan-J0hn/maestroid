from __future__ import annotations

from pathlib import Path

from maestroid.models import RunContext
from maestroid.skills.findings_normalizer import FindingsNormalizerSkill


def _make_context(workspace: Path) -> RunContext:
    return RunContext(
        run_id="run-test-normalizer-rules",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )


def test_findings_normalizer_preserves_rule_method_name(tmp_path: Path) -> None:
    context = _make_context(tmp_path)
    context.payloads["rule-engine"] = {
        "matches": [
            {
                "title": "WebView JavaScript enabled",
                "category": "webview",
                "severity": "medium",
                "confidence": 0.85,
                "rule_id": "MST-WEBVIEW-001",
                "engine_version": "0.2.0",
                "file_path": "com/example/app/WebActivity.java",
                "class_name": "com.example.app.WebActivity",
                "method_name": "configure",
                "line_number": 3,
                "snippet": "webView.getSettings().setJavaScriptEnabled(true);",
                "component_name": None,
                "owasp": {
                    "masvs": ["MASVS-PLATFORM"],
                    "maswe": ["MASWE-0030"],
                    "mobile_top10": ["M1"],
                    "cwe": ["CWE-79"]
                },
                "remediation": "Disable JavaScript unless strictly required and constrain content sources."
            }
        ],
        "ruleset": "rule-pack-v1",
    }
    context.payloads["secrets-scan"] = {
        "matches": [],
        "ruleset": "secrets-pack-v1",
        "notes": "",
        "tooling": {},
    }
    context.payloads["manifest-analysis"] = {
        "exported_components": [],
        "component_details": [],
        "intent_filters": [],
        "deep_links": [],
        "custom_permissions": [],
        "provider_authorities": [],
        "file_provider": None,
        "queries_visibility": [],
        "cleartext_traffic_permitted": None,
        "network_security_config": None,
        "provenance": {
            "source": "androidmanifest.xml",
            "confidence": "high",
            "mismatch": False
        },
        "warnings": [],
        "notes": "",
        "tooling": {},
    }

    finding = FindingsNormalizerSkill().run(context).structured_payload["findings"][0]

    assert finding["location"]["method_name"] == "configure"
    assert finding["detector"]["rule_id"] == "MST-WEBVIEW-001"