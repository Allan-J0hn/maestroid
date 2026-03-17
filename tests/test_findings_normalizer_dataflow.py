from __future__ import annotations

from pathlib import Path

from maestroid.models import RunContext
from maestroid.skills.findings_normalizer import FindingsNormalizerSkill


def _make_context(workspace: Path) -> RunContext:
    return RunContext(
        run_id="run-test-normalizer-dataflow",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=True,
        strict_tools=False,
    )


def _seed_required_payloads(context: RunContext) -> None:
    context.payloads["rule-engine"] = {
        "matches": [],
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
            "mismatch": False,
        },
        "warnings": [],
        "notes": "",
        "tooling": {},
    }


def test_findings_normalizer_includes_dataflow_findings(tmp_path: Path) -> None:
    context = _make_context(tmp_path)
    _seed_required_payloads(context)
    context.payloads["dataflow-analysis"] = {
        "flows": [
            {
                "source": "intent",
                "sink": "network",
                "path_summary": "com.example.MainActivity.sendData [com/example/MainActivity.java:12 -> com/example/MainActivity.java:20]",
                "confidence": 0.9,
                "taint_chain": ["source:intent@12", "assign:payload@13", "sink:network@20"],
            }
        ]
    }

    result = FindingsNormalizerSkill().run(context)

    assert result.status == "success"
    findings = result.structured_payload["findings"]
    assert len(findings) == 1

    finding = findings[0]
    assert finding["detector"]["tool"] == "dataflow-analysis"
    assert finding["detector"]["rule_id"] == "MST-DATAFLOW-001"
    assert finding["location"]["file_path"] == "com/example/MainActivity.java"
    assert finding["location"]["class_name"] == "com.example.MainActivity"
    assert finding["location"]["method_name"] == "sendData"
    assert finding["location"]["line_start"] == 12
    assert finding["location"]["line_end"] == 20
    assert finding["evidence"]["source"] == "intent"
    assert finding["evidence"]["sink"] == "network"
    assert finding["evidence"]["taint_chain"] == ["source:intent@12", "assign:payload@13", "sink:network@20"]
    assert finding["provenance"]["run_id"] == context.run_id


def test_findings_normalizer_dataflow_fallback_location(tmp_path: Path) -> None:
    context = _make_context(tmp_path)
    _seed_required_payloads(context)
    context.payloads["dataflow-analysis"] = {
        "flows": [
            {
                "source": "user_input",
                "sink": "logs",
                "path_summary": "unparseable",
                "confidence": 0.65,
            }
        ]
    }

    finding = FindingsNormalizerSkill().run(context).structured_payload["findings"][0]
    assert finding["location"]["class_name"] == "unknown"
    assert finding["location"]["method_name"] == "unknown"
    assert finding["location"]["file_path"] == "unknown"
    assert finding["severity"] == "low"
