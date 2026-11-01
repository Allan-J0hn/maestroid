from __future__ import annotations

from types import SimpleNamespace

from maestroid.skills.llm_triage import LLMTriageSkill


def _manifest_finding(finding_id: str, component: str) -> dict:
    return {
        "finding_id": finding_id,
        "title": "Exported component without permission",
        "detector": {"rule_id": "MST-EXPORT-001"},
        "location": {"file_path": "AndroidManifest.xml", "class_name": component, "line_start": 1},
    }


def test_distinct_manifest_findings_survive_deduplication() -> None:
    findings = [
        _manifest_finding("rule-aaaaaaaaaaaa", "com.example.SplashActivity"),
        _manifest_finding("rule-bbbbbbbbbbbb", "com.vendor.sdk.HelperActivity"),
        # An exact duplicate of the first finding from another detector path.
        _manifest_finding("rule-aaaaaaaaaaaa", "com.example.SplashActivity"),
    ]
    context = SimpleNamespace(payloads={"risk-scorer": {"findings": findings}})

    result = LLMTriageSkill().run(context)
    triaged = result.structured_payload["findings"]

    assert [item["location"]["class_name"] for item in triaged] == [
        "com.example.SplashActivity",
        "com.vendor.sdk.HelperActivity",
    ]
    # No LLM runs in this stage, and the findings say so.
    assert [item["llm_assist"] for item in triaged] == [{"used": False, "operations": [], "notes": ""}] * 2
    assert triaged[0]["llm_assist"] is not triaged[1]["llm_assist"]
    assert result.meta["command_signature"] == "dedup-finding-id-v1"
