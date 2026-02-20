from __future__ import annotations

from pathlib import Path

from maestroid.models import RunContext
from maestroid.skills.rule_engine import RuleEngineSkill


def _make_context(workspace: Path, source_root: Path) -> RunContext:
    context = RunContext(
        run_id="run-test-rule-pack",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )
    context.payloads["decompile-analysis"] = {
        "source_root": str(source_root),
    }
    context.payloads["manifest-analysis"] = {
        "cleartext_traffic_permitted": True,
        "exported_components": [
            {
                "component_type": "activity",
                "name": "com.example.ExportedActivity",
                "exported": True,
                "permission": None,
            }
        ],
    }
    return context


def test_rule_pack_v1_expected_rule_ids(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "com" / "example" / "Insecure.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text(
        "\n".join(
            [
                "webView.getSettings().setJavaScriptEnabled(true);",
                "webView.addJavascriptInterface(jsObj, \"bridge\");",
                "MessageDigest.getInstance(\"MD5\");",
                "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");",
                "Random random = new Random();",
                "openFileOutput(\"x\", MODE_WORLD_READABLE);",
                "Log.d(\"auth\", \"password=foo\");",
                "public void checkServerTrusted(X509Certificate[] chain, String authType) {}",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    result = RuleEngineSkill().run(context)

    assert result.status in {"success", "partial"}
    findings = result.structured_payload["findings"]
    rule_ids = sorted({finding["detector"]["rule_id"] for finding in findings})

    expected = sorted(
        [
            "MST-WEBVIEW-001",
            "MST-WEBVIEW-002",
            "MST-CRYPTO-001",
            "MST-CRYPTO-002",
            "MST-RANDOM-001",
            "MST-FILE-001",
            "MST-LOG-001",
            "MST-SSL-001",
            "MST-NET-001",
            "MST-EXPORT-001",
        ]
    )
    assert rule_ids == expected


def test_rule_pack_v1_required_evidence_fields(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "com" / "example" / "OneFinding.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text("MessageDigest.getInstance(\"MD5\");\n", encoding="utf-8")

    context = _make_context(tmp_path, source_root)
    result = RuleEngineSkill().run(context)

    findings = result.structured_payload["findings"]
    assert findings, "Expected at least one finding"

    for finding in findings:
        assert finding["location"].get("file_path")
        assert finding["location"].get("class_name")
        assert finding["location"].get("method_name") is not None
        assert isinstance(finding["evidence"].get("code_snippet", ""), str)
        assert finding["detector"].get("tool") == "rule-engine"
        assert finding["provenance"].get("run_id") == "run-test-rule-pack"