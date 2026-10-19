from __future__ import annotations

from pathlib import Path

from maestroid.analysis import AnalysisBundle
from maestroid.detectors.base import DetectorFamily
from maestroid.detectors.factories import build_registry_for_family, build_rule_engine_registry
from maestroid.detectors.runtime import DetectorRuntime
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
    code_file = source_root / "sources" / "com" / "example" / "Insecure.java"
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
    matches = result.structured_payload["matches"]
    rule_ids = sorted({match["rule_id"] for match in matches})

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
    assert len(matches) == len(expected)
    assert rule_ids == expected


def test_rule_pack_v1_required_evidence_fields(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "OneFinding.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text("MessageDigest.getInstance(\"MD5\");\n", encoding="utf-8")

    context = _make_context(tmp_path, source_root)
    result = RuleEngineSkill().run(context)

    matches = result.structured_payload["matches"]
    assert matches, "Expected at least one rule match"

    for match in matches:
        assert match.get("file_path")
        assert match.get("class_name")
        assert isinstance(match.get("snippet", ""), str)
        assert match.get("rule_id")
        assert match.get("severity")


def test_rule_engine_can_load_selected_family_packs(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "Subset.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text(
        "\n".join(
            [
                "webView.getSettings().setJavaScriptEnabled(true);",
                "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    result = RuleEngineSkill(static_rule_families=("webview-browser", "network-trust")).run(context)

    assert result.status in {"success", "partial"}
    assert result.structured_payload["ruleset"] == "static-rule-families:webview-browser,network-trust@1.0.0"
    rule_ids = sorted({match["rule_id"] for match in result.structured_payload["matches"]})
    assert rule_ids == ["MST-NET-001", "MST-WEBVIEW-001"]


def test_api_misuse_family_is_rejected_from_shipped_factory_path() -> None:
    try:
        build_registry_for_family(DetectorFamily.API_MISUSE)
    except ValueError as exc:
        assert "experimental and not part of the shipped pipeline" in str(exc)
        assert "rule-pack patterns path" in str(exc)
        return

    raise AssertionError("Expected API_MISUSE family to remain rejected from shipped factory path")


def test_shipped_rule_engine_uses_android_aware_detector_for_webview_rules(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "WebViewUsage.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text(
        "\n".join(
            [
                "class WebViewUsage {",
                "    void configure(android.webkit.WebView webView, Object bridge) {",
                "        webView.getSettings().setJavaScriptEnabled(true);",
                "        webView.addJavascriptInterface(bridge, \"bridge\");",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    bundle = AnalysisBundle.from_context(context)
    registry, _ = build_rule_engine_registry()
    runtime = DetectorRuntime(registry)

    executions = runtime.run_all(bundle)
    webview_matches = [
        match
        for execution in executions
        for match in execution.matches
        if match.get("rule_id") in {"MST-WEBVIEW-001", "MST-WEBVIEW-002"}
    ]

    assert {match["detector_id"] for match in webview_matches} == {"patterns.android_api_rule_pack"}
    assert {match["detector_family"] for match in webview_matches} == {"patterns"}
    assert {match["primary_location"]["method_name"] for match in webview_matches} == {"configure"}
    assert sorted(match["rule_id"] for match in webview_matches) == ["MST-WEBVIEW-001", "MST-WEBVIEW-002"]