from __future__ import annotations

from pathlib import Path

import pytest

from maestroid.analysis import AnalysisBundle
from maestroid.detectors.base import DetectorFamily
from maestroid.detectors.factories import build_registry_for_family, build_rule_engine_registry, load_rule_pack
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
                "java.util.Random random = new java.util.Random();",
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


# Line shapes as jadx 1.5.6 prints them with maestroid's flags (--no-imports: classes outside the current package are
# fully qualified; int constants such as Context.MODE_WORLD_READABLE are inlined), from the test app and corpus scans.
RULE_SHAPES = {
    "MST-RANDOM-001": (
        [
            "return new java.util.Random().nextInt();",
            "this.random = new java.util.Random(42L);",
            "java.util.Collections.shuffle(list, new java.util.Random(seed));",
        ],
        [
            "return new java.security.SecureRandom().nextInt();",
            "int i = java.util.concurrent.ThreadLocalRandom.current().nextInt();",
            # Under --no-imports a simple name is a same-package class, never java.util.Random.
            "Random random = new Random();",
        ],
    ),
    "MST-CRYPTO-002": (
        [
            'javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");',
            'javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES");',
            'javax.crypto.Cipher.getInstance("DESede/ECB/PKCS5Padding");',
            'javax.crypto.Cipher.getInstance("aes/ecb/nopadding");',
            'javax.crypto.Cipher.getInstance("AES", "BC");',
            'javax.crypto.Cipher.getInstance("DES");',
            'javax.crypto.Cipher.getInstance("AES_256/ECB/NoPadding");',
        ],
        [
            'javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");',
            'javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");',
            'javax.crypto.Cipher.getInstance("RSA/ECB/PKCS1Padding");',
            'javax.crypto.Cipher.getInstance("RSA");',
            'javax.crypto.Cipher.getInstance("AESWrap");',
            'javax.crypto.Cipher.getInstance("AES/" + mode);',
            # Tink uses single-block AES/ECB as a primitive (CMAC, SIV); its factory field is CIPHER, not Cipher.
            'javax.crypto.Cipher cipher = com.google.crypto.tink.subtle.EngineFactory.CIPHER.getInstance("AES/ECB/NoPadding");',
        ],
    ),
    "MST-FILE-001": (
        [
            'java.io.FileOutputStream fileOutputStreamOpenFileOutput = context.openFileOutput("legacy.txt", 1);',
            'android.content.SharedPreferences prefs = context.getSharedPreferences("prefs", 2);',
            "context.openFileOutput(getName(file), 32769);",
            'context.openOrCreateDatabase("notes.db", 3, null);',
            'java.io.File dir = context.getDir("shared", 1);',
            "preferenceManager.setSharedPreferencesMode(1);",
            'openFileOutput("x", Context.MODE_WORLD_WRITEABLE);',
        ],
        [
            'context.openFileOutput("legacy.txt", 0);',
            'return context.getSharedPreferences("multidex.version", 4);',
            "java.io.FileOutputStream out = context.openFileOutput(CACHE_FILE, 32768);",
            "return context.getSharedPreferences(name, mode);",
            'context.openOrCreateDatabase("notes.db", 8, null);',
            "public static final int MODE_WORLD_READABLE = 1;",
            'context.openFileOutput("x", 10);',
        ],
    ),
}


@pytest.mark.parametrize("rule_id", sorted(RULE_SHAPES))
def test_rule_patterns_on_jadx_shapes(rule_id: str) -> None:
    pattern = next(rule["pattern"] for rule in load_rule_pack()["compiled_rules"] if rule["rule_id"] == rule_id)
    positives, negatives = RULE_SHAPES[rule_id]
    assert [line for line in positives if not pattern.search(line)] == []
    assert [line for line in negatives if pattern.search(line)] == []
