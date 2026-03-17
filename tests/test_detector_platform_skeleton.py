from __future__ import annotations

from pathlib import Path

from maestroid.analysis import AnalysisBundle, build_manifest_graph
from maestroid.detectors import DetectorFamily, DetectorRuntime, build_default_registry
from maestroid.models import RunContext


def _make_context(workspace: Path, source_root: Path) -> RunContext:
    context = RunContext(
        run_id="run-detector-skeleton",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=True,
        strict_tools=False,
    )
    context.payloads["apk-unpack"] = {
        "package_name": "com.example",
        "version_name": "1.0",
        "version_code": "1",
        "min_sdk": 24,
        "target_sdk": 34,
        "debuggable": False,
        "allow_backup": False,
        "signing": {
            "cert_subject": "CN=Example",
            "cert_issuer": "CN=Example",
            "cert_sha256": "b" * 64,
        },
        "archive_file_count": 2,
        "tooling": {},
    }
    context.payloads["decompile-analysis"] = {
        "decompiler": "jadx",
        "status": "success",
        "source_root": str(source_root),
        "source_index": [
            {
                "class_name": "com.example.MainActivity",
                "file_path": "com/example/MainActivity.java",
            },
            {
                "class_name": "com.google.analytics.AnalyticsSdk",
                "file_path": "com/google/analytics/AnalyticsSdk.java",
            },
        ],
        "notes": "",
        "tooling": {},
    }
    context.payloads["manifest-analysis"] = {
        "exported_components": [
            {
                "component_type": "activity",
                "name": "com.example.MainActivity",
                "exported": True,
                "permission": None,
            }
        ],
        "component_details": [],
        "intent_filters": [],
        "deep_links": [],
        "custom_permissions": [],
        "provider_authorities": [],
        "file_provider": None,
        "queries_visibility": [],
        "cleartext_traffic_permitted": True,
        "network_security_config": None,
        "provenance": {
            "source": "AndroidManifest.xml",
            "confidence": "high",
            "mismatch": False,
        },
        "warnings": [],
        "notes": "",
        "tooling": {},
    }
    return context


def test_analysis_bundle_builds_shared_facts(tmp_path: Path) -> None:
    source_root = tmp_path / "sources"
    (source_root / "com" / "example").mkdir(parents=True)
    (source_root / "com" / "google" / "analytics").mkdir(parents=True)
    (source_root / "com" / "example" / "MainActivity.java").write_text(
        "class MainActivity {}\n",
        encoding="utf-8",
    )
    (source_root / "com" / "google" / "analytics" / "AnalyticsSdk.java").write_text(
        "class AnalyticsSdk {}\n",
        encoding="utf-8",
    )

    bundle = AnalysisBundle.from_context(_make_context(tmp_path, source_root))

    assert bundle.app_package == "com.example"
    assert len(bundle.code_index.files) == 2
    assert bundle.ownership_index.for_class_name("com.example.MainActivity").kind == "first_party"
    assert bundle.ownership_index.for_class_name("com.google.analytics.AnalyticsSdk").kind == "third_party"


def test_manifest_graph_exposes_exported_without_permission(tmp_path: Path) -> None:
    context = _make_context(tmp_path, tmp_path / "sources")

    graph = build_manifest_graph(context.payloads["manifest-analysis"])

    assert graph.cleartext_traffic_permitted is True
    assert graph.exported_without_permission()[0].name == "com.example.MainActivity"


def test_detector_runtime_runs_default_api_detector(tmp_path: Path) -> None:
    source_root = tmp_path / "sources"
    source_file = source_root / "com" / "example" / "MainActivity.java"
    source_file.parent.mkdir(parents=True)
    source_file.write_text(
        """
        class MainActivity {
            void configure(android.webkit.WebView webView) {
                webView.getSettings().setJavaScriptEnabled(true);
            }
        }
        """.strip(),
        encoding="utf-8",
    )
    library_file = source_root / "com" / "google" / "analytics" / "AnalyticsSdk.java"
    library_file.parent.mkdir(parents=True)
    library_file.write_text("class AnalyticsSdk {}\n", encoding="utf-8")

    bundle = AnalysisBundle.from_context(_make_context(tmp_path, source_root))
    runtime = DetectorRuntime(build_default_registry())

    execution = runtime.run_family(bundle, DetectorFamily.API_MISUSE)

    assert execution.detector_count == 1
    assert len(execution.matches) == 1
    assert execution.matches[0]["api_symbol"] == "WebSettings.setJavaScriptEnabled"
    assert execution.matches[0]["confidence_basis"]["ownership"] == "first_party"