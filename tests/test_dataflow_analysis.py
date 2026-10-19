from __future__ import annotations

from pathlib import Path
import json

import pytest

from maestroid.dataflow_profiles import load_dataflow_profile
from maestroid.models import RunContext
from maestroid.skills.dataflow_analysis import DataflowAnalysisSkill


def _make_context(workspace: Path, source_root: Path | None = None) -> RunContext:
    context = RunContext(
        run_id="run-test-dataflow",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=True,
        strict_tools=False,
    )
    if source_root is not None:
        context.payloads["decompile-analysis"] = {"source_root": str(source_root)}
    return context


def test_dataflow_analysis_produces_flows_for_source_sink_methods(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "MainActivity.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class MainActivity {",
                "  public void sendData() {",
                "    Intent intent = getIntent();",
                "    String payload = intent.toString();",
                "    Log.d(\"dbg\", intent.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))

    assert result.status == "success"
    payload = result.structured_payload
    assert payload["coverage"]["scanned_files"] == 1
    assert payload["flows"]
    assert payload["profile"]["profile_id"] == "android-default"
    assert payload["tooling"]["dataflow_profile"]["loaded"] is True

    first_flow = payload["flows"][0]
    assert first_flow["source"] in {"intent", "user_input", "ipc", "external_storage", "network_response"}
    assert first_flow["sink"] in {"network", "logs", "files", "third_party_sdk"}
    assert "MainActivity.sendData" in first_flow["path_summary"]
    assert 0.0 <= first_flow["confidence"] <= 1.0
    assert isinstance(first_flow.get("taint_chain"), list)
    assert first_flow["ownership"] == "unknown"
    assert first_flow["source_location"]["line_start"] == 3
    assert first_flow["sink_location"]["line_start"] == 5
    assert first_flow["confidence_basis"]["profile_id"] == "android-default"
    assert any(step.startswith("source:") for step in first_flow["taint_chain"])
    assert any(step.startswith("sink:") for step in first_flow["taint_chain"])


def test_dataflow_analysis_returns_partial_without_decompiled_sources(tmp_path: Path) -> None:
    result = DataflowAnalysisSkill().run(_make_context(tmp_path, None))

    assert result.status == "partial"
    payload = result.structured_payload
    assert payload["flows"] == []
    assert payload["coverage"]["scanned_files"] == 0
    assert payload["profile"]["profile_id"] == "android-default"


def test_dataflow_analysis_prioritizes_first_party_paths(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    first_party = source_root / "sources" / "com" / "example" / "Feature.java"
    first_party.parent.mkdir(parents=True, exist_ok=True)
    first_party.write_text(
        "\n".join(
            [
                "public class Feature {",
                "  public void upload() {",
                "    Intent i = getIntent();",
                "    Log.d(\"dbg\", i.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    third_party = source_root / "sources" / "android" / "support" / "v4" / "Noise.java"
    third_party.parent.mkdir(parents=True, exist_ok=True)
    third_party.write_text(
        "\n".join(
            [
                "public class Noise {",
                "  public void send() {",
                "    Intent i = getIntent();",
                "    Log.d(\"dbg\", i.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    context.payloads["apk-unpack"] = {"package_name": "com.example"}

    result = DataflowAnalysisSkill().run(context)

    assert result.status == "success"
    flows = result.structured_payload["flows"]
    assert flows
    assert all(flow["ownership"] == "first_party" for flow in flows)
    assert result.structured_payload["coverage"]["raw_candidate_flows"] >= len(flows)
    assert result.structured_payload["coverage"]["first_party_candidate_flows"] >= len(flows)


def test_dataflow_analysis_names_classes_relative_to_jadx_sources_dir(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    first_party = source_root / "sources" / "com" / "example" / "Feature.java"
    first_party.parent.mkdir(parents=True, exist_ok=True)
    first_party.write_text(
        "\n".join(
            [
                "public class Feature {",
                "  public void upload() {",
                "    Intent i = getIntent();",
                "    Log.d(\"dbg\", i.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    third_party = source_root / "sources" / "android" / "support" / "v4" / "Noise.java"
    third_party.parent.mkdir(parents=True, exist_ok=True)
    third_party.write_text(
        "\n".join(
            [
                "public class Noise {",
                "  public void send() {",
                "    Intent i = getIntent();",
                "    Log.d(\"dbg\", i.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    context.payloads["apk-unpack"] = {"package_name": "com.example"}
    result = DataflowAnalysisSkill().run(context)

    flows = result.structured_payload["flows"]
    assert flows
    assert all(flow["path_summary"].startswith("com.example.Feature.upload [sources/com/example/Feature.java:") for flow in flows)
    assert all(flow["sink_location"]["class_name"] == "com.example.Feature" for flow in flows)
    assert all(flow["ownership"] == "first_party" for flow in flows)


def test_dataflow_analysis_tracks_assignment_propagation(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "Propagation.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class Propagation {",
                "  public void flow() {",
                "    Intent i = getIntent();",
                "    String payload = i.toString();",
                "    Log.d(\"dbg\", payload);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    flows = result.structured_payload["flows"]
    assert flows
    assert any("Propagation.flow" in flow["path_summary"] for flow in flows)
    assert any("assign:payload@" in "|".join(flow.get("taint_chain", [])) for flow in flows)


def test_dataflow_profile_rejects_legacy_third_party_prefixes(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    profile_path = profiles_dir / "legacy-profile.json"
    profile_path.write_text(
        json.dumps(
            {
                "profile_id": "legacy",
                "version": "1.0.0",
                "third_party_prefixes": ["android."],
                "sources": [{"id": "intent", "pattern": "getIntent\\("}],
                "sinks": [{"id": "logs", "pattern": "Log\\.d\\("}],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError) as excinfo:
        load_dataflow_profile("legacy", profiles_dir)

    message = str(excinfo.value)
    assert str(profile_path) in message
    assert "'third_party_prefixes' is no longer supported" in message
    assert "DEFAULT_THIRD_PARTY_PREFIXES" in message


def test_dataflow_analysis_uses_custom_profile(tmp_path: Path) -> None:
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)
    (profiles_dir / "custom-profile.json").write_text(
        json.dumps(
            {
                "profile_id": "custom-lab",
                "version": "9.9.9",
                "description": "Custom profile",
                "limitations": ["custom profile"],
                "sources": [
                    {
                        "id": "intent",
                        "title": "Intent",
                        "pattern": "getIntent\\(",
                        "base_confidence": 0.9,
                    }
                ],
                "sinks": [
                    {
                        "id": "logs",
                        "title": "Logs",
                        "pattern": "Log\\.d\\(",
                        "base_confidence": 0.85,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    source_file = source_root / "sources" / "com" / "example" / "MainActivity.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class MainActivity {",
                "  public void sendData() {",
                "    Intent intent = getIntent();",
                "    Log.d(\"dbg\", intent.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    context = _make_context(tmp_path, source_root)
    context.dataflow_source_sink_profile = "custom-lab"
    result = DataflowAnalysisSkill(profile_id="custom-lab", profiles_dir=profiles_dir).run(context)

    assert result.status == "success"
    assert result.structured_payload["profile"]["profile_id"] == "custom-lab"
    assert result.structured_payload["sources"] == ["intent"]
    assert result.structured_payload["sinks"] == ["logs"]


def test_dataflow_analysis_propagates_through_helper_return(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "HelperReturn.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class HelperReturn {",
                "  public String readIntent() {",
                "    Intent intent = getIntent();",
                "    return intent.toString();",
                "  }",
                "  public void flow() {",
                "    String payload = readIntent();",
                "    Log.d(\"dbg\", payload);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    flows = result.structured_payload["flows"]

    assert flows
    helper_flow = next(flow for flow in flows if "HelperReturn.flow" in flow["path_summary"])
    assert any(step.startswith("call_return:readIntent@") for step in helper_flow["path_steps"])


def test_dataflow_analysis_propagates_arguments_into_helper_sink(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "HelperSink.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class HelperSink {",
                "  public void emit(String payload) {",
                "    Log.d(\"dbg\", payload);",
                "  }",
                "  public void flow() {",
                "    Intent intent = getIntent();",
                "    emit(intent.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    flows = result.structured_payload["flows"]

    assert flows
    helper_flow = next(flow for flow in flows if flow["sink"] == "logs")
    assert any(step.startswith("call:emit@") for step in helper_flow["path_steps"])
    assert helper_flow["sink_location"]["method_name"] == "emit"


def test_dataflow_analysis_propagates_fields_across_methods(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "FieldFlow.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class FieldFlow {",
                "  public void store() {",
                "    Intent intent = getIntent();",
                "    this.cached = intent.toString();",
                "  }",
                "  public void emit() {",
                "    Log.d(\"dbg\", this.cached);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    flows = result.structured_payload["flows"]

    assert flows
    field_flow = next(flow for flow in flows if flow["sink_location"]["method_name"] == "emit")
    assert any("field_write:cached@" in step for step in field_flow["path_steps"])


def test_dataflow_analysis_suppresses_barrier_sanitized_flows(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "Sanitized.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class Sanitized {",
                "  public void flow() {",
                "    Intent intent = getIntent();",
                "    String safe = sanitize(intent.toString());",
                "    Log.d(\"dbg\", safe);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))

    assert result.structured_payload["flows"] == []


def test_dataflow_analysis_tracks_unsupported_constructs(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "Unsupported.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class Unsupported {",
                "  public void flow() {",
                "    Intent intent = getIntent();",
                "    Class.forName(\"com.example.Hidden\");",
                "    Log.d(\"dbg\", intent.toString());",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    coverage = result.structured_payload["coverage"]
    flow = result.structured_payload["flows"][0]

    assert any(item.startswith("reflection:com.example.Unsupported.flow@4") for item in coverage["unsupported_constructs"])
    assert any(item.startswith("reflection:com.example.Unsupported.flow@4") for item in flow["confidence_basis"]["unsupported"])


def test_dataflow_analysis_respects_method_boundaries(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "sources" / "com" / "example" / "Boundary.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text(
        "\n".join(
            [
                "public class Boundary {",
                "  public void sourceMethod() {",
                "    Intent i = getIntent();",
                "  }",
                "  public void sinkMethod() {",
                "    Log.d(\"dbg\", \"no tainted var\");",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))
    assert result.structured_payload["flows"] == []


def test_dataflow_analysis_survives_jadx_bad_code_assignment(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_file = source_root / "sources" / "p182k2" / "C4848H.java"
    source_file.parent.mkdir(parents=True, exist_ok=True)
    # Verbatim `--show-bad-code` output from jadx 1.5.6: a declaration whose variable name is empty.
    source_file.write_text(
        "\n".join(
            [
                "public class C4848H {",
                "    public final void m9406s(int i) {",
                "        for (int i7 = 5; i5 < i7; i7 = 5) {",
                "            ?? r8 = 0;",
                "             = 0;",
                "            r8 = 0;",
                "        }",
                "        String payload = getIntent().getStringExtra(\"entry\");",
                "        android.util.Log.d(\"tag\", payload);",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    result = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root))

    assert result.status == "success"
    flows = result.structured_payload["flows"]
    assert [(flow["source"], flow["sink"]) for flow in flows] == [("intent", "logs")]


def test_dataflow_analysis_skips_unnamed_parameters_in_bad_code() -> None:
    skill = DataflowAnalysisSkill()
    assert skill._parse_param_names("int i, = x") == ["i"]
    assert skill._parse_param_names("=") == []
    assert skill._parse_param_names("@Annotated final String a, int[] b") == ["a", "b"]


def _write_source(tmp_path: Path, relative: str, lines: list[str]) -> Path:
    source_root = tmp_path / "decompiled"
    source_file = source_root / "sources" / relative
    source_file.parent.mkdir(parents=True, exist_ok=True)
    source_file.write_text("\n".join(lines), encoding="utf-8")
    return source_root


def test_dataflow_analysis_covers_methods_declaring_throws(tmp_path: Path) -> None:
    # jadx 1.5.6 restores throws clauses; such methods were previously never analyzed.
    source_root = _write_source(
        tmp_path,
        "com/example/PdfExporter.java",
        [
            "public class PdfExporter {",
            "    /* JADX INFO: renamed from: D */",
            "    public final void m8184D() throws com.itextpdf.text.DocumentException {",
            "        java.io.File file = new java.io.File(android.os.Environment.getExternalStorageDirectory() + \"/PDF\");",
            "        java.io.FileOutputStream fileOutputStream = new java.io.FileOutputStream(file);",
            "    }",
            "}",
        ],
    )

    payload = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root)).structured_payload

    assert [(flow["source"], flow["sink"]) for flow in payload["flows"]] == [("external_storage", "files")]
    assert "PdfExporter.m8184D" in payload["flows"][0]["path_summary"]


def test_dataflow_analysis_recognizes_jadx_declaration_shapes() -> None:
    skill = DataflowAnalysisSkill()
    lines = [
        "public class Shapes {",
        "    Shapes() {",
        "    }",
        "    static /* synthetic */ void lambda$onCreate$0(com.example.Shapes shapes) throws android.os.RemoteException {",
        "    }",
        "    public retrofit2.Converter<okhttp3.ResponseBody, ?> responseBodyConverter(java.lang.reflect.Type type) {",
        "        return null;",
        "    }",
        "    public final scala.Option<A>.WithFilter withFilter(scala.Function1<A, java.lang.Object> function1) {",
        "        return null;",
        "    }",
        "    public void setContentView(@android.annotation.SuppressLint({\"UnknownNullness\", \"MissingNullability\"}) android.view.View view) {",
        "    }",
        "    static {",
        "    }",
        "    public final java.lang.Runnable task = new java.lang.Runnable() { // from class: com.example.Shapes.1",
        "        {",
        "        }",
        "        public final void run() {",
        "        }",
        "    };",
        "}",
    ]

    names = [method["name"] for method in skill._extract_method_blocks(lines)]

    assert names == [
        "Shapes",
        "lambda$onCreate$0",
        "responseBodyConverter",
        "withFilter",
        "setContentView",
        "<clinit>",
        "<instance_init>",
        "run",
    ]
    assert skill._extract_method_blocks(lines)[4]["params"] == ["view"]


def test_dataflow_analysis_ignores_braces_and_keywords_in_literals_and_comments(tmp_path: Path) -> None:
    source_root = _write_source(
        tmp_path,
        "com/example/Payloads.java",
        [
            "public class Payloads {",
            "    public final java.lang.String template() {",
            "        java.lang.String json = \"{\\\"key\\\": {\";",
            "        char open = '{';",
            "        /* Method dump skipped: invoke-virtual {v0, v1}, foo",
            "           } else if (v0 == v1) { */",
            "        return json; // }",
            "    }",
            "    public final void leak() {",
            "        java.lang.String extra = getIntent().getStringExtra(\"token\");",
            "        android.util.Log.d(\"tag\", extra);",
            "    }",
            "}",
        ],
    )
    skill = DataflowAnalysisSkill()
    lines = (source_root / "sources" / "com" / "example" / "Payloads.java").read_text(encoding="utf-8").splitlines()

    assert [(method["name"], method["start"], method["end"]) for method in skill._extract_method_blocks(lines)] == [
        ("template", 2, 8),
        ("leak", 9, 12),
    ]
    flows = skill.run(_make_context(tmp_path, source_root)).structured_payload["flows"]
    assert [(flow["source"], flow["sink"]) for flow in flows] == [("intent", "logs")]
    assert "Payloads.leak" in flows[0]["path_summary"]


def test_dataflow_analysis_analyzes_static_initializers(tmp_path: Path) -> None:
    source_root = _write_source(
        tmp_path,
        "com/example/Boot.java",
        [
            "public class Boot {",
            "    static {",
            "        java.io.File dir = android.os.Environment.getExternalStorageDirectory();",
            "        android.util.Log.d(\"boot\", dir.toString());",
            "    }",
            "}",
        ],
    )

    flows = DataflowAnalysisSkill().run(_make_context(tmp_path, source_root)).structured_payload["flows"]

    assert [(flow["source"], flow["sink"]) for flow in flows] == [("external_storage", "logs")]
