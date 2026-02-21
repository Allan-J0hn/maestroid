from __future__ import annotations

from pathlib import Path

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

    source_file = source_root / "com" / "example" / "MainActivity.java"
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

    first_flow = payload["flows"][0]
    assert first_flow["source"] in {"intent", "user_input", "ipc", "external_storage", "network_response"}
    assert first_flow["sink"] in {"network", "logs", "files", "third_party_sdk"}
    assert "MainActivity.sendData" in first_flow["path_summary"]
    assert 0.0 <= first_flow["confidence"] <= 1.0
    assert isinstance(first_flow.get("taint_chain"), list)
    assert any(step.startswith("source:") for step in first_flow["taint_chain"])
    assert any(step.startswith("sink:") for step in first_flow["taint_chain"])


def test_dataflow_analysis_returns_partial_without_decompiled_sources(tmp_path: Path) -> None:
    result = DataflowAnalysisSkill().run(_make_context(tmp_path, None))

    assert result.status == "partial"
    payload = result.structured_payload
    assert payload["flows"] == []
    assert payload["coverage"]["scanned_files"] == 0


def test_dataflow_analysis_prioritizes_first_party_paths(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    first_party = source_root / "com" / "example" / "Feature.java"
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

    third_party = source_root / "android" / "support" / "v4" / "Noise.java"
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
    assert all(flow["path_summary"].startswith("com.example.") for flow in flows)
    assert result.structured_payload["coverage"]["raw_candidate_flows"] >= len(flows)


def test_dataflow_analysis_first_party_matching_handles_sources_prefix(tmp_path: Path) -> None:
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
    assert all("sources.com.example." in flow["path_summary"] for flow in flows)


def test_dataflow_analysis_tracks_assignment_propagation(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "com" / "example" / "Propagation.java"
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


def test_dataflow_analysis_respects_method_boundaries(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)

    source_file = source_root / "com" / "example" / "Boundary.java"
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
