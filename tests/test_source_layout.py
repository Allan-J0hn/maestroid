from __future__ import annotations

from pathlib import Path

import pytest

from maestroid.analysis.code_index import build_code_index
from maestroid.analysis.source_layout import class_name_for_path, display_name_for_path
from maestroid.analysis.text_inventory import build_text_inventory
from maestroid.models import RunContext
from maestroid.skills.dataflow_analysis import DataflowAnalysisSkill
from maestroid.skills.decompile_analysis import DecompileAnalysisSkill


@pytest.mark.parametrize(
    ("relative_path", "class_name", "display_name"),
    [
        ("sources/com/example/Foo.java", "com.example.Foo", "com.example.Foo"),
        ("sources/com/example/Foo.kt", "com.example.Foo", "com.example.Foo"),
        ("sources/Foo.java", "Foo", "Foo"),
        ("sources/sources/Foo.java", "sources.Foo", "sources.Foo"),
        ("sources/p000/tdc.java", "p000.tdc", "p000.tdc"),
        ("resources/res/values/strings.xml", None, "resources/res/values/strings.xml"),
        ("resources/x/Shipped.java", None, "resources/x/Shipped.java"),
        ("resources/META-INF/okhttp.version", None, "resources/META-INF/okhttp.version"),
        ("sources/com/example/notes.txt", None, "sources/com/example/notes.txt"),
        ("com/example/Foo.java", None, "com/example/Foo.java"),
        ("/abs/sources/com/example/Foo.java", None, "/abs/sources/com/example/Foo.java"),
        ("../sources/Foo.java", None, "../sources/Foo.java"),
        ("", None, "unknown"),
    ],
)
def test_names_follow_jadx_output_layout(relative_path: str, class_name: str | None, display_name: str) -> None:
    assert class_name_for_path(relative_path) == class_name
    assert display_name_for_path(relative_path) == display_name
    assert display_name_for_path(Path(relative_path)) == display_name


FLOW_CLASS = "class {name} {{\n  void run() {{\n    Intent i = getIntent();\n    Log.d(\"dbg\", i.toString());\n  }}\n}}\n"


def test_every_derivation_site_names_files_the_same_way(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    for relative, text in {
        "sources/com/example/Main.java": FLOW_CLASS.format(name="Main"),
        "sources/p000/tdc.java": "class tdc {}\n",
        "resources/res/values/strings.xml": "<resources/>\n",
        "resources/x/Shipped.java": FLOW_CLASS.format(name="Shipped"),
    }.items():
        path = source_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    expected = {
        "sources/com/example/Main.java": "com.example.Main",
        "sources/p000/tdc.java": "p000.tdc",
        "resources/x/Shipped.java": "resources/x/Shipped.java",
    }
    source_index = DecompileAnalysisSkill(tmp_path / "app.apk")._build_source_index(source_root)
    assert {entry["file_path"]: entry["class_name"] for entry in source_index} == expected

    payload = {"source_root": str(source_root), "source_index": []}
    assert {f.file_path: f.class_name for f in build_code_index(payload).files} == expected

    text_names = {f.file_path: f.class_name for f in build_text_inventory(payload).files}
    assert text_names == {**expected, "resources/res/values/strings.xml": "resources/res/values/strings.xml"}

    context = RunContext(
        run_id="run-test-source-layout",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=True,
        strict_tools=False,
    )
    context.payloads["decompile-analysis"] = payload
    flows = DataflowAnalysisSkill().run(context).structured_payload["flows"]
    flow_names = {flow["sink_location"]["file_path"]: flow["sink_location"]["class_name"] for flow in flows}
    assert flow_names == {
        "sources/com/example/Main.java": "com.example.Main",
        "resources/x/Shipped.java": "resources/x/Shipped.java",
    }
