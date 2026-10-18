from __future__ import annotations

from pathlib import Path

from maestroid.analysis.code_index import build_code_index


def test_code_index_names_methods_with_shared_segmentation(tmp_path: Path) -> None:
    source = tmp_path / "com" / "example" / "Exporter.java"
    source.parent.mkdir(parents=True)
    source.write_text(
        "\n".join(
            [
                "public class Exporter {",
                "    public final void export() throws java.io.IOException {",
                "        java.lang.String brace = \"}\";",
                "        android.webkit.WebView view = null;",
                "    }",
                "    static /* synthetic */ void lambda$export$0(com.example.Exporter exporter) {",
                "        exporter.toString();",
                "    }",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    index = build_code_index(
        {"source_root": str(tmp_path), "source_index": [{"class_name": "com.example.Exporter", "file_path": "com/example/Exporter.java"}]}
    )
    code_file = index.files[0]

    # The old in-module pattern missed both methods: one declares throws, the other has '$' in its name.
    assert code_file.method_name_for_line(4) == "export"
    assert code_file.method_name_for_line(7) == "lambda$export$0"
    assert code_file.method_name_for_line(9) == "unknown"
