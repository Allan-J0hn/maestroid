from __future__ import annotations

from pathlib import Path

from maestroid.artifacts import sha256_file, write_json_artifact, write_text_artifact


def test_artifact_digests_are_the_sha256_of_the_written_files(tmp_path: Path) -> None:
    json_artifact = write_json_artifact(tmp_path, "findings.json", {"b": 1, "a": "é"})
    text_artifact = write_text_artifact(tmp_path, "report.md", "# Report\r\nline\n")

    for artifact in (json_artifact, text_artifact):
        assert artifact.digest == sha256_file(Path(artifact.path))
        assert artifact.artifact_id == f"artifact:{artifact.name}:{artifact.digest[:12]}"
    assert (tmp_path / "findings.json").read_bytes().endswith(b"}\n")
    # Text is written byte for byte, without newline translation.
    assert (tmp_path / "report.md").read_bytes() == "# Report\r\nline\n".encode("utf-8")
