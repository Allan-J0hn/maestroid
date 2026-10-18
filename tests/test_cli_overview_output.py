from __future__ import annotations

from pathlib import Path

from maestroid.artifacts import write_text_artifact
from maestroid.cli import _register_persisted_artifact
from maestroid.models import RunContext


def test_cli_registers_standalone_apk_overview_artifact(tmp_path: Path) -> None:
    context = RunContext(
        run_id="run-overview-artifact",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )

    overview_artifact = write_text_artifact(tmp_path / "out", "apk-overview.md", "# APK Technical Overview\n")
    _register_persisted_artifact(
        context,
        artifact_ref="artifact:report-generator:overview-md",
        artifact=overview_artifact,
        producer_skill="report-generator",
    )

    assert context.artifact_registry["artifact:report-generator:overview-md"]["name"] == "apk-overview.md"
    assert context.artifact_registry["artifact:report-generator:overview-md"]["persisted"] is True