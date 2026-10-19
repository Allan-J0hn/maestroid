from __future__ import annotations

import importlib
import json
from pathlib import Path

from maestroid.models import RunContext
from maestroid.skills.secrets_scan import SecretsScanSkill


def _make_context(workspace: Path, source_root: Path) -> RunContext:
    context = RunContext(
        run_id="run-test-obfuscan",
        apk_sha256="a" * 64,
        workspace=str(workspace),
        output_dir=str(workspace / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )
    context.payloads["decompile-analysis"] = {"source_root": str(source_root)}
    return context


def test_secrets_scan_obfuscan_enrichment(monkeypatch, tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "Secret.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text('String token = "AKIAABCDEFGHIJKLMNOP";\n', encoding="utf-8")

    class _Completed:
        def __init__(self) -> None:
            self.returncode = 0
            self.stdout = json.dumps(
                {
                    "results": [
                        {
                            "file": "sources/com/example/Secret.java",
                            "line": 1,
                            "type": "aws_access_key",
                            "match": "AKIAABCDEFGHIJKLMNOP",
                            "confidence": "high",
                        },
                        {
                            "file": "resources/res/values/strings.xml",
                            "line": 3,
                            "type": "aws_access_key",
                            "match": "AKIAQRSTUVWXYZABCDEF",
                            "confidence": "high",
                        },
                    ]
                }
            )
            self.stderr = ""

    monkeypatch.setattr("shutil.which", lambda value: "/usr/local/bin/apk-obfuscan" if value == "apk-obfuscan" else None)
    monkeypatch.setattr("subprocess.run", lambda *args, **kwargs: _Completed())

    skill = SecretsScanSkill(enable_obfuscan=True)
    result = skill.run(_make_context(tmp_path, source_root))

    assert result.status == "success"
    matches = result.structured_payload["matches"]
    assert matches
    assert {
        match["file_path"]: match["class_name"] for match in matches if match["rule_id"] == "OBS-SECRET-AWS_ACCESS_KEY"
    } == {
        "sources/com/example/Secret.java": "com.example.Secret",
        "resources/res/values/strings.xml": "resources/res/values/strings.xml",
    }
    tooling = result.structured_payload.get("tooling", {}).get("obfuscan", {})
    assert tooling.get("executed") is True
    assert tooling.get("status") == "success"


def test_secrets_scan_obfuscan_missing_binary_is_non_fatal(monkeypatch, tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "Secret.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text('String token = "foo";\n', encoding="utf-8")

    monkeypatch.setattr("shutil.which", lambda *_: None)

    skill = SecretsScanSkill(enable_obfuscan=True)
    result = skill.run(_make_context(tmp_path, source_root))

    assert result.status == "success"
    obfuscan_tooling = result.structured_payload.get("tooling", {}).get("obfuscan", {})
    assert obfuscan_tooling.get("status") == "missing"


def test_secrets_scan_prefers_python_module_over_cli(monkeypatch, tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    source_root.mkdir(parents=True, exist_ok=True)
    code_file = source_root / "sources" / "com" / "example" / "Secret.java"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_text('String token = "AKIAABCDEFGHIJKLMNOP";\n', encoding="utf-8")

    class _FakeModule:
        __version__ = "9.9.9-test"

        @staticmethod
        def scan(path: str, format: str = "json"):
            assert format == "json"
            assert path
            return {
                "results": [
                    {
                        "file": "sources/com/example/Secret.java",
                        "line": 1,
                        "type": "api_key",
                        "match": "AKIAABCDEFGHIJKLMNOP",
                        "confidence": "high",
                    }
                ]
            }

    original_import = importlib.import_module

    def _import_module(name: str):
        if name == "apk_obfuscan":
            return _FakeModule
        return original_import(name)

    def _fail_subprocess(*args, **kwargs):
        raise AssertionError("CLI fallback should not be used when module is available")

    monkeypatch.setattr(importlib, "import_module", _import_module)
    monkeypatch.setattr("subprocess.run", _fail_subprocess)

    skill = SecretsScanSkill(enable_obfuscan=True)
    result = skill.run(_make_context(tmp_path, source_root))

    assert result.status == "success"
    tooling = result.structured_payload.get("tooling", {}).get("obfuscan", {})
    assert tooling.get("integration") == "python-module"
    assert tooling.get("status") == "success"
    assert tooling.get("module_version") == "9.9.9-test"
    assert any(match["rule_id"] == "OBS-SECRET-API_KEY" for match in result.structured_payload["matches"])
