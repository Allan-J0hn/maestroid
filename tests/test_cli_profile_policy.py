from __future__ import annotations

from pathlib import Path
import sys

from maestroid.cli import DEFAULT_SCHEMA_PATH, DEFAULT_WORKFLOW_PATH, REPO_ROOT, _parse_args, _resolve_cli_path, _resolve_exploitability_policy_path


def test_cli_profile_resolves_default_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "default")
    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-v1.json"


def test_cli_profile_resolves_finance_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "finance")
    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-finance-v1.json"


def test_cli_explicit_policy_overrides_profile() -> None:
    explicit = Path("/tmp/custom-policy.json")
    resolved = _resolve_exploitability_policy_path(explicit, "social")
    assert resolved == explicit


def test_cli_parses_rule_family_selection(monkeypatch) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "maestroid",
            "sample.apk",
            "--rule-family",
            "webview-browser",
            "--rule-family",
            "network-trust",
        ],
    )

    args = _parse_args()

    assert args.rule_family == ["webview-browser", "network-trust"]


def test_cli_default_asset_paths_are_repo_relative() -> None:
    assert DEFAULT_WORKFLOW_PATH == REPO_ROOT / "workflows" / "maestroid.workflow.json"
    assert DEFAULT_SCHEMA_PATH == REPO_ROOT / "schemas" / "findings.schema.json"


def test_resolve_cli_path_prefers_existing_cwd_path(tmp_path: Path, monkeypatch) -> None:
    local_file = tmp_path / "custom.json"
    local_file.write_text("{}", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    resolved = _resolve_cli_path(Path("custom.json"))

    assert resolved == local_file.resolve()


def test_resolve_cli_path_falls_back_to_repo_relative_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    resolved = _resolve_cli_path(Path("workflows/maestroid.workflow.json"))

    assert resolved == (REPO_ROOT / "workflows" / "maestroid.workflow.json").resolve()


def test_exploitability_policy_resolution_returns_repo_default() -> None:
    resolved = _resolve_exploitability_policy_path(None, "default")

    assert resolved == REPO_ROOT / "rules" / "exploitability-policy-v1.json"
