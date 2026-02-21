from __future__ import annotations

from pathlib import Path

from maestroid.cli import _resolve_exploitability_policy_path


def test_cli_profile_resolves_default_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "default")
    assert resolved == Path("rules/exploitability-policy-v1.json")


def test_cli_profile_resolves_finance_policy() -> None:
    resolved = _resolve_exploitability_policy_path(None, "finance")
    assert resolved == Path("rules/exploitability-policy-finance-v1.json")


def test_cli_explicit_policy_overrides_profile() -> None:
    explicit = Path("/tmp/custom-policy.json")
    resolved = _resolve_exploitability_policy_path(explicit, "social")
    assert resolved == explicit
