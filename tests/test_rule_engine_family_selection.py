from __future__ import annotations

from pathlib import Path

from maestroid.detectors.factories import load_rule_family_packs


def test_load_rule_family_packs_returns_selected_subset() -> None:
    loaded_pack = load_rule_family_packs(("webview-browser", "network-trust"))

    assert loaded_pack["pack_id"] == "static-rule-families:webview-browser,network-trust"
    assert loaded_pack["version"] == "1.0.0"
    assert sorted(loaded_pack["rules_by_id"].keys()) == [
        "MST-NET-001",
        "MST-SSL-001",
        "MST-WEBVIEW-001",
        "MST-WEBVIEW-002",
    ]


def test_load_rule_family_packs_rejects_unknown_family() -> None:
    try:
        load_rule_family_packs(("not-a-family",))
    except ValueError as exc:
        assert "Unknown static rule family" in str(exc)
        return

    raise AssertionError("Expected ValueError for unknown family")