from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from maestroid.analysis.manifest_graph import IntentFilterSummary, ManifestComponent
from maestroid.android.manifest import build_manifest_payload
from maestroid.android.resources import parse_resource_dump
from maestroid.android.xmltree import parse_xmltree
from maestroid.detectors.manifest.rule_pack import EXPOSURE_CLASSES, classify_exposure, parse_exposure_policy
from maestroid.models import RunContext
from maestroid.skills.rule_engine import RuleEngineSkill

ROOT = Path(__file__).resolve().parents[1]
GENERATED = ROOT / "testdata" / "manifest_fixtures" / "generated"

MAIN = "android.intent.action.MAIN"
VIEW = "android.intent.action.VIEW"
LAUNCHER = "android.intent.category.LAUNCHER"
BROWSABLE = "android.intent.category.BROWSABLE"


def _context(tmp_path: Path, manifest_payload: dict) -> RunContext:
    context = RunContext(
        run_id="run-manifest-matches",
        apk_sha256="a" * 64,
        workspace=str(tmp_path),
        output_dir=str(tmp_path / "out"),
        allow_network=False,
        enable_dataflow=False,
        strict_tools=False,
    )
    context.payloads["apk-unpack"] = {"package_name": "com.example.fixture"}
    context.payloads["decompile-analysis"] = {
        "decompiler": "jadx",
        "status": "success",
        "source_root": str(tmp_path / "sources"),
        "source_index": [],
        "notes": "",
        "tooling": {},
    }
    context.payloads["manifest-analysis"] = manifest_payload
    return context


def _fixture_payload(fixture: str) -> dict:
    document = parse_xmltree((GENERATED / fixture / "aapt.xmltree.txt").read_text(encoding="utf-8"), "aapt")
    table = parse_resource_dump((GENERATED / fixture / "aapt.resources.txt").read_text(encoding="utf-8").splitlines(), "aapt")
    payload = build_manifest_payload(document, table_loader=lambda: table)
    payload.pop("resolution_stats")
    payload.pop("sdk_mismatch")
    return payload


def _export_matches(tmp_path: Path, payload: dict) -> dict[str, dict]:
    matches = RuleEngineSkill().run(_context(tmp_path, payload)).structured_payload["matches"]
    return {match["class_name"]: match for match in matches if match["rule_id"] == "MST-EXPORT-001"}


def test_every_exported_component_yields_its_own_classified_match(tmp_path: Path) -> None:
    matches = _export_matches(tmp_path, _fixture_payload("semantics"))

    observed = {name: (match["severity"], match["title"]) for name, match in matches.items()}
    assert observed == {
        "com.example.fixture.HalfProvider": ("high", "Exported content provider without permission"),
        "com.example.fixture.DeepLinkActivity": ("medium", "Browsable deep link handler exported without permission"),
        "com.example.fixture.BootReceiver": ("low", "Exported broadcast receiver without permission"),
        "com.example.fixture.MainActivity": ("info", "Launcher activity exported without permission (expected)"),
    }
    # BootReceiver's exported value depends on the device API level, which lowers confidence.
    assert matches["com.example.fixture.BootReceiver"]["confidence"] == pytest.approx(0.86 * 0.85)
    assert matches["com.example.fixture.MainActivity"]["confidence"] == pytest.approx(0.86)
    assert "exposure_class': 'provider'" in matches["com.example.fixture.HalfProvider"]["snippet"]


def test_payload_without_component_details_keeps_base_severity(tmp_path: Path) -> None:
    payload = _fixture_payload("semantics")
    payload["component_details"] = []
    payload["intent_filters"] = []

    matches = _export_matches(tmp_path, payload)

    assert {match["severity"] for match in matches.values()} == {"high"}
    assert {match["title"] for match in matches.values()} == {"Exported component without permission"}


def test_shipped_policy_covers_every_exposure_class() -> None:
    pack = json.loads((ROOT / "rules" / "rule-pack-v1.json").read_text(encoding="utf-8"))
    rule = next(item for item in pack["rules"] if item["rule_id"] == "MST-EXPORT-001")
    classes, factors = parse_exposure_policy(rule["rule_id"], rule["exposure_policy"])
    assert set(classes) == set(EXPOSURE_CLASSES)
    assert set(factors) == {
        "implicit_intent_filter_pre_api31_devices",
        "resource_reference_config_dependent",
        "unresolved_reference_assumed_exported",
    }


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"classes": {"widget": {"severity": "low", "title": "t", "remediation": "r"}}}, "unknown exposure class"),
        ({"classes": {"provider": {"severity": "severe", "title": "t", "remediation": "r"}}}, "needs a severity"),
        ({"confidence_factors": {"explicit": 1.5}}, "must be in (0, 1]"),
        ("high", "must be an object"),
    ],
)
def test_malformed_policy_is_rejected(raw: object, message: str) -> None:
    with pytest.raises(ValueError, match=re.escape(message)):
        parse_exposure_policy("MST-EXPORT-001", raw)


def _component(component_type: str, *filters: IntentFilterSummary, enabled: bool = True, details: bool = True) -> ManifestComponent:
    return ManifestComponent(
        component_type=component_type,
        name="com.example.Component",
        exported=True,
        permission=None,
        details_available=details,
        enabled=enabled,
        exported_reason="explicit",
        intent_filters=filters,
    )


def _filter(actions: tuple[str, ...], categories: tuple[str, ...] = (), schemes: tuple[str, ...] = ()) -> IntentFilterSummary:
    return IntentFilterSummary(actions=actions, categories=categories, data_schemes=schemes)


LAUNCHER_FILTER = _filter((MAIN,), (LAUNCHER,))
DEEP_LINK_FILTER = _filter((VIEW,), ("android.intent.category.DEFAULT", BROWSABLE), ("https",))
SEND_FILTER = _filter(("android.intent.action.SEND",), ("android.intent.category.DEFAULT",))


@pytest.mark.parametrize(
    ("component", "expected"),
    [
        (_component("activity", LAUNCHER_FILTER), "launcher"),
        (_component("activity-alias", LAUNCHER_FILTER), "launcher"),
        (_component("activity", _filter((MAIN,), ("android.intent.category.LEANBACK_LAUNCHER",))), "launcher"),
        # A launcher that also handles web links is reachable from any web page.
        (_component("activity", LAUNCHER_FILTER, DEEP_LINK_FILTER), "browsable"),
        (_component("activity", LAUNCHER_FILTER, SEND_FILTER), "activity_intent_filter"),
        # VIEW + BROWSABLE without a scheme cannot be reached from a link.
        (_component("activity", _filter((VIEW,), (BROWSABLE,))), "activity_intent_filter"),
        (_component("activity"), "no_intent_filter"),
        (_component("service"), "no_intent_filter"),
        (_component("service", _filter(("com.google.firebase.MESSAGING_EVENT",))), "service"),
        (_component("receiver"), "no_intent_filter"),
        (_component("receiver", _filter(("android.intent.action.BOOT_COMPLETED",))), "receiver"),
        (_component("provider"), "provider"),
        (_component("provider", enabled=False), "disabled"),
        (_component("activity", LAUNCHER_FILTER, enabled=False), "disabled"),
        (_component("activity", details=False), None),
    ],
)
def test_exposure_classification(component: ManifestComponent, expected: str | None) -> None:
    assert classify_exposure(component) == expected
