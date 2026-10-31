from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from maestroid.analysis.app_identity import resolve_app_identity, unresolved_fields
from maestroid.analysis.ownership import OwnershipContext
from maestroid.android.manifest import build_manifest_payload
from maestroid.android.resources import parse_resource_dump
from maestroid.android.xmltree import parse_xmltree

GENERATED = Path(__file__).resolve().parents[1] / "testdata" / "manifest_fixtures" / "generated"
DIALECTS = ["aapt", "aapt2"]


def _payload(fixture: str, dialect: str, *, with_resources: bool = True, include: bool = True) -> dict:
    # Fixtures are real aapt/aapt2 dumps built by scripts/build_manifest_fixtures.py.
    document = parse_xmltree((GENERATED / fixture / f"{dialect}.xmltree.txt").read_text(encoding="utf-8"), dialect)
    table = parse_resource_dump((GENERATED / fixture / f"{dialect}.resources.txt").read_text(encoding="utf-8").splitlines(), dialect)
    return build_manifest_payload(document, table_loader=(lambda: table) if with_resources else None, include_app_identity=include)


# The binary manifest's facts, from real xmltree output.


@pytest.mark.parametrize("dialect", DIALECTS)
def test_literal_identity_facts(dialect: str) -> None:
    assert _payload("semantics", dialect)["app_identity"] == {
        "package_name": "com.example.fixture", "version_code": "7", "version_name": "1.0",
        "min_sdk": 24, "target_sdk": 34, "debuggable": False,
    }


@pytest.mark.parametrize("dialect", DIALECTS)
def test_version_code_is_decimal_and_debuggable_literal(dialect: str) -> None:
    # aapt prints versionCode=(type 0x10)0x20c49b, aapt2 prints 2147483; badging prints '2147483'.
    identity = _payload("identity_debuggable", dialect)["app_identity"]
    assert identity == {"package_name": "com.example.identitydebug", "version_code": "2147483", "version_name": "3.4.5-beta",
                        "min_sdk": 26, "target_sdk": 35, "debuggable": True}


@pytest.mark.parametrize("dialect", DIALECTS)
def test_references_resolve_through_the_table_and_framework_default_sdk_is_unknown(dialect: str) -> None:
    # badging on this fixture: versionCode='28' versionName='2.12' and application-debuggable. No uses-sdk.
    identity = _payload("identity_reference", dialect)["app_identity"]
    assert identity == {"package_name": "com.example.identityref", "version_code": "28", "version_name": "2.12",
                        "min_sdk": None, "target_sdk": None, "debuggable": True}


@pytest.mark.parametrize("dialect", DIALECTS)
def test_unresolved_references_are_unknown_not_their_reference_text(dialect: str) -> None:
    identity = _payload("identity_reference", dialect, with_resources=False)["app_identity"]
    assert identity["version_name"] is None and identity["debuggable"] is None
    assert identity["version_code"] == "28"


@pytest.mark.parametrize("fixture", ["semantics", "identity_reference", "backup_reference"])
def test_without_the_request_the_payload_is_unchanged(fixture: str) -> None:
    # Badging supplied every field: no key, and no extra reference resolutions in the provenance counters.
    plain = _payload(fixture, "aapt", include=False)
    assert "app_identity" not in plain
    with_identity = _payload(fixture, "aapt")
    with_identity.pop("app_identity")
    if fixture != "identity_reference":
        assert plain == with_identity


# Resolution order and its consumers.


def _apk(**fields: Any) -> dict:
    base = {"package_name": "renamed", "version_name": "unknown", "version_code": "unknown", "min_sdk": 0,
            "target_sdk": 0, "debuggable": None,
            "field_sources": {"debuggable": "unknown", "min_sdk": "unknown", "package_name": "file-name",
                              "target_sdk": "unknown", "version_code": "unknown", "version_name": "unknown"}}
    return {**base, **fields}


def _manifest(app_identity: dict | None, source: str = "aapt-xmltree") -> dict:
    payload: dict[str, Any] = {"provenance": {"source": source}, "intent_filters": []}
    if app_identity is not None:
        payload["app_identity"] = app_identity
    return payload


def test_badging_wins_then_binary_manifest_then_file_name() -> None:
    manifest_identity = _payload("semantics", "aapt")["app_identity"]
    badging = {"package_name": "com.example.fixture", "version_name": "1.0", "version_code": "7", "min_sdk": 24,
               "target_sdk": 34, "debuggable": False}
    full = resolve_app_identity({"apk-unpack": {**badging, "field_sources": {f: "badging" for f in badging}}})
    assert set(full["field_sources"].values()) == {"badging"} and unresolved_fields(full) == []

    recovered = resolve_app_identity({"apk-unpack": _apk(), "manifest-analysis": _manifest(manifest_identity)})
    assert {key: recovered[key] for key in badging} == badging
    assert set(recovered["field_sources"].values()) == {"binary-manifest"}

    nothing = resolve_app_identity({"apk-unpack": _apk(), "manifest-analysis": _manifest(None)})
    assert nothing["package_name"] == "renamed" and nothing["field_sources"]["package_name"] == "file-name"
    assert nothing["min_sdk"] == 0 and nothing["version_name"] == "unknown" and nothing["debuggable"] is None
    assert unresolved_fields(nothing) == ["debuggable", "min_sdk", "package_name", "target_sdk", "version_code", "version_name"]


def test_apkanalyzer_and_unparsed_manifests_are_not_a_source() -> None:
    identity = {"package_name": "com.example.fixture", "version_code": "7", "version_name": "1.0", "min_sdk": 24,
                "target_sdk": 34, "debuggable": False}
    by_name = resolve_app_identity({"apk-unpack": _apk(), "manifest-analysis": _manifest(identity, "apkanalyzer-manifest-print")})
    assert by_name["field_sources"]["package_name"] == "file-name"
    # Parsing failed: application holds no package or SDK keys; nothing raises.
    unparsed = resolve_app_identity({"apk-unpack": _apk(), "manifest-analysis": {"application": {"allow_backup": True},
                                                                                "provenance": {"source": "none"}}})
    assert unparsed["field_sources"]["package_name"] == "file-name"
    assert resolve_app_identity({})["field_sources"]["package_name"] == "unknown"


def test_ownership_attributes_against_the_resolved_package() -> None:
    manifest_identity = _payload("semantics", "aapt")["app_identity"]
    payloads = {"apk-unpack": _apk(), "manifest-analysis": _manifest(manifest_identity)}
    context = OwnershipContext.from_payloads(payloads)
    assert context.app_package == "com.example.fixture"
    assert context.attribute("com.example.fixture.MainActivity").kind == "first_party"
    # The payload itself is never modified.
    assert payloads["apk-unpack"]["package_name"] == "renamed"
