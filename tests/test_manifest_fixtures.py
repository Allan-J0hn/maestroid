"""Manifest semantics over fixtures built and dumped by real aapt/aapt2.

Fixture sources live in testdata/manifest_fixtures/src and are rebuilt with
scripts/build_manifest_fixtures.py; the committed dumps are what the tools printed.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from maestroid.analysis.manifest_graph import build_manifest_graph
from maestroid.android import manifest
from maestroid.android.manifest import DeepLinkFilter, build_manifest_payload
from maestroid.android.resources import parse_resource_dump
from maestroid.android.xmltree import detect_dialect, parse_xmltree

GENERATED = Path(__file__).resolve().parents[1] / "testdata" / "manifest_fixtures" / "generated"
DIALECTS = ("aapt", "aapt2")
FIXTURES = (
    "semantics",
    "semantics_obfuscated",
    "app_permission",
    "legacy_provider",
    "backup_disabled",
    "backup_reference",
    "backup_config_dependent",
    "deep_links",
)


def _document(fixture: str, dialect: str):
    return parse_xmltree((GENERATED / fixture / f"{dialect}.xmltree.txt").read_text(encoding="utf-8"), dialect)


def _payload(fixture: str, dialect: str, with_resources: bool = True) -> dict:
    document = _document(fixture, dialect)
    table = parse_resource_dump(
        (GENERATED / fixture / f"{dialect}.resources.txt").read_text(encoding="utf-8").splitlines(), dialect
    )
    return build_manifest_payload(document, table_loader=(lambda: table) if with_resources else None)


def _component(payload: dict, class_name: str) -> dict:
    return next(item for item in payload["component_details"] if item["class_name"] == class_name)


@pytest.mark.parametrize("fixture", FIXTURES)
def test_fixture_dumps_parse_without_loss(fixture: str) -> None:
    for dialect in DIALECTS:
        text = (GENERATED / fixture / f"{dialect}.xmltree.txt").read_text(encoding="utf-8")
        assert detect_dialect(text) == dialect
        document = parse_xmltree(text, dialect)
        assert document.manifest is not None
        assert document.stats.unparsed_lines == 0
        assert document.stats.unparsed_values == 0


@pytest.mark.parametrize("fixture", FIXTURES)
def test_aapt_and_aapt2_produce_identical_semantics(fixture: str) -> None:
    assert _payload(fixture, "aapt") == _payload(fixture, "aapt2")


@pytest.mark.parametrize("dialect", DIALECTS)
def test_obfuscated_attribute_names_do_not_change_semantics(dialect: str) -> None:
    clean = _payload("semantics", dialect)
    obfuscated = _payload("semantics_obfuscated", dialect)

    stats = _document("semantics_obfuscated", dialect).stats
    assert stats.stripped_attribute_names > 0
    assert stats.mismatched_attribute_names == 1

    # The protector also shortened one class name to a relative one; it must expand to the same class.
    deep_link = _component(obfuscated, "com.example.fixture.DeepLinkActivity")
    assert deep_link["declared_name"] == ".DeepLinkActivity"
    deep_link["declared_name"] = "com.example.fixture.DeepLinkActivity"
    assert obfuscated == clean


@pytest.mark.parametrize("dialect", DIALECTS)
def test_semantics_application_and_names(dialect: str) -> None:
    payload = _payload("semantics", dialect)

    assert payload["application"] == {
        "package": "com.example.fixture",
        "min_sdk": 24,
        "min_sdk_source": "manifest",
        "target_sdk": 34,
        "target_sdk_source": "manifest",
        "permission": None,
        "enabled": True,
        "allow_backup": True,
        "allow_backup_reason": "default",
    }
    names = {item["class_name"] for item in payload["component_details"]}
    # ".MainActivity" and "SyncService" are stored relative in the binary manifest.
    assert "com.example.fixture.MainActivity" in names
    assert "com.example.fixture.SyncService" in names
    assert _component(payload, "com.example.fixture.MainActivity")["declared_name"] == ".MainActivity"
    assert payload["warnings"] == []


@pytest.mark.parametrize("dialect", DIALECTS)
def test_semantics_exported_resolution(dialect: str) -> None:
    payload = _payload("semantics", dialect)

    main = _component(payload, "com.example.fixture.MainActivity")
    assert (main["exported"], main["exported_reason"]) == (True, "explicit")

    # @bool/receiver_exported is true on API 24-27 and 30+ but false on 28-29.
    boot = _component(payload, "com.example.fixture.BootReceiver")
    assert (boot["exported"], boot["exported_reason"]) == (True, "resource_reference_config_dependent")

    sync = _component(payload, "com.example.fixture.SyncService")
    assert (sync["exported"], sync["exported_reason"]) == (False, "explicit")

    work = _component(payload, "com.example.fixture.WorkService")
    assert (work["enabled"], work["enabled_reason"]) == (False, "explicit_resource_reference")


@pytest.mark.parametrize("dialect", DIALECTS)
def test_semantics_permission_inheritance_and_providers(dialect: str) -> None:
    payload = _payload("semantics", dialect)

    alias = _component(payload, "com.example.fixture.LauncherAlias")
    assert alias["target_activity"] == "com.example.fixture.ProtectedActivity"
    assert alias["permission"] == "com.example.fixture.permission.PRIVATE"
    assert alias["permission_source"] == "target_activity"

    guarded = _component(payload, "com.example.fixture.GuardedReceiver")
    assert (guarded["permission"], guarded["permission_source"]) == ("android.permission.DUMP", "component")

    theme = _component(payload, "com.example.fixture.ThemeProvider")
    assert theme["permission"] == "read:com.example.fixture.READ|write:com.example.fixture.WRITE"

    half = _component(payload, "com.example.fixture.HalfProvider")
    assert half["permission"] is None
    assert half["effective_read_permission"] == "com.example.fixture.READ"
    assert half["effective_write_permission"] is None

    file_provider = _component(payload, "androidx.core.content.FileProvider")
    assert (file_provider["exported"], file_provider["grant_uri_permissions"]) == (False, True)
    assert payload["file_provider"] == {
        "name": "androidx.core.content.FileProvider",
        "authorities": "com.example.fixture.fileprovider",
    }
    assert payload["provider_authorities"] == [
        "com.example.fixture.fileprovider",
        "com.example.fixture.half",
        "com.example.fixture.theme",
    ]

    graph = build_manifest_graph(payload)
    assert sorted(component.name for component in graph.exported_without_permission()) == [
        "com.example.fixture.BootReceiver",
        "com.example.fixture.DeepLinkActivity",
        "com.example.fixture.HalfProvider",
        "com.example.fixture.MainActivity",
    ]


@pytest.mark.parametrize("dialect", DIALECTS)
def test_semantics_resolved_references_and_declarations(dialect: str) -> None:
    payload = _payload("semantics", dialect)

    # usesCleartextTraffic points at the string resource "false".
    assert payload["cleartext_traffic_permitted"] is False
    assert payload["network_security_config"] == {
        "resource": "@xml/network_security_config",
        "resource_id": "0x7f030000",
        "path": "res/xml/network_security_config.xml",
    }
    assert [link["uri_pattern"] for link in payload["deep_links"]] == ["https://links.example.com/api"]
    assert payload["deep_links"][0]["auto_verify"] is True
    assert payload["custom_permissions"] == [
        {"name": "com.example.fixture.permission.LOCATION", "protection_level": "dangerous"},
        {"name": "com.example.fixture.permission.PRIVATE", "protection_level": "signature|privileged"},
    ]
    assert payload["queries_visibility"] == [
        {
            "type": "intent",
            "actions": ["android.intent.action.VIEW"],
            "categories": ["android.intent.category.BROWSABLE"],
        },
        {"type": "package", "name": "com.partner.app"},
    ]
    assert payload["resolution_stats"]["references_unresolved"] == 0


@pytest.mark.parametrize("dialect", DIALECTS)
def test_unresolvable_references_are_reported_conservatively(dialect: str) -> None:
    payload = _payload("semantics", dialect, with_resources=False)

    boot = _component(payload, "com.example.fixture.BootReceiver")
    assert (boot["exported"], boot["exported_reason"]) == (True, "unresolved_reference_assumed_exported")
    work = _component(payload, "com.example.fixture.WorkService")
    assert (work["enabled"], work["enabled_reason"]) == (True, "unresolved_reference_assumed_true")
    assert payload["cleartext_traffic_permitted"] is None
    assert payload["network_security_config"] == {"resource": "@0x7f030000", "resource_id": "0x7f030000"}
    assert any("resource_table_unavailable" in warning for warning in payload["warnings"])


@pytest.mark.parametrize("dialect", DIALECTS)
def test_application_permission_and_api31_exported_requirement(dialect: str) -> None:
    payload = _payload("app_permission", dialect)

    share = _component(payload, "com.example.guarded.ShareActivity")
    # targetSdk 31 without android:exported: rejected on Android 12+, exported on the API 21-30 devices it supports.
    assert (share["exported"], share["exported_reason"]) == (True, "implicit_intent_filter_pre_api31_devices")
    assert (share["permission"], share["permission_source"]) == ("com.example.guarded.APP_GUARD", "application")
    assert payload["warnings"] == [
        "com.example.guarded.ShareActivity: missing explicit android:exported with intent-filter (API 31+)"
    ]

    service = _component(payload, "com.example.guarded.OwnGuardService")
    assert (service["permission"], service["permission_source"]) == ("com.example.guarded.SERVICE_GUARD", "component")

    provider = _component(payload, "com.example.guarded.AppGuardedProvider")
    assert provider["effective_read_permission"] == provider["effective_write_permission"] == "com.example.guarded.APP_GUARD"
    assert provider["permission"] == "com.example.guarded.APP_GUARD"

    disabled = _component(payload, "com.example.guarded.DisabledReceiver")
    assert (disabled["exported"], disabled["enabled"]) == (True, False)
    assert build_manifest_graph(payload).exported_without_permission() == ()


@pytest.mark.parametrize("dialect", DIALECTS)
def test_legacy_provider_default_export(dialect: str) -> None:
    payload = _payload("legacy_provider", dialect)

    provider = _component(payload, "com.example.legacy.LegacyProvider")
    assert (provider["exported"], provider["exported_reason"]) == (True, "implicit_legacy_provider_default")
    viewer = _component(payload, "com.example.legacy.ViewerActivity")
    assert (viewer["exported"], viewer["exported_reason"]) == (True, "implicit_intent_filter")


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize(
    ("fixture", "with_resources", "expected"),
    [
        ("semantics", True, (True, "default")),
        ("backup_disabled", True, (False, "explicit")),
        ("backup_reference", True, (False, "explicit_resource_reference")),
        # values-v31 sets false, but devices below API 31 (minSdk 24) read true.
        ("backup_config_dependent", True, (True, "resource_reference_config_dependent")),
        # Without the resource table the reference cannot be read; the platform default applies.
        ("backup_reference", False, (True, "unresolved_reference_assumed_true")),
    ],
)
def test_allow_backup(dialect: str, fixture: str, with_resources: bool, expected: tuple[bool, str]) -> None:
    application = _payload(fixture, dialect, with_resources=with_resources)["application"]
    assert (application["allow_backup"], application["allow_backup_reason"]) == expected


def _link(component: str, index: int, scheme: str, uri: str, host: str | None = None, port: str | None = None,
          path: tuple[str, str] | None = None, auto_verify: bool = False, **extra) -> dict:
    kind, value = path or ("none", None)
    return {
        "component": f"com.example.links.{component}",
        "filter_index": index,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": value if kind == "path" else None,
        "path_prefix": value if kind == "pathPrefix" else None,
        "path_pattern": value if kind == "pathPattern" else None,
        "path_kind": kind,
        "path_value": value,
        "auto_verify": auto_verify,
        "uri_pattern": uri,
        **extra,
    }


def _sibling(scheme: str, host: str, path: tuple[str, str]) -> dict:
    return _link("SiblingActivity", 0, scheme, f"{scheme}://{host}{path[1]}", host=host, path=path, auto_verify=True)


def _ssp(index: int, scheme: str, kind: str, value: str, uri: str) -> dict:
    return _link("SspActivity", index, scheme, uri, ssp_kind=kind, ssp_value=value)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_deep_links_combine_the_data_elements_of_each_filter(dialect: str) -> None:
    payload = _payload("deep_links", dialect)

    assert payload["deep_links"] == [
        # Also requires one of the types (a content: URI gets its type from the provider).
        _link("MimeActivity", 0, "content", "content://*", mime_types=["image/*", "video/mp4"]),
        # No host: the path and the port are ignored.
        _link("NoHostActivity", 0, "exampleapp", "exampleapp://*"),
        _link("PathKindsActivity", 0, "https", "https://docs.example.com/doc/[0-9]+", host="docs.example.com",
              path=("pathAdvancedPattern", "/doc/[0-9]+")),
        _link("PathKindsActivity", 0, "https", "https://docs.example.com/files/.*", host="docs.example.com",
              path=("pathPattern", "/files/.*")),
        _link("PathKindsActivity", 0, "https", "https://docs.example.com/*.pdf", host="docs.example.com",
              path=("pathSuffix", ".pdf")),
        # The port stays with its own host; the host-less port 9000 is dropped.
        _link("PortActivity", 0, "https", "https://api.example.com:8443", host="api.example.com", port="8443"),
        _link("PortActivity", 0, "https", "https://plain.example.com", host="plain.example.com"),
        # 2 schemes x 2 hosts x 2 paths from seven separate elements; the repeated host counts once.
        *(
            _sibling(scheme, host, path)
            for scheme in ("http", "https")
            for host in ("*.cdn.example.com", "www.example.com")
            for path in (("path", "/home"), ("pathPrefix", "/item/"))
        ),
        _ssp(0, "sms", "ssp", "5551234", "sms:5551234"),
        _ssp(0, "sms", "sspAdvancedPattern", "[0-9]+", "sms:[0-9]+"),
        _ssp(0, "sms", "sspPattern", ".*00", "sms:.*00"),
        _ssp(0, "sms", "sspPrefix", "+1", "sms:+1"),
        _ssp(0, "sms", "sspSuffix", "#", "sms:*#"),
        # With a host as well, a URI matches through the ssp or through the authority.
        _ssp(1, "geo", "ssp", "0,0", "geo:0,0"),
        _link("SspActivity", 1, "geo", "geo://maps.example.com", host="maps.example.com"),
        # Two browsable filters never combine; the filter without BROWSABLE adds nothing.
        _link("TwoFiltersActivity", 0, "https", "https://one.example.com", host="one.example.com"),
        _link("TwoFiltersActivity", 1, "twoapp", "twoapp://two/open", host="two", path=("path", "/open")),
    ]
    # SchemelessActivity has no scheme, so no link reaches it.
    assert not any(link["component"].endswith("SchemelessActivity") for link in payload["deep_links"])
    assert payload["warnings"] == []


def _filter(schemes: int, hosts: int, paths: int, component: str = "com.example.Big", index: int = 0) -> DeepLinkFilter:
    return DeepLinkFilter(
        component=component,
        filter_index=index,
        auto_verify=False,
        schemes=tuple(f"s{number:04d}" for number in range(schemes)),
        ssps=(),
        authorities=tuple((f"h{number:04d}.example.com", None) for number in range(hosts)),
        paths=tuple(("path", f"/p{number:04d}") for number in range(paths)),
        mime_types=(),
    )


def test_deep_link_cap_per_filter_keeps_the_sorted_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    link_filter = _filter(3, 20, 30)
    warnings: list[str] = []
    monkeypatch.setattr(manifest, "DEEP_LINKS_PER_FILTER", 5_000)
    everything = manifest._expand_deep_links([link_filter], warnings)
    assert len(everything) == link_filter.combinations == 1_800
    assert everything == sorted(everything, key=manifest._deep_link_sort_key)
    assert warnings == []

    monkeypatch.setattr(manifest, "DEEP_LINKS_PER_FILTER", 1_000)
    capped = manifest._expand_deep_links([link_filter], warnings)
    assert capped == everything[:1_000]
    assert warnings == ["com.example.Big intent-filter[0]: 1800 deep-link URI combinations; reporting the first 1000 in sorted order"]


def test_deep_link_manifest_cap_cuts_a_filter_partway_and_counts_dropped_filters() -> None:
    warnings: list[str] = []
    filters = [_filter(1, 1, 500, component="com.example.A")] + [
        _filter(1, 10, 100, component=f"com.example.B{number:02d}") for number in range(10)
    ]
    rows = manifest._expand_deep_links(filters, warnings)

    assert len(rows) == 10_000
    # A takes 500, B00-B08 take 1000 each, B09 is cut to 500 and nothing is left for later filters.
    assert sum(1 for row in rows if row["component"] == "com.example.B09") == 500
    assert warnings == [
        "com.example.B09 intent-filter[0]: 1000 deep-link URI combinations; reporting the first 500 in sorted order",
        "deep links: 10500 rows across the manifest after the per-filter cap of 1000; reporting the first 10000 in "
        "sorted order (0 filters omitted)",
    ]


def test_deep_link_rows_merge_ssp_and_authority_rows_in_sort_order() -> None:
    link_filter = DeepLinkFilter(
        component="com.example.Mixed",
        filter_index=0,
        auto_verify=False,
        schemes=("a", "b"),
        ssps=(("ssp", "x"), ("sspPrefix", "")),
        authorities=(("", None), ("h", None), ("h", ""), ("h", "80")),
        paths=(("path", "/p"), ("pathPrefix", "/")),
        mime_types=(),
    )
    rows = list(manifest._iter_deep_links(link_filter))
    assert len(rows) == link_filter.combinations == 2 * (2 + 4 * 2)
    keys = [manifest._deep_link_sort_key(row) for row in rows]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)
    # A declared empty host stays empty in the pattern; only a missing host prints as "*".
    assert {row["uri_pattern"] for row in rows if row["host"] == ""} == {"a:///p", "a:///", "b:///p", "b:///"}


def test_deep_links_do_not_depend_on_the_hash_seed() -> None:
    script = (
        "import json, pathlib;"
        "from maestroid.android.manifest import build_manifest_payload;"
        "from maestroid.android.xmltree import parse_xmltree;"
        f"text = pathlib.Path({str(GENERATED / 'deep_links' / 'aapt.xmltree.txt')!r}).read_text(encoding='utf-8');"
        "print(json.dumps(build_manifest_payload(parse_xmltree(text, 'aapt'))['deep_links']))"
    )
    outputs = {
        subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONHASHSEED": seed},
        ).stdout
        for seed in ("0", "1", "2", "3")
    }
    assert len(outputs) == 1


def test_deep_link_caps_do_not_build_the_full_product() -> None:
    warnings: list[str] = []
    # 10^9 combinations per filter: only the capped prefix may be generated.
    filters = [_filter(1_000, 1_000, 1_000, component=f"com.example.C{number:02d}") for number in range(12)]
    rows = manifest._expand_deep_links(filters, warnings)
    assert len(rows) == manifest.DEEP_LINKS_PER_MANIFEST == 10_000
    assert {row["component"] for row in rows} == {f"com.example.C{number:02d}" for number in range(10)}
    assert rows == sorted(rows, key=manifest._deep_link_sort_key)
    # One warning per filter the per-filter cap cut, then the manifest-wide one; C10 and C11 are only counted.
    assert len(warnings) == 11
    assert warnings[-1] == (
        "deep links: 12000 rows across the manifest after the per-filter cap of 1000; reporting the first 10000 in "
        "sorted order (2 filters omitted)"
    )
