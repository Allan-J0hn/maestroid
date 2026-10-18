"""Grammar, coercion and resolution edge cases for maestroid.android.

Line shapes below are copied from aapt/aapt2 output of production APKs, with
identifiers replaced.
"""
from __future__ import annotations

import pytest

from maestroid.android.manifest import BoolFact, _resolve_exported, build_class_name, decode_protection_level
from maestroid.android.res_value import (
    SDK_CUR_DEVELOPMENT,
    TYPE_DIMENSION,
    TYPE_FLOAT,
    TYPE_INT_BOOLEAN,
    TYPE_INT_HEX,
    TYPE_REFERENCE,
    TYPE_STRING,
    ResValue,
    coerce_bool,
    coerce_sdk_version,
    string_value,
)
from maestroid.android.resources import (
    UNRESOLVED_CYCLE,
    UNRESOLVED_FRAMEWORK,
    UNRESOLVED_MISSING,
    ResourceEntry,
    ResourceTable,
    parse_resource_dump,
)
from maestroid.android.xmltree import parse_decoded_manifest_xml, parse_value, parse_xmltree

OBFUSCATED_AAPT = """N: android=http://schemas.android.com/apk/res/android
  E: manifest (line=2)
    A: android:versionCode(0x0101021b)=(type 0x10)0x6b7b5a95
    A: :(0x0101021c)="10.6.0" (Raw: "10.6.0")
    A: package="com.example.bank" (Raw: "com.example.bank")
    A: platformBuildVersionCode=(type 0x10)0x22
    E: uses-sdk (line=6)
      A: (0x0101020c)=(type 0x10)0x1d
      A: (0x01010270)=(type 0x10)0x22
    E: application (line=20)
      A: android:label(0x01010001)=@0x7f120034
      E: activity (line=30)
        A: (0x01010003)=".home.HomeActivity" (Raw: ".home.HomeActivity")
        A: android:value(0x01010010)=(type 0x12)0xffffffff
        A: android:exported=(type 0x12)0x0
        A: (0x01010010)=(type 0x12)0x0
        E: intent-filter (line=31)
          E: action (line=32)
            A: android:name(0x01010003)="android.intent.action.MAIN" (Raw: "android.intent.action.MAIN")
      C: " '"
"""


def test_attributes_bind_by_resource_id_not_printed_name() -> None:
    document = parse_xmltree(OBFUSCATED_AAPT, "aapt")
    manifest = document.manifest
    assert manifest is not None
    uses_sdk = manifest.child("uses-sdk")
    assert uses_sdk is not None and set(uses_sdk.android) == {"minSdkVersion", "targetSdkVersion"}

    activity = manifest.child("application").child("activity")  # type: ignore[union-attr]
    assert activity.attr("name") == string_value(".home.HomeActivity", raw=".home.HomeActivity")
    # The first attribute carrying the exported resource ID wins, whatever it is called.
    assert coerce_bool(activity.attr("exported")) is True  # type: ignore[arg-type]
    # versionName, both uses-sdk attributes, the activity name and the duplicate exported.
    assert document.stats.stripped_attribute_names == 5
    assert document.stats.mismatched_attribute_names == 1
    assert document.stats.duplicate_attributes == 1
    # android:exported without a resource ID is invisible to the framework.
    assert document.stats.unbound_android_attributes == 1
    assert "android:exported" in activity.other
    assert manifest.plain_attr("package") == string_value("com.example.bank", raw="com.example.bank")
    assert document.stats.unparsed_lines == 0


def test_aapt_value_grammar() -> None:
    assert parse_value("(type 0x12)0xffffffff", "aapt") == ResValue(TYPE_INT_BOOLEAN, 0xFFFFFFFF)
    assert parse_value("(type 0x11)0x8000002", "aapt") == ResValue(TYPE_INT_HEX, 0x8000002)
    assert parse_value("(type 0x12)0x0 (Raw: \"false\")", "aapt") == ResValue(TYPE_INT_BOOLEAN, 0, raw="false")
    assert parse_value("@0x7f05002d", "aapt") == ResValue(TYPE_REFERENCE, 0x7F05002D)
    escaped = parse_value(
        '"{\\"expo-channel-name\\":\\"production\\"}" (Raw: "{\\"expo-channel-name\\":\\"production\\"}")', "aapt"
    )
    assert escaped == string_value('{"expo-channel-name":"production"}', raw='{"expo-channel-name":"production"}')
    assert parse_value('"multi\\nline"', "aapt") == string_value("multi\nline")


def test_aapt2_value_grammar() -> None:
    assert parse_value("true", "aapt2") == ResValue(TYPE_INT_BOOLEAN, 0xFFFFFFFF)
    assert parse_value("0x08000002", "aapt2") == ResValue(TYPE_INT_HEX, 0x8000002)
    assert parse_value("34 (Raw: \"34\")", "aapt2").data == 34
    assert parse_value("2.1", "aapt2").type == TYPE_FLOAT
    assert parse_value("320.000000dp", "aapt2").type == TYPE_DIMENSION
    # aapt2 does not escape quotes inside strings.
    unescaped = parse_value(
        '"{"expo-channel-name":"production"}" (Raw: "{"expo-channel-name":"production"}")', "aapt2"
    )
    assert unescaped == string_value('{"expo-channel-name":"production"}', raw='{"expo-channel-name":"production"}')


def test_aapt2_namespaces_and_text_nodes_are_normalized() -> None:
    text = """N: android=http://schemas.android.com/apk/res/android (line=2)
  N: amazon=http://schemas.amazon.com/apk/res/android (line=2)
    E: manifest (line=2)
      A: http://schemas.android.com/apk/res/android:versionCode(0x0101021b)=3642
      E: application (line=10)
          E: http://schemas.amazon.com/apk/res/android:enable-feature (line=11)
            A: http://schemas.android.com/apk/res/android:name(0x01010003)="com.amazon.feature" (Raw: "com.amazon.feature")
          T: ' ` '
"""
    document = parse_xmltree(text, "aapt2")
    application = document.manifest.child("application")  # type: ignore[union-attr]
    assert application.children[0].tag == "amazon:enable-feature"  # type: ignore[union-attr]
    assert document.stats.unparsed_lines == 0


def test_unparsed_lines_are_counted_and_sampled() -> None:
    text = "E: manifest (line=1)\n  E: application (line=2)\n    some-unexpected-line-without-parser-prefix\n"
    document = parse_xmltree(text, "aapt")
    assert document.stats.unparsed_lines == 1
    assert document.stats.unparsed_samples == ["some-unexpected-line-without-parser-prefix"]


def test_decoded_xml_fallback() -> None:
    document = parse_decoded_manifest_xml(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">'
        '<application><provider android:name=".P" android:exported="@ref/0x7f05002d" android:enabled="true"/>'
        "</application></manifest>"
    )
    assert document is not None
    provider = document.manifest.child("application").child("provider")  # type: ignore[union-attr]
    assert provider.attr("exported") == ResValue(TYPE_REFERENCE, 0x7F05002D)  # type: ignore[union-attr]
    assert coerce_bool(provider.attr("enabled")) is True  # type: ignore[arg-type,union-attr]
    # apkanalyzer prints stripped attribute names as `="value"`, which is not XML.
    assert parse_decoded_manifest_xml('<manifest\n    ="10.6.0"\n    package="com.example"/>') is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (ResValue(TYPE_INT_BOOLEAN, 0xFFFFFFFF), True),
        (ResValue(TYPE_INT_HEX, 0x2), True),
        (string_value("true"), True),
        (string_value("TRUE"), True),
        (string_value("1"), True),
        # XmlUtils.convertValueToBoolean only accepts "1", "true" and "TRUE".
        (string_value("True"), False),
        (string_value("yes"), False),
        (string_value(""), None),
        (ResValue(TYPE_FLOAT, text="1.0"), False),
        (ResValue(TYPE_REFERENCE, 0x7F010000), None),
    ],
)
def test_boolean_coercion_matches_framework(value: ResValue, expected: bool | None) -> None:
    assert coerce_bool(value) is expected


def test_sdk_version_codename_is_cur_development() -> None:
    assert coerce_sdk_version(string_value("S")) == SDK_CUR_DEVELOPMENT
    assert coerce_sdk_version(ResValue(0x10, 34)) == 34


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0x0, "normal"),
        (0x2, "signature"),
        (0x3, "signatureOrSystem"),
        (0x8000002, "signature|knownSigner"),
        (0x13, "signatureOrSystem|privileged"),
        (0x40000002, "signature|0x40000000"),
    ],
)
def test_protection_level_decoding(value: int, expected: str) -> None:
    assert decode_protection_level(value) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (".home.HomeActivity", "com.example.home.HomeActivity"),
        ("SyncService", "com.example.SyncService"),
        ("org.other.Receiver", "org.other.Receiver"),
        ("@0x7f120034", "@0x7f120034"),
        (None, None),
    ],
)
def test_build_class_name(name: str | None, expected: str | None) -> None:
    assert build_class_name("com.example", name) == expected


def _bool(value: bool) -> ResValue:
    return ResValue(TYPE_INT_BOOLEAN, 0xFFFFFFFF if value else 0)


def _table(*entries: ResourceEntry) -> ResourceTable:
    table = ResourceTable()
    for entry in entries:
        table.add(entry)
    return table


def test_version_variants_are_pruned_by_min_sdk() -> None:
    # Same shape as a production provider: true by default, false on v28, true again on v30.
    table = _table(ResourceEntry(0x7F05002D, "bool", "db_exported", (("", _bool(True)), ("v28", _bool(False)), ("v30", _bool(True)))))
    reference = ResValue(TYPE_REFERENCE, 0x7F05002D)

    def possible(min_sdk: int) -> set[bool | None]:
        return {coerce_bool(value) for value in table.resolve(reference, min_sdk).values}

    assert possible(24) == {True, False}
    assert possible(28) == {True, False}
    assert possible(30) == {True}
    assert coerce_bool(table.resolve(reference, 24).baseline) is True  # type: ignore[arg-type]
    assert coerce_bool(table.resolve(reference, 29).baseline) is False  # type: ignore[arg-type]

    # WorkManager-style: default true, v23 false. A minSdk 23+ app never sees the default.
    work = _table(ResourceEntry(0x7F050001, "bool", "enable_alarm", (("", _bool(True)), ("v23", _bool(False)))))
    assert {coerce_bool(value) for value in work.resolve(ResValue(TYPE_REFERENCE, 0x7F050001), 21).values} == {True, False}
    assert {coerce_bool(value) for value in work.resolve(ResValue(TYPE_REFERENCE, 0x7F050001), 23).values} == {False}


def test_qualified_variants_are_always_reachable() -> None:
    table = _table(ResourceEntry(0x7F050002, "bool", "flag", (("", _bool(False)), ("night", _bool(True)))))
    resolution = table.resolve(ResValue(TYPE_REFERENCE, 0x7F050002), 33)
    assert {coerce_bool(value) for value in resolution.values} == {False, True}
    assert resolution.config_dependent


def test_reference_chains_cycles_and_framework_resources() -> None:
    table = _table(
        ResourceEntry(0x7F010000, "bool", "alias", (("", ResValue(TYPE_REFERENCE, 0x7F010001)),)),
        ResourceEntry(0x7F010001, "bool", "target", (("", _bool(True)),)),
        ResourceEntry(0x7F010002, "bool", "loop_a", (("", ResValue(TYPE_REFERENCE, 0x7F010003)),)),
        ResourceEntry(0x7F010003, "bool", "loop_b", (("", ResValue(TYPE_REFERENCE, 0x7F010002)),)),
    )
    chained = table.resolve(ResValue(TYPE_REFERENCE, 0x7F010000), 21)
    assert chained.reference == "@bool/alias"
    assert [coerce_bool(value) for value in chained.values] == [True]
    assert table.resolve(ResValue(TYPE_REFERENCE, 0x7F010002), 21).unresolved_reason == UNRESOLVED_CYCLE
    assert table.resolve(ResValue(TYPE_REFERENCE, 0x01030010), 21).unresolved_reason == UNRESOLVED_FRAMEWORK
    assert table.resolve(ResValue(TYPE_REFERENCE, 0x7F099999), 21).unresolved_reason == UNRESOLVED_MISSING


def test_aapt_resource_dump_parsing() -> None:
    dump = """Package Groups (1)
Package Group 0 id=0x7f packageCount=1 name=com.example
  Package 0 id=0x7f name=com.example
    type 1 configCount=3 entryCount=2
      spec resource 0x7f05002d com.example:bool/db_exported: flags=0x00000000
      config (default):
        resource 0x7f05002d com.example:bool/db_exported: t=0x12 d=0xffffffff (s=0x0008 r=0x00)
          (boolean) true
      config v28:
        resource 0x7f05002d com.example:bool/db_exported: t=0x12 d=0x00000000 (s=0x0008 r=0x00)
          (boolean) false
    type 2 configCount=1 entryCount=1
      config (default):
        resource 0x7f14021b com.example:string/CLEAR_TEXT: t=0x03 d=0x00006a89 (s=0x0008 r=0x00)
          (string8) "said \\"false\\""
        resource 0x7f130000 com.example:style/Theme: <bag>
          Parent=0x01030000(Resolved=0x01030000), Count=1
          #0 (Key=0x01010000): (reference) 0x7f010000
"""
    table = parse_resource_dump(dump.splitlines(), "aapt")
    assert set(table.entries) == {0x7F05002D, 0x7F14021B}
    assert table.entries[0x7F05002D].values == (("", _bool(True)), ("v28", _bool(False)))
    assert table.entries[0x7F14021B].values == (("", ResValue(TYPE_STRING, text='said "false"')),)


def test_aapt2_resource_dump_parsing() -> None:
    dump = """Binary APK
Package name=com.example id=7f
  type bool id=05 entryCount=1
    resource 0x7f05002d bool/db_exported
      () true
      (v28) false
  type color id=06 entryCount=2
    resource 0x7f060019 color/accent
      () @color/base
    resource 0x7f06001a color/base
      () #ff00ff00
  type style id=13 entryCount=1
    resource 0x7f130000 style/Theme
      () (style) size=1 parent=android:style/Theme
        (v21) not-a-value-line
  type xml id=16 entryCount=1
    resource 0x7f160000 xml/network_security_config
      () (file) res/a1.xml type=XML
"""
    table = parse_resource_dump(dump.splitlines(), "aapt2")
    assert table.entries[0x7F05002D].values == (("", _bool(True)), ("v28", _bool(False)))
    assert table.resolve(ResValue(TYPE_REFERENCE, 0x7F060019), 21).values[0].text == "#ff00ff00"
    assert len(table.entries[0x7F130000].values) == 1
    assert table.resolve(ResValue(TYPE_REFERENCE, 0x7F160000), 21).values == (string_value("res/a1.xml"),)


@pytest.mark.parametrize(
    ("fact", "component_type", "has_filter", "min_sdk", "target_sdk", "expected"),
    [
        (BoolFact(present=False), "activity", True, 21, 30, (True, "implicit_intent_filter")),
        (BoolFact(present=False), "activity", True, 31, 33, (False, "api31_requirement")),
        (BoolFact(present=False), "activity", True, 26, 33, (True, "implicit_intent_filter_pre_api31_devices")),
        (BoolFact(present=False), "service", False, 21, 33, (False, "implicit_default")),
        (BoolFact(present=False), "provider", False, 9, 16, (True, "implicit_legacy_provider_default")),
        (BoolFact(present=False), "provider", False, 9, 17, (False, "implicit_default")),
        (BoolFact(present=True, possible=frozenset({False})), "activity", True, 21, 33, (False, "explicit")),
        (
            BoolFact(present=True, possible=frozenset({False}), via_reference="@bool/x"),
            "activity",
            False,
            21,
            33,
            (False, "explicit_resource_reference"),
        ),
        (
            BoolFact(present=True, possible=frozenset({True, False}), via_reference="@bool/x"),
            "receiver",
            False,
            21,
            33,
            (True, "resource_reference_config_dependent"),
        ),
        (
            BoolFact(present=True, via_reference="@0x7f010000", unresolved_reason="missing_entry"),
            "service",
            False,
            21,
            33,
            (True, "unresolved_reference_assumed_exported"),
        ),
    ],
)
def test_exported_resolution_rules(
    fact: BoolFact, component_type: str, has_filter: bool, min_sdk: int, target_sdk: int, expected: tuple[bool, str]
) -> None:
    exported, reason, _ = _resolve_exported(fact, component_type, has_filter, min_sdk, target_sdk)
    assert (exported, reason) == expected
