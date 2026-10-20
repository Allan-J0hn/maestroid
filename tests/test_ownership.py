from __future__ import annotations

import pytest

from maestroid.analysis.code_index import CodeFile, CodeIndex
import hashlib
import json
from pathlib import Path

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.analysis.ownership import (
    LIBRARY_LIST_PATH,
    OwnershipContext,
    attribute_class,
    build_ownership_index,
    default_library_list,
    load_library_list,
    publisher_roots,
)
from maestroid.models import RunContext
from maestroid.skills.dataflow_analysis import DataflowAnalysisSkill


@pytest.mark.parametrize(
    ("class_name", "app_package", "kind", "reason"),
    [
        ("com.example.app.Main", "com.example.app", "first_party", "matches-app-package-prefix"),
        ("com.example.app", "com.example.app", "first_party", "matches-app-package-prefix"),
        ("com.example.app2.Main", "com.example.app", "unknown", "no-package-context"),
        ("com.example.Main", "com.example.app", "unknown", "no-package-context"),
        ("com.google.android.apps.maps.Main", "com.google.android.apps.maps", "first_party", "matches-app-package-prefix"),
        ("com.google.gson.Gson", "com.example.app", "third_party", "matches-known-library-prefix"),
        ("com.google.gson.Gson", "", "third_party", "matches-known-library-prefix"),
        ("com.example.app.Main", "", "unknown", "no-package-context"),
        ("p000.tdc", "com.example.app", "unknown", "no-package-context"),
        ("resources/res/values/strings.xml", "com.example.app", "unknown", "not-a-class"),
        ("resources/x/Shipped.java", "com.example.app", "unknown", "not-a-class"),
    ],
)
def test_attribute_class(class_name: str, app_package: str, kind: str, reason: str) -> None:
    attribution = attribute_class(class_name, app_package)
    assert (attribution.kind, attribution.reason) == (kind, reason)


def test_index_lookup_matches_attribute_class_for_indexed_and_unindexed_names() -> None:
    files = tuple(
        CodeFile(file_path=f"sources/{name.replace('.', '/')}.java", class_name=name, language="java")
        for name in ("com.example.app.Main", "androidx.core.Foo", "p000.tdc")
    )
    index = build_ownership_index(CodeIndex(source_root="/root", files=files), OwnershipContext.from_payloads({"apk-unpack": {"package_name": "com.example.app"}}))

    for name in ("com.example.app.Main", "androidx.core.Foo", "p000.tdc", "resources/res/values/strings.xml", "com.example.app.Other"):
        assert index.for_class_name(name) == attribute_class(name, "com.example.app")
    assert [attribution.package_prefix for attribution in index.attributions] == ["com.example.app", "androidx.core", "p000"]


def test_library_list_is_the_versioned_data_file() -> None:
    library_list = default_library_list()
    raw = LIBRARY_LIST_PATH.read_text(encoding="utf-8")
    assert library_list.path == "rules/ownership/library-prefixes-v1.json"
    assert library_list.sha256 == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert library_list.third_party_prefixes == tuple(json.loads(raw)["third_party_prefixes"])
    assert library_list.provenance() == {
        "list_id": "android-library-prefixes",
        "version": library_list.version,
        "sha256": library_list.sha256,
        "path": "rules/ownership/library-prefixes-v1.json",
    }


@pytest.mark.parametrize(
    ("prefixes", "message"),
    [
        (["com.google.", "android."], "sorted and unique"),
        (["android.", "android."], "sorted and unique"),
        (["android.", "scala"], "must end with '.'"),
        ([], "non-empty list"),
    ],
)
def test_library_list_rejects_malformed_prefixes(tmp_path: Path, prefixes: list[str], message: str) -> None:
    path = tmp_path / "list.json"
    path.write_text(json.dumps({"list_id": "x", "version": "0", "third_party_prefixes": prefixes}), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_library_list(path)


def test_context_without_apk_payload_has_no_app_package() -> None:
    context = OwnershipContext.from_payloads({})
    assert context.app_package == ""
    assert context.attribute("com.example.app.Main").kind == "unknown"
    assert context.attribute("androidx.core.Foo").kind == "third_party"


def test_bundle_and_dataflow_attribute_the_same_class_the_same_way(tmp_path: Path) -> None:
    source_root = tmp_path / "decompiled"
    body = ["  public void run() {", "    Intent i = getIntent();", "    Log.d(\"dbg\", i.toString());", "  }", "}"]
    for relative, name in [("com/example/app/Main.java", "Main"), ("a/b/Obf.java", "Obf"), ("androidx/core/Lib.java", "Lib")]:
        path = source_root / "sources" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join([f"public class {name} {{", *body]), encoding="utf-8")
    context = RunContext(run_id="r", apk_sha256="a" * 64, workspace=str(tmp_path), output_dir=str(tmp_path),
                         allow_network=False, enable_dataflow=True, strict_tools=False)
    context.payloads["apk-unpack"] = {"package_name": "com.example.app"}
    context.payloads["decompile-analysis"] = {"source_root": str(source_root), "source_index": []}

    bundle = AnalysisBundle.from_context(context)
    dataflow = DataflowAnalysisSkill().run(context).structured_payload

    dataflow_kinds = {flow["sink_location"]["class_name"]: flow["ownership"] for flow in dataflow["flows"]}
    assert dataflow_kinds == {"com.example.app.Main": "first_party", "a.b.Obf": "unknown"}
    for class_name, kind in dataflow_kinds.items():
        assert bundle.ownership_index.for_class_name(class_name).kind == kind
    assert bundle.ownership_index.for_class_name("androidx.core.Lib").kind == "third_party"
    assert dataflow["tooling"]["ownership_library_list"] == default_library_list().provenance()


RENAMED_PAYLOADS = {
    "apk-unpack": {"package_name": "uk.co.example.bank"},
    "decompile-analysis": {
        "package_renames": [
            {"original": "uk.co", "renamed": "uk.p3005co"},
            {"original": "uk.co.example.bank.ui", "renamed": "uk.p3005co.example.bank.p012ui"},
            {"original": "com.example.ab", "renamed": "com.example.p000ab"},
            {"original": "kotlin.io", "renamed": "kotlin.p000io"},
        ]
    },
}


@pytest.mark.parametrize(
    ("class_name", "kind", "reason"),
    [
        # Renamed by jadx, under the application ID once mapped back.
        ("uk.p3005co.example.bank.Main", "first_party", "matches-app-package-prefix-renamed"),
        ("uk.p3005co.example.bank.p012ui.Screen", "first_party", "matches-app-package-prefix-renamed"),
        # Renamed, but not under the application ID: unchanged.
        ("uk.p3005co.other.Main", "unknown", "no-package-context"),
        ("com.example.p000ab.Main", "unknown", "no-package-context"),
        ("kotlin.p000io.ConsoleKt", "third_party", "matches-known-library-prefix"),
        # Not renamed: unchanged.
        ("uk.co.example.bank.Main", "first_party", "matches-app-package-prefix"),
        ("p000.tdc", "unknown", "no-package-context"),
    ],
)
def test_application_id_matches_original_package_names(class_name: str, kind: str, reason: str) -> None:
    context = OwnershipContext.from_payloads(RENAMED_PAYLOADS)
    attribution = context.attribute(class_name)
    assert (attribution.kind, attribution.reason) == (kind, reason)


def test_original_name_maps_the_longest_renamed_prefix() -> None:
    context = OwnershipContext.from_payloads(RENAMED_PAYLOADS)
    assert context.original_name("uk.p3005co.example.bank.p012ui.Screen") == "uk.co.example.bank.ui.Screen"
    assert context.original_name("uk.p3005co.Top") == "uk.co.Top"
    assert context.original_name("com.example.Main") == "com.example.Main"


def test_without_package_renames_attribution_is_unchanged() -> None:
    renamed = OwnershipContext.from_payloads(RENAMED_PAYLOADS)
    plain = OwnershipContext.from_payloads({"apk-unpack": RENAMED_PAYLOADS["apk-unpack"]})
    assert plain.original_packages == {}
    assert plain.attribute("uk.p3005co.example.bank.Main").kind == "unknown"
    for name in ("uk.co.example.bank.Main", "kotlin.p000io.ConsoleKt", "androidx.core.Foo", "resources/res/values/x.xml"):
        assert renamed.attribute(name) == plain.attribute(name)


def _launcher(component: str) -> dict:
    return {"component": component, "actions": ["android.intent.action.MAIN"], "categories": ["android.intent.category.LAUNCHER"]}


@pytest.mark.parametrize(
    ("app_package", "launchers", "roots"),
    [
        ("com.visa.spendmanagement", [], (("com.visa", "matches-publisher-namespace"),)),
        ("ca.capitalone.mobile", [], (("ca.capitalone", "matches-publisher-namespace"),)),
        (
            "ca.capitalone.mobile",
            ["com.capitalone.mobile.wallet.launch.SplashActivity"],
            (("ca.capitalone", "matches-publisher-namespace"), ("com.capitalone", "matches-publisher-namespace-other-tld")),
        ),
        # A launcher outside the organization's namespaces corroborates nothing.
        ("ca.capitalone.mobile", ["es.capitalonebank.Splash"], (("ca.capitalone", "matches-publisher-namespace"),)),
        ("uk.co.santander.santanderUK", [], (("uk.co.santander", "matches-publisher-namespace"),)),
        # Guards: hosting, app builders and listed vendors, short organization labels, first labels that are no TLD.
        ("com.github.someone.app", [], ()),
        ("io.kodular.someone.app", [], ()),
        ("com.microsoft.azure", [], ()),
        ("com.lic.LICleader1", [], ()),
        ("wit.android.bank", [], ()),
        ("", [], ()),
    ],
)
def test_publisher_roots(app_package: str, launchers: list[str], roots: tuple) -> None:
    assert publisher_roots(app_package, launchers, default_library_list()) == roots


def test_publisher_rules_follow_the_library_list_and_original_names() -> None:
    context = OwnershipContext.from_payloads(
        {
            "apk-unpack": {"package_name": "ca.capitalone.mobile"},
            "manifest-analysis": {"intent_filters": [_launcher("com.capitalone.mobile.wallet.launch.SplashActivity")]},
        }
    )
    cases = {
        "ca.capitalone.mobile.Main": ("first_party", "matches-app-package-prefix"),
        "ca.capitalone.other.Util": ("first_party", "matches-publisher-namespace"),
        "com.capitalone.android.identity.Screen": ("first_party", "matches-publisher-namespace-other-tld"),
        "com.capitalonebank.Thing": ("unknown", "no-package-context"),
        "com.newrelic.agent.Agent": ("third_party", "matches-known-library-prefix"),
        "p026o.C1234a": ("unknown", "no-package-context"),
    }
    for class_name, expected in cases.items():
        attribution = context.attribute(class_name)
        assert (attribution.kind, attribution.reason) == expected, class_name

    # A library prefix wins over a publisher root that covers it.
    rx = OwnershipContext.from_payloads({"apk-unpack": {"package_name": "io.reactivex.demo"}})
    assert rx.publisher_roots == (("io.reactivex", "matches-publisher-namespace"),)
    assert rx.attribute("io.reactivex.Observable").kind == "third_party"
    assert rx.attribute("io.reactivex.demo.Main").kind == "first_party"

    # Roots come from real names, so renamed packages are matched by their original names.
    renamed = OwnershipContext.from_payloads(
        {
            "apk-unpack": {"package_name": "uk.co.acmebank.app"},
            "decompile-analysis": {
                "package_renames": [
                    {"original": "uk.co", "renamed": "uk.p3005co"},
                    {"original": "uk.co.acmebank.cards", "renamed": "uk.p3005co.acmebank.p3948cards"},
                ]
            },
        }
    )
    attribution = renamed.attribute("uk.p3005co.acmebank.p3948cards.Scanner")
    assert (attribution.kind, attribution.reason) == ("first_party", "matches-publisher-namespace")


def test_a_list_without_publisher_config_turns_the_publisher_rules_off(tmp_path: Path) -> None:
    path = tmp_path / "list.json"
    path.write_text(json.dumps({"list_id": "x", "version": "0", "third_party_prefixes": ["androidx."]}), encoding="utf-8")
    library_list = load_library_list(path)
    assert publisher_roots("com.visa.spendmanagement", [], library_list) == ()
    context = OwnershipContext.from_payloads({"apk-unpack": {"package_name": "com.visa.spendmanagement"}}, library_list)
    assert context.attribute("com.visa.sce.Main").kind == "unknown"


def test_library_list_rejects_unsorted_publisher_labels(tmp_path: Path) -> None:
    path = tmp_path / "list.json"
    path.write_text(
        json.dumps({"list_id": "x", "version": "0", "third_party_prefixes": ["androidx."], "publisher_namespace": {"tlds": ["org", "com"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="publisher_namespace.tlds"):
        load_library_list(path)

