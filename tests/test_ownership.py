from __future__ import annotations

import pytest

from maestroid.analysis.code_index import CodeFile, CodeIndex
from maestroid.analysis.ownership import attribute_class, build_ownership_index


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
    index = build_ownership_index(CodeIndex(source_root="/root", files=files), "com.example.app")

    for name in ("com.example.app.Main", "androidx.core.Foo", "p000.tdc", "resources/res/values/strings.xml", "com.example.app.Other"):
        assert index.for_class_name(name) == attribute_class(name, "com.example.app")
    assert [attribution.package_prefix for attribution in index.attributions] == ["com.example.app", "androidx.core", "p000"]
