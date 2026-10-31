from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Literal

from maestroid.analysis.app_identity import app_package as resolved_app_package
from maestroid.analysis.code_index import CodeIndex


OwnershipKind = Literal["first_party", "third_party", "unknown"]

# The single library prefix list, used by the detectors, dataflow analysis and the report.
LIBRARY_LIST_PATH = Path(__file__).resolve().parents[3] / "rules" / "ownership" / "library-prefixes-v1.json"


@dataclass(frozen=True)
class LibraryList:
    list_id: str
    version: str
    sha256: str
    path: str
    third_party_prefixes: tuple[str, ...]
    # Publisher-namespace guards; empty in a list without them, which turns the publisher rules off.
    tlds: frozenset[str] = frozenset()
    two_label_suffixes: frozenset[str] = frozenset()
    stoplist: frozenset[str] = frozenset()
    min_org_length: int = 0

    def provenance(self) -> dict[str, str]:
        return {"list_id": self.list_id, "version": self.version, "sha256": self.sha256, "path": self.path}


def load_library_list(path: Path = LIBRARY_LIST_PATH) -> LibraryList:
    raw_text = path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    prefixes = payload.get("third_party_prefixes")
    if not isinstance(prefixes, list) or not prefixes or not all(isinstance(item, str) for item in prefixes):
        raise ValueError(f"library list {path}: 'third_party_prefixes' must be a non-empty list of strings")
    # Prefixes end at a package boundary, so "scala." cannot match "scalable.".
    not_dot_terminated = [item for item in prefixes if not item.endswith(".") or item == "."]
    if not_dot_terminated:
        raise ValueError(f"library list {path}: prefixes must end with '.': {not_dot_terminated}")
    if prefixes != sorted(set(prefixes)):
        raise ValueError(f"library list {path}: 'third_party_prefixes' must be sorted and unique")
    publisher = payload.get("publisher_namespace", {})
    lists = {}
    for key in ("tlds", "two_label_suffixes", "stoplist"):
        values = publisher.get(key, [])
        if not isinstance(values, list) or values != sorted(set(values)) or any(not isinstance(v, str) or v != v.lower() or not v for v in values):
            raise ValueError(f"library list {path}: 'publisher_namespace.{key}' must be a sorted, unique list of lowercase labels")
        lists[key] = frozenset(values)
    return LibraryList(
        list_id=str(payload["list_id"]),
        version=str(payload["version"]),
        sha256=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        path=_display_path(path),
        third_party_prefixes=tuple(prefixes),
        tlds=lists["tlds"],
        two_label_suffixes=lists["two_label_suffixes"],
        stoplist=lists["stoplist"],
        min_org_length=int(publisher.get("min_org_length", 0)),
    )


@lru_cache(maxsize=1)
def default_library_list() -> LibraryList:
    return load_library_list()


@dataclass(frozen=True)
class OwnershipAttribution:
    class_name: str
    package_prefix: str
    kind: OwnershipKind
    reason: str


@dataclass(frozen=True)
class OwnershipContext:
    """Everything attribution depends on, built once per run by from_payloads and shared by every consumer."""

    app_package: str
    library_list: LibraryList
    # jadx package name -> original package name, from the decompile payload's package_renames.
    original_packages: Mapping[str, str] = field(default_factory=dict)
    # (root, reason) pairs from publisher_roots, checked after the library list.
    publisher_roots: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_payloads(cls, payloads: Mapping[str, object], library_list: LibraryList | None = None) -> OwnershipContext:
        # The resolved identity: badging, else the binary manifest, else the file name.
        app_package = resolved_app_package(payloads)
        decompile_payload = payloads.get("decompile-analysis")
        renames = decompile_payload.get("package_renames", []) if isinstance(decompile_payload, Mapping) else []
        original_packages = {
            str(entry["renamed"]): str(entry["original"])
            for entry in renames
            if isinstance(entry, Mapping) and entry.get("renamed") and entry.get("original")
        }
        library_list = library_list or default_library_list()
        manifest_payload = payloads.get("manifest-analysis")
        intent_filters = manifest_payload.get("intent_filters", []) if isinstance(manifest_payload, Mapping) else []
        launchers = sorted(
            str(item["component"])
            for item in intent_filters
            if isinstance(item, Mapping)
            and item.get("component")
            and "android.intent.action.MAIN" in item.get("actions", [])
            and "android.intent.category.LAUNCHER" in item.get("categories", [])
        )
        return cls(
            app_package=app_package,
            library_list=library_list,
            original_packages=original_packages,
            publisher_roots=publisher_roots(app_package, launchers, library_list),
        )

    def attribute(self, class_name: str) -> OwnershipAttribution:
        attribution = attribute_class(class_name, self.app_package, self.library_list.third_party_prefixes)
        if attribution.kind == "first_party" or attribution.reason == "not-a-class" or not self.app_package:
            return attribution
        # jadx --deobf renames short and colliding package segments (uk.co -> uk.p3005co), so the application ID and
        # the publisher roots, which come from real names, are matched against the class's original name.
        original = self.original_name(class_name)
        if original != class_name and _under(original, self.app_package):
            return OwnershipAttribution(class_name, attribution.package_prefix, "first_party", "matches-app-package-prefix-renamed")
        if attribution.kind == "third_party":
            return attribution
        for root, reason in self.publisher_roots:
            if _under(original, root):
                return OwnershipAttribution(class_name, attribution.package_prefix, "first_party", reason)
        return attribution

    def original_name(self, class_name: str) -> str:
        """The class name with the longest renamed package prefix mapped back to its original name."""
        segments = class_name.split(".")
        for depth in range(len(segments) - 1, 0, -1):
            original = self.original_packages.get(".".join(segments[:depth]))
            if original is not None:
                return ".".join([original, *segments[depth:]])
        return class_name


@dataclass(frozen=True)
class OwnershipIndex:
    context: OwnershipContext
    attributions: tuple[OwnershipAttribution, ...]
    _by_class_name: dict[str, OwnershipAttribution] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        by_class_name: dict[str, OwnershipAttribution] = {}
        for attribution in self.attributions:
            by_class_name.setdefault(attribution.class_name, attribution)
        object.__setattr__(self, "_by_class_name", by_class_name)

    def for_class_name(self, class_name: str) -> OwnershipAttribution:
        # Names outside the code index (resource files in the text inventory) get the same rule.
        attribution = self._by_class_name.get(class_name)
        if attribution is not None:
            return attribution
        return self.context.attribute(class_name)


def publisher_roots(app_package: str, launchers: list[str], library_list: LibraryList) -> tuple[tuple[str, str], ...]:
    """Namespaces of the app's publisher: the application ID's TLD and organization labels, and the same organization
    under another TLD when a launcher activity is declared there (com.capitalone for ca.capitalone.*)."""
    labels = app_package.split(".")
    if not labels or labels[0] not in library_list.tlds:
        return ()
    width = 3 if ".".join(labels[:2]) in library_list.two_label_suffixes else 2
    if len(labels) < width:
        return ()
    organization = labels[width - 1]
    if len(organization) < library_list.min_org_length or organization in library_list.stoplist:
        return ()
    roots = [(".".join(labels[:width]), "matches-publisher-namespace")]
    for tld in sorted(library_list.tlds - {labels[0]}):
        other = f"{tld}.{organization}"
        if any(_under(launcher, other) for launcher in launchers):
            roots.append((other, "matches-publisher-namespace-other-tld"))
    return tuple(roots)


def _under(name: str, package: str) -> bool:
    return name == package or name.startswith(f"{package}.")


def attribute_class(
    class_name: str,
    app_package: str,
    third_party_prefixes: tuple[str, ...] | None = None,
) -> OwnershipAttribution:
    if third_party_prefixes is None:
        third_party_prefixes = default_library_list().third_party_prefixes
    # Path-style names (see analysis.source_layout) are files that are not classes.
    if not class_name or "/" in class_name:
        return OwnershipAttribution(class_name=class_name, package_prefix="", kind="unknown", reason="not-a-class")

    package_prefix = _package_prefix(class_name)
    # The app package is checked first so apps under a library namespace (com.google.android.apps.*) stay first-party.
    if app_package and (class_name == app_package or class_name.startswith(f"{app_package}.")):
        return OwnershipAttribution(class_name, package_prefix, "first_party", "matches-app-package-prefix")
    if any(class_name.startswith(prefix) for prefix in third_party_prefixes):
        return OwnershipAttribution(class_name, package_prefix, "third_party", "matches-known-library-prefix")
    return OwnershipAttribution(class_name, package_prefix, "unknown", "no-package-context")


def build_ownership_index(code_index: CodeIndex, context: OwnershipContext) -> OwnershipIndex:
    attributions = tuple(context.attribute(code_file.class_name) for code_file in code_index.files)
    return OwnershipIndex(context=context, attributions=attributions)


def _package_prefix(class_name: str) -> str:
    parts = class_name.split(".")
    if len(parts) <= 1:
        return ""
    return ".".join(parts[:-1])


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(LIBRARY_LIST_PATH.parents[2]))
    except ValueError:
        return str(path)
