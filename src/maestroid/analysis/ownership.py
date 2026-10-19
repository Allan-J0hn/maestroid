from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Literal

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
    return LibraryList(
        list_id=str(payload["list_id"]),
        version=str(payload["version"]),
        sha256=hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        path=_display_path(path),
        third_party_prefixes=tuple(prefixes),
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

    @classmethod
    def from_payloads(cls, payloads: Mapping[str, object], library_list: LibraryList | None = None) -> OwnershipContext:
        apk_payload = payloads.get("apk-unpack")
        app_package = str(apk_payload.get("package_name", "")).strip() if isinstance(apk_payload, Mapping) else ""
        decompile_payload = payloads.get("decompile-analysis")
        renames = decompile_payload.get("package_renames", []) if isinstance(decompile_payload, Mapping) else []
        original_packages = {
            str(entry["renamed"]): str(entry["original"])
            for entry in renames
            if isinstance(entry, Mapping) and entry.get("renamed") and entry.get("original")
        }
        return cls(app_package=app_package, library_list=library_list or default_library_list(), original_packages=original_packages)

    def attribute(self, class_name: str) -> OwnershipAttribution:
        attribution = attribute_class(class_name, self.app_package, self.library_list.third_party_prefixes)
        if attribution.kind == "first_party" or not self.app_package or not self.original_packages:
            return attribution
        # jadx --deobf renames short and colliding package segments (uk.co -> uk.p3005co), so the application ID is
        # also matched against the class's original name. No other rule uses it.
        original = self.original_name(class_name)
        if original != class_name and (original == self.app_package or original.startswith(f"{self.app_package}.")):
            return OwnershipAttribution(class_name, attribution.package_prefix, "first_party", "matches-app-package-prefix-renamed")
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
