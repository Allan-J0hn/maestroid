from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from maestroid.analysis.code_index import CodeIndex


OwnershipKind = Literal["first_party", "third_party", "unknown"]

# The single library prefix list, used by the detectors, dataflow analysis and the report.
DEFAULT_THIRD_PARTY_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "com.facebook.",
    "com.google.",
    "com.squareup.",
    "kotlin.",
    "kotlinx.",
    "okhttp3.",
    "org.apache.",
    "retrofit2.",
)


@dataclass(frozen=True)
class OwnershipAttribution:
    class_name: str
    package_prefix: str
    kind: OwnershipKind
    reason: str


@dataclass(frozen=True)
class OwnershipIndex:
    app_package: str
    attributions: tuple[OwnershipAttribution, ...]
    third_party_prefixes: tuple[str, ...] = DEFAULT_THIRD_PARTY_PREFIXES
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
        return attribute_class(class_name, self.app_package, self.third_party_prefixes)


def attribute_class(
    class_name: str,
    app_package: str,
    third_party_prefixes: tuple[str, ...] = DEFAULT_THIRD_PARTY_PREFIXES,
) -> OwnershipAttribution:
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


def build_ownership_index(
    code_index: CodeIndex,
    app_package: str,
    third_party_prefixes: tuple[str, ...] = DEFAULT_THIRD_PARTY_PREFIXES,
) -> OwnershipIndex:
    attributions = tuple(
        attribute_class(code_file.class_name, app_package, third_party_prefixes) for code_file in code_index.files
    )
    return OwnershipIndex(app_package=app_package, attributions=attributions, third_party_prefixes=third_party_prefixes)


def _package_prefix(class_name: str) -> str:
    parts = class_name.split(".")
    if len(parts) <= 1:
        return ""
    return ".".join(parts[:-1])
