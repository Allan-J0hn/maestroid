from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from maestroid.analysis.code_index import CodeIndex


OwnershipKind = Literal["first_party", "third_party", "unknown"]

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

    def for_class_name(self, class_name: str) -> OwnershipAttribution:
        for attribution in self.attributions:
            if attribution.class_name == class_name:
                return attribution
        return OwnershipAttribution(
            class_name=class_name,
            package_prefix="",
            kind="unknown",
            reason="no-attribution",
        )


def build_ownership_index(
    code_index: CodeIndex,
    app_package: str,
    third_party_prefixes: tuple[str, ...] = DEFAULT_THIRD_PARTY_PREFIXES,
) -> OwnershipIndex:
    attributions: list[OwnershipAttribution] = []

    for code_file in code_index.files:
        kind: OwnershipKind = "unknown"
        reason = "no-package-context"
        package_prefix = _package_prefix(code_file.class_name)

        if app_package and code_file.class_name.startswith(app_package):
            kind = "first_party"
            reason = "matches-app-package-prefix"
        elif any(code_file.class_name.startswith(prefix) for prefix in third_party_prefixes):
            kind = "third_party"
            reason = "matches-known-library-prefix"

        attributions.append(
            OwnershipAttribution(
                class_name=code_file.class_name,
                package_prefix=package_prefix,
                kind=kind,
                reason=reason,
            )
        )

    return OwnershipIndex(app_package=app_package, attributions=tuple(attributions))


def _package_prefix(class_name: str) -> str:
    parts = class_name.split(".")
    if len(parts) <= 1:
        return ""
    return ".".join(parts[:-1])