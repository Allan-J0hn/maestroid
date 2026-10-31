"""The app's identity (package, versions, SDK levels, debuggable), resolved once from the payloads.

aapt badging comes first; for each field it did not supply, the binary manifest's value as manifest-analysis read it
through aapt or aapt2 xmltree (apkanalyzer binds attributes by name, so it does not count); then the file name for
the package; otherwise the field is unknown. Every consumer of the package or SDK levels (ownership, the analysis
bundle, dataflow through ownership, the reports and findings.json) reads this instead of apk-unpack's payload, so
code is attributed against the same package the report shows. Pure: payloads are never modified.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

FIELDS = ("debuggable", "min_sdk", "package_name", "target_sdk", "version_code", "version_name")
BADGING = "badging"
BINARY_MANIFEST = "binary-manifest"
FILE_NAME = "file-name"
UNKNOWN = "unknown"
# What findings.json and the payloads have always held for a field nobody knows.
_UNKNOWN_VALUES: dict[str, Any] = {
    "debuggable": None,
    "min_sdk": 0,
    "package_name": "",
    "target_sdk": 0,
    "version_code": "unknown",
    "version_name": "unknown",
}
_XMLTREE_SOURCES = {"aapt-xmltree", "aapt2-xmltree"}


def resolve_app_identity(payloads: Mapping[str, Any]) -> dict[str, Any]:
    """Each field's value plus `field_sources`: badging, binary-manifest, file-name or unknown."""
    apk = _mapping(payloads.get("apk-unpack"))
    # A payload without field_sources (older or hand-built) is taken as badging throughout, as before.
    apk_sources = _mapping(apk.get("field_sources"))
    manifest = _mapping(payloads.get("manifest-analysis"))
    fallback = (
        _mapping(manifest.get("app_identity"))
        if _mapping(manifest.get("provenance")).get("source") in _XMLTREE_SOURCES
        else {}
    )
    identity: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for field in FIELDS:
        apk_source = apk_sources.get(field, BADGING)
        if apk_source == BADGING and field in apk:
            identity[field], sources[field] = apk[field], BADGING
        elif fallback.get(field) is not None:
            identity[field], sources[field] = fallback[field], BINARY_MANIFEST
        elif field == "package_name" and apk_source == FILE_NAME and apk.get(field):
            identity[field], sources[field] = apk[field], FILE_NAME
        else:
            identity[field], sources[field] = _UNKNOWN_VALUES[field], UNKNOWN
    identity["field_sources"] = sources
    return identity


def unresolved_fields(identity: Mapping[str, Any]) -> list[str]:
    """Fields that are not facts about the APK: unknown, or a package taken from the file name."""
    sources = _mapping(identity.get("field_sources"))
    return sorted(field for field, source in sources.items() if source in {UNKNOWN, FILE_NAME})


def app_package(payloads: Mapping[str, Any]) -> str:
    return str(resolve_app_identity(payloads)["package_name"] or "").strip()


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}
