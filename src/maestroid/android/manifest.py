"""AndroidManifest semantics computed the way PackageManager computes them.

Input is a parsed xmltree document plus an optional resource resolver. Rules
mirrored from the framework parser (PackageParser / ParsingPackageUtils):

- Component class names starting with "." or without any "." are relative to
  the manifest package.
- Activities, receivers and services without android:permission inherit the
  application's android:permission. Providers resolve read and write access
  separately: readPermission/writePermission, then android:permission, then the
  application's android:permission. Activity aliases inherit the target
  activity's permission.
- android:exported defaults to true when an intent-filter is present, except
  that apps targeting API 31+ must declare it explicitly (devices below API 31
  still apply the old default). Providers default to exported only when
  targetSdkVersion <= 16.
- Missing uses-sdk means minSdkVersion 1 and targetSdkVersion = minSdkVersion.
- The <data> elements of one intent filter form one filter (IntentFilter.matchData):
  deep links are every scheme x scheme-specific part, and every scheme x
  authority x path, of a browsable filter.

Values that depend on resource references are resolved statically. When a
boolean can differ across device configurations, or cannot be resolved at all,
exposure-related attributes are reported conservatively (as exposed) and the
reason says why.
"""
from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass, field
from typing import Callable, Iterator

from maestroid.android.framework_attrs import PROTECTION_LEVEL_VALUES
from maestroid.android.res_value import (
    TYPE_STRING,
    ResValue,
    coerce_bool,
    coerce_int,
    coerce_sdk_version,
    coerce_str,
)
from maestroid.android.resources import UNRESOLVED_NO_TABLE, Resolution, ResourceTable
from maestroid.android.xmltree import XmlElement, XmlTreeDocument

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
API_31_EXPORTED_REQUIRED = 31
LEGACY_PROVIDER_EXPORTED_MAX_SDK = 16

_PROTECTION_BASE_NAMES = {
    value: name
    for name, value in PROTECTION_LEVEL_VALUES.items()
    if value <= 0xF
}
# "system" is a deprecated alias of "privileged"; keep the current name.
_PROTECTION_FLAG_NAMES = sorted(
    (
        (value, name)
        for name, value in PROTECTION_LEVEL_VALUES.items()
        if value > 0xF and name != "system"
    ),
)


@dataclass(frozen=True)
class BoolFact:
    """A boolean attribute after reference resolution.

    ``possible`` holds every value the framework could read on some supported
    device; it is empty when the attribute is absent or cannot be resolved.
    """

    present: bool
    possible: frozenset[bool] = frozenset()
    via_reference: str | None = None
    unresolved_reason: str | None = None

    @property
    def single(self) -> bool | None:
        return next(iter(self.possible)) if len(self.possible) == 1 else None

    @property
    def config_dependent(self) -> bool:
        return len(self.possible) > 1


@dataclass
class ManifestReader:
    """Reads attributes of one manifest, resolving references on demand."""

    table_loader: Callable[[], ResourceTable | None] | None = None
    min_sdk: int = 0
    warnings: list[str] = field(default_factory=list)
    _table: ResourceTable | None = None
    _table_loaded: bool = False
    _resolutions: dict[tuple[int, int | None, str | None], Resolution] = field(default_factory=dict)

    def table(self) -> ResourceTable | None:
        if not self._table_loaded:
            self._table_loaded = True
            self._table = self.table_loader() if self.table_loader else None
        return self._table

    def set_min_sdk(self, min_sdk: int) -> None:
        # Reachable configurations depend on minSdk, so earlier resolutions are stale.
        self.min_sdk = min_sdk
        self._resolutions.clear()

    @property
    def references_seen(self) -> int:
        return len(self._resolutions)

    @property
    def references_unresolved(self) -> int:
        return sum(1 for resolution in self._resolutions.values() if not resolution.resolved)

    def resolve(self, value: ResValue) -> Resolution:
        key = (value.type, value.data, value.text)
        cached = self._resolutions.get(key)
        if cached is not None:
            return cached
        table = self.table()
        if table is None:
            resolution = Resolution(reference=value.display(), resource_id=value.data, unresolved_reason=UNRESOLVED_NO_TABLE)
        else:
            resolution = table.resolve(value, self.min_sdk)
        self._resolutions[key] = resolution
        return resolution

    def string(self, element: XmlElement | None, local_name: str, context: str) -> str | None:
        value = element.attr(local_name) if element is not None else None
        if value is None:
            return None
        if not value.is_reference:
            return coerce_str(value)
        resolution = self.resolve(value)
        if not resolution.resolved:
            self.warnings.append(
                f"{context}: android:{local_name}={resolution.reference} could not be resolved ({resolution.unresolved_reason})"
            )
            # A placeholder is more truthful than None: the attribute is set, only its value is unknown.
            return resolution.reference
        chosen = resolution.baseline if resolution.baseline is not None else resolution.values[0]
        if resolution.config_dependent:
            self.warnings.append(
                f"{context}: android:{local_name}={resolution.reference} differs across device configurations; "
                f"reporting the minSdk default-configuration value"
            )
        return coerce_str(chosen)

    def boolean(self, element: XmlElement | None, local_name: str, context: str) -> BoolFact:
        value = element.attr(local_name) if element is not None else None
        if value is None or value.is_null:
            return BoolFact(present=False)
        if not value.is_reference:
            literal = coerce_bool(value)
            return BoolFact(present=literal is not None, possible=frozenset() if literal is None else frozenset({literal}))
        resolution = self.resolve(value)
        if not resolution.resolved:
            self.warnings.append(
                f"{context}: android:{local_name}={resolution.reference} could not be resolved ({resolution.unresolved_reason})"
            )
            return BoolFact(present=True, via_reference=resolution.reference, unresolved_reason=resolution.unresolved_reason)
        possible = frozenset(item for item in (coerce_bool(candidate) for candidate in resolution.values) if item is not None)
        if not possible:
            # Every reachable value is null/empty: the framework falls back to the default.
            return BoolFact(present=False, via_reference=resolution.reference)
        return BoolFact(present=True, possible=possible, via_reference=resolution.reference)

    def sdk(self, element: XmlElement | None, local_name: str, context: str) -> int | None:
        value = element.attr(local_name) if element is not None else None
        if value is None:
            return None
        if value.is_reference:
            resolution = self.resolve(value)
            chosen = resolution.baseline if resolution.resolved else None
            if chosen is None:
                self.warnings.append(f"{context}: android:{local_name}={resolution.reference} could not be resolved")
                return None
            value = chosen
        return coerce_sdk_version(value)


def build_class_name(package: str, name: str | None) -> str | None:
    if not name:
        return None
    if name.startswith(("@", "?")):
        # Unresolved reference placeholder, not a class name.
        return name
    if name.startswith("."):
        return f"{package}{name}" if package else name
    if "." not in name and package:
        return f"{package}.{name}"
    return name


def decode_protection_level(value: int) -> str:
    base = value & 0xF
    names = [_PROTECTION_BASE_NAMES.get(base, f"0x{base:x}")]
    remaining = value & ~0xF
    for flag, name in _PROTECTION_FLAG_NAMES:
        if remaining & flag:
            names.append(name)
            remaining &= ~flag
    if remaining:
        names.append(f"0x{remaining:x}")
    return "|".join(names)


def build_manifest_payload(
    document: XmlTreeDocument,
    table_loader: Callable[[], ResourceTable | None] | None = None,
    min_sdk_hint: int | None = None,
    target_sdk_hint: int | None = None,
    include_app_identity: bool = False,
) -> dict:
    manifest = document.manifest or XmlElement(tag="manifest")
    application = manifest.child("application")
    reader = ManifestReader(table_loader=table_loader)

    package_value = manifest.plain_attr("package")
    package = (coerce_str(package_value) or "") if package_value is not None else ""

    uses_sdk = manifest.child("uses-sdk")
    manifest_min = reader.sdk(uses_sdk, "minSdkVersion", "uses-sdk")
    manifest_target = reader.sdk(uses_sdk, "targetSdkVersion", "uses-sdk")
    min_sdk, min_source = (manifest_min, "manifest") if manifest_min is not None else (1, "framework_default")
    if manifest_target is not None:
        target_sdk, target_source = manifest_target, "manifest"
    else:
        target_sdk, target_source = min_sdk, "framework_default"
    reader.set_min_sdk(min_sdk)
    # Hints come from another tool's view of the same APK (aapt badging); they only flag disagreement.
    sdk_mismatch = bool(min_sdk_hint and min_sdk_hint != min_sdk) or bool(target_sdk_hint and target_sdk_hint != target_sdk)

    # Only when badging did not supply them: reading references here can load the resource table.
    app_identity = (
        _read_app_identity(reader, manifest, application, package, (min_sdk, min_source), (target_sdk, target_source))
        if include_app_identity
        else None
    )
    app_permission = reader.string(application, "permission", "application")
    app_enabled_fact = reader.boolean(application, "enabled", "application")
    app_enabled = _possibly_true(app_enabled_fact, default=True)
    allow_backup_fact = reader.boolean(application, "allowBackup", "application")

    component_elements = application.children_of(*COMPONENT_TAGS) if application is not None else []
    activity_permissions: dict[str, str | None] = {}
    for element in component_elements:
        if element.tag == "activity":
            name = build_class_name(package, reader.string(element, "name", "activity"))
            if name:
                activity_permissions[name] = reader.string(element, "permission", name) or app_permission

    exported_components: list[dict] = []
    component_details: list[dict] = []
    intent_filters: list[dict] = []
    link_filters: list[DeepLinkFilter] = []
    provider_authorities: list[str] = []
    file_provider: dict | None = None
    exported_warnings: list[str] = []

    for element in component_elements:
        component_type = element.tag
        raw_name = reader.string(element, "name", component_type)
        name = build_class_name(package, raw_name) or "unknown"
        target_activity = build_class_name(package, reader.string(element, "targetActivity", name))
        has_intent_filter = bool(element.children_of("intent-filter"))

        own_permission = reader.string(element, "permission", name)
        read_permission = reader.string(element, "readPermission", name)
        write_permission = reader.string(element, "writePermission", name)
        if component_type == "provider":
            effective_read = read_permission or own_permission or app_permission
            effective_write = write_permission or own_permission or app_permission
            permission = _provider_guard(effective_read, effective_write)
            permission_source = _provider_permission_source(own_permission, read_permission, write_permission, app_permission)
        elif component_type == "activity-alias":
            inherited = activity_permissions.get(target_activity or "")
            permission = own_permission or inherited
            permission_source = "component" if own_permission else ("target_activity" if inherited else None)
            effective_read = effective_write = None
        else:
            permission = own_permission or app_permission
            permission_source = "component" if own_permission else ("application" if app_permission else None)
            effective_read = effective_write = None

        exported, exported_reason, exported_warning = _resolve_exported(
            fact=reader.boolean(element, "exported", name),
            component_type=component_type,
            has_intent_filter=has_intent_filter,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
        )
        if exported_warning:
            exported_warnings.append(f"{name}: {exported_warning}")

        enabled_fact = reader.boolean(element, "enabled", name)
        enabled = app_enabled and _possibly_true(enabled_fact, default=True)
        enabled_reason = _bool_reason(enabled_fact) if app_enabled else "application_disabled"

        authorities = reader.string(element, "authorities", name)
        if authorities:
            provider_authorities.append(authorities)

        exported_components.append(
            {
                "component_type": component_type,
                "name": name,
                "exported": exported,
                "permission": permission,
            }
        )
        component_details.append(
            {
                "component_type": component_type,
                "class_name": name,
                "declared_name": raw_name,
                "target_activity": target_activity,
                "exported": exported,
                "exported_reason": exported_reason,
                "enabled": enabled,
                "enabled_reason": enabled_reason,
                "permission": permission,
                "permission_source": permission_source,
                "read_permission": read_permission,
                "write_permission": write_permission,
                "effective_read_permission": effective_read,
                "effective_write_permission": effective_write,
                "grant_uri_permissions": _possibly_true(reader.boolean(element, "grantUriPermissions", name), default=False)
                if component_type == "provider"
                else None,
                "process": reader.string(element, "process", name),
                "warnings": [exported_warning] if exported_warning else [],
            }
        )

        if component_type == "provider" and (
            "fileprovider" in name.lower() or "fileprovider" in (authorities or "").lower()
        ):
            file_provider = {"name": name, "authorities": authorities}

        filters, links = _extract_intent_filters(reader, name, element)
        intent_filters.extend(filters)
        link_filters.extend(links)
    deep_links = _expand_deep_links(link_filters, reader.warnings)

    cleartext_fact = reader.boolean(application, "usesCleartextTraffic", "application")
    if cleartext_fact.config_dependent:
        reader.warnings.append(
            f"application: android:usesCleartextTraffic={cleartext_fact.via_reference} is true on some device "
            "configurations; reporting true"
        )
    cleartext = True if cleartext_fact.config_dependent else cleartext_fact.single

    return {
        "exported_components": sorted(exported_components, key=lambda item: (item["component_type"], item["name"])),
        "component_details": sorted(component_details, key=lambda item: (item["component_type"], item["class_name"])),
        "intent_filters": sorted(intent_filters, key=lambda item: (item["component"], item["index"])),
        "deep_links": sorted(deep_links, key=_deep_link_sort_key),
        "custom_permissions": _extract_custom_permissions(reader, manifest),
        "provider_authorities": sorted(set(provider_authorities)),
        "file_provider": file_provider,
        "queries_visibility": _extract_queries(reader, manifest.child("queries")),
        "cleartext_traffic_permitted": cleartext,
        "network_security_config": _network_security_config(reader, application),
        "application": {
            "package": package or None,
            "min_sdk": min_sdk,
            "min_sdk_source": min_source,
            "target_sdk": target_sdk,
            "target_sdk_source": target_source,
            "permission": app_permission,
            "enabled": app_enabled,
            # Platform default true. From targetSdk 31, false still allows device-to-device transfer.
            "allow_backup": _possibly_true(allow_backup_fact, default=True),
            "allow_backup_reason": _bool_reason(allow_backup_fact),
        },
        **({"app_identity": app_identity} if app_identity is not None else {}),
        "sdk_mismatch": sdk_mismatch,
        "warnings": sorted(set(exported_warnings + reader.warnings)),
        "resolution_stats": {
            "references_seen": reader.references_seen,
            "references_unresolved": reader.references_unresolved,
            "resource_table_loaded": reader._table is not None,
        },
    }


def _read_app_identity(
    reader: ManifestReader,
    manifest: XmlElement,
    application: XmlElement | None,
    package: str,
    min_sdk: tuple[int, str],
    target_sdk: tuple[int, str],
) -> dict:
    """The facts aapt badging prints, read from the binary manifest; None for each one that is not known.

    A framework-default SDK level (no uses-sdk) is not a value the manifest states, and an unresolved or
    configuration-dependent reference is unknown, never its reference text or the platform default.
    """
    version_code = _single_value(reader, manifest.attr("versionCode"))
    version_name = _single_value(reader, manifest.attr("versionName"))
    debuggable_value = application.attr("debuggable") if application is not None else None
    if debuggable_value is None or debuggable_value.is_null:
        debuggable: bool | None = False  # absent: not debuggable, as badging reports it
    else:
        resolved = _single_value(reader, debuggable_value)
        debuggable = coerce_bool(resolved) if resolved is not None else None
    code = coerce_int(version_code) if version_code is not None else None
    return {
        "package_name": package or None,
        # Decimal, as badging prints it: aapt dumps an integer versionCode in hex.
        "version_code": str(code) if code is not None else None,
        "version_name": coerce_str(version_name) if version_name is not None else None,
        "min_sdk": min_sdk[0] if min_sdk[1] == "manifest" else None,
        "target_sdk": target_sdk[0] if target_sdk[1] == "manifest" else None,
        "debuggable": debuggable,
    }


def _single_value(reader: ManifestReader, value: ResValue | None) -> ResValue | None:
    if value is None or value.is_null:
        return None
    if not value.is_reference:
        return value
    resolution = reader.resolve(value)
    if not resolution.resolved or resolution.config_dependent:
        return None
    return resolution.baseline if resolution.baseline is not None else resolution.values[0]


def _resolve_exported(
    fact: BoolFact,
    component_type: str,
    has_intent_filter: bool,
    min_sdk: int,
    target_sdk: int,
) -> tuple[bool, str, str | None]:
    if fact.unresolved_reason is not None:
        return True, "unresolved_reference_assumed_exported", None
    if fact.config_dependent:
        return True, "resource_reference_config_dependent", None
    if fact.present and fact.single is not None:
        return fact.single, "explicit_resource_reference" if fact.via_reference else "explicit", None

    if component_type == "provider":
        if target_sdk <= LEGACY_PROVIDER_EXPORTED_MAX_SDK:
            return True, "implicit_legacy_provider_default", None
        return False, "implicit_default", None

    if has_intent_filter:
        if target_sdk >= API_31_EXPORTED_REQUIRED:
            warning = "missing explicit android:exported with intent-filter (API 31+)"
            if min_sdk < API_31_EXPORTED_REQUIRED:
                # Android 12+ refuses to install the app, but older supported devices apply the legacy default.
                return True, "implicit_intent_filter_pre_api31_devices", warning
            return False, "api31_requirement", warning
        return True, "implicit_intent_filter", None

    return False, "implicit_default", None


def _possibly_true(fact: BoolFact, default: bool) -> bool:
    if fact.unresolved_reason is not None:
        return True
    if not fact.possible:
        return default
    return True in fact.possible


def _bool_reason(fact: BoolFact) -> str:
    if fact.unresolved_reason is not None:
        return "unresolved_reference_assumed_true"
    if fact.config_dependent:
        return "resource_reference_config_dependent"
    if fact.possible:
        return "explicit_resource_reference" if fact.via_reference else "explicit"
    return "default"


def _provider_guard(read: str | None, write: str | None) -> str | None:
    # A provider is only fully guarded when both directions require a permission.
    if not read or not write:
        return None
    if read == write:
        return read
    return f"read:{read}|write:{write}"


def _provider_permission_source(
    own: str | None, read: str | None, write: str | None, application: str | None
) -> str | None:
    if read or write:
        return "component_read_write" if own is None else "component"
    if own:
        return "component"
    if application:
        return "application"
    return None


def _extract_intent_filters(
    reader: ManifestReader, component_name: str, element: XmlElement
) -> tuple[list[dict], list[DeepLinkFilter]]:
    filters: list[dict] = []
    link_filters: list[DeepLinkFilter] = []
    for index, filter_element in enumerate(element.children_of("intent-filter")):
        context = f"{component_name} intent-filter[{index}]"
        actions = sorted(
            {value for value in (reader.string(item, "name", context) for item in filter_element.children_of("action")) if value}
        )
        categories = sorted(
            {value for value in (reader.string(item, "name", context) for item in filter_element.children_of("category")) if value}
        )
        data_elements = [
            {name: reader.string(item, name, context) for name in _DATA_ATTRIBUTES}
            for item in filter_element.children_of("data")
        ]
        auto_verify = _possibly_true(reader.boolean(filter_element, "autoVerify", context), default=False)
        filters.append(
            {
                "component": component_name,
                "index": index,
                "actions": actions,
                "categories": categories,
                "data": [
                    {
                        "scheme": data["scheme"],
                        "host": data["host"],
                        "port": data["port"],
                        "path": data["path"],
                        "path_prefix": data["pathPrefix"],
                        "path_pattern": data["pathPattern"],
                        "mime_type": data["mimeType"],
                    }
                    for data in data_elements
                ],
                "auto_verify": auto_verify,
            }
        )
        if "android.intent.action.VIEW" not in actions or "android.intent.category.BROWSABLE" not in categories:
            continue
        link_filter = _deep_link_filter(component_name, index, auto_verify, data_elements)
        if link_filter is not None:
            link_filters.append(link_filter)
    return filters, link_filters


# Every <data> attribute the framework reads (ParsedIntentInfoUtils.parseData), in its order.
_PATH_KINDS = ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "pathSuffix")
_SSP_KINDS = ("ssp", "sspPrefix", "sspPattern", "sspAdvancedPattern", "sspSuffix")
_DATA_ATTRIBUTES = ("mimeType", "scheme", *_SSP_KINDS, "host", "port", *_PATH_KINDS)
# Keys of the legacy per-kind path columns; pathAdvancedPattern and pathSuffix appear only in path_kind.
_PATH_COLUMNS = {"path": "path", "pathPrefix": "path_prefix", "pathPattern": "path_pattern"}

# APKs are untrusted: a filter with many schemes, hosts and paths multiplies out. Rows beyond these caps are
# dropped after the sorted prefix and a warning says so.
DEEP_LINKS_PER_FILTER = 1_000
DEEP_LINKS_PER_MANIFEST = 10_000


@dataclass(frozen=True)
class DeepLinkFilter:
    """The URI parts of one browsable intent filter, merged across its <data> elements and sorted."""

    component: str
    filter_index: int
    auto_verify: bool
    schemes: tuple[str, ...]
    ssps: tuple[tuple[str, str], ...]
    authorities: tuple[tuple[str, str | None], ...]
    paths: tuple[tuple[str, str], ...]
    mime_types: tuple[str, ...]

    @property
    def combinations(self) -> int:
        if self.authorities:
            per_scheme = len(self.ssps) + len(self.authorities) * max(1, len(self.paths))
        else:
            # Without a host, paths are ignored; without an ssp either, the scheme alone matches.
            per_scheme = len(self.ssps) or 1
        return len(self.schemes) * per_scheme


def _deep_link_filter(component: str, index: int, auto_verify: bool, data_elements: list[dict]) -> DeepLinkFilter | None:
    """Merge the <data> elements of one filter the way IntentFilter stores them.

    All <data> elements of a filter contribute to one set of schemes, scheme-specific parts, authorities and
    paths (never across filters). A port belongs to the host on its own element and is dropped without one.
    Without a scheme the filter matches only content:/file: data or no data at all, so no link reaches it.
    An empty scheme only matches scheme-less URIs and is not a link either.
    """
    schemes = sorted({data["scheme"] for data in data_elements if data["scheme"]})
    if not schemes:
        return None
    return DeepLinkFilter(
        component=component,
        filter_index=index,
        auto_verify=auto_verify,
        schemes=tuple(schemes),
        ssps=tuple(sorted({(kind, data[kind]) for data in data_elements for kind in _SSP_KINDS if data[kind] is not None})),
        authorities=tuple(
            sorted(
                {(data["host"], data["port"]) for data in data_elements if data["host"] is not None},
                key=lambda item: (item[0], *_port_key(item[1])),
            )
        ),
        paths=tuple(sorted({(kind, data[kind]) for data in data_elements for kind in _PATH_KINDS if data[kind] is not None})),
        mime_types=tuple(sorted({data["mimeType"] for data in data_elements if data["mimeType"] is not None})),
    )


def _port_key(port: str | None) -> tuple[bool, str]:
    # No port sorts before any declared one; an empty port (install fails on it) must not tie with None.
    return (port is not None, port or "")


def _deep_link_sort_key(row: dict) -> tuple:
    return (
        row["component"],
        row["filter_index"],
        row["scheme"],
        row["host"] or "",
        *_port_key(row["port"]),
        row["path_kind"],
        row["path_value"] or "",
        row.get("ssp_kind") or "",
        row.get("ssp_value") or "",
    )


def _iter_deep_links(link_filter: DeepLinkFilter) -> Iterator[dict]:
    """Yield the filter's URI combinations lazily, in _deep_link_sort_key order.

    For each scheme a URI matches through a scheme-specific part, or else through an authority and, when the
    filter has paths, one of its paths (IntentFilter.matchData). Without hosts or ssps the scheme matches alone.
    """
    for scheme in link_filter.schemes:
        ssp_rows = (_deep_link_row(link_filter, scheme, ssp=ssp) for ssp in link_filter.ssps)
        if link_filter.authorities:
            authority_rows: Iterator[dict] = (
                _deep_link_row(link_filter, scheme, authority=authority, path=path)
                for authority in link_filter.authorities
                for path in (link_filter.paths or (None,))
            )
        elif link_filter.ssps:
            authority_rows = iter(())
        else:
            authority_rows = iter((_deep_link_row(link_filter, scheme),))
        yield from heapq.merge(ssp_rows, authority_rows, key=_deep_link_sort_key)


def _deep_link_row(
    link_filter: DeepLinkFilter,
    scheme: str,
    authority: tuple[str, str | None] | None = None,
    path: tuple[str, str] | None = None,
    ssp: tuple[str, str] | None = None,
) -> dict:
    host, port = authority or (None, None)
    path_kind, path_value = path or ("none", None)
    row: dict = {
        "component": link_filter.component,
        "filter_index": link_filter.filter_index,
        "scheme": scheme,
        "host": host,
        "port": port,
        **{column: path_value if kind == path_kind else None for kind, column in _PATH_COLUMNS.items()},
        "path_kind": path_kind,
        "path_value": path_value,
        "auto_verify": link_filter.auto_verify,
    }
    if ssp is not None:
        row["ssp_kind"], row["ssp_value"] = ssp
        row["uri_pattern"] = f"{scheme}:{_pattern_text(ssp[0], ssp[1])}"
    else:
        # "*" for a missing host: the filter then matches its scheme with any authority and any path. A declared
        # empty host stays empty; it matches no link.
        port_part = f":{port}" if port else ""
        path_part = _pattern_text(path_kind, path_value) if path_value is not None else ""
        row["uri_pattern"] = f"{scheme}://{'*' if host is None else host}{port_part}{path_part}"
    if link_filter.mime_types:
        # The filter also requires one of these types. A content: URI gets its type from the provider and an
        # intent: URI can carry one, so such rows stay reachable; a plain https link has no type.
        row["mime_types"] = list(link_filter.mime_types)
    return row


def _pattern_text(kind: str, value: str) -> str:
    # Values print as declared. A path suffix matches the end of a path, which always starts with "/".
    if kind == "pathSuffix":
        return f"/*{value}"
    return f"*{value}" if kind == "sspSuffix" else value


def _expand_deep_links(link_filters: list[DeepLinkFilter], warnings: list[str]) -> list[dict]:
    """One row per URI combination, capped per filter and per manifest without building the full product.

    Rows of different filters never interleave in sort order (except for components declared twice under one
    name, kept in manifest order), so walking the filters in (component, index) order and each filter's rows in
    sorted order keeps a deterministic sorted prefix when a cap cuts. A warning names each filter that a cap
    cut; filters the manifest cap dropped entirely are counted, not named, so warnings stay bounded.
    """
    rows: list[dict] = []
    wanted = 0
    dropped_filters = 0
    for link_filter in sorted(link_filters, key=lambda item: (item.component, item.filter_index)):
        combinations = link_filter.combinations
        wanted += min(combinations, DEEP_LINKS_PER_FILTER)
        budget = min(DEEP_LINKS_PER_FILTER, DEEP_LINKS_PER_MANIFEST - len(rows))
        if budget <= 0:
            dropped_filters += 1
            continue
        kept = list(itertools.islice(_iter_deep_links(link_filter), budget))
        rows.extend(kept)
        if len(kept) < combinations:
            warnings.append(
                f"{link_filter.component} intent-filter[{link_filter.filter_index}]: {combinations} deep-link URI "
                f"combinations; reporting the first {len(kept)} in sorted order"
            )
    if wanted > DEEP_LINKS_PER_MANIFEST:
        warnings.append(
            f"deep links: {wanted} rows across the manifest after the per-filter cap of {DEEP_LINKS_PER_FILTER}; "
            f"reporting the first {DEEP_LINKS_PER_MANIFEST} in sorted order ({dropped_filters} filters omitted)"
        )
    return rows


def _extract_custom_permissions(reader: ManifestReader, manifest: XmlElement) -> list[dict]:
    permissions = []
    for element in manifest.children_of("permission"):
        name = reader.string(element, "name", "permission")
        if not name:
            continue
        permissions.append({"name": name, "protection_level": _protection_level(reader, element, name)})
    return sorted(permissions, key=lambda item: item["name"])


def _protection_level(reader: ManifestReader, element: XmlElement, context: str) -> str | None:
    value = element.attr("protectionLevel")
    if value is None:
        # The framework default is "normal".
        return None
    if value.is_reference:
        resolution = reader.resolve(value)
        if not resolution.resolved or resolution.baseline is None:
            reader.warnings.append(f"{context}: android:protectionLevel={resolution.reference} could not be resolved")
            return resolution.reference
        value = resolution.baseline
    if value.type == TYPE_STRING:
        # Decoded-XML sources (apkanalyzer) already print flag names.
        return value.text
    level = coerce_int(value)
    return decode_protection_level(level & 0xFFFFFFFF) if level is not None else value.display()


def _network_security_config(reader: ManifestReader, application: XmlElement | None) -> dict | None:
    value = application.attr("networkSecurityConfig") if application is not None else None
    if value is None or value.is_null:
        return None
    if not value.is_reference:
        text = coerce_str(value)
        return {"resource": text} if text else None
    resolution = reader.resolve(value)
    config: dict = {"resource": resolution.reference}
    if resolution.resource_id is not None:
        config["resource_id"] = f"0x{resolution.resource_id:08x}"
    if resolution.resolved:
        paths = sorted({text for text in (coerce_str(item) for item in resolution.values) if text})
        if len(paths) == 1:
            config["path"] = paths[0]
        elif paths:
            config["paths"] = paths
    else:
        reader.warnings.append(
            f"application: android:networkSecurityConfig={resolution.reference} could not be resolved "
            f"({resolution.unresolved_reason})"
        )
    return config


def _extract_queries(reader: ManifestReader, queries: XmlElement | None) -> list[dict]:
    if queries is None:
        return []
    entries: list[dict] = []
    for child in queries.children:
        if child.tag == "package":
            entries.append({"type": "package", "name": reader.string(child, "name", "queries")})
        elif child.tag == "provider":
            entries.append({"type": "provider", "authorities": reader.string(child, "authorities", "queries")})
        elif child.tag == "intent":
            actions = sorted(
                {value for value in (reader.string(item, "name", "queries") for item in child.children_of("action")) if value}
            )
            categories = sorted(
                {value for value in (reader.string(item, "name", "queries") for item in child.children_of("category")) if value}
            )
            entries.append({"type": "intent", "actions": actions, "categories": categories})
    return sorted(
        entries,
        key=lambda item: (item.get("type", ""), str(item.get("name") or item.get("authorities") or item.get("actions"))),
    )
