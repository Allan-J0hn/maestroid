from __future__ import annotations

from dataclasses import dataclass, field

from maestroid.models import ManifestAnalysisPayload


@dataclass(frozen=True)
class IntentFilterSummary:
    actions: tuple[str, ...]
    categories: tuple[str, ...]
    data_schemes: tuple[str, ...]


@dataclass(frozen=True)
class ManifestComponent:
    component_type: str
    name: str
    exported: bool
    permission: str | None
    # False when the payload carries no component_details entry (e.g. synthetic payloads);
    # the fields below are then defaults rather than facts.
    details_available: bool = False
    enabled: bool = True
    exported_reason: str | None = None
    intent_filters: tuple[IntentFilterSummary, ...] = ()


@dataclass(frozen=True)
class ManifestGraph:
    exported_components: tuple[ManifestComponent, ...]
    provider_authorities: tuple[str, ...]
    deep_links: tuple[dict[str, object], ...]
    custom_permissions: tuple[dict[str, object], ...]
    cleartext_traffic_permitted: bool | None
    network_security_config: dict[str, object] | None
    file_provider: dict[str, object] | None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def exported_without_permission(self) -> tuple[ManifestComponent, ...]:
        return tuple(
            component
            for component in self.exported_components
            if component.exported and not component.permission
        )


def build_manifest_graph(payload: ManifestAnalysisPayload) -> ManifestGraph:
    details = {
        str(item["class_name"]): item
        for item in payload.get("component_details", [])
        if isinstance(item, dict) and item.get("class_name")
    }
    filters: dict[str, list[IntentFilterSummary]] = {}
    for item in payload.get("intent_filters", []):
        if not isinstance(item, dict):
            continue
        filters.setdefault(str(item.get("component", "")), []).append(
            IntentFilterSummary(
                actions=tuple(item.get("actions", [])),
                categories=tuple(item.get("categories", [])),
                data_schemes=tuple(
                    str(data["scheme"]) for data in item.get("data", []) if isinstance(data, dict) and data.get("scheme")
                ),
            )
        )

    components = []
    for component in payload.get("exported_components", []):
        if not isinstance(component, dict):
            continue
        detail = details.get(component["name"])
        components.append(
            ManifestComponent(
                component_type=component["component_type"],
                name=component["name"],
                exported=component["exported"],
                permission=component["permission"],
                details_available=detail is not None,
                enabled=bool(detail.get("enabled", True)) if detail else True,
                exported_reason=detail.get("exported_reason") if detail else None,
                intent_filters=tuple(filters.get(component["name"], ())),
            )
        )
    return ManifestGraph(
        exported_components=tuple(components),
        provider_authorities=tuple(payload.get("provider_authorities", [])),
        deep_links=tuple(payload.get("deep_links", [])),
        custom_permissions=tuple(payload.get("custom_permissions", [])),
        cleartext_traffic_permitted=payload.get("cleartext_traffic_permitted"),
        network_security_config=payload.get("network_security_config"),
        file_provider=payload.get("file_provider"),
        warnings=tuple(payload.get("warnings", [])),
    )
