from __future__ import annotations

from dataclasses import dataclass, field

from maestroid.models import ManifestAnalysisPayload


@dataclass(frozen=True)
class ManifestComponent:
    component_type: str
    name: str
    exported: bool
    permission: str | None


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
    exported_components = payload.get("exported_components", [])
    components = tuple(
        ManifestComponent(
            component_type=component["component_type"],
            name=component["name"],
            exported=component["exported"],
            permission=component["permission"],
        )
        for component in exported_components
        if isinstance(component, dict)
    )
    return ManifestGraph(
        exported_components=components,
        provider_authorities=tuple(payload.get("provider_authorities", [])),
        deep_links=tuple(payload.get("deep_links", [])),
        custom_permissions=tuple(payload.get("custom_permissions", [])),
        cleartext_traffic_permitted=payload.get("cleartext_traffic_permitted"),
        network_security_config=payload.get("network_security_config"),
        file_provider=payload.get("file_provider"),
        warnings=tuple(payload.get("warnings", [])),
    )