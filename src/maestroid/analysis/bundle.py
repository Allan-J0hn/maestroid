from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from maestroid.analysis.code_index import CodeIndex, build_code_index
from maestroid.analysis.manifest_graph import ManifestGraph, build_manifest_graph
from maestroid.analysis.ownership import OwnershipContext, OwnershipIndex, build_ownership_index
from maestroid.analysis.text_inventory import TextInventory, build_text_inventory
from maestroid.models import DecompileAnalysisPayload, ManifestAnalysisPayload, RunContext


@dataclass(frozen=True)
class AnalysisBundle:
    run_id: str
    apk_sha256: str
    app_package: str
    code_index: CodeIndex
    text_inventory: TextInventory
    manifest_graph: ManifestGraph
    ownership_index: OwnershipIndex

    @classmethod
    def from_context(cls, context: RunContext) -> "AnalysisBundle":
        apk_payload = cast(dict[str, object] | None, context.payloads.get("apk-unpack"))
        decompile_payload = cast(DecompileAnalysisPayload, context.payloads["decompile-analysis"])
        manifest_payload = cast(ManifestAnalysisPayload, context.payloads.get("manifest-analysis", {}))
        app_package = str(apk_payload.get("package_name", "")) if apk_payload else ""

        code_index = build_code_index(decompile_payload)
        text_inventory = build_text_inventory(decompile_payload)
        manifest_graph = build_manifest_graph(manifest_payload)
        ownership_index = build_ownership_index(code_index, OwnershipContext.from_payloads(context.payloads))
        return cls(
            run_id=context.run_id,
            apk_sha256=context.apk_sha256,
            app_package=app_package,
            code_index=code_index,
            text_inventory=text_inventory,
            manifest_graph=manifest_graph,
            ownership_index=ownership_index,
        )