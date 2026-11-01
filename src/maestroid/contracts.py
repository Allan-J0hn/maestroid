from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


Validator = Callable[[Any], bool]

ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED_PRIORITY_TIERS = {"P1", "P2", "P3"}
ALLOWED_LLM_OPERATIONS = {
    "deduplication",
    "triage",
    "confidence_refinement",
    "risk_contextualization",
    "remediation_guidance",
}
RULE_MATCH_PREFIXES = ("MST-",)
SECRET_MATCH_PREFIXES = ("MST-SECRET-", "OBS-SECRET-")
MANIFEST_COMPONENT_TYPES = {"activity", "activity-alias", "service", "receiver", "provider"}


class ContractValidationError(RuntimeError):
    pass


@dataclass(frozen=True)
class FieldSpec:
    name: str
    validator: Validator
    expected: str


PAYLOAD_SELF = "__payload__"


@dataclass(frozen=True)
class PayloadSpec:
    required_fields: tuple[FieldSpec, ...]
    optional: bool = False


@dataclass(frozen=True)
class SkillContract:
    inputs: dict[str, PayloadSpec]
    output: PayloadSpec


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


def _is_list(value: Any) -> bool:
    return isinstance(value, list)


def _is_string_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_str(value: Any) -> bool:
    return isinstance(value, str)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_bool_or_none(value: Any) -> bool:
    return value is None or isinstance(value, bool)


def _is_dict_or_none(value: Any) -> bool:
    return value is None or isinstance(value, dict)


def _is_float_or_int(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_detector_finding_list(value: Any) -> bool:
    _validate_finding_list(value, finding_level="detector")
    return True


def _is_scored_finding_list(value: Any) -> bool:
    _validate_finding_list(value, finding_level="scored")
    return True


def _is_triaged_finding_list(value: Any) -> bool:
    _validate_finding_list(value, finding_level="triaged")
    return True


def _is_rule_match_list(value: Any) -> bool:
    _validate_rule_match_list(value)
    return True


def _is_secret_match_list(value: Any) -> bool:
    _validate_secret_match_list(value)
    return True


def _is_dataflow_flow_list(value: Any) -> bool:
    _validate_dataflow_flow_list(value)
    return True


def _is_dataflow_coverage(value: Any) -> bool:
    _validate_dataflow_coverage(value, path="payload.coverage")
    return True


def _is_dataflow_profile_ref(value: Any) -> bool:
    _validate_dataflow_profile_ref(value, path="payload.profile")
    return True


def _is_tooling_map(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    _validate_tooling_map(value, path="payload.tooling")
    return True


def _is_apk_unpack_payload(value: Any) -> bool:
    _validate_apk_unpack_payload(value, path="payload")
    return True


def _is_manifest_analysis_payload(value: Any) -> bool:
    _validate_manifest_analysis_payload(value, path="payload")
    return True


def _is_decompile_analysis_payload(value: Any) -> bool:
    _validate_decompile_analysis_payload(value, path="payload")
    return True


CONTRACTS: dict[str, SkillContract] = {
    "apk-unpack": SkillContract(
        inputs={},
        output=PayloadSpec(required_fields=(FieldSpec(PAYLOAD_SELF, _is_apk_unpack_payload, "ApkUnpackPayload"),)),
    ),
    "manifest-analysis": SkillContract(
        inputs={
            "apk-unpack": PayloadSpec(
                required_fields=(
                    FieldSpec(PAYLOAD_SELF, _is_apk_unpack_payload, "ApkUnpackPayload"),
                )
            )
        },
        output=PayloadSpec(required_fields=(FieldSpec(PAYLOAD_SELF, _is_manifest_analysis_payload, "ManifestAnalysisPayload"),)),
    ),
    "decompile-analysis": SkillContract(
        inputs={},
        output=PayloadSpec(required_fields=(FieldSpec(PAYLOAD_SELF, _is_decompile_analysis_payload, "DecompileAnalysisPayload"),)),
    ),
    "secrets-scan": SkillContract(
        inputs={
            "decompile-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("source_root", _is_str, "str"),
                )
            )
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("matches", _is_secret_match_list, "list[SecretMatch]"),
                FieldSpec("ruleset", _is_str, "str"),
                FieldSpec("notes", _is_str, "str"),
                FieldSpec("tooling", _is_dict, "dict"),
            )
        ),
    ),
    "rule-engine": SkillContract(
        inputs={
            "decompile-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("source_root", _is_str, "str"),
                )
            ),
            "manifest-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("exported_components", _is_list, "list"),
                )
            ),
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("matches", _is_rule_match_list, "list[RuleMatch]"),
                FieldSpec("ruleset", _is_str, "str"),
            )
        ),
    ),
    "dataflow-analysis": SkillContract(
        inputs={
            "decompile-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("source_root", _is_str, "str"),
                )
            )
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("flows", _is_dataflow_flow_list, "list[DataflowFlow]"),
                FieldSpec("sources", _is_string_list, "list[str]"),
                FieldSpec("sinks", _is_string_list, "list[str]"),
                FieldSpec("coverage", _is_dataflow_coverage, "DataflowCoverage"),
                FieldSpec("profile", _is_dataflow_profile_ref, "DataflowProfileRef"),
                FieldSpec("limitations", _is_string_list, "list[str]"),
                FieldSpec("notes", _is_str, "str"),
                FieldSpec("tooling", _is_tooling_map, "dict"),
            )
        ),
    ),
    "findings-normalizer": SkillContract(
        inputs={
            "rule-engine": PayloadSpec(
                required_fields=(
                    FieldSpec("matches", _is_rule_match_list, "list[RuleMatch]"),
                )
            ),
            "secrets-scan": PayloadSpec(
                required_fields=(
                    FieldSpec("matches", _is_secret_match_list, "list[SecretMatch]"),
                )
            ),
            "dataflow-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("flows", _is_dataflow_flow_list, "list[DataflowFlow]"),
                ),
                optional=True,
            ),
            "manifest-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("exported_components", _is_list, "list"),
                )
            ),
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("findings", _is_detector_finding_list, "list[DetectorFinding]"),
                FieldSpec("attack_surface", _is_dict, "dict"),
            )
        ),
    ),
    "risk-scorer": SkillContract(
        inputs={
            "findings-normalizer": PayloadSpec(
                required_fields=(
                    FieldSpec("findings", _is_detector_finding_list, "list[DetectorFinding]"),
                    FieldSpec("attack_surface", _is_dict, "dict"),
                )
            )
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("findings", _is_scored_finding_list, "list[ScoredFinding]"),
            )
        ),
    ),
    "llm-triage": SkillContract(
        inputs={
            "risk-scorer": PayloadSpec(
                required_fields=(
                    FieldSpec("findings", _is_scored_finding_list, "list[ScoredFinding]"),
                )
            )
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("findings", _is_triaged_finding_list, "list[TriagedFinding]"),
            )
        ),
    ),
    "report-generator": SkillContract(
        inputs={
            "apk-unpack": PayloadSpec(
                required_fields=(
                    FieldSpec("package_name", _is_str, "str"),
                    FieldSpec("version_name", _is_str, "str"),
                    FieldSpec("version_code", _is_str, "str"),
                    FieldSpec("min_sdk", _is_int, "int"),
                    FieldSpec("target_sdk", _is_int, "int"),
                )
            ),
            "manifest-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("exported_components", _is_list, "list"),
                )
            ),
            "decompile-analysis": PayloadSpec(
                required_fields=(
                    FieldSpec("source_root", _is_str, "str"),
                    FieldSpec("source_index", _is_list, "list"),
                ),
                optional=True,
            ),
            "llm-triage": PayloadSpec(
                required_fields=(
                    FieldSpec("findings", _is_triaged_finding_list, "list[TriagedFinding]"),
                )
            ),
        },
        output=PayloadSpec(
            required_fields=(
                FieldSpec("findings_json", _is_dict, "dict"),
                FieldSpec("report_md", _is_str, "str"),
            )
        ),
    ),
}


def validate_skill_inputs(skill_name: str, payloads: dict[str, dict[str, Any]]) -> None:
    contract = CONTRACTS.get(skill_name)
    if contract is None:
        return

    for upstream_skill, payload_spec in contract.inputs.items():
        payload = payloads.get(upstream_skill)
        if payload is None:
            if payload_spec.optional:
                continue
            raise ContractValidationError(
                f"Skill '{skill_name}' requires upstream payload '{upstream_skill}', but it is missing."
            )
        _validate_payload(
            payload_name=f"input payload '{upstream_skill}' for skill '{skill_name}'",
            payload=payload,
            payload_spec=payload_spec,
        )


def validate_skill_output(skill_name: str, payload: dict[str, Any]) -> None:
    contract = CONTRACTS.get(skill_name)
    if contract is None:
        return
    _validate_payload(
        payload_name=f"output payload for skill '{skill_name}'",
        payload=payload,
        payload_spec=contract.output,
    )


def validate_detector_finding(finding: Any) -> None:
    _validate_finding(finding, finding_level="detector", path="finding")


def validate_scored_finding(finding: Any) -> None:
    _validate_finding(finding, finding_level="scored", path="finding")


def validate_triaged_finding(finding: Any) -> None:
    _validate_finding(finding, finding_level="triaged", path="finding")


def validate_rule_match(match: Any) -> None:
    _validate_rule_match(match, path="match")


def validate_secret_match(match: Any) -> None:
    _validate_secret_match(match, path="match")


def validate_dataflow_flow(flow: Any) -> None:
    _validate_dataflow_flow(flow, path="flow")


def _validate_payload(payload_name: str, payload: Any, payload_spec: PayloadSpec) -> None:
    if not isinstance(payload, dict):
        raise ContractValidationError(f"{payload_name} must be a dict, got {type(payload).__name__}.")

    for field_spec in payload_spec.required_fields:
        if field_spec.name == PAYLOAD_SELF:
            try:
                is_valid = field_spec.validator(payload)
            except ContractValidationError as exc:
                raise ContractValidationError(
                    f"{payload_name} is invalid: {exc}"
                ) from exc
            if not is_valid:
                raise ContractValidationError(
                    f"{payload_name} must be {field_spec.expected}, got {type(payload).__name__}."
                )
            continue
        if field_spec.name not in payload:
            raise ContractValidationError(
                f"{payload_name} is missing required field '{field_spec.name}'."
            )
        value = payload[field_spec.name]
        try:
            is_valid = field_spec.validator(value)
        except ContractValidationError as exc:
            raise ContractValidationError(
                f"{payload_name} field '{field_spec.name}' is invalid: {exc}"
            ) from exc
        if not is_valid:
            raise ContractValidationError(
                f"{payload_name} field '{field_spec.name}' must be {field_spec.expected}, got {type(value).__name__}."
            )


def _validate_finding_list(value: Any, finding_level: str) -> None:
    if not isinstance(value, list):
        raise ContractValidationError(f"must be a list of {finding_level} findings")

    for index, item in enumerate(value):
        _validate_finding(item, finding_level=finding_level, path=f"[{index}]")


def _validate_rule_match_list(value: Any) -> None:
    if not isinstance(value, list):
        raise ContractValidationError("must be a list of rule matches")

    for index, item in enumerate(value):
        _validate_rule_match(item, path=f"match [{index}]")


def _validate_secret_match_list(value: Any) -> None:
    if not isinstance(value, list):
        raise ContractValidationError("must be a list of secret matches")

    for index, item in enumerate(value):
        _validate_secret_match(item, path=f"match [{index}]")


def _validate_dataflow_flow_list(value: Any) -> None:
    if not isinstance(value, list):
        raise ContractValidationError("must be a list of dataflow flows")

    for index, item in enumerate(value):
        _validate_dataflow_flow(item, path=f"flow [{index}]")


def _validate_rule_match(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "title", path)
    _require_non_empty_str(value, "category", path)
    severity = _require_non_empty_str(value, "severity", path)
    if severity not in ALLOWED_SEVERITIES:
        raise ContractValidationError(f"{path}.severity must be one of {sorted(ALLOWED_SEVERITIES)}")
    confidence = _require_number(value, "confidence", path)
    if not 0.0 <= confidence <= 1.0:
        raise ContractValidationError(f"{path}.confidence must be between 0 and 1")
    rule_id = _require_non_empty_str(value, "rule_id", path)
    if not rule_id.startswith(RULE_MATCH_PREFIXES):
        raise ContractValidationError(f"{path}.rule_id must start with one of {list(RULE_MATCH_PREFIXES)}")
    _require_non_empty_str(value, "engine_version", path)
    _require_non_empty_str(value, "file_path", path)
    _require_non_empty_str(value, "class_name", path)
    _require_non_empty_str(value, "method_name", path)
    line_number = _require_int(value, "line_number", path)
    if line_number < 1:
        raise ContractValidationError(f"{path}.line_number must be >= 1")
    _require_str(value, "snippet", path)
    if "component_name" in value and value["component_name"] is not None and not isinstance(value["component_name"], str):
        raise ContractValidationError(f"{path}.component_name must be str | None")
    owasp = _require_dict(value, "owasp", path)
    masvs = _require_string_list(owasp, "masvs", f"{path}.owasp")
    maswe = _require_string_list(owasp, "maswe", f"{path}.owasp")
    if not masvs:
        raise ContractValidationError(f"{path}.owasp.masvs must not be empty")
    if not maswe:
        raise ContractValidationError(f"{path}.owasp.maswe must not be empty")
    _optional_string_list(owasp, "mobile_top10", f"{path}.owasp")
    _optional_string_list(owasp, "cwe", f"{path}.owasp")
    _require_non_empty_str(value, "remediation", path)


def _validate_secret_match(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "title", path)
    _require_non_empty_str(value, "description", path)
    severity = _require_non_empty_str(value, "severity", path)
    if severity not in ALLOWED_SEVERITIES:
        raise ContractValidationError(f"{path}.severity must be one of {sorted(ALLOWED_SEVERITIES)}")
    confidence = _require_number(value, "confidence", path)
    if not 0.0 <= confidence <= 1.0:
        raise ContractValidationError(f"{path}.confidence must be between 0 and 1")
    rule_id = _require_non_empty_str(value, "rule_id", path)
    if not rule_id.startswith(SECRET_MATCH_PREFIXES):
        raise ContractValidationError(f"{path}.rule_id must start with one of {list(SECRET_MATCH_PREFIXES)}")
    _require_non_empty_str(value, "file_path", path)
    _require_non_empty_str(value, "class_name", path)
    line_number = _require_int(value, "line_number", path)
    if line_number < 1:
        raise ContractValidationError(f"{path}.line_number must be >= 1")
    _require_str(value, "snippet", path)
    owasp = _require_dict(value, "owasp", path)
    masvs = _require_string_list(owasp, "masvs", f"{path}.owasp")
    maswe = _require_string_list(owasp, "maswe", f"{path}.owasp")
    if not masvs:
        raise ContractValidationError(f"{path}.owasp.masvs must not be empty")
    if not maswe:
        raise ContractValidationError(f"{path}.owasp.maswe must not be empty")
    _optional_string_list(owasp, "mobile_top10", f"{path}.owasp")
    _optional_string_list(owasp, "cwe", f"{path}.owasp")
    _require_non_empty_str(value, "remediation_summary", path)
    remediation_steps = _require_string_list(value, "remediation_steps", path)
    if not remediation_steps:
        raise ContractValidationError(f"{path}.remediation_steps must not be empty")
    _require_non_empty_str(value, "artifact_id", path)
    _require_non_empty_str(value, "engine_version", path)
    _require_non_empty_str(value, "evidence_summary", path)


def _validate_dataflow_flow(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "flow_id", path)
    _require_non_empty_str(value, "source", path)
    _require_non_empty_str(value, "sink", path)
    _require_non_empty_str(value, "path_summary", path)
    confidence = _require_number(value, "confidence", path)
    if not 0.0 <= confidence <= 1.0:
        raise ContractValidationError(f"{path}.confidence must be between 0 and 1")
    taint_chain = _require_string_list(value, "taint_chain", path)
    if not taint_chain:
        raise ContractValidationError(f"{path}.taint_chain must not be empty")
    if "path_steps" in value:
        _require_string_list(value, "path_steps", path)
    if "barriers" in value:
        _require_string_list(value, "barriers", path)
    source_location = _require_dict(value, "source_location", path)
    sink_location = _require_dict(value, "sink_location", path)
    _validate_dataflow_location(source_location, f"{path}.source_location")
    _validate_dataflow_location(sink_location, f"{path}.sink_location")
    ownership = _require_non_empty_str(value, "ownership", path)
    if ownership not in {"first_party", "third_party", "unknown"}:
        raise ContractValidationError(f"{path}.ownership must be one of ['first_party', 'third_party', 'unknown']")
    confidence_basis = _require_dict(value, "confidence_basis", path)
    _require_non_empty_str(confidence_basis, "profile_id", f"{path}.confidence_basis")
    line_distance = _require_int(confidence_basis, "line_distance", f"{path}.confidence_basis")
    if line_distance < 0:
        raise ContractValidationError(f"{path}.confidence_basis.line_distance must be >= 0")
    reasons = _require_string_list(confidence_basis, "reasons", f"{path}.confidence_basis")
    if not reasons:
        raise ContractValidationError(f"{path}.confidence_basis.reasons must not be empty")


def _validate_dataflow_location(value: dict[str, Any], path: str) -> None:
    _require_non_empty_str(value, "file_path", path)
    _require_non_empty_str(value, "class_name", path)
    _require_non_empty_str(value, "method_name", path)
    line_start = _require_int(value, "line_start", path)
    line_end = _require_int(value, "line_end", path)
    if line_start < 1:
        raise ContractValidationError(f"{path}.line_start must be >= 1")
    if line_end < line_start:
        raise ContractValidationError(f"{path}.line_end must be >= line_start")


def _validate_dataflow_coverage(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    for key in [
        "scanned_files",
        "scanned_methods",
        "scanned_lines",
        "methods_with_sources",
        "methods_with_sinks",
        "candidate_flows",
        "retained_flows",
        "raw_candidate_flows",
        "first_party_candidate_flows",
        "mixed_ownership_candidate_flows",
        "ownership_excluded_flows",
    ]:
        number = _require_int(value, key, path)
        if number < 0:
            raise ContractValidationError(f"{path}.{key} must be >= 0")

    source_family_counts = _require_dict(value, "source_family_counts", path)
    for key, count in source_family_counts.items():
        if not isinstance(key, str) or not key.strip():
            raise ContractValidationError(f"{path}.source_family_counts keys must be non-empty strings")
        if not _is_int(count) or int(count) < 0:
            raise ContractValidationError(f"{path}.source_family_counts values must be non-negative ints")

    sink_family_counts = _require_dict(value, "sink_family_counts", path)
    for key, count in sink_family_counts.items():
        if not isinstance(key, str) or not key.strip():
            raise ContractValidationError(f"{path}.sink_family_counts keys must be non-empty strings")
        if not _is_int(count) or int(count) < 0:
            raise ContractValidationError(f"{path}.sink_family_counts values must be non-negative ints")

    _require_string_list(value, "unsupported_constructs", path)


def _validate_dataflow_profile_ref(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "profile_id", path)
    _require_non_empty_str(value, "profile_version", path)
    profile_hash = _require_non_empty_str(value, "profile_hash", path)
    if len(profile_hash) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in profile_hash):
        raise ContractValidationError(f"{path}.profile_hash must be a 64-character hex string")
    source_count = _require_int(value, "source_count", path)
    sink_count = _require_int(value, "sink_count", path)
    if source_count < 0 or sink_count < 0:
        raise ContractValidationError(f"{path}.source_count and sink_count must be >= 0")
    _require_non_empty_str(value, "profile_path", path)


def _validate_apk_unpack_payload(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "package_name", path)
    _require_non_empty_str(value, "version_name", path)
    _require_non_empty_str(value, "version_code", path)
    min_sdk = _require_int(value, "min_sdk", path)
    target_sdk = _require_int(value, "target_sdk", path)
    if min_sdk < 0:
        raise ContractValidationError(f"{path}.min_sdk must be >= 0")
    if target_sdk < 0:
        raise ContractValidationError(f"{path}.target_sdk must be >= 0")
    if value.get("debuggable") is not None and not isinstance(value.get("debuggable"), bool):
        raise ContractValidationError(f"{path}.debuggable must be bool | None")
    if value.get("allow_backup") is not None and not isinstance(value.get("allow_backup"), bool):
        raise ContractValidationError(f"{path}.allow_backup must be bool | None")
    signing = _require_dict(value, "signing", path)
    _require_non_empty_str(signing, "cert_subject", f"{path}.signing")
    _require_non_empty_str(signing, "cert_issuer", f"{path}.signing")
    cert_sha256 = _require_non_empty_str(signing, "cert_sha256", f"{path}.signing")
    if len(cert_sha256) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in cert_sha256):
        raise ContractValidationError(f"{path}.signing.cert_sha256 must be a 64-character hex string")
    archive_file_count = _require_int(value, "archive_file_count", path)
    if archive_file_count < 0:
        raise ContractValidationError(f"{path}.archive_file_count must be >= 0")
    _validate_tooling_map(_require_dict(value, "tooling", path), f"{path}.tooling")


def _validate_manifest_analysis_payload(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    exported_components = value.get("exported_components")
    if not isinstance(exported_components, list):
        raise ContractValidationError(f"{path}.exported_components must be list")
    for index, component in enumerate(exported_components):
        if not isinstance(component, dict):
            raise ContractValidationError(f"{path}.exported_components[{index}] must be dict")
        component_type = _require_non_empty_str(component, "component_type", f"{path}.exported_components[{index}]")
        if component_type not in MANIFEST_COMPONENT_TYPES:
            raise ContractValidationError(f"{path}.exported_components[{index}].component_type must be one of {sorted(MANIFEST_COMPONENT_TYPES)}")
        _require_non_empty_str(component, "name", f"{path}.exported_components[{index}]")
        if not isinstance(component.get("exported"), bool):
            raise ContractValidationError(f"{path}.exported_components[{index}].exported must be bool")
        if "permission" in component and component["permission"] is not None and not isinstance(component["permission"], str):
            raise ContractValidationError(f"{path}.exported_components[{index}].permission must be str | None")

    _require_list_of_dicts(value, "component_details", path)
    _require_list_of_dicts(value, "intent_filters", path)
    _require_list_of_dicts(value, "deep_links", path)
    _require_list_of_dicts(value, "custom_permissions", path)
    provider_authorities = _require_string_list(value, "provider_authorities", path)
    if any(not item.strip() for item in provider_authorities):
        raise ContractValidationError(f"{path}.provider_authorities must not contain empty strings")
    file_provider = value.get("file_provider")
    if file_provider is not None:
        if not isinstance(file_provider, dict):
            raise ContractValidationError(f"{path}.file_provider must be dict | None")
        _require_non_empty_str(file_provider, "name", f"{path}.file_provider")
        _require_non_empty_str(file_provider, "authorities", f"{path}.file_provider")
    _require_list_of_dicts(value, "queries_visibility", path)
    if value.get("cleartext_traffic_permitted") is not None and not isinstance(value.get("cleartext_traffic_permitted"), bool):
        raise ContractValidationError(f"{path}.cleartext_traffic_permitted must be bool | None")
    network_security_config = value.get("network_security_config")
    if network_security_config is not None:
        if not isinstance(network_security_config, dict):
            raise ContractValidationError(f"{path}.network_security_config must be dict | None")
        _require_non_empty_str(network_security_config, "resource", f"{path}.network_security_config")
    if "application" in value and not isinstance(value["application"], dict):
        raise ContractValidationError(f"{path}.application must be dict")
    provenance = _require_dict(value, "provenance", path)
    _require_non_empty_str(provenance, "source", f"{path}.provenance")
    _require_non_empty_str(provenance, "confidence", f"{path}.provenance")
    if not isinstance(provenance.get("mismatch"), bool):
        raise ContractValidationError(f"{path}.provenance.mismatch must be bool")
    _require_string_list(value, "warnings", path)
    _require_str(value, "notes", path)
    _validate_tooling_map(_require_dict(value, "tooling", path), f"{path}.tooling")


def _validate_decompile_analysis_payload(value: Any, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path} must be a dict")

    _require_non_empty_str(value, "decompiler", path)
    _require_non_empty_str(value, "status", path)
    _require_non_empty_str(value, "source_root", path)
    source_index = value.get("source_index")
    if not isinstance(source_index, list):
        raise ContractValidationError(f"{path}.source_index must be list")
    for index, entry in enumerate(source_index):
        if not isinstance(entry, dict):
            raise ContractValidationError(f"{path}.source_index[{index}] must be dict")
        _require_non_empty_str(entry, "class_name", f"{path}.source_index[{index}]")
        _require_non_empty_str(entry, "file_path", f"{path}.source_index[{index}]")
    package_renames = value.get("package_renames", [])
    if not isinstance(package_renames, list):
        raise ContractValidationError(f"{path}.package_renames must be list")
    for index, entry in enumerate(package_renames):
        if not isinstance(entry, dict):
            raise ContractValidationError(f"{path}.package_renames[{index}] must be dict")
        _require_non_empty_str(entry, "original", f"{path}.package_renames[{index}]")
        _require_non_empty_str(entry, "renamed", f"{path}.package_renames[{index}]")
    _require_str(value, "notes", path)
    _validate_tooling_map(_require_dict(value, "tooling", path), f"{path}.tooling")


def _validate_tooling_map(value: dict[str, Any], path: str) -> None:
    for key, item in value.items():
        if not isinstance(key, str) or not key.strip():
            raise ContractValidationError(f"{path} keys must be non-empty strings")
        if not isinstance(item, dict):
            raise ContractValidationError(f"{path}.{key} must be dict")


def _require_list_of_dicts(container: dict[str, Any], key: str, path: str) -> list[dict[str, Any]]:
    value = container.get(key)
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ContractValidationError(f"{path}.{key} must be list[dict]")
    return value


def _validate_finding(value: Any, finding_level: str, path: str) -> None:
    if not isinstance(value, dict):
        raise ContractValidationError(f"finding {path} must be a dict")

    _require_str(value, "finding_id", path)
    _require_str(value, "title", path)
    _require_str(value, "description", path)
    category = _require_str(value, "category", path)
    severity = _require_str(value, "severity", path)
    if severity not in ALLOWED_SEVERITIES:
        raise ContractValidationError(f"finding {path}.severity must be one of {sorted(ALLOWED_SEVERITIES)}")

    confidence = _require_number(value, "confidence", path)
    if not 0.0 <= confidence <= 1.0:
        raise ContractValidationError(f"finding {path}.confidence must be between 0 and 1")

    risk_score = _require_number(value, "risk_score", path)
    if not 0.0 <= risk_score <= 10.0:
        raise ContractValidationError(f"finding {path}.risk_score must be between 0 and 10")

    detector = _require_dict(value, "detector", path)
    detector_tool = _require_str(detector, "tool", f"{path}.detector")
    _require_str(detector, "rule_id", f"{path}.detector")
    deterministic = detector.get("deterministic")
    if deterministic is not True:
        raise ContractValidationError(f"finding {path}.detector.deterministic must be True")
    if "engine_version" in detector and not _is_str(detector["engine_version"]):
        raise ContractValidationError(f"finding {path}.detector.engine_version must be str")

    component = _require_dict(value, "component", path)
    _require_str(component, "name", f"{path}.component")
    _require_str(component, "type", f"{path}.component")

    location = _require_dict(value, "location", path)
    _require_str(location, "file_path", f"{path}.location")
    _require_str(location, "class_name", f"{path}.location")
    _require_str(location, "method_name", f"{path}.location")
    line_start = _require_int(location, "line_start", f"{path}.location")
    line_end = _require_int(location, "line_end", f"{path}.location")
    if line_start < 1:
        raise ContractValidationError(f"finding {path}.location.line_start must be >= 1")
    if line_end < line_start:
        raise ContractValidationError(f"finding {path}.location.line_end must be >= line_start")

    evidence = _require_dict(value, "evidence", path)
    _require_str(evidence, "summary", f"{path}.evidence")
    artifact_refs = _require_string_list(evidence, "artifact_refs", f"{path}.evidence")
    if not artifact_refs:
        raise ContractValidationError(f"finding {path}.evidence.artifact_refs must not be empty")
    _optional_str(evidence, "code_snippet", f"{path}.evidence")
    _optional_str(evidence, "source", f"{path}.evidence")
    _optional_str(evidence, "sink", f"{path}.evidence")
    _optional_str(evidence, "path_summary", f"{path}.evidence")
    _optional_string_list(evidence, "taint_chain", f"{path}.evidence")

    if category == "dataflow":
        _require_str(evidence, "source", f"{path}.evidence")
        _require_str(evidence, "sink", f"{path}.evidence")
        _require_str(evidence, "path_summary", f"{path}.evidence")
        taint_chain = _require_string_list(evidence, "taint_chain", f"{path}.evidence")
        if not taint_chain:
            raise ContractValidationError(f"finding {path}.evidence.taint_chain must not be empty for dataflow findings")

    owasp = _require_dict(value, "owasp", path)
    _require_string_list(owasp, "masvs", f"{path}.owasp")
    _require_string_list(owasp, "maswe", f"{path}.owasp")
    _optional_string_list(owasp, "mobile_top10", f"{path}.owasp")
    _optional_string_list(owasp, "cwe", f"{path}.owasp")

    llm_assist = _require_dict(value, "llm_assist", path)
    llm_used = llm_assist.get("used")
    if not isinstance(llm_used, bool):
        raise ContractValidationError(f"finding {path}.llm_assist.used must be bool")
    llm_operations = _require_string_list(llm_assist, "operations", f"{path}.llm_assist")
    llm_notes = _require_str(llm_assist, "notes", f"{path}.llm_assist")

    remediation = _require_dict(value, "remediation", path)
    _require_str(remediation, "summary", f"{path}.remediation")
    _require_string_list(remediation, "steps", f"{path}.remediation")
    _require_string_list(remediation, "references", f"{path}.remediation")

    provenance = _require_dict(value, "provenance", path)
    _require_str(provenance, "run_id", f"{path}.provenance")
    provenance_skill = _require_str(provenance, "skill", f"{path}.provenance")
    _require_str(provenance, "artifact_id", f"{path}.provenance")
    _require_string_list(provenance, "parent_artifacts", f"{path}.provenance")

    if provenance_skill != detector_tool:
        raise ContractValidationError(
            f"finding {path}.provenance.skill must match detector.tool"
        )

    has_exploitability = "exploitability" in value
    if finding_level == "detector":
        if has_exploitability:
            raise ContractValidationError(f"finding {path} must not include exploitability at detector level")
        return

    if not has_exploitability:
        raise ContractValidationError(f"finding {path} must include exploitability at {finding_level} level")

    exploitability = _require_dict(value, "exploitability", path)
    exploitability_score = _require_number(exploitability, "score", f"{path}.exploitability")
    if not 0.0 <= exploitability_score <= 10.0:
        raise ContractValidationError(f"finding {path}.exploitability.score must be between 0 and 10")
    tier = _require_str(exploitability, "tier", f"{path}.exploitability")
    if tier not in ALLOWED_PRIORITY_TIERS:
        raise ContractValidationError(f"finding {path}.exploitability.tier must be one of {sorted(ALLOWED_PRIORITY_TIERS)}")
    _require_str(exploitability, "rationale", f"{path}.exploitability")
    _require_string_list(exploitability, "factors", f"{path}.exploitability")

    if finding_level == "triaged":
        # used is false unless an LLM really ran; then it lists no operations.
        if not llm_used:
            if llm_operations:
                raise ContractValidationError(
                    f"finding {path}.llm_assist.operations must be empty when llm_assist.used is False"
                )
        else:
            if not llm_operations:
                raise ContractValidationError(f"finding {path}.llm_assist.operations must not be empty at triaged level")
            if not llm_notes.strip():
                raise ContractValidationError(f"finding {path}.llm_assist.notes must not be empty at triaged level")
            invalid_operations = [item for item in llm_operations if item not in ALLOWED_LLM_OPERATIONS]
            if invalid_operations:
                raise ContractValidationError(
                    f"finding {path}.llm_assist.operations contains unsupported values: {invalid_operations}"
                )


def _require_dict(container: dict[str, Any], key: str, path: str) -> dict[str, Any]:
    value = container.get(key)
    if not isinstance(value, dict):
        raise ContractValidationError(f"{path}.{key} must be dict")
    return value


def _require_str(container: dict[str, Any], key: str, path: str) -> str:
    value = container.get(key)
    if not isinstance(value, str):
        raise ContractValidationError(f"{path}.{key} must be str")
    return value


def _require_non_empty_str(container: dict[str, Any], key: str, path: str) -> str:
    value = _require_str(container, key, path)
    if not value.strip():
        raise ContractValidationError(f"{path}.{key} must not be empty")
    return value


def _optional_str(container: dict[str, Any], key: str, path: str) -> None:
    if key in container and not isinstance(container[key], str):
        raise ContractValidationError(f"{path}.{key} must be str")


def _require_int(container: dict[str, Any], key: str, path: str) -> int:
    value = container.get(key)
    if not _is_int(value):
        raise ContractValidationError(f"{path}.{key} must be int")
    assert isinstance(value, int) and not isinstance(value, bool)
    return value


def _require_number(container: dict[str, Any], key: str, path: str) -> float:
    value = container.get(key)
    if not _is_float_or_int(value):
        raise ContractValidationError(f"{path}.{key} must be number")
    assert isinstance(value, (int, float)) and not isinstance(value, bool)
    return float(value)


def _require_string_list(container: dict[str, Any], key: str, path: str) -> list[str]:
    value = container.get(key)
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ContractValidationError(f"{path}.{key} must be list[str]")
    return value


def _optional_string_list(container: dict[str, Any], key: str, path: str) -> None:
    if key in container:
        _require_string_list(container, key, path)