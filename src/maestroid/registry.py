from __future__ import annotations

from maestroid.config import RunConfig
from maestroid.skills.base import RunnableSkill
from maestroid.skills.apk_unpack import ApkUnpackSkill
from maestroid.skills.dataflow_analysis import DataflowAnalysisSkill
from maestroid.skills.decompile_analysis import DecompileAnalysisSkill
from maestroid.skills.findings_normalizer import FindingsNormalizerSkill
from maestroid.skills.llm_triage import LLMTriageSkill
from maestroid.skills.manifest_analysis import ManifestAnalysisSkill
from maestroid.skills.report_generator import ReportGeneratorSkill
from maestroid.skills.risk_scorer import RiskScorerSkill
from maestroid.skills.rule_engine import RuleEngineSkill
from maestroid.skills.secrets_scan import SecretsScanSkill


def build_skill_registry(config: RunConfig) -> dict[str, RunnableSkill]:
    return {
        "apk-unpack": ApkUnpackSkill(config.apk_path),
        "manifest-analysis": ManifestAnalysisSkill(config.apk_path),
        "decompile-analysis": DecompileAnalysisSkill(config.apk_path),
        "secrets-scan": SecretsScanSkill(
            enable_obfuscan=config.enable_obfuscan_secrets,
            obfuscan_command=config.obfuscan_command,
        ),
        "rule-engine": RuleEngineSkill(
            rule_pack_path=config.rule_pack_path,
            static_rule_families=config.static_rule_families,
        ),
        "dataflow-analysis": DataflowAnalysisSkill(profile_id=config.dataflow_source_sink_profile),
        "findings-normalizer": FindingsNormalizerSkill(),
        "risk-scorer": RiskScorerSkill(policy_path=config.exploitability_policy_path),
        "llm-triage": LLMTriageSkill(),
        "report-generator": ReportGeneratorSkill(),
    }
