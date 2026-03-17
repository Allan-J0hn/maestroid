from __future__ import annotations

import json
from pathlib import Path

from maestroid.contracts import ContractValidationError, validate_skill_inputs, validate_skill_output
from maestroid.models import RunContext, SkillResult
from maestroid.skills.base import RunnableSkill


class WorkflowError(RuntimeError):
    pass


class WorkflowEngine:
    def __init__(self, workflow_path: Path, skill_registry: dict[str, RunnableSkill]) -> None:
        self.workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
        self.skill_registry = skill_registry
        self.states = {state["id"]: state for state in self.workflow["states"]}

    def run(self, context: RunContext) -> str:
        state_id = self.workflow["entry_state"]
        while True:
            state = self.states[state_id]
            state_type = state["type"]

            if state_type == "terminal":
                return state_id

            if state_type == "decision":
                condition = state["condition"]
                if condition == "config.enable_dataflow == true" and context.enable_dataflow:
                    state_id = state["true_state"]
                else:
                    state_id = state["false_state"]
                continue

            if state_type == "parallel":
                for branch in sorted(state["branches"], key=lambda item: item["id"]):
                    self._run_skill(branch["skill"], context)
                state_id = state["join"]
                continue

            if state_type == "task":
                skill_name = state["skill"]
                if skill_name == "workspace-init":
                    state_id = state["on_success"]
                    continue
                status = self._run_skill(skill_name, context).status
                if status in {"success", "partial"}:
                    state_id = state["on_success"]
                else:
                    state_id = state["on_failure"]
                continue

            raise WorkflowError(f"Unsupported state type: {state_type}")

    def _run_skill(self, skill_name: str, context: RunContext) -> SkillResult:
        try:
            validate_skill_inputs(skill_name, context.payloads)
        except ContractValidationError as exc:
            raise WorkflowError(str(exc)) from exc

        skill = self.skill_registry.get(skill_name)
        if skill is None:
            raise WorkflowError(f"Skill not registered: {skill_name}")
        result = skill.run(context)
        try:
            validate_skill_output(skill_name, result.structured_payload)
        except ContractValidationError as exc:
            raise WorkflowError(str(exc)) from exc
        context.payloads[skill_name] = result.structured_payload
        return result
