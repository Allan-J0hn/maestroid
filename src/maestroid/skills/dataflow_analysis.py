from __future__ import annotations

import hashlib
import re
from pathlib import Path

from maestroid.analysis.java_source import extract_methods, parse_param_names
from maestroid.analysis.ownership import OwnershipContext, default_library_list
from maestroid.analysis.source_layout import display_name_for_path
from maestroid.dataflow_profiles import DataflowPattern, load_dataflow_profile
from maestroid.models import SkillResult
from maestroid.skills.base import Skill, SkillMeta


class DataflowAnalysisSkill(Skill):
    meta = SkillMeta(name="dataflow-analysis")

    RETURN_PATTERN = re.compile(r"\breturn\s+(.+?);\s*$")
    FIELD_REFERENCE_PATTERN = re.compile(r"\bthis\.([A-Za-z_][A-Za-z0-9_]*)\b")
    SIMPLE_CALL_PATTERN = re.compile(r"^(?:this\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)$")
    IDENTIFIER_PATTERN = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")

    def __init__(self, profile_id: str = "android-default", profiles_dir: Path | None = None) -> None:
        self.profile_id = profile_id
        self.profiles_dir = profiles_dir
        self._profiles = {profile_id: load_dataflow_profile(profile_id, profiles_dir)}

    def run(self, context) -> SkillResult:
        profile = self._resolve_profile(context)
        raw_source_root = str(context.payloads.get("decompile-analysis", {}).get("source_root", "")).strip()
        if not raw_source_root:
            return SkillResult(
                status="partial",
                produced_artifact_refs=["artifact:dataflow-analysis:raw"],
                structured_payload=self._empty_payload(profile, "No decompiled source files available for dataflow analysis."),
                meta=self._meta(f"dataflow-profile:{profile.profile_id}:empty"),
            )

        source_root = Path(raw_source_root)
        ownership_context = OwnershipContext.from_payloads(context.payloads)
        source_files = self._collect_source_files(source_root)

        if not source_files:
            return SkillResult(
                status="partial",
                produced_artifact_refs=["artifact:dataflow-analysis:raw"],
                structured_payload=self._empty_payload(profile, "No decompiled source files available for dataflow analysis."),
                meta=self._meta(f"dataflow-profile:{profile.profile_id}:empty"),
            )

        analysis = self._analyze_files(source_files, source_root, ownership_context, profile)
        payload = {
            "flows": analysis["flows"],
            "sources": profile.source_ids(),
            "sinks": profile.sink_ids(),
            "coverage": analysis["coverage"],
            "profile": profile.summary(),
            "limitations": list(profile.limitations),
            "notes": (
                "Deterministic method-scoped dataflow adapter executed over decompiled source. "
                "Versioned source/sink profiles drive pattern matching and ownership-aware prioritization."
            ),
            "tooling": self._tooling(profile),
        }
        return SkillResult(
            status="success",
            produced_artifact_refs=["artifact:dataflow-analysis:raw"],
            structured_payload=payload,
            meta=self._meta(f"dataflow-profile:{profile.profile_id}:v{profile.version}"),
        )

    def _resolve_profile(self, context):
        profile_id = getattr(context, "dataflow_source_sink_profile", self.profile_id)
        if profile_id not in self._profiles:
            self._profiles[profile_id] = load_dataflow_profile(profile_id, self.profiles_dir)
        return self._profiles[profile_id]

    def _empty_payload(self, profile, notes: str) -> dict:
        return {
            "flows": [],
            "sources": profile.source_ids(),
            "sinks": profile.sink_ids(),
            "coverage": {
                "scanned_files": 0,
                "scanned_methods": 0,
                "scanned_lines": 0,
                "methods_with_sources": 0,
                "methods_with_sinks": 0,
                "candidate_flows": 0,
                "retained_flows": 0,
                "raw_candidate_flows": 0,
                "first_party_candidate_flows": 0,
                "mixed_ownership_candidate_flows": 0,
                "ownership_excluded_flows": 0,
                "source_family_counts": {},
                "sink_family_counts": {},
                "unsupported_constructs": [],
            },
            "profile": profile.summary(),
            "limitations": list(profile.limitations),
            "notes": notes,
            "tooling": self._tooling(profile),
        }

    def _tooling(self, profile) -> dict:
        return {
            "dataflow_profile": {
                "profile_id": profile.profile_id,
                "version": profile.version,
                "profile_hash": profile.profile_hash,
                "profile_path": profile.profile_path,
                "loaded": True,
            },
            "ownership_library_list": default_library_list().provenance(),
        }

    def _collect_source_files(self, source_root: Path) -> list[Path]:
        if not source_root.exists():
            return []
        return sorted(
            [
                file_path
                for file_path in source_root.rglob("*")
                if file_path.is_file() and file_path.suffix in {".java", ".kt"}
            ]
        )

    def _analyze_files(self, source_files: list[Path], source_root: Path, ownership_context: OwnershipContext, profile) -> dict:
        flows: list[dict] = []
        scanned_lines = 0
        scanned_methods = 0
        methods_with_sources = 0
        methods_with_sinks = 0
        source_family_counts: dict[str, int] = {}
        sink_family_counts: dict[str, int] = {}

        for file_path in source_files:
            relative = file_path.relative_to(source_root)
            relative_path = str(relative)
            class_name = display_name_for_path(relative)
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            scanned_lines += len(lines)

            methods = self._extract_method_blocks(lines)
            scanned_methods += len(methods)
            ownership = ownership_context.attribute(class_name).kind
            method_summaries = self._build_method_summaries(methods, class_name, relative_path, profile)
            file_analysis = self._analyze_file_methods(methods, class_name, relative_path, ownership, profile, method_summaries)
            methods_with_sources += file_analysis["methods_with_sources"]
            methods_with_sinks += file_analysis["methods_with_sinks"]
            for source_id, count in file_analysis["source_family_counts"].items():
                source_family_counts[source_id] = source_family_counts.get(source_id, 0) + count
            for sink_id, count in file_analysis["sink_family_counts"].items():
                sink_family_counts[sink_id] = sink_family_counts.get(sink_id, 0) + count
            flows.extend(file_analysis["flows"])

        deduped = self._dedupe_and_sort(flows)
        selected_flows = self._prioritize_flows(deduped, ownership_context.app_package)
        coverage = {
            "scanned_files": len(source_files),
            "scanned_methods": scanned_methods,
            "scanned_lines": scanned_lines,
            "methods_with_sources": methods_with_sources,
            "methods_with_sinks": methods_with_sinks,
            "candidate_flows": len(selected_flows),
            "retained_flows": len(selected_flows),
            "raw_candidate_flows": len(deduped),
            "first_party_candidate_flows": self._count_flows_by_ownership(deduped, "first_party"),
            "mixed_ownership_candidate_flows": 0,
            "ownership_excluded_flows": max(0, len(deduped) - len(selected_flows)),
            "source_family_counts": dict(sorted(source_family_counts.items())),
            "sink_family_counts": dict(sorted(sink_family_counts.items())),
            "unsupported_constructs": sorted({item for flow in deduped for item in flow.get("confidence_basis", {}).get("unsupported", [])}),
        }
        return {"flows": selected_flows, "coverage": coverage}

    def _match_patterns(self, line: str, patterns: tuple[DataflowPattern, ...]) -> list[DataflowPattern]:
        matched = []
        for pattern in patterns:
            if pattern.pattern.search(line):
                matched.append(pattern)
        return matched

    def _extract_method_blocks(self, lines: list[str]) -> list[dict]:
        return [
            {
                "name": method.name,
                "params": list(method.params),
                "start": method.start_line,
                "end": method.end_line,
                "lines": list(method.lines),
            }
            for method in extract_methods(lines)
        ]

    def _build_method_summaries(self, methods: list[dict], class_name: str, relative_path: str, profile) -> dict[str, dict]:
        summaries = {method["name"]: {"returns": [], "param_sinks": []} for method in methods}
        for _ in range(3):
            changed = False
            for method in methods:
                summary = self._summarize_method(method, class_name, relative_path, profile, summaries)
                if summary != summaries.get(method["name"]):
                    summaries[method["name"]] = summary
                    changed = True
            if not changed:
                break
        return summaries

    def _summarize_method(self, method: dict, class_name: str, relative_path: str, profile, method_summaries: dict[str, dict]) -> dict:
        method_name = method["name"]
        tainted_vars = {
            param_name: {
                "source": f"param:{index}",
                "line": method["start"],
                "base_confidence": 0.7,
                "chain": [f"param:{param_name}@{method['start']}"],
                "path_steps": [f"param:{param_name}@{method['start']}"],
                "barriers": [],
                "source_location": self._make_location(relative_path, class_name, method_name, method["start"], method["start"]),
                "param_index": index,
            }
            for index, param_name in enumerate(method.get("params", []))
        }
        return_taints: list[dict] = []
        param_sinks: list[dict] = []

        for line_number, line in method["lines"]:
            barrier_matches = self._match_patterns(line, profile.barrier_patterns)
            source_matches = self._match_patterns(line, profile.source_patterns)
            sink_matches = self._match_patterns(line, profile.sink_patterns)
            identifiers = self._extract_identifiers(line)
            tainted_sources_in_line = self._resolve_tainted_sources(identifiers, tainted_vars, {})
            target, expression = self._extract_assignment_parts(line)

            if source_matches and target is not None:
                taint = self._new_source_taint(source_matches[0], line_number, relative_path, class_name, method_name)
                if self._is_field_name(target):
                    continue
                tainted_vars[target] = taint

            if expression is not None:
                expr_taints = self._resolve_expression_taints(expression, tainted_vars, {}, method_summaries, line_number, relative_path, class_name, method_name)
                if barrier_matches and expr_taints:
                    if target is not None and not self._is_field_name(target):
                        tainted_vars.pop(target, None)
                elif target is not None and expr_taints and not self._is_field_name(target):
                    tainted_vars[target] = self._decorate_taint(expr_taints[0], f"assign:{target}@{line_number}")

            if sink_matches and not barrier_matches:
                linked_sources: dict[str, dict[str, object]] = {}
                for source_pattern in source_matches:
                    linked_sources[source_pattern.pattern_id] = self._new_source_taint(source_pattern, line_number, relative_path, class_name, method_name)
                for source_name, source_info in tainted_sources_in_line.items():
                    linked_sources[source_name] = source_info
                for sink_pattern in sink_matches:
                    sink_location = self._make_location(relative_path, class_name, method_name, line_number, line_number)
                    for source_info in linked_sources.values():
                        param_index = source_info.get("param_index")
                        if isinstance(param_index, int):
                            param_sinks.append(
                                {
                                    "param_index": param_index,
                                    "sink": sink_pattern.pattern_id,
                                    "sink_location": sink_location,
                                    "barriers": [],
                                }
                            )

            call = self._parse_call_expression(line.strip().rstrip(";"))
            if call is not None:
                _, helper_sinks = self._resolve_call_effects(call[0], call[1], tainted_vars, {}, method_summaries, line_number, relative_path, class_name, method_name)
                for sink_event in helper_sinks:
                    param_index = sink_event.get("param_index")
                    if isinstance(param_index, int):
                        param_sinks.append(sink_event)

            return_expression = self._extract_return_expression(line)
            if return_expression is not None:
                return_taints.extend(
                    self._resolve_expression_taints(return_expression, tainted_vars, {}, method_summaries, line_number, relative_path, class_name, method_name)
                )

        return {
            "returns": self._dedupe_summary_taints(return_taints),
            "param_sinks": self._dedupe_param_sinks(param_sinks),
        }

    def _analyze_file_methods(self, methods: list[dict], class_name: str, relative_path: str, ownership: str, profile, method_summaries: dict[str, dict]) -> dict:
        field_taints: dict[str, dict[str, object]] = {}
        final_results: dict[str, dict] = {}

        for _ in range(3):
            changed = False
            for method in methods:
                method_result = self._analyze_method(method, class_name, relative_path, ownership, profile, method_summaries, field_taints)
                final_results[method["name"]] = method_result
                for field_name, taint in method_result["field_writes"].items():
                    existing = field_taints.get(field_name)
                    if existing is None or float(taint["base_confidence"]) > float(existing["base_confidence"]):
                        field_taints[field_name] = taint
                        changed = True
            if not changed:
                break

        flows: list[dict] = []
        methods_with_sources = 0
        methods_with_sinks = 0
        source_family_counts: dict[str, int] = {}
        sink_family_counts: dict[str, int] = {}
        for method_result in final_results.values():
            if method_result["has_sources"]:
                methods_with_sources += 1
            if method_result["has_sinks"]:
                methods_with_sinks += 1
            for source_id in method_result["observed_sources"]:
                source_family_counts[source_id] = source_family_counts.get(source_id, 0) + 1
            for sink_id in method_result["observed_sinks"]:
                sink_family_counts[sink_id] = sink_family_counts.get(sink_id, 0) + 1
            flows.extend(method_result["flows"])

        return {
            "flows": flows,
            "methods_with_sources": methods_with_sources,
            "methods_with_sinks": methods_with_sinks,
            "source_family_counts": source_family_counts,
            "sink_family_counts": sink_family_counts,
        }

    def _analyze_method(self, method: dict, class_name: str, relative_path: str, ownership: str, profile, method_summaries: dict[str, dict], field_taints: dict[str, dict[str, object]]) -> dict:
        method_name = method["name"]
        method_lines: list[tuple[int, str]] = method["lines"]

        tainted_vars: dict[str, dict[str, object]] = {}
        field_writes: dict[str, dict[str, object]] = {}
        flows: list[dict] = []
        has_sources = False
        has_sinks = False
        observed_sources: set[str] = set()
        observed_sinks: set[str] = set()
        unsupported_items: set[str] = set()

        for line_number, line in method_lines:
            source_matches = self._match_patterns(line, profile.source_patterns)
            sink_matches = self._match_patterns(line, profile.sink_patterns)
            barrier_matches = self._match_patterns(line, profile.barrier_patterns)
            unsupported_matches = self._match_patterns(line, profile.unsupported_patterns)
            has_sources = has_sources or bool(source_matches)
            has_sinks = has_sinks or bool(sink_matches)
            observed_sources.update(pattern.pattern_id for pattern in source_matches)
            observed_sinks.update(pattern.pattern_id for pattern in sink_matches)
            unsupported_items.update(
                f"{pattern.pattern_id}:{class_name}.{method_name}@{line_number}" for pattern in unsupported_matches
            )

            identifiers = self._extract_identifiers(line)
            tainted_sources_in_line = self._resolve_tainted_sources(identifiers, tainted_vars, field_taints)

            assigned_target, assigned_expression = self._extract_assignment_parts(line)

            if source_matches and assigned_target is not None:
                source_taint = self._new_source_taint(source_matches[0], line_number, relative_path, class_name, method_name)
                if self._is_field_name(assigned_target):
                    field_writes[self._normalize_field_name(assigned_target)] = self._decorate_taint(source_taint, f"field_write:{assigned_target}@{line_number}")
                else:
                    tainted_vars[assigned_target] = self._decorate_taint(source_taint, f"assign:{assigned_target}@{line_number}")

            if assigned_expression is not None:
                expr_taints = self._resolve_expression_taints(
                    assigned_expression,
                    tainted_vars,
                    field_taints,
                    method_summaries,
                    line_number,
                    relative_path,
                    class_name,
                    method_name,
                )
                if barrier_matches and expr_taints:
                    if assigned_target is not None and not self._is_field_name(assigned_target):
                        tainted_vars.pop(assigned_target, None)
                elif assigned_target is not None and expr_taints:
                    decorated = self._decorate_taint(expr_taints[0], f"assign:{assigned_target}@{line_number}")
                    if self._is_field_name(assigned_target):
                        normalized = self._normalize_field_name(assigned_target)
                        field_writes[normalized] = self._decorate_taint(decorated, f"field_write:{normalized}@{line_number}")
                    else:
                        tainted_vars[assigned_target] = decorated

            call = self._parse_call_expression(line.strip().rstrip(";"))
            if call is not None:
                call_return_taints, helper_sinks = self._resolve_call_effects(
                    call[0],
                    call[1],
                    tainted_vars,
                    field_taints,
                    method_summaries,
                    line_number,
                    relative_path,
                    class_name,
                    method_name,
                )
                if assigned_target is not None and call_return_taints and not self._is_field_name(assigned_target):
                    tainted_vars[assigned_target] = self._decorate_taint(call_return_taints[0], f"assign:{assigned_target}@{line_number}")
                for sink_event in helper_sinks:
                    flows.append(
                        self._build_flow(
                            class_name,
                            method_name,
                            relative_path,
                            source_taint=sink_event["source_taint"],
                            sink_name=str(sink_event["sink"]),
                            sink_location=sink_event["sink_location"],
                            ownership=ownership,
                            profile_id=profile.profile_id,
                            barriers=list(sink_event.get("barriers", [])),
                            unsupported=sorted(unsupported_items),
                        )
                    )
                    observed_sinks.add(str(sink_event["sink"]))

            if not sink_matches:
                continue

            if barrier_matches and tainted_sources_in_line:
                continue

            linked_sources: dict[str, dict[str, object]] = {}
            for source_pattern in source_matches:
                linked_sources[source_pattern.pattern_id] = self._new_source_taint(source_pattern, line_number, relative_path, class_name, method_name)
            for source_name, value in tainted_sources_in_line.items():
                linked_sources[source_name] = value

            if not linked_sources:
                continue

            for sink_pattern in sink_matches:
                for source_name, source_info in sorted(linked_sources.items(), key=lambda item: (item[0], int(item[1]["line"]))):
                    sink_location = self._make_location(relative_path, class_name, method_name, line_number, line_number)
                    flows.append(
                        self._build_flow(
                            class_name,
                            method_name,
                            relative_path,
                            source_taint=source_info,
                            sink_name=sink_pattern.pattern_id,
                            sink_location=sink_location,
                            ownership=ownership,
                            profile_id=profile.profile_id,
                            barriers=[],
                            unsupported=sorted(unsupported_items),
                            sink_confidence=sink_pattern.base_confidence,
                            sink_step=f"sink:{sink_pattern.pattern_id}@{line_number}",
                        )
                    )

        return {
            "has_sources": has_sources,
            "has_sinks": has_sinks,
            "observed_sources": observed_sources,
            "observed_sinks": observed_sinks,
            "field_writes": field_writes,
            "flows": flows,
        }

    def _parse_param_names(self, params_text: str) -> list[str]:
        return parse_param_names(params_text)

    def _extract_assignment_parts(self, line: str) -> tuple[str | None, str | None]:
        stripped = line.strip()
        if "=" not in stripped or stripped.startswith("return "):
            return None, None
        left, right = stripped.split("=", 1)
        right = right.strip()
        if not right.endswith(";"):
            return None, None
        left_tokens = left.split()
        if not left_tokens:
            # Decompilers emit target-less lines such as " = 0;" for code they failed to recover.
            return None, None
        return left_tokens[-1], right[:-1].strip()

    def _extract_return_expression(self, line: str) -> str | None:
        match = self.RETURN_PATTERN.search(line.strip())
        if not match:
            return None
        return match.group(1).strip()

    def _extract_identifiers(self, text: str) -> set[str]:
        identifiers = set(self.IDENTIFIER_PATTERN.findall(text))
        identifiers.update(self.FIELD_REFERENCE_PATTERN.findall(text))
        return identifiers

    def _resolve_tainted_sources(self, identifiers: set[str], tainted_vars: dict[str, dict[str, object]], field_taints: dict[str, dict[str, object]]) -> dict[str, dict[str, object]]:
        linked: dict[str, dict[str, object]] = {}
        # Sorted, not set order: the first identifier wins a tie on source line, and the order of `linked`
        # decides which source an assignment inherits (callers take the first entry).
        for identifier in sorted(identifiers):
            source_info = tainted_vars.get(identifier) or field_taints.get(identifier)
            if source_info is None:
                continue
            source_name = str(source_info["source"])
            source_line = int(source_info["line"])
            previous = linked.get(source_name)
            if previous is None or source_line < int(previous["line"]):
                linked[source_name] = source_info
        return linked

    def _resolve_expression_taints(
        self,
        expression: str,
        tainted_vars: dict[str, dict[str, object]],
        field_taints: dict[str, dict[str, object]],
        method_summaries: dict[str, dict],
        line_number: int,
        relative_path: str,
        class_name: str,
        method_name: str,
    ) -> list[dict[str, object]]:
        identifiers = self._extract_identifiers(expression)
        taints = list(self._resolve_tainted_sources(identifiers, tainted_vars, field_taints).values())
        call = self._parse_call_expression(expression)
        if call is None:
            return taints
        call_returns, _call_sinks = self._resolve_call_effects(
            call[0],
            call[1],
            tainted_vars,
            field_taints,
            method_summaries,
            line_number,
            relative_path,
            class_name,
            method_name,
        )
        taints.extend(call_returns)
        return self._dedupe_taints(taints)

    def _resolve_call_effects(
        self,
        call_name: str,
        args: list[str],
        tainted_vars: dict[str, dict[str, object]],
        field_taints: dict[str, dict[str, object]],
        method_summaries: dict[str, dict],
        line_number: int,
        relative_path: str,
        class_name: str,
        method_name: str,
    ) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        summary = method_summaries.get(call_name)
        if not isinstance(summary, dict):
            return [], []

        arg_taints = [
            self._resolve_expression_taints(arg, tainted_vars, field_taints, method_summaries, line_number, relative_path, class_name, method_name)
            for arg in args
        ]

        mapped_returns: list[dict[str, object]] = []
        for summary_taint in summary.get("returns", []):
            mapped = self._map_summary_taint(summary_taint, arg_taints, line_number, call_name)
            if mapped is not None:
                mapped_returns.append(mapped)

        sink_events: list[dict[str, object]] = []
        for param_sink in summary.get("param_sinks", []):
            param_index = param_sink.get("param_index")
            if not isinstance(param_index, int) or param_index >= len(arg_taints):
                continue
            for source_taint in arg_taints[param_index]:
                sink_events.append(
                    {
                        "param_index": param_index,
                        "source_taint": self._decorate_taint(source_taint, f"call:{call_name}@{line_number}"),
                        "sink": param_sink["sink"],
                        "sink_location": param_sink["sink_location"],
                        "barriers": list(param_sink.get("barriers", [])),
                    }
                )

        return self._dedupe_taints(mapped_returns), sink_events

    def _map_summary_taint(self, summary_taint: dict[str, object], arg_taints: list[list[dict[str, object]]], line_number: int, call_name: str) -> dict[str, object] | None:
        param_index = summary_taint.get("param_index")
        if isinstance(param_index, int):
            if param_index >= len(arg_taints) or not arg_taints[param_index]:
                return None
            base = arg_taints[param_index][0]
            return self._decorate_taint(base, f"call_return:{call_name}@{line_number}")

        mapped = dict(summary_taint)
        mapped["chain"] = list(summary_taint.get("chain", [])) + [f"call_return:{call_name}@{line_number}"]
        mapped["path_steps"] = list(summary_taint.get("path_steps", [])) + [f"call_return:{call_name}@{line_number}"]
        return mapped

    def _parse_call_expression(self, expression: str) -> tuple[str, list[str]] | None:
        stripped = expression.strip()
        match = self.SIMPLE_CALL_PATTERN.match(stripped)
        if not match:
            return None
        call_name = match.group(1)
        if call_name in {"if", "for", "while", "switch", "catch", "return", "new"}:
            return None
        return call_name, self._split_args(match.group(2))

    def _split_args(self, args_text: str) -> list[str]:
        args: list[str] = []
        current: list[str] = []
        depth = 0
        for char in args_text:
            if char == "(":
                depth += 1
            elif char == ")" and depth > 0:
                depth -= 1
            if char == "," and depth == 0:
                arg = "".join(current).strip()
                if arg:
                    args.append(arg)
                current = []
                continue
            current.append(char)
        tail = "".join(current).strip()
        if tail:
            args.append(tail)
        return args

    def _new_source_taint(self, source_pattern: DataflowPattern, line_number: int, relative_path: str, class_name: str, method_name: str) -> dict[str, object]:
        step = f"source:{source_pattern.pattern_id}@{line_number}"
        return {
            "source": source_pattern.pattern_id,
            "line": line_number,
            "base_confidence": source_pattern.base_confidence,
            "chain": [step],
            "path_steps": [step],
            "barriers": [],
            "source_location": self._make_location(relative_path, class_name, method_name, line_number, line_number),
        }

    def _decorate_taint(self, taint: dict[str, object], step: str) -> dict[str, object]:
        updated = dict(taint)
        updated["chain"] = list(taint.get("chain", [])) + [step]
        updated["path_steps"] = list(taint.get("path_steps", [])) + [step]
        updated["barriers"] = list(taint.get("barriers", []))
        return updated

    def _build_flow(
        self,
        class_name: str,
        method_name: str,
        relative_path: str,
        source_taint: dict[str, object],
        sink_name: str,
        sink_location: dict[str, object],
        ownership: str,
        profile_id: str,
        barriers: list[str],
        unsupported: list[str],
        sink_confidence: float = 0.85,
        sink_step: str | None = None,
    ) -> dict[str, object]:
        source_line = int(source_taint["line"])
        sink_line = int(sink_location["line_start"])
        final_sink_step = sink_step or f"sink:{sink_name}@{sink_line}"
        taint_chain = list(source_taint.get("chain", [])) + [final_sink_step]
        path_steps = list(source_taint.get("path_steps", [])) + [final_sink_step]
        source_name = str(source_taint["source"])
        distance = abs(sink_line - source_line)
        confidence = self._compute_confidence(distance, float(source_taint["base_confidence"]), sink_confidence, ownership)
        return {
            "flow_id": self._flow_id(class_name, method_name, source_name, sink_name, source_line, sink_line),
            "source": source_name,
            "sink": sink_name,
            "path_summary": f"{class_name}.{method_name} [{relative_path}:{source_line} -> {relative_path}:{sink_line}]",
            "confidence": confidence,
            "taint_chain": taint_chain,
            "path_steps": path_steps,
            "barriers": barriers,
            "source_location": dict(source_taint["source_location"]),
            "sink_location": sink_location,
            "ownership": ownership,
            "confidence_basis": {
                "profile_id": profile_id,
                "line_distance": distance,
                "reasons": [
                    f"source:{source_name}",
                    f"sink:{sink_name}",
                    f"ownership:{ownership}",
                    "structured_propagation",
                ],
                "unsupported": unsupported,
            },
        }

    def _dedupe_taints(self, taints: list[dict[str, object]]) -> list[dict[str, object]]:
        deduped: dict[tuple[str, int], dict[str, object]] = {}
        for taint in taints:
            key = (str(taint.get("source")), int(taint.get("line", 0)))
            existing = deduped.get(key)
            if existing is None or float(taint.get("base_confidence", 0.0)) > float(existing.get("base_confidence", 0.0)):
                deduped[key] = taint
        return [deduped[key] for key in sorted(deduped.keys())]

    def _dedupe_summary_taints(self, taints: list[dict[str, object]]) -> list[dict[str, object]]:
        deduped: dict[tuple[str, int | None], dict[str, object]] = {}
        for taint in taints:
            key = (str(taint.get("source")), taint.get("param_index") if isinstance(taint.get("param_index"), int) else None)
            existing = deduped.get(key)
            if existing is None or len(list(taint.get("chain", []))) < len(list(existing.get("chain", []))):
                deduped[key] = taint
        return [deduped[key] for key in sorted(deduped.keys(), key=lambda item: (item[0], -1 if item[1] is None else item[1]))]

    def _dedupe_param_sinks(self, param_sinks: list[dict[str, object]]) -> list[dict[str, object]]:
        deduped: dict[tuple[int, str, int], dict[str, object]] = {}
        for sink in param_sinks:
            param_index = int(sink.get("param_index", -1))
            sink_name = str(sink.get("sink", ""))
            sink_location = sink.get("sink_location", {})
            line_start = int(sink_location.get("line_start", 0)) if isinstance(sink_location, dict) else 0
            deduped[(param_index, sink_name, line_start)] = sink
        return [deduped[key] for key in sorted(deduped.keys())]

    def _is_field_name(self, name: str) -> bool:
        return name.startswith("this.")

    def _normalize_field_name(self, name: str) -> str:
        return name[len("this."):] if name.startswith("this.") else name

    def _compute_confidence(self, line_distance: int, source_confidence: float, sink_confidence: float, ownership: str) -> float:
        confidence = (source_confidence + sink_confidence) / 2.0
        if line_distance > 2:
            confidence -= 0.05
        if line_distance > 8:
            confidence -= 0.05
        if line_distance > 20:
            confidence -= 0.1
        if ownership == "first_party":
            confidence += 0.03
        elif ownership == "third_party":
            confidence -= 0.05
        return max(0.0, min(1.0, round(confidence, 4)))

    def _dedupe_and_sort(self, flows: list[dict]) -> list[dict]:
        deduped: dict[tuple[str, str, str], dict] = {}
        for flow in flows:
            key = (flow["source"], flow["sink"], flow["path_summary"])
            existing = deduped.get(key)
            if existing is None or flow["confidence"] > existing["confidence"]:
                deduped[key] = flow

        ordered = sorted(
            deduped.values(),
            key=lambda item: (item["source"], item["sink"], item["path_summary"], item["flow_id"]),
        )
        return ordered

    def _prioritize_flows(self, flows: list[dict], app_package: str) -> list[dict]:
        if not app_package:
            return flows

        # Third-party flows are dropped when any other flow exists. Unknown flows are kept, after the first-party
        # ones: unknown code (obfuscated packages in particular) mixes app and library code.
        first_party_flows = [flow for flow in flows if flow.get("ownership") == "first_party"]
        unknown_flows = [flow for flow in flows if flow.get("ownership") not in {"first_party", "third_party"}]
        retained = first_party_flows + unknown_flows
        return retained if retained else flows

    def _count_flows_by_ownership(self, flows: list[dict], ownership: str) -> int:
        return sum(1 for flow in flows if flow.get("ownership") == ownership)

    def _make_location(self, file_path: str, class_name: str, method_name: str, line_start: int, line_end: int) -> dict:
        return {
            "file_path": file_path,
            "class_name": class_name,
            "method_name": method_name,
            "line_start": line_start,
            "line_end": line_end,
        }

    def _flow_id(self, class_name: str, method_name: str, source: str, sink: str, source_line: int, sink_line: int) -> str:
        seed = f"{class_name}:{method_name}:{source}:{sink}:{source_line}:{sink_line}"
        digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]
        return f"df-{digest}"
