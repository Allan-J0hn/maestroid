"""Method segmentation for decompiled Java source as jadx prints it.

Shared by the code index (method names on findings) and the dataflow analyzer
(method bodies for taint tracking) so both agree on method boundaries.
Declarations are matched on one line, at line start, with string and char
literals and comments blanked out; braces are counted on that blanked code.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

METHOD_HEADER_PATTERN = re.compile(
    r"^\s*(?:@[\w$.]+\s+)*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|native|strictfp|default)\s+)*"
    r"(?:<[^(){};=]*>\s+)?"
    r"(?:(?P<type>[\w$.]+(?:<[^(){};=]*>)?(?:\.[\w$]+(?:<[^(){};=]*>)?)*(?:\s*\[\s*\])*)\s+)?"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*\((?P<params>[^;{}]*)\)"
    r"\s*(?:throws\s+[\w$.]+(?:\s*,\s*[\w$.]+)*\s*)?\{"
)
STATIC_INIT_PATTERN = re.compile(r"^\s*static\s*\{")
# A bare "{" line between members opens an instance initializer block.
INSTANCE_INIT_PATTERN = re.compile(r"^\s*\{\s*$")
# Annotation arguments such as @SuppressLint({"a", "b"}) carry braces and parentheses of their own.
ANNOTATION_ARGS_PATTERN = re.compile(r"(@[\w$.]+)\s*\((?:[^()]|\([^()]*\))*\)")
# Statements that look like "<type> <name>(...) {" to the header pattern but are not declarations.
NON_DECLARATION_WORDS = frozenset(
    {"if", "else", "for", "while", "switch", "catch", "synchronized", "return", "new", "throw", "do", "try", "case", "assert"}
)
# String and char literals, line comments and single-line block comments.
LEXICAL_NOISE_PATTERN = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//.*|/\*.*?\*/')

STATIC_INIT_NAME = "<clinit>"
INSTANCE_INIT_NAME = "<instance_init>"


@dataclass(frozen=True)
class SourceMethod:
    name: str
    params: tuple[str, ...]
    start_line: int
    end_line: int
    # (line number, raw line) pairs, including the header and closing brace.
    lines: tuple[tuple[int, str], ...]


def extract_methods(lines: list[str]) -> list[SourceMethod]:
    methods: list[SourceMethod] = []
    current: dict | None = None
    brace_depth = 0
    in_block_comment = False

    for index, line in enumerate(lines, start=1):
        code, in_block_comment = code_only(line, in_block_comment)
        if current is None:
            header = match_method_header(code)
            if not header:
                continue
            name, params_text = header
            current = {"name": name, "params": parse_param_names(params_text), "start": index, "lines": [(index, line)]}
            brace_depth = code.count("{") - code.count("}")
        else:
            current["lines"].append((index, line))
            brace_depth += code.count("{") - code.count("}")
        if brace_depth <= 0:
            methods.append(
                SourceMethod(
                    name=current["name"],
                    params=tuple(current["params"]),
                    start_line=current["start"],
                    end_line=index,
                    lines=tuple(current["lines"]),
                )
            )
            current = None
            brace_depth = 0

    return methods


def match_method_header(code: str) -> tuple[str, str] | None:
    """Name and raw parameter text of a declaration opening on this (blanked) line."""
    if STATIC_INIT_PATTERN.match(code):
        return STATIC_INIT_NAME, ""
    if INSTANCE_INIT_PATTERN.match(code):
        return INSTANCE_INIT_NAME, ""
    match = METHOD_HEADER_PATTERN.match(ANNOTATION_ARGS_PATTERN.sub(r"\1", code))
    if not match or match.group("name") in NON_DECLARATION_WORDS or match.group("type") in NON_DECLARATION_WORDS:
        return None
    return match.group("name"), match.group("params")


def code_only(line: str, in_block_comment: bool) -> tuple[str, bool]:
    """Blank out literals and comments so braces and keywords inside them are not counted."""
    if in_block_comment:
        close = line.find("*/")
        if close == -1:
            return "", True
        line = line[close + 2 :]
    code = LEXICAL_NOISE_PATTERN.sub(lambda match: '""' if match.group(0)[0] in "\"'" else " ", line)
    open_comment = code.find("/*")
    if open_comment != -1:
        return code[:open_comment], True
    return code, False


def parse_param_names(params_text: str) -> list[str]:
    params: list[str] = []
    for raw_param in [item.strip() for item in params_text.split(",") if item.strip()]:
        tokens = raw_param.split("=")[0].split()
        if not tokens:
            # Malformed decompiler output such as "(int i, = x)"; skip the unnamed parameter.
            continue
        name = tokens[-1].strip()
        if name.endswith("[]"):
            name = name[:-2]
        params.append(name)
    return params
