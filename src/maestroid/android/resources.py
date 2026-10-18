"""Resource table parsed from `aapt dump --values resources` or `aapt2 dump resources`.

Only simple (non-bag) entries are kept: they are all that manifest attribute
references resolve to. Resolution is static, so the device configuration is
unknown; instead of guessing one, ``resolve`` returns every value reachable on
some supported device. Pure API-level variants (``v28``) are pruned using
minSdkVersion: on every supported device the most specific variant at or below
minSdk shadows anything less specific. Variants with other qualifiers (locale,
night mode, screen size, ...) are always kept.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from maestroid.android.res_value import (
    TYPE_ATTRIBUTE,
    TYPE_NULL,
    TYPE_INT_BOOLEAN,
    TYPE_INT_COLOR_ARGB8,
    TYPE_INT_DEC,
    TYPE_INT_HEX,
    TYPE_REFERENCE,
    TYPE_STRING,
    TYPE_UNKNOWN,
    ResValue,
)
from maestroid.android.xmltree import DIALECT_AAPT, DIALECT_AAPT2, unescape_aapt

MAX_REFERENCE_DEPTH = 16
FRAMEWORK_PACKAGE_ID = 0x01

UNRESOLVED_NO_TABLE = "resource_table_unavailable"
UNRESOLVED_MISSING = "missing_entry"
UNRESOLVED_FRAMEWORK = "framework_resource"
UNRESOLVED_CYCLE = "reference_cycle"
UNRESOLVED_UNSUPPORTED = "unsupported_value"

_AAPT_CONFIG = re.compile(r"^\s+config (?P<config>.+):$")
_AAPT_ENTRY = re.compile(
    r"^\s+resource (?P<id>0x[0-9a-fA-F]{8}) (?:[^:\s]+:)?(?P<type>[^/\s]+)/(?P<name>.+?): "
    r"t=0x(?P<t>[0-9a-fA-F]{2}) d=0x(?P<d>[0-9a-fA-F]{8}) "
)
_AAPT2_ENTRY = re.compile(r"^(?P<indent>\s*)resource (?P<id>0x[0-9a-fA-F]{8}) (?P<type>[^/\s]+)/(?P<name>\S+)")
_AAPT2_VALUE = re.compile(r"^(?P<indent>\s+)\((?P<config>[^)]*)\) (?P<value>.*)$")
_AAPT2_FILE = re.compile(r"^\(file\) (?P<path>\S+)")
_AAPT2_ID_REF = re.compile(r"^([@?])(0x[0-9a-fA-F]+)$")
_AAPT2_NAME_REF = re.compile(r"^@(?:(?P<package>[\w.]+):)?(?P<type>[\w-]+)/(?P<name>\S+)$")
_AAPT2_LITERALS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"^0x[0-9a-fA-F]+$"), TYPE_INT_HEX),
    (re.compile(r"^-?\d+$"), TYPE_INT_DEC),
    (re.compile(r"^#[0-9a-fA-F]{3,8}$"), TYPE_INT_COLOR_ARGB8),
)
_VERSION_ONLY = re.compile(r"^v(?P<level>\d+)$")


@dataclass(frozen=True)
class ResourceEntry:
    resource_id: int
    type_name: str
    entry_name: str
    # (config, value) in dump order; "" is the default configuration.
    values: tuple[tuple[str, ResValue], ...]

    @property
    def reference_name(self) -> str:
        return f"@{self.type_name}/{self.entry_name}"


@dataclass(frozen=True)
class Resolution:
    reference: str
    resource_id: int | None
    # Distinct terminal values reachable on at least one supported device configuration.
    values: tuple[ResValue, ...] = ()
    # Value on a minSdk device in the default configuration, when one exists.
    baseline: ResValue | None = None
    unresolved_reason: str | None = None

    @property
    def resolved(self) -> bool:
        return self.unresolved_reason is None and bool(self.values)

    @property
    def config_dependent(self) -> bool:
        return len(self.values) > 1


@dataclass
class ResourceTable:
    entries: dict[int, ResourceEntry] = field(default_factory=dict)
    by_name: dict[str, int] = field(default_factory=dict)

    def add(self, entry: ResourceEntry) -> None:
        # Keep the first occurrence so repeated IDs (multiple package chunks) stay deterministic.
        if entry.resource_id in self.entries:
            return
        self.entries[entry.resource_id] = entry
        self.by_name.setdefault(f"{entry.type_name}/{entry.entry_name}", entry.resource_id)

    def describe(self, value: ResValue) -> str:
        entry = self.entries.get(value.data) if value.data is not None else None
        return entry.reference_name if entry else value.display()

    def resolve(self, value: ResValue, min_sdk: int) -> Resolution:
        resource_id = self._reference_id(value)
        reference = value.display() if resource_id is None else self.describe(ResValue(TYPE_REFERENCE, resource_id))
        terminals: list[ResValue] = []
        reason = self._collect(value, min_sdk, terminals, visiting=set(), depth=0)
        distinct = tuple(dict.fromkeys(terminals))
        baseline = self._baseline(value, min_sdk, visiting=set(), depth=0)
        if reason is not None and not distinct:
            return Resolution(reference=reference, resource_id=resource_id, unresolved_reason=reason)
        return Resolution(reference=reference, resource_id=resource_id, values=distinct, baseline=baseline)

    def _reference_id(self, value: ResValue) -> int | None:
        if value.data is not None:
            return value.data
        if value.text:
            match = _AAPT2_NAME_REF.match(value.text)
            if match and match.group("package") != "android":
                return self.by_name.get(f"{match.group('type')}/{match.group('name')}")
        return None

    def _collect(self, value: ResValue, min_sdk: int, out: list[ResValue], visiting: set[int], depth: int) -> str | None:
        if value.is_null:
            out.append(ResValue(TYPE_NULL))
            return None
        if not value.is_reference:
            if value.type == TYPE_ATTRIBUTE or value.type == TYPE_UNKNOWN:
                return UNRESOLVED_UNSUPPORTED
            out.append(value)
            return None
        resource_id = self._reference_id(value)
        if resource_id is None:
            return UNRESOLVED_FRAMEWORK if _is_framework_name(value) else UNRESOLVED_MISSING
        if resource_id >> 24 == FRAMEWORK_PACKAGE_ID:
            return UNRESOLVED_FRAMEWORK
        if resource_id in visiting or depth >= MAX_REFERENCE_DEPTH:
            return UNRESOLVED_CYCLE
        entry = self.entries.get(resource_id)
        if entry is None:
            return UNRESOLVED_MISSING
        first_reason: str | None = None
        for candidate in _reachable(entry.values, min_sdk):
            reason = self._collect(candidate, min_sdk, out, visiting | {resource_id}, depth + 1)
            first_reason = first_reason or reason
        return first_reason

    def _baseline(self, value: ResValue, min_sdk: int, visiting: set[int], depth: int) -> ResValue | None:
        if value.is_null:
            return ResValue(TYPE_NULL)
        if not value.is_reference:
            return value if value.type not in {TYPE_ATTRIBUTE, TYPE_UNKNOWN} else None
        resource_id = self._reference_id(value)
        if resource_id is None or resource_id in visiting or depth >= MAX_REFERENCE_DEPTH:
            return None
        entry = self.entries.get(resource_id)
        if entry is None:
            return None
        candidate = _baseline_value(entry.values, min_sdk)
        if candidate is None:
            return None
        return self._baseline(candidate, min_sdk, visiting | {resource_id}, depth + 1)


def _is_framework_name(value: ResValue) -> bool:
    match = _AAPT2_NAME_REF.match(value.text or "")
    return bool(match and match.group("package") == "android")


def _version_of(config: str) -> int | None:
    if config == "":
        return 0
    match = _VERSION_ONLY.match(config)
    return int(match.group("level")) if match else None


def _reachable(values: tuple[tuple[str, ResValue], ...], min_sdk: int) -> list[ResValue]:
    version_only = [(level, value) for config, value in values if (level := _version_of(config)) is not None]
    qualified = [value for config, value in values if _version_of(config) is None]
    shadowing = [level for level, _ in version_only if level <= min_sdk]
    floor = max(shadowing) if shadowing else None
    kept = [value for level, value in version_only if level > min_sdk or level == floor]
    return kept + qualified


def _baseline_value(values: tuple[tuple[str, ResValue], ...], min_sdk: int) -> ResValue | None:
    candidates = [(level, value) for config, value in values if (level := _version_of(config)) is not None and level <= min_sdk]
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


def parse_resource_dump(lines: Iterable[str], dialect: str) -> ResourceTable:
    """Parse a resource dump given as lines (a string's splitlines() or a process's stdout)."""
    if dialect == DIALECT_AAPT:
        return _parse_aapt(lines)
    if dialect == DIALECT_AAPT2:
        return _parse_aapt2(lines)
    raise ValueError(f"unsupported resource dump dialect: {dialect}")


def _parse_aapt(lines: Iterable[str]) -> ResourceTable:
    # Dumps of large apps exceed a million lines, mostly bag items; cheap prefix
    # checks keep regexes off every line that cannot be a config or simple entry.
    pending: dict[int, tuple[str, str, list[tuple[str, ResValue]]]] = {}
    config = ""
    awaiting_string: list[tuple[str, ResValue]] | None = None
    for line in lines:
        body = line.lstrip()
        if awaiting_string is not None:
            text = None
            if body.startswith("(string"):
                # The quoted value always runs to the end of the line, so slicing is exact.
                content = body.rstrip("\n")
                first, last = content.find('"'), content.rfind('"')
                if 0 <= first < last:
                    text = unescape_aapt(content[first + 1 : last])
            awaiting_string.append((config, ResValue(type=TYPE_STRING, text=text) if text is not None else ResValue(type=TYPE_UNKNOWN)))
            awaiting_string = None
            if body.startswith("(string"):
                continue
        if body.startswith("resource 0x"):
            entry_match = _AAPT_ENTRY.match(line)
            if not entry_match:
                continue
            resource_id = int(entry_match.group("id"), 16)
            slot = pending.setdefault(resource_id, (entry_match.group("type"), entry_match.group("name"), []))
            value_type = int(entry_match.group("t"), 16)
            if value_type == TYPE_STRING:
                awaiting_string = slot[2]
            else:
                slot[2].append((config, ResValue(type=value_type, data=int(entry_match.group("d"), 16))))
        elif body.startswith("config "):
            config_match = _AAPT_CONFIG.match(line.rstrip("\n"))
            if config_match:
                config = "" if config_match.group("config") == "(default)" else config_match.group("config")
    if awaiting_string is not None:
        awaiting_string.append((config, ResValue(type=TYPE_UNKNOWN)))

    table = ResourceTable()
    for resource_id, (type_name, entry_name, values) in pending.items():
        table.add(ResourceEntry(resource_id, type_name, entry_name, tuple(values)))
    return table


def _parse_aapt2(lines: Iterable[str]) -> ResourceTable:
    table = ResourceTable()
    current: tuple[int, str, str] | None = None
    entry_indent = -1
    value_indent: int | None = None
    values: list[tuple[str, ResValue]] = []

    def flush() -> None:
        if current is not None and values:
            table.add(ResourceEntry(current[0], current[1], current[2], tuple(values)))

    for line in lines:
        body = line.lstrip()
        if body.startswith("resource 0x"):
            entry_match = _AAPT2_ENTRY.match(line)
            if entry_match:
                flush()
                current = (int(entry_match.group("id"), 16), entry_match.group("type"), entry_match.group("name"))
                entry_indent = len(entry_match.group("indent"))
                value_indent = None
                values = []
                continue
        if current is None or not body:
            continue
        indent = len(line) - len(body)
        if indent <= entry_indent:
            flush()
            current = None
            continue
        if not body.startswith("("):
            continue
        value_match = _AAPT2_VALUE.match(line.rstrip("\n"))
        if not value_match:
            continue
        # Bag entries nest further lines under the value line; only the first level holds values.
        if value_indent is None:
            value_indent = indent
        if indent != value_indent:
            continue
        values.append((value_match.group("config"), _parse_aapt2_value(value_match.group("value"))))
    flush()
    return table


def _parse_aapt2_value(text: str) -> ResValue:
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return ResValue(type=TYPE_STRING, text=text[1:-1])
    file_match = _AAPT2_FILE.match(text)
    if file_match:
        return ResValue(type=TYPE_STRING, text=file_match.group("path"))
    if text in {"true", "false"}:
        return ResValue(type=TYPE_INT_BOOLEAN, data=0xFFFFFFFF if text == "true" else 0)
    id_ref = _AAPT2_ID_REF.match(text)
    if id_ref:
        kind = TYPE_REFERENCE if id_ref.group(1) == "@" else TYPE_ATTRIBUTE
        return ResValue(type=kind, data=int(id_ref.group(2), 16))
    if _AAPT2_NAME_REF.match(text):
        return ResValue(type=TYPE_REFERENCE, text=text)
    for pattern, kind in _AAPT2_LITERALS:
        if pattern.match(text):
            if kind == TYPE_INT_HEX:
                return ResValue(type=kind, data=int(text, 16) & 0xFFFFFFFF)
            if kind == TYPE_INT_DEC:
                return ResValue(type=kind, data=int(text) & 0xFFFFFFFF)
            return ResValue(type=kind, text=text)
    return ResValue(type=TYPE_UNKNOWN, text=text)
