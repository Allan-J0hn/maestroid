"""Parser for `aapt dump xmltree` and `aapt2 dump xmltree` output.

Android resolves framework attributes in binary XML by resource ID, never by the
attribute name string. Protected and obfuscated APKs exploit this by blanking or
renaming attribute names while keeping the IDs, so this parser binds every
attribute that carries a framework resource ID to its canonical name from
FRAMEWORK_ATTR_NAMES and treats the printed name as untrusted. Attributes that
use an android-looking name without a resource ID are invisible to the
framework and are kept apart from the bound attributes.

Dialect differences handled here:
- aapt prints primitives as ``(type 0xTT)0xDDDDDDDD`` and escapes ``\\``, ``"``
  and newlines inside quoted strings.
- aapt2 prints primitives decoded (``true``, ``34``, ``0x00000002``), prints the
  namespace URI instead of the prefix, and does not escape quoted strings.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from maestroid.android.framework_attrs import FRAMEWORK_ATTR_NAMES
from maestroid.android.res_value import (
    TYPE_ATTRIBUTE,
    TYPE_DIMENSION,
    TYPE_FLOAT,
    TYPE_FRACTION,
    TYPE_INT_BOOLEAN,
    TYPE_INT_COLOR_ARGB8,
    TYPE_INT_DEC,
    TYPE_INT_HEX,
    TYPE_REFERENCE,
    TYPE_STRING,
    TYPE_UNKNOWN,
    ResValue,
)

ANDROID_NS = "http://schemas.android.com/apk/res/android"
DIALECT_AAPT = "aapt"
DIALECT_AAPT2 = "aapt2"
MAX_UNPARSED_SAMPLES = 5

_NAMESPACE = re.compile(r"^\s*N: (?P<prefix>[^=\s]+)=(?P<uri>\S+)")
_ELEMENT = re.compile(r"^(?P<indent>\s*)E: (?P<tag>\S+)(?: \(line=(?P<line>\d+)\))?\s*$")
_ATTRIBUTE = re.compile(r"^\s*A: (?P<name>[^=(]*?)(?:\((?P<resid>0x[0-9a-fA-F]{8})\))?=(?P<value>.*)$")
# Text nodes: aapt prints "C:" lines, aapt2 prints "T:" lines.
_IGNORED_PREFIXES = ("C: ", "T: ")
_RAW_SUFFIX = ' (Raw: "'
_AAPT_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)
_AAPT_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
_TYPED = re.compile(r"^\(type (0x[0-9a-fA-F]+)\)(0x[0-9a-fA-F]+)")
_ID_REF = re.compile(r"^([@?])(0x[0-9a-fA-F]+)")
_AAPT2_LITERALS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"^0x[0-9a-fA-F]+$"), TYPE_INT_HEX),
    (re.compile(r"^-?\d+$"), TYPE_INT_DEC),
    (re.compile(r"^-?\d+\.\d+(?:[eE][-+]?\d+)?$"), TYPE_FLOAT),
    (re.compile(r"^-?\d+(?:\.\d+)?(?:px|dp|dip|sp|pt|in|mm)$"), TYPE_DIMENSION),
    (re.compile(r"^-?\d+(?:\.\d+)?%p?$"), TYPE_FRACTION),
    (re.compile(r"^#[0-9a-fA-F]{3,8}$"), TYPE_INT_COLOR_ARGB8),
)


@dataclass(frozen=True)
class XmlAttribute:
    name: str
    printed_name: str
    resource_id: int | None
    value: ResValue


@dataclass
class XmlElement:
    tag: str
    line: int | None = None
    # Framework attributes bound by resource ID, keyed by canonical local name ("exported").
    android: dict[str, XmlAttribute] = field(default_factory=dict)
    # Everything else, keyed by printed name ("package", "platformBuildVersionCode").
    other: dict[str, XmlAttribute] = field(default_factory=dict)
    children: list["XmlElement"] = field(default_factory=list)

    def attr(self, local_name: str) -> ResValue | None:
        attribute = self.android.get(local_name)
        return attribute.value if attribute else None

    def plain_attr(self, name: str) -> ResValue | None:
        attribute = self.other.get(name)
        return attribute.value if attribute else None

    def child(self, tag: str) -> "XmlElement | None":
        return next((item for item in self.children if item.tag == tag), None)

    def children_of(self, *tags: str) -> list["XmlElement"]:
        return [item for item in self.children if item.tag in tags]


@dataclass
class XmlTreeStats:
    # Framework attribute whose printed name is blank (name string stripped).
    stripped_attribute_names: int = 0
    # Framework attribute whose printed name disagrees with its resource ID.
    mismatched_attribute_names: int = 0
    # android-looking attribute with no resource ID, which the framework ignores.
    unbound_android_attributes: int = 0
    # Repeated resource ID on one element; the first occurrence wins.
    duplicate_attributes: int = 0
    unparsed_lines: int = 0
    unparsed_values: int = 0
    unparsed_samples: list[str] = field(default_factory=list)

    def note_unparsed(self, line: str) -> None:
        self.unparsed_lines += 1
        if len(self.unparsed_samples) < MAX_UNPARSED_SAMPLES:
            self.unparsed_samples.append(line.strip()[:200])

    def anomalies(self) -> dict[str, int]:
        return {
            "stripped_attribute_names": self.stripped_attribute_names,
            "mismatched_attribute_names": self.mismatched_attribute_names,
            "unbound_android_attributes": self.unbound_android_attributes,
            "duplicate_attributes": self.duplicate_attributes,
        }


@dataclass
class XmlTreeDocument:
    root: XmlElement
    dialect: str
    stats: XmlTreeStats

    @property
    def manifest(self) -> XmlElement | None:
        return self.root.child("manifest")


def detect_dialect(text: str) -> str:
    for line in text.splitlines():
        match = _ATTRIBUTE.match(line)
        if not match:
            continue
        if match.group("name").startswith(ANDROID_NS):
            return DIALECT_AAPT2
        value = match.group("value")
        if _TYPED.match(value):
            return DIALECT_AAPT
        if value in {"true", "false"} or _AAPT2_LITERALS[1][0].match(value):
            return DIALECT_AAPT2
    return DIALECT_AAPT


def parse_xmltree(text: str, dialect: str) -> XmlTreeDocument:
    if dialect not in {DIALECT_AAPT, DIALECT_AAPT2}:
        raise ValueError(f"unsupported xmltree dialect: {dialect}")
    stats = XmlTreeStats()
    root = XmlElement(tag="#document")
    stack: list[tuple[int, XmlElement]] = [(-1, root)]
    # aapt2 prints namespace URIs where aapt prints the declared prefix; map both to the prefix.
    prefixes: dict[str, str] = {ANDROID_NS: "android"}

    for line in text.splitlines():
        if not line.strip():
            continue
        namespace_match = _NAMESPACE.match(line)
        if namespace_match:
            prefixes.setdefault(namespace_match.group("uri"), namespace_match.group("prefix"))
            continue
        element_match = _ELEMENT.match(line)
        if element_match:
            indent = len(element_match.group("indent"))
            line_number = element_match.group("line")
            tag = _apply_prefix(element_match.group("tag"), prefixes)
            element = XmlElement(tag=tag, line=int(line_number) if line_number else None)
            while len(stack) > 1 and indent <= stack[-1][0]:
                stack.pop()
            stack[-1][1].children.append(element)
            stack.append((indent, element))
            continue

        attribute_match = _ATTRIBUTE.match(line)
        if attribute_match:
            if len(stack) == 1:
                stats.note_unparsed(line)
                continue
            _bind_attribute(stack[-1][1], attribute_match, dialect, stats, prefixes)
            continue

        if not line.lstrip().startswith(_IGNORED_PREFIXES):
            stats.note_unparsed(line)

    return XmlTreeDocument(root=root, dialect=dialect, stats=stats)


def _bind_attribute(
    element: XmlElement,
    match: re.Match[str],
    dialect: str,
    stats: XmlTreeStats,
    prefixes: dict[str, str],
) -> None:
    printed_name = match.group("name")
    resid_text = match.group("resid")
    resource_id = int(resid_text, 16) if resid_text else None
    value = parse_value(match.group("value"), dialect)
    if value.type == TYPE_UNKNOWN:
        stats.unparsed_values += 1

    namespace, local = _split_printed_name(printed_name)
    canonical = FRAMEWORK_ATTR_NAMES.get(resource_id) if resource_id is not None else None
    if canonical is not None:
        if not local:
            stats.stripped_attribute_names += 1
        elif local != canonical:
            stats.mismatched_attribute_names += 1
        if canonical in element.android:
            stats.duplicate_attributes += 1
            return
        element.android[canonical] = XmlAttribute(
            name=f"android:{canonical}", printed_name=printed_name, resource_id=resource_id, value=value
        )
        return

    if resource_id is None and namespace in {"android", ANDROID_NS}:
        stats.unbound_android_attributes += 1
    key = _apply_prefix(printed_name, prefixes)
    if key not in element.other:
        element.other[key] = XmlAttribute(name=key, printed_name=printed_name, resource_id=resource_id, value=value)


def _apply_prefix(name: str, prefixes: dict[str, str]) -> str:
    namespace, local = _split_printed_name(name)
    prefix = prefixes.get(namespace)
    return f"{prefix}:{local}" if prefix else name


def _split_printed_name(printed_name: str) -> tuple[str, str]:
    # The namespace may be a prefix ("android") or a URI containing colons, so split on the last one.
    if ":" not in printed_name:
        return "", printed_name
    namespace, local = printed_name.rsplit(":", 1)
    return namespace, local


def parse_value(text: str, dialect: str) -> ResValue:
    if text.startswith('"'):
        return _parse_quoted(text, dialect)

    literal, raw = _strip_raw_suffix(text)
    id_ref = _ID_REF.match(literal)
    if id_ref and id_ref.end() == len(literal):
        kind = TYPE_REFERENCE if id_ref.group(1) == "@" else TYPE_ATTRIBUTE
        return ResValue(type=kind, data=int(id_ref.group(2), 16), raw=raw)

    if dialect == DIALECT_AAPT:
        typed = _TYPED.match(literal)
        if typed and typed.end() == len(literal):
            return ResValue(type=int(typed.group(1), 16), data=int(typed.group(2), 16) & 0xFFFFFFFF, raw=raw)
        return ResValue(type=TYPE_UNKNOWN, text=text)

    if literal in {"true", "false"}:
        return ResValue(type=TYPE_INT_BOOLEAN, data=0xFFFFFFFF if literal == "true" else 0, raw=raw)
    for pattern, kind in _AAPT2_LITERALS:
        if not pattern.match(literal):
            continue
        if kind == TYPE_INT_HEX:
            return ResValue(type=kind, data=int(literal, 16) & 0xFFFFFFFF, raw=raw)
        if kind == TYPE_INT_DEC:
            return ResValue(type=kind, data=int(literal) & 0xFFFFFFFF, raw=raw)
        return ResValue(type=kind, text=literal, raw=raw)
    return ResValue(type=TYPE_UNKNOWN, text=text)


def _parse_quoted(text: str, dialect: str) -> ResValue:
    if dialect == DIALECT_AAPT:
        value, end = read_aapt_quoted(text, 0)
        if value is None:
            return ResValue(type=TYPE_UNKNOWN, text=text)
        rest = text[end:]
        if not rest:
            return ResValue(type=TYPE_STRING, text=value)
        if rest.startswith(_RAW_SUFFIX[:-1]) and rest.endswith(")"):
            raw, raw_end = read_aapt_quoted(rest, len(_RAW_SUFFIX) - 1)
            if raw is not None and raw_end == len(rest) - 1:
                return ResValue(type=TYPE_STRING, text=value, raw=raw)
        return ResValue(type=TYPE_UNKNOWN, text=text)

    # aapt2 does not escape quotes, so a Raw suffix is located by requiring the
    # typed and raw halves to agree, falling back to the last suffix marker.
    if text.endswith('")') and _RAW_SUFFIX in text:
        candidates = [index for index in _find_all(text, _RAW_SUFFIX) if text[index - 1] == '"']
        for index in candidates:
            if text[1 : index - 1] == text[index + len(_RAW_SUFFIX) : -2]:
                return ResValue(type=TYPE_STRING, text=text[1 : index - 1], raw=text[index + len(_RAW_SUFFIX) : -2])
        if candidates:
            index = candidates[-1]
            return ResValue(type=TYPE_STRING, text=text[1 : index - 1], raw=text[index + len(_RAW_SUFFIX) : -2])
    if len(text) >= 2 and text.endswith('"'):
        return ResValue(type=TYPE_STRING, text=text[1:-1])
    return ResValue(type=TYPE_UNKNOWN, text=text)


def read_aapt_quoted(text: str, start: int) -> tuple[str | None, int]:
    """Read a quoted string as escaped by aapt's normalizeForOutput, starting at text[start] == '"'.

    Returns the decoded string and the index just past the closing quote.
    """
    match = _AAPT_QUOTED.match(text, start)
    if not match:
        return None, start
    return unescape_aapt(match.group(1)), match.end()


def unescape_aapt(text: str) -> str:
    """Undo aapt's normalizeForOutput, which escapes backslash, double quote and newline."""
    if "\\" not in text:
        return text
    return _AAPT_ESCAPE.sub(lambda match: "\n" if match.group(1) == "n" else match.group(1), text)


def _strip_raw_suffix(text: str) -> tuple[str, str | None]:
    index = text.find(_RAW_SUFFIX)
    if index == -1 or not text.endswith('")'):
        return text, None
    return text[:index], text[index + len(_RAW_SUFFIX) : -2]


def _find_all(text: str, needle: str) -> list[int]:
    indexes: list[int] = []
    start = text.find(needle)
    while start != -1:
        indexes.append(start)
        start = text.find(needle, start + 1)
    return indexes


_DECODED_REF = re.compile(r"^@ref/(0x[0-9a-fA-F]+)$")
_FRAMEWORK_ATTR_IDS = {name: resid for resid, name in FRAMEWORK_ATTR_NAMES.items()}


def parse_decoded_manifest_xml(text: str) -> XmlTreeDocument | None:
    """Build a document from decoded manifest XML (``apkanalyzer manifest print``).

    Decoded XML carries no resource IDs, so attributes are bound by name and
    obfuscated names cannot be recovered; manifests with stripped names are
    printed as malformed XML (``="value"``), which yields None.
    """
    try:
        root_xml = ET.fromstring(text)
    except ET.ParseError:
        return None
    stats = XmlTreeStats()
    root = XmlElement(tag="#document")
    root.children.append(_convert_decoded(root_xml))
    return XmlTreeDocument(root=root, dialect="decoded-xml", stats=stats)


def _convert_decoded(source: ET.Element) -> XmlElement:
    element = XmlElement(tag=_local_tag(source.tag))
    for key, text in source.attrib.items():
        value = _decoded_value(text)
        if key.startswith("{"):
            namespace, local = key[1:].split("}", 1)
        else:
            namespace, local = "", key
        if namespace == ANDROID_NS and local in _FRAMEWORK_ATTR_IDS:
            element.android.setdefault(
                local,
                XmlAttribute(name=f"android:{local}", printed_name=f"android:{local}", resource_id=None, value=value),
            )
            continue
        name = f"android:{local}" if namespace == ANDROID_NS else local
        element.other.setdefault(name, XmlAttribute(name=name, printed_name=name, resource_id=None, value=value))
    element.children = [_convert_decoded(child) for child in source]
    return element


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[1] if tag.startswith("{") else tag


def _decoded_value(text: str) -> ResValue:
    reference = _DECODED_REF.match(text)
    if reference:
        return ResValue(type=TYPE_REFERENCE, data=int(reference.group(1), 16))
    if text.startswith("@") and "/" in text:
        return ResValue(type=TYPE_REFERENCE, text=text)
    if text in {"true", "false"}:
        return ResValue(type=TYPE_INT_BOOLEAN, data=0xFFFFFFFF if text == "true" else 0)
    if _AAPT2_LITERALS[0][0].match(text):
        return ResValue(type=TYPE_INT_HEX, data=int(text, 16) & 0xFFFFFFFF)
    if _AAPT2_LITERALS[1][0].match(text):
        return ResValue(type=TYPE_INT_DEC, data=int(text) & 0xFFFFFFFF)
    return ResValue(type=TYPE_STRING, text=text)
