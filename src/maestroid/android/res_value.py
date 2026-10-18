"""Typed Android resource values as printed by aapt/aapt2.

Type codes and coercion rules mirror the Android framework (``Res_value`` in
ResourceTypes.h, ``TypedArray.getBoolean`` and ``XmlUtils.convertValueToBoolean``),
so that manifest semantics computed here match what PackageManager would compute.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_DYNAMIC_ATTRIBUTE = 0x08
TYPE_FIRST_INT = 0x10
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_INT_COLOR_ARGB8 = 0x1C
TYPE_LAST_INT = 0x1F
# Not an Android type: the printed value could not be classified.
TYPE_UNKNOWN = -1

# PackageParser treats a non-numeric targetSdkVersion (a preview codename) as CUR_DEVELOPMENT.
SDK_CUR_DEVELOPMENT = 10000

_REFERENCE_TYPES = {TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE}
_ATTRIBUTE_TYPES = {TYPE_ATTRIBUTE, TYPE_DYNAMIC_ATTRIBUTE}
_NUMERIC = re.compile(r"^-?\d+$")


@dataclass(frozen=True)
class ResValue:
    """One attribute or resource value.

    ``data`` holds the 32-bit payload for primitives and the resource ID for
    references (None when a reference is only known by name). ``text`` holds the
    decoded string for TYPE_STRING, the symbolic name of a by-name reference, or
    the literal as printed for anything else.
    """

    type: int
    data: int | None = None
    text: str | None = None
    raw: str | None = None

    @property
    def is_reference(self) -> bool:
        return self.type in _REFERENCE_TYPES

    @property
    def is_null(self) -> bool:
        # "@null" compiles to a reference with ID 0, which the framework reads as no value.
        return self.type == TYPE_NULL or (self.is_reference and self.data == 0)

    def display(self) -> str:
        if self.type == TYPE_STRING:
            return self.text or ""
        if self.is_reference:
            return self.text if self.text else f"@0x{(self.data or 0):08x}"
        if self.type in _ATTRIBUTE_TYPES:
            return self.text if self.text else f"?0x{(self.data or 0):08x}"
        if self.type == TYPE_INT_BOOLEAN:
            return "true" if self.data else "false"
        if self.type == TYPE_INT_DEC and self.data is not None:
            return str(_signed32(self.data))
        if self.type == TYPE_INT_HEX and self.data is not None:
            return f"0x{self.data:08x}"
        return self.text if self.text is not None else f"(type 0x{self.type:02x})0x{(self.data or 0):08x}"


def string_value(text: str, raw: str | None = None) -> ResValue:
    return ResValue(type=TYPE_STRING, text=text, raw=raw)


def coerce_bool(value: ResValue) -> bool | None:
    """Boolean as TypedArray.getBoolean would return it; None means "use the default".

    The value must already be resolved (not a reference). Theme attributes
    cannot be resolved for manifest attributes, so they also yield None.
    """
    if value.is_null or value.is_reference or value.type in _ATTRIBUTE_TYPES or value.type == TYPE_UNKNOWN:
        return None
    if TYPE_FIRST_INT <= value.type <= TYPE_LAST_INT:
        return (value.data or 0) != 0
    if value.type == TYPE_STRING:
        text = value.text or ""
        if not text:
            return None
        return text in {"1", "true", "TRUE"}
    # Floats, dimensions and fractions coerce to strings such as "1.0" that never
    # equal "1"/"true"/"TRUE", so the framework reads them as false.
    return False


def coerce_int(value: ResValue) -> int | None:
    if value.is_null or value.is_reference:
        return None
    if TYPE_FIRST_INT <= value.type <= TYPE_LAST_INT and value.data is not None:
        return _signed32(value.data)
    if value.type == TYPE_STRING and value.text is not None:
        text = value.text.strip()
        return int(text) if _NUMERIC.match(text) else None
    return None


def coerce_sdk_version(value: ResValue) -> int | None:
    """minSdkVersion/targetSdkVersion: numeric, or a preview codename string."""
    number = coerce_int(value)
    if number is not None:
        return number
    if value.type == TYPE_STRING and (value.text or "").strip():
        return SDK_CUR_DEVELOPMENT
    return None


def coerce_str(value: ResValue) -> str | None:
    if value.is_null or value.is_reference or value.type in _ATTRIBUTE_TYPES:
        return None
    if value.type == TYPE_STRING:
        return value.text
    return value.display()


def _signed32(data: int) -> int:
    data &= 0xFFFFFFFF
    return data - 0x100000000 if data & 0x80000000 else data
