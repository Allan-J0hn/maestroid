from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, Sequence

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.contracts import DetectorMatchBase


class DetectorFamily(str, Enum):
    MANIFEST = "manifest"
    PATTERNS = "patterns"
    API_MISUSE = "api_misuse"
    SECRETS = "secrets"
    DATAFLOW = "dataflow"
    CORRELATION = "correlation"
    SDK = "sdk"


@dataclass(frozen=True)
class DetectorMeta:
    detector_id: str
    family: DetectorFamily
    version: str
    description: str
    enabled_by_default: bool = True


class RunnableDetector(Protocol):
    meta: DetectorMeta

    def run(self, bundle: AnalysisBundle) -> Sequence[DetectorMatchBase]:
        ...