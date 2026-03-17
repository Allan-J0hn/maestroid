from __future__ import annotations

from dataclasses import dataclass

from maestroid.analysis.bundle import AnalysisBundle
from maestroid.detectors.base import DetectorFamily
from maestroid.detectors.contracts import DetectorMatchBase
from maestroid.detectors.registry import DetectorRegistry


@dataclass(frozen=True)
class DetectorExecution:
    family: DetectorFamily
    detector_count: int
    matches: tuple[DetectorMatchBase, ...]


class DetectorRuntime:
    def __init__(self, registry: DetectorRegistry) -> None:
        self.registry = registry

    def run_family(self, bundle: AnalysisBundle, family: DetectorFamily) -> DetectorExecution:
        matches: list[DetectorMatchBase] = []
        detectors = self.registry.by_family(family)
        for detector in detectors:
            matches.extend(detector.run(bundle))
        return DetectorExecution(
            family=family,
            detector_count=len(detectors),
            matches=tuple(matches),
        )

    def run_all(self, bundle: AnalysisBundle) -> tuple[DetectorExecution, ...]:
        executions: list[DetectorExecution] = []
        for family in DetectorFamily:
            execution = self.run_family(bundle, family)
            if execution.detector_count == 0:
                continue
            executions.append(execution)
        return tuple(executions)