from __future__ import annotations

from dataclasses import dataclass, field

from maestroid.detectors.base import DetectorFamily, RunnableDetector


@dataclass
class DetectorRegistry:
    _detectors: dict[DetectorFamily, list[RunnableDetector]] = field(default_factory=dict)

    def register(self, detector: RunnableDetector) -> None:
        self._detectors.setdefault(detector.meta.family, []).append(detector)

    def by_family(self, family: DetectorFamily) -> tuple[RunnableDetector, ...]:
        return tuple(self._detectors.get(family, []))

    def all(self) -> tuple[RunnableDetector, ...]:
        detectors: list[RunnableDetector] = []
        for family in DetectorFamily:
            detectors.extend(self._detectors.get(family, []))
        return tuple(detectors)


def build_default_registry() -> DetectorRegistry:
    from maestroid.detectors.patterns.android_api import AndroidApiPatternDetector

    registry = DetectorRegistry()
    registry.register(AndroidApiPatternDetector())
    return registry