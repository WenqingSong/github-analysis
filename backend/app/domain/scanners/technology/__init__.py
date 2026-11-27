"""Technology detection package (BE-03).

Import path for assembly (BE-09)::

    from app.domain.scanners.technology import DefaultTechnologyDetector

    detector = DefaultTechnologyDetector()
    profile = detector.detect(inventory, reader)
"""

from app.domain.scanners.technology.detector import DETECTOR_VERSION, DefaultTechnologyDetector
from app.domain.scanners.technology.manifests import ParsedManifest, parse_manifest

__all__ = [
    "DETECTOR_VERSION",
    "DefaultTechnologyDetector",
    "ParsedManifest",
    "parse_manifest",
]
