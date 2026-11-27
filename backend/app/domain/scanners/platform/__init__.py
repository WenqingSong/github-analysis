"""Windows / cross-platform compatibility scanner (BE-03).

Import path for assembly (BE-09)::

    from app.domain.scanners.platform import PlatformScanner

    scanner = PlatformScanner()              # scanner_id="platform"
    result = scanner.scan(context)           # RiskCategory.PLATFORM
"""

from app.domain.scanners.platform.scanner import (
    SCANNER_ID,
    SCANNER_VERSION,
    PlatformScanner,
)

__all__ = ["SCANNER_ID", "SCANNER_VERSION", "PlatformScanner"]
