"""Engineering completeness scanner (BE-03).

Import path for assembly (BE-09)::

    from app.domain.scanners.completeness import CompletenessScanner

    scanner = CompletenessScanner()          # scanner_id="completeness"
    result = scanner.scan(context)           # RiskCategory.COMPLETENESS
"""

from app.domain.scanners.completeness.scanner import (
    SCANNER_ID,
    SCANNER_VERSION,
    CompletenessScanner,
)

__all__ = ["SCANNER_ID", "SCANNER_VERSION", "CompletenessScanner"]
