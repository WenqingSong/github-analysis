"""Derivation of the frozen :class:`ScanPolicy` from server configuration.

Every resource limit used by the snapshot pipeline comes from here, so the
100 MB / 500 MB / 20 000 files / 2 MB values are never duplicated in this
package (see CONTRACTS.md §9 and ``app/core/limits.py``).
"""

from __future__ import annotations

from app.core.config import Settings
from app.core.limits import (
    DEFAULT_EXCLUDED_PATTERNS,
    MAX_CONCURRENT_SCANS_HARD_LIMIT,
    MAX_INVENTORY_FILES_HARD_LIMIT,
    MAX_TEXT_BYTES_PER_FILE,
)
from app.core.versions import SCAN_POLICY_VERSION
from app.domain.models.scanning import ScanPolicy


def scan_policy_from_settings(settings: Settings) -> ScanPolicy:
    """Build the scan policy snapshot for one process configuration."""
    max_file_bytes = settings.scan_max_file_bytes
    return ScanPolicy(
        version=SCAN_POLICY_VERSION,
        max_archive_bytes=settings.scan_max_archive_bytes,
        max_extracted_bytes=settings.scan_max_extracted_bytes,
        max_files=min(settings.scan_max_files, MAX_INVENTORY_FILES_HARD_LIMIT),
        max_file_bytes=max_file_bytes,
        # Same projection as the orchestration layer (BE-07) so that the index
        # and the scan policy always agree on what "trimmed for reading" means.
        max_text_bytes=min(MAX_TEXT_BYTES_PER_FILE, max_file_bytes),
        timeout_seconds=settings.scan_timeout_seconds,
        max_concurrent=min(settings.scan_max_concurrent, MAX_CONCURRENT_SCANS_HARD_LIMIT),
        max_queued=settings.scan_max_queued,
        excluded_patterns=DEFAULT_EXCLUDED_PATTERNS,
    )


__all__ = ["scan_policy_from_settings"]
