"""Resource limits are derived from configuration, never re-hardcoded (spec §5.3)."""

from __future__ import annotations

from app.core.config import Settings
from app.core.limits import MAX_INVENTORY_FILES_HARD_LIMIT, MAX_TEXT_BYTES_PER_FILE
from app.domain.models.scanning import ScanPolicy
from app.infrastructure.storage.policy import scan_policy_from_settings
from tests.factories.builders import make_scan_policy


def test_policy_projects_the_contract_limits_from_settings(settings: Settings) -> None:
    policy = scan_policy_from_settings(settings)

    assert isinstance(policy, ScanPolicy)
    assert policy.max_archive_bytes == 100 * 1024 * 1024
    assert policy.max_extracted_bytes == 500 * 1024 * 1024
    assert policy.max_files == 20000
    assert policy.max_file_bytes == 2 * 1024 * 1024
    assert policy.max_text_bytes == MAX_TEXT_BYTES_PER_FILE
    assert policy.max_text_bytes <= policy.max_file_bytes
    assert policy.timeout_seconds == 180
    assert policy.max_concurrent == 3
    assert policy.max_queued == 20
    assert ".git/" in policy.excluded_patterns
    assert "node_modules/" in policy.excluded_patterns


def test_policy_follows_settings_overrides(settings_factory) -> None:
    settings: Settings = settings_factory(
        scan_max_archive_mb=4,
        scan_max_extracted_mb=8,
        scan_max_files=50,
        scan_max_file_mb=0.5,
        scan_timeout_seconds=30,
        scan_max_concurrent=2,
    )

    policy = scan_policy_from_settings(settings)

    assert policy.max_archive_bytes == 4 * 1024 * 1024
    assert policy.max_extracted_bytes == 8 * 1024 * 1024
    assert policy.max_files == 50
    assert policy.max_file_bytes == 512 * 1024
    assert policy.max_text_bytes == 512 * 1024
    assert policy.timeout_seconds == 30
    assert policy.max_concurrent == 2


def test_policy_accepts_the_hard_inventory_limit_boundary(settings_factory) -> None:
    settings: Settings = settings_factory(scan_max_files=MAX_INVENTORY_FILES_HARD_LIMIT)

    policy = scan_policy_from_settings(settings)

    assert policy.max_files == MAX_INVENTORY_FILES_HARD_LIMIT


def test_policy_matches_the_shared_test_factory_defaults(settings: Settings) -> None:
    """The factory and the derivation must not drift apart."""
    derived = scan_policy_from_settings(settings)
    factory = make_scan_policy()

    assert derived.max_archive_bytes == factory.max_archive_bytes
    assert derived.max_extracted_bytes == factory.max_extracted_bytes
    assert derived.max_files == factory.max_files
    assert derived.max_file_bytes == factory.max_file_bytes
    assert derived.max_text_bytes == factory.max_text_bytes
    assert derived.timeout_seconds == factory.timeout_seconds
    assert derived.max_concurrent == factory.max_concurrent
    assert derived.max_queued == factory.max_queued
    # The factory narrows the exclusion list on purpose; every pattern it uses
    # must be part of the production list so tests never hide a real exclusion.
    assert set(factory.excluded_patterns) <= set(derived.excluded_patterns)
