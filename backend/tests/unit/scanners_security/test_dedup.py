"""Cross-engine de-duplication (custom rules ↔ Gitleaks)."""

from __future__ import annotations

import pytest

from app.domain.enums import FindingSource, Severity
from app.domain.scanners.security.dedup import merge_engine_hits
from app.domain.scanners.security.rules import SEC_010_GITLEAKS
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    GITHUB_TOKEN,
    OPENAI_KEY,
    PRIVATE_KEY_FILE,
    REDACTOR,
    accumulator_for,
    engine_hit,
)

pytestmark = pytest.mark.unit


def test_same_secret_is_merged_and_keeps_both_sources() -> None:
    accumulator = accumulator_for(f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"')
    standalone, report = merge_engine_hits([accumulator], [engine_hit()])

    assert standalone == []
    assert report.merged == 1
    assert accumulator.sources == {FindingSource.CUSTOM_RULE, FindingSource.GITLEAKS}
    finding = accumulator.build(REDACTOR)
    assert set(finding.sources) == {FindingSource.CUSTOM_RULE, FindingSource.GITLEAKS}
    assert finding.occurrence_count == 1
    assert len(finding.evidence) == 1
    assert finding.rule_id == "SEC-003"


def test_merged_fingerprint_equals_the_custom_only_fingerprint() -> None:
    accumulator = accumulator_for(f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"')
    before = accumulator.build(REDACTOR).fingerprint
    merge_engine_hits([accumulator], [engine_hit()])
    after = accumulator.build(REDACTOR).fingerprint
    assert before == after


def test_positional_correlation_when_the_engine_hash_is_not_available() -> None:
    accumulator = accumulator_for(f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"')
    hit = engine_hit(secret="some-other-value")
    standalone, report = merge_engine_hits([accumulator], [hit])

    assert report.merged == 1
    assert standalone == []
    assert FindingSource.GITLEAKS in accumulator.sources


def test_generic_api_key_corroborates_the_only_candidate_on_the_line() -> None:
    accumulator = accumulator_for(f'OPENAI_API_KEY = "{OPENAI_KEY}"')
    hit = engine_hit(
        rule_id="generic-api-key",
        family="generic-api-key",
        secret="unrecoverable-value",
    )
    standalone, report = merge_engine_hits([accumulator], [hit])

    assert report.merged == 1
    assert standalone == []
    assert accumulator.rule_id == "SEC-001"
    assert FindingSource.GITLEAKS in accumulator.sources


def test_engine_only_match_becomes_sec_010() -> None:
    hit = engine_hit(secret=AWS_ACCESS_KEY)
    standalone, report = merge_engine_hits([], [hit])

    assert report.unmatched == 1
    assert len(standalone) == 1
    finding = standalone[0].build(REDACTOR)
    assert finding.rule_id == SEC_010_GITLEAKS
    assert finding.sources == (FindingSource.GITLEAKS,)
    assert finding.occurrence_count == 1
    assert len(finding.fingerprint) == 32


def test_two_engine_hits_for_the_same_value_merge_into_one_finding() -> None:
    first = engine_hit(line=1)
    second = engine_hit(line=9)
    standalone, report = merge_engine_hits([], [first, second])

    assert report.unmatched == 1
    assert report.merged == 1
    assert len(standalone) == 1
    finding = standalone[0].build(REDACTOR)
    assert finding.occurrence_count == 2
    assert {evidence.start_line for evidence in finding.evidence} == {1, 9}


def test_different_secrets_in_the_same_file_are_not_merged() -> None:
    text = f'A = "{AWS_ACCESS_KEY}"\nB = "{GITHUB_TOKEN}"\n'
    aws = accumulator_for(text, index=0)
    github = accumulator_for(text, index=1)
    assert aws.evidence[0].start_line == 1
    assert github.evidence[0].start_line == 2

    standalone, report = merge_engine_hits([aws, github], [engine_hit(line=1)])

    assert report.merged == 1
    assert standalone == []
    assert FindingSource.GITLEAKS in aws.sources
    assert FindingSource.GITLEAKS not in github.sources


def test_two_candidates_on_one_line_are_ambiguous_for_generic_hits() -> None:
    line = f'a = "{AWS_ACCESS_KEY}"; b = "{GITHUB_TOKEN}"'
    first = accumulator_for(line, index=0)
    second = accumulator_for(line, index=1)
    assert first.family != second.family

    standalone, report = merge_engine_hits(
        [first, second],
        [
            engine_hit(
                rule_id="generic-api-key",
                family="generic-api-key",
                secret="unrecoverable",
                line=1,
            )
        ],
    )

    assert report.merged == 0
    assert len(standalone) == 1
    assert FindingSource.GITLEAKS not in first.sources
    assert FindingSource.GITLEAKS not in second.sources


def test_different_files_never_merge() -> None:
    accumulator = accumulator_for(f'A = "{AWS_ACCESS_KEY}"', "app/a.py")
    hit = engine_hit(path="app/b.py")
    standalone, report = merge_engine_hits([accumulator], [hit])

    assert report.merged == 0
    assert len(standalone) == 1
    assert FindingSource.GITLEAKS not in accumulator.sources


def test_private_key_block_hash_is_shared_with_the_engine() -> None:
    accumulator = accumulator_for(PRIVATE_KEY_FILE)
    compact = "".join(PRIVATE_KEY_FILE.split("\n")[1:3])
    hit = engine_hit(
        rule_id="private-key",
        family="private-key",
        secret=compact,
        line=1,
    )
    standalone, report = merge_engine_hits([accumulator], [hit])

    assert report.merged == 1
    assert standalone == []


def test_unknown_engine_rule_keeps_its_own_family() -> None:
    hit = engine_hit(
        rule_id="stripe-access-token",
        family="stripe-access-token",
        secret="sk_live_0123456789abcdef",
        severity=Severity.HIGH,
    )
    standalone, _ = merge_engine_hits([], [hit])
    finding = standalone[0].build(REDACTOR)
    assert standalone[0].family == "stripe-access-token"
    assert finding.rule_id == SEC_010_GITLEAKS
    assert len(finding.fingerprint) == 32


def test_engine_sources_are_deduplicated_and_do_not_double_count() -> None:
    accumulator = accumulator_for(f'A = "{AWS_ACCESS_KEY}"')
    merge_engine_hits([accumulator], [engine_hit(line=1), engine_hit(line=1)])
    finding = accumulator.build(REDACTOR)
    assert finding.sources.count(FindingSource.GITLEAKS) == 1
    assert finding.occurrence_count == 1
    assert len(finding.evidence) == 1


def test_engine_hit_at_a_new_location_adds_an_occurrence() -> None:
    accumulator = accumulator_for(f'A = "{AWS_ACCESS_KEY}"')
    merge_engine_hits([accumulator], [engine_hit(line=7)])
    finding = accumulator.build(REDACTOR)
    assert finding.occurrence_count == 2
    assert {evidence.start_line for evidence in finding.evidence} == {1, 7}
    assert all(evidence.evidence_hash for evidence in finding.evidence)
