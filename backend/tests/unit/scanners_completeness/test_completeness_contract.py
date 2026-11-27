"""Scanner contract behaviour: statuses, coverage, fingerprints, budgets."""

from __future__ import annotations

from app.domain.enums import Confidence, RiskCategory, RuleStatus, Severity
from app.domain.models.scanning import CancellationToken
from app.domain.ports.scanner import Scanner
from app.domain.scanners.completeness import CompletenessScanner
from app.domain.scanners.completeness.rules import ALL_COMPLETENESS_RULES
from tests.factories.builders import make_rule_config
from tests.unit.scanners_technology.repo_fixture import (
    build_repo,
    context_for,
    findings_for,
    rule_statuses,
)

README = (
    "# Service\n\n## Install\n\n```bash\npip install -r requirements.txt\n```\n\n"
    "## Run\n\n```bash\npython app/main.py\n```\n"
)


def base_files() -> dict[str, str]:
    return {"README.md": README, "requirements.txt": "fastapi\n", "app/main.py": "x = 1\n"}


def test_scanner_implements_frozen_port() -> None:
    scanner = CompletenessScanner()
    assert isinstance(scanner, Scanner)
    assert scanner.scanner_id == "completeness"
    assert scanner.category is RiskCategory.COMPLETENESS
    assert scanner.version == "1.0.0"


def test_every_frozen_rule_is_reported_once_in_order() -> None:
    result = CompletenessScanner().scan(context_for(build_repo(base_files())))
    expected = [definition.rule_id for definition in ALL_COMPLETENESS_RULES]
    assert [rule.rule_id for rule in result.rule_results] == expected
    assert all(rule.category is RiskCategory.COMPLETENESS for rule in result.rule_results)


def test_rule_result_invariants_hold() -> None:
    result = CompletenessScanner().scan(context_for(build_repo({"app/main.py": "x = 1\n"})))
    for rule in result.rule_results:
        if rule.status is RuleStatus.FAIL:
            assert rule.severity is not None
            assert rule.confidence is not None
            assert rule.evidence_count >= 1
        else:
            assert rule.severity is None
            assert rule.confidence is None
        if rule.status is RuleStatus.NOT_EVALUATED:
            assert rule.evidence_count == 0
    for finding in result.findings:
        assert finding.category is RiskCategory.COMPLETENESS
        assert len(finding.fingerprint) == 32
        assert finding.sources


def test_findings_are_deterministic_across_runs() -> None:
    repo = build_repo({"app/main.py": "x = 1\n"})
    first = CompletenessScanner().scan(context_for(repo))
    second = CompletenessScanner().scan(context_for(repo))
    assert [finding.fingerprint for finding in first.findings] == [
        finding.fingerprint for finding in second.findings
    ]
    assert [finding.id for finding in first.findings] == [finding.id for finding in second.findings]


def test_coverage_identity_and_excluded_files() -> None:
    repo = build_repo(
        {
            "README.md": README,
            "requirements.txt": "fastapi\n",
            "app/main.py": "x = 1\n",
            "assets/logo.png": "\x89PNG",
        },
        binary=("assets/logo.png",),
    )
    result = CompletenessScanner().scan(context_for(repo))
    coverage = result.coverage
    assert coverage.files_considered == coverage.files_scanned + coverage.files_unscanned
    assert coverage.files_excluded == 1
    assert coverage.files_unscanned == 0
    assert result.status.value == "success"


def test_unreadable_readme_is_partial_not_a_fake_pass() -> None:
    repo = build_repo(
        {"README.md": "# Service\n", "requirements.txt": "fastapi\n", "app/main.py": "x = 1\n"},
        too_large=("README.md",),
    )
    result = CompletenessScanner().scan(context_for(repo))
    statuses = rule_statuses(result)
    assert statuses["CMP-001"] is RuleStatus.PASS
    assert statuses["CMP-002"] is RuleStatus.NOT_EVALUATED
    assert statuses["CMP-003"] is RuleStatus.NOT_EVALUATED
    assert result.status.value == "partial"
    assert result.coverage.files_unscanned == 1
    assert result.coverage.skipped_reasons.get("TOO_LARGE") == 1
    assert any(diagnostic.code == "BE03-README-UNREADABLE" for diagnostic in result.diagnostics)


def test_deadline_produces_not_evaluated_without_findings() -> None:
    repo = build_repo(base_files())
    result = CompletenessScanner().scan(context_for(repo, deadline_seconds=-1))
    assert result.status.value == "partial"
    assert result.findings == ()
    assert {rule.status for rule in result.rule_results} == {RuleStatus.NOT_EVALUATED}
    assert result.coverage.skipped_reasons.get("DEADLINE_EXCEEDED", 0) >= 1
    assert any(diagnostic.code == "BE03-BUDGET-EXHAUSTED" for diagnostic in result.diagnostics)


def test_cancellation_produces_partial_without_findings() -> None:
    repo = build_repo(base_files())
    token = CancellationToken()
    token.cancel("test cancellation")
    result = CompletenessScanner().scan(context_for(repo, cancellation=token))
    assert result.status.value == "partial"
    assert result.findings == ()
    assert {rule.status for rule in result.rule_results} == {RuleStatus.NOT_EVALUATED}


def test_disabled_rule_is_omitted_from_results() -> None:
    config = make_rule_config(disabled_rules=("CMP-001",))
    result = CompletenessScanner().scan(context_for(build_repo(base_files()), rule_config=config))
    assert "CMP-001" not in rule_statuses(result)
    assert len(result.rule_results) == len(ALL_COMPLETENESS_RULES) - 1


def test_enabled_rules_filter_is_honoured() -> None:
    config = make_rule_config(enabled_rules=("CMP-001", "CMP-004"))
    result = CompletenessScanner().scan(context_for(build_repo(base_files()), rule_config=config))
    assert [rule.rule_id for rule in result.rule_results] == ["CMP-001", "CMP-004"]


def test_empty_technology_profile_triggers_local_detection() -> None:
    from app.domain.models.technology import TechnologyProfile
    from tests.factories.builders import FIXED_TIME

    empty = TechnologyProfile(detected_at=FIXED_TIME)
    assert empty.projects == ()
    result = CompletenessScanner().scan(context_for(build_repo(base_files()), technology=empty))
    assert rule_statuses(result)["CMP-004"] is RuleStatus.PASS
    assert any(diagnostic.code == "BE03-TECHNOLOGY-FALLBACK" for diagnostic in result.diagnostics)


def test_fail_severity_matches_finding_definition() -> None:
    result = CompletenessScanner().scan(context_for(build_repo({"app/main.py": "x = 1\n"})))
    readme_rule = next(rule for rule in result.rule_results if rule.rule_id == "CMP-001")
    finding = findings_for(result, "CMP-001")[0]
    assert readme_rule.severity is finding.severity
    assert readme_rule.confidence is finding.confidence
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.HIGH
