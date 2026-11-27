"""SecurityScanner behaviour: coverage, degradation, .env policy, hygiene."""

from __future__ import annotations

import logging

import pytest

from app.domain.enums import (
    EngineStatus,
    FindingSource,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.models.risk import SecretScanResult
from app.domain.models.scanning import CancellationToken
from app.domain.scanners.security import SecurityScanner
from app.domain.scanners.security.detectors import build_context, detect_candidates
from app.domain.scanners.security.rules import ALL_RULES
from tests.factories import make_rule_config
from tests.fakes import FakeSecretEngine
from tests.unit.scanners_security.support import (
    AWS_ACCESS_KEY,
    BEARER_TOKEN,
    DB_PASSWORD,
    DB_URI_PASSWORD,
    GITHUB_TOKEN,
    OPENAI_KEY,
    PRIVATE_KEY_FILE,
    REDACTOR,
    TENCENT_ID,
    fake_match,
    leaked,
    scan,
)

pytestmark = pytest.mark.unit

COMPREHENSIVE_FILES = {
    "app/settings.py": "\n".join(
        [
            f'OPENAI_API_KEY = "{OPENAI_KEY}"',
            f'TENCENT_SECRET_ID = "{TENCENT_ID}"',
            f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"',
            f'GITHUB_TOKEN = "{GITHUB_TOKEN}"',
            f'AUTHORIZATION = "Bearer {BEARER_TOKEN}"',
            f'DB_PASSWORD = "{DB_PASSWORD}"',
            f'DATABASE_URL = "postgresql://app:{DB_URI_PASSWORD}@db.internal:5432/app"',
        ]
    )
    + "\n",
    "app/keys/id_rsa": PRIVATE_KEY_FILE,
    ".env": "FOO=bar\n",
}


def test_scanner_contract() -> None:
    scanner = SecurityScanner(FakeSecretEngine(), REDACTOR)
    assert scanner.scanner_id == "security"
    assert scanner.category is RiskCategory.SECURITY
    assert scanner.version.count(".") == 2


def test_scanner_requires_engine_and_redactor() -> None:
    with pytest.raises(TypeError):
        SecurityScanner(None, REDACTOR)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SecurityScanner(FakeSecretEngine(), None)  # type: ignore[arg-type]


def test_detects_every_custom_rule_family() -> None:
    result = scan(COMPREHENSIVE_FILES)
    rule_ids = {finding.rule_id for finding in result.findings}

    assert {"SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-006"} <= rule_ids
    assert {"SEC-007", "SEC-008", "SEC-009"} <= rule_ids
    assert result.status is ScannerStatus.success
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.OK
    assert {finding.category for finding in result.findings} == {RiskCategory.SECURITY}
    assert all(finding.evidence[0].redacted for finding in result.findings)


def test_rule_results_cover_all_ten_rules_once() -> None:
    result = scan(COMPREHENSIVE_FILES)
    rule_ids = [rule_result.rule_id for rule_result in result.rule_results]
    assert rule_ids == list(ALL_RULES)
    assert len(set(rule_ids)) == 10


def test_gitleaks_only_match_becomes_sec_010() -> None:
    engine = FakeSecretEngine(
        [
            fake_match(
                path="app/other.py",
                line=1,
                rule_id="gitleaks.stripe-access-token",
                secret="sk_live_0123456789abcdef",
            )
        ]
    )
    result = scan({"app/other.py": "value = 1\n"}, engine=engine)

    finding = next(item for item in result.findings if item.rule_id == "SEC-010")
    assert finding.sources == (FindingSource.GITLEAKS,)
    assert result.status is ScannerStatus.success
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.OK
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-010"] is RuleStatus.FAIL


def test_fake_engine_corroborates_custom_rule() -> None:
    engine = FakeSecretEngine([fake_match(line=2)])
    result = scan(
        {"app/config.py": "\n" + f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        engine=engine,
    )
    finding = next(item for item in result.findings if item.rule_id == "SEC-003")
    assert set(finding.sources) == {FindingSource.CUSTOM_RULE, FindingSource.GITLEAKS}
    assert finding.occurrence_count == 1


# ---------------------------------------------------------------------------
# .env policy
# ---------------------------------------------------------------------------
def test_committed_env_file_is_reported() -> None:
    result = scan({".env": "API_KEY=someLiteralValue123\n"})
    finding = next(item for item in result.findings if item.rule_id == "SEC-007")
    assert finding.severity is Severity.HIGH
    assert finding.sources == (FindingSource.BUILTIN_RULE,)
    assert finding.evidence[0].file_path == ".env"
    assert finding.evidence[0].start_line is None


def test_env_file_with_placeholders_is_still_reported_as_a_file() -> None:
    result = scan({".env": "OPENAI_API_KEY=${OPENAI_API_KEY}\nDB_PASSWORD=\n"})
    finding = next(item for item in result.findings if item.rule_id == "SEC-007")
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence.value == "LOW"


def test_env_file_with_content_findings_does_not_double_report() -> None:
    result = scan({".env": f'DB_PASSWORD = "{DB_PASSWORD}"\n'})
    assert [finding.rule_id for finding in result.findings] == ["SEC-008"]
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-007"] is RuleStatus.PASS
    message = next(item.message for item in result.rule_results if item.rule_id == "SEC-007")
    assert "content rules" in message


def test_env_example_with_real_credential_is_detected() -> None:
    result = scan({".env.example": f'OPENAI_API_KEY="{OPENAI_KEY}"\n'})
    finding = next(item for item in result.findings if item.rule_id == "SEC-001")
    assert finding.confidence.value == "MEDIUM"
    assert finding.severity is Severity.CRITICAL


def test_env_example_with_placeholders_is_clean() -> None:
    result = scan({".env.example": "OPENAI_API_KEY=<your-openai-key>\nDB_PASSWORD=changeme\n"})
    assert result.findings == ()


def test_env_file_inside_tests_is_not_ignored() -> None:
    result = scan({"tests/fixtures/.env": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'})
    assert any(finding.rule_id == "SEC-003" for finding in result.findings)


def test_env_file_inside_tests_without_content_is_reported() -> None:
    result = scan({"tests/fixtures/.env": "API_KEY=someLiteralValue123\n"})
    assert any(finding.rule_id == "SEC-007" for finding in result.findings)


# ---------------------------------------------------------------------------
# Degradation
# ---------------------------------------------------------------------------
def test_gitleaks_unavailable_keeps_custom_results_and_breaks_coverage() -> None:
    engine = FakeSecretEngine(available=False, error="gitleaks binary is not available")
    result = scan(
        {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        engine=engine,
    )

    assert result.status is ScannerStatus.partial
    assert any(finding.rule_id == "SEC-003" for finding in result.findings)
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.UNAVAILABLE
    assert result.coverage.limitations
    assert any("gitleaks" in limitation for limitation in result.coverage.limitations)
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-010"] is RuleStatus.NOT_EVALUATED


def test_gitleaks_failure_marks_engine_failed_and_scan_partial() -> None:
    class FailingEngine:
        engine_id = "fake-gitleaks"

        def is_available(self) -> bool:
            return True

        def scan(self, inventory, reader) -> SecretScanResult:
            return SecretScanResult(
                engine_id="fake-gitleaks",
                available=False,
                error="failed: gitleaks exited with code 2",
            )

    result = scan(
        {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        engine=FailingEngine(),  # type: ignore[arg-type]
    )
    assert result.status is ScannerStatus.partial
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.FAILED
    assert any(finding.rule_id == "SEC-003" for finding in result.findings)


def test_gitleaks_timeout_is_a_degradation_not_a_hard_failure() -> None:
    class TimingOutEngine:
        engine_id = "fake-gitleaks"

        def is_available(self) -> bool:
            return True

        def scan(self, inventory, reader) -> SecretScanResult:
            return SecretScanResult(
                engine_id="fake-gitleaks",
                available=False,
                error="timeout: gitleaks did not finish",
            )

    result = scan({"app/config.py": "value = 1\n"}, engine=TimingOutEngine())  # type: ignore[arg-type]
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.DEGRADED
    assert result.status is ScannerStatus.partial


def test_engine_exception_is_contained_and_redacted() -> None:
    class ExplodingEngine:
        engine_id = "fake-gitleaks"

        def is_available(self) -> bool:
            return True

        def scan(self, inventory, reader) -> SecretScanResult:
            raise RuntimeError(f"boom {AWS_ACCESS_KEY}")

    result = scan({"app/config.py": "value = 1\n"}, engine=ExplodingEngine())  # type: ignore[arg-type]
    assert result.status is ScannerStatus.partial
    assert AWS_ACCESS_KEY not in result.model_dump_json()
    assert all(AWS_ACCESS_KEY not in item.message for item in result.diagnostics)
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.FAILED


def test_budget_aware_engine_receives_deadline_and_token() -> None:
    seen: dict[str, object] = {}

    class BudgetEngine:
        engine_id = "fake-gitleaks"

        def is_available(self) -> bool:
            return True

        def scan(self, inventory, reader) -> SecretScanResult:
            raise AssertionError("scan() must not be used when scan_with_budget exists")

        def scan_with_budget(self, inventory, reader, *, deadline_monotonic, cancellation):
            seen["deadline"] = deadline_monotonic
            seen["cancellation"] = cancellation
            return SecretScanResult(engine_id="fake-gitleaks", available=True)

    result = scan({"app/config.py": "value = 1\n"}, engine=BudgetEngine())  # type: ignore[arg-type]
    assert result.status is ScannerStatus.success
    assert isinstance(seen["deadline"], float)
    assert isinstance(seen["cancellation"], CancellationToken)


def test_deadline_exhaustion_marks_every_rule_not_evaluated() -> None:
    result = scan(
        {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        deadline_seconds=-1.0,
    )
    assert result.status is ScannerStatus.partial
    assert result.coverage.files_scanned == 0
    assert result.coverage.files_unscanned == 1
    assert result.coverage.skipped_reasons["DEADLINE_EXCEEDED"] == 1
    assert result.coverage.engine_statuses["builtin"] is EngineStatus.DEGRADED
    assert all(item.status is RuleStatus.NOT_EVALUATED for item in result.rule_results)
    assert result.coverage.limitations


def test_unreadable_file_prevents_pass_claims() -> None:
    result = scan(
        {
            "app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n',
            "app/big.py": "value = 1\n",
        },
        reader_options={"too_large": ["app/big.py"]},
    )
    assert result.status is ScannerStatus.partial
    assert result.coverage.files_scanned == 1
    assert result.coverage.files_unscanned == 1
    assert result.coverage.skipped_reasons == {"TOO_LARGE": 1}
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-003"] is RuleStatus.FAIL
    assert statuses["SEC-001"] is RuleStatus.NOT_EVALUATED


def test_hit_limit_truncates_and_marks_partial() -> None:
    scanner = SecurityScanner(FakeSecretEngine(), REDACTOR, max_hits_per_file=1)
    files = {
        "app/config.py": "\n".join(
            [f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"', f'GITHUB_TOKEN = "{GITHUB_TOKEN}"']
        )
        + "\n"
    }
    result = scan(files, scanner=scanner)
    assert result.status is ScannerStatus.partial
    assert len(result.findings) == 1
    assert result.coverage.engine_statuses["builtin"] is EngineStatus.DEGRADED
    assert any(item.status is RuleStatus.NOT_EVALUATED for item in result.rule_results)


def test_finding_limit_truncates_and_marks_partial() -> None:
    scanner = SecurityScanner(FakeSecretEngine(), REDACTOR, max_findings=1)
    files = {
        "app/config.py": "\n".join(
            [f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"', f'GITHUB_TOKEN = "{GITHUB_TOKEN}"']
        )
        + "\n"
    }
    result = scan(files, scanner=scanner)
    assert result.status is ScannerStatus.partial
    assert len(result.findings) == 1
    assert any("limit" in limitation for limitation in result.coverage.limitations)


# ---------------------------------------------------------------------------
# Rule configuration / inventory edge cases
# ---------------------------------------------------------------------------
def test_disabled_rule_is_not_applicable() -> None:
    result = scan(
        {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        rule_config=make_rule_config(disabled_rules=("SEC-003",)),
    )
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-003"] is RuleStatus.NOT_APPLICABLE
    assert not any(finding.rule_id == "SEC-003" for finding in result.findings)


def test_enabled_rules_whitelist_is_honoured() -> None:
    result = scan(
        {"app/config.py": f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'},
        rule_config=make_rule_config(enabled_rules=("SEC-001",)),
    )
    statuses = {item.rule_id: item.status for item in result.rule_results}
    assert statuses["SEC-001"] is RuleStatus.PASS
    assert statuses["SEC-003"] is RuleStatus.NOT_APPLICABLE


def test_binary_entries_are_excluded_from_coverage() -> None:
    result = scan(
        {"app/config.py": "value = 1\n"},
        excluded=["assets/logo.png"],
    )
    assert result.coverage.files_considered == 1
    assert result.coverage.files_scanned == 1
    assert result.coverage.files_excluded == 1
    assert result.coverage.files_unscanned == 0


def test_inventory_without_text_files_is_a_success_without_findings() -> None:
    result = scan({}, excluded=["assets/logo.png"])
    assert result.status is ScannerStatus.success
    assert result.findings == ()
    assert result.coverage.files_considered == 0
    assert result.coverage.files_excluded == 1
    assert result.coverage.engine_statuses["gitleaks"] is EngineStatus.SKIPPED
    assert all(item.status is RuleStatus.NOT_APPLICABLE for item in result.rule_results)


def test_coverage_identity_holds() -> None:
    result = scan(COMPREHENSIVE_FILES, excluded=["assets/logo.png"])
    coverage = result.coverage
    assert coverage.files_considered == coverage.files_scanned + coverage.files_unscanned
    assert coverage.files_excluded == 1
    assert set(coverage.engine_statuses) == {"builtin", "gitleaks"}


# ---------------------------------------------------------------------------
# Hygiene
# ---------------------------------------------------------------------------
def test_serialised_result_contains_no_test_secret() -> None:
    result = scan(COMPREHENSIVE_FILES)
    assert leaked(result) == []
    assert all(finding.title for finding in result.findings)
    assert all("REDACTED" not in finding.title for finding in result.findings)


def test_logs_contain_no_test_secret(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="repolens.scanner.security"):
        scan(COMPREHENSIVE_FILES)
    for secret in (AWS_ACCESS_KEY, OPENAI_KEY, DB_PASSWORD):
        assert secret not in caplog.text


def test_findings_are_deterministic() -> None:
    first = scan(COMPREHENSIVE_FILES)
    second = scan(COMPREHENSIVE_FILES)
    assert [finding.fingerprint for finding in first.findings] == [
        finding.fingerprint for finding in second.findings
    ]
    assert [finding.id for finding in first.findings] == [finding.id for finding in second.findings]


def test_credential_in_file_name_is_redacted() -> None:
    # A filename itself can contain a token; the evidence path must not leak it.
    path = f"config/{GITHUB_TOKEN}.txt"
    result = scan({path: f'AWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'})
    assert GITHUB_TOKEN not in result.model_dump_json()
    assert all("REDACTED" in (finding.evidence[0].file_path or "") for finding in result.findings)


def test_detector_candidates_do_not_cross_the_private_key_body() -> None:
    text = PRIVATE_KEY_FILE + f'\nAWS_ACCESS_KEY_ID = "{AWS_ACCESS_KEY}"\n'
    found = detect_candidates(build_context("app/keys/id_rsa", text), REDACTOR)
    assert {candidate.rule_id for candidate in found} == {"SEC-006", "SEC-003"}


def test_persisted_report_contains_no_test_secret() -> None:
    import json

    from tests.factories import make_coverage, make_report, make_score
    from tests.fakes import FakeReportStore

    result = scan(COMPREHENSIVE_FILES)
    report = make_report(
        findings=result.findings,
        coverage=make_coverage(),
        score=make_score(),
    )
    store = FakeReportStore()
    store.save(report)
    persisted = store.get(report.id)
    assert persisted is not None
    payload = json.dumps(persisted.model_dump(mode="json"), default=str)
    assert leaked(result) == []
    for secret in (AWS_ACCESS_KEY, OPENAI_KEY, DB_PASSWORD, DB_URI_PASSWORD):
        assert secret not in payload


def test_disabled_content_rule_does_not_hide_the_committed_env_file() -> None:
    result = scan(
        {".env": f'DB_PASSWORD = "{DB_PASSWORD}"\n'},
        rule_config=make_rule_config(disabled_rules=("SEC-008",)),
    )
    assert any(finding.rule_id == "SEC-007" for finding in result.findings)
    assert not any(finding.rule_id == "SEC-008" for finding in result.findings)


def test_unreadable_env_file_is_still_reported() -> None:
    result = scan({".env": "API_KEY=someLiteralValue123\n"}, reader_options={"too_large": [".env"]})
    assert result.status is ScannerStatus.partial
    assert any(finding.rule_id == "SEC-007" for finding in result.findings)
    assert result.coverage.skipped_reasons == {"TOO_LARGE": 1}
