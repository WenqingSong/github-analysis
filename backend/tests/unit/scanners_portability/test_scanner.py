"""Unit tests: PortabilityScanner behaviour (context, coverage, degradation)."""

from __future__ import annotations

from app.domain.enums import (
    Confidence,
    EngineStatus,
    ExcludedReason,
    RiskCategory,
    RuleStatus,
    ScannerStatus,
    Severity,
)
from app.domain.scanners.portability import SCANNER_ID, PortabilityScanner, classify_path
from tests.factories import make_file_entry, make_inventory, make_rule_config, make_scan_context
from tests.fakes import FakeRedactor, InMemoryFileReader

WINDOWS_LINE = r'HOME = r"C:\Users\developer\project"'
MAC_LINE = 'TEMPLATE = "/Users/developer/project/index.html"'
LINUX_LINE = 'SHELL = "/home/developer/project/run.sh"'
UNC_LINE = r'SHARE = r"\\fileserver\teamshare\builds"'
MOUNT_LINE = 'MOUNT = "/mnt/c/dev/app"'


def build_context(files: dict[str, str], *, deadline_seconds: float = 60.0, **kwargs):
    entries = [
        make_file_entry(path, size_bytes=len(text), line_count=len(text.splitlines()) or 1)
        for path, text in files.items()
    ]
    inventory = make_inventory(entries)
    reader = InMemoryFileReader(files, **kwargs)
    return make_scan_context(
        inventory=inventory,
        reader=reader,
        deadline_seconds=deadline_seconds,
    )


def scan(files: dict[str, str], **kwargs):
    return PortabilityScanner(FakeRedactor()).scan(build_context(files, **kwargs))


def test_scanner_satisfies_contract() -> None:
    scanner = PortabilityScanner(FakeRedactor())
    assert scanner.scanner_id == SCANNER_ID
    assert scanner.category is RiskCategory.PORTABILITY
    assert scanner.version.count(".") == 2


def test_detects_all_five_rule_families() -> None:
    result = scan(
        {
            "app/config.py": "\n".join([WINDOWS_LINE, MAC_LINE, LINUX_LINE, UNC_LINE, MOUNT_LINE]),
        }
    )
    assert result.status is ScannerStatus.success
    rule_ids = {finding.rule_id for finding in result.findings}
    assert rule_ids == {"PTH-001", "PTH-002", "PTH-003", "PTH-004", "PTH-005"}
    for finding in result.findings:
        assert finding.category is RiskCategory.PORTABILITY
        assert len(finding.fingerprint) == 32
        assert finding.evidence
        assert finding.occurrence_count >= len(finding.evidence)
        assert finding.evidence[0].redacted is True


def test_findings_point_at_the_offending_line() -> None:
    result = scan({"app/config.py": f"import os\n\n{MAC_LINE}\n"})
    finding = next(f for f in result.findings if f.rule_id == "PTH-002")
    evidence = finding.evidence[0]
    assert evidence.file_path == "app/config.py"
    assert evidence.start_line == 3
    assert evidence.snippet is not None
    assert "/Users/developer/project" in evidence.snippet


def test_documentation_examples_are_not_reported() -> None:
    result = scan(
        {
            "README.md": f"Example: {MAC_LINE}\n",
            "docs/setup.rst": f"Run from {LINUX_LINE}\n",
        }
    )
    assert result.findings == ()
    assert result.status is ScannerStatus.success
    assert all(res.status is RuleStatus.NOT_APPLICABLE for res in result.rule_results)
    assert result.coverage.limitations == ()


def test_example_directory_is_downgraded_but_reported() -> None:
    result = scan({"examples/demo.py": f"{MAC_LINE}\n"})
    finding = next(f for f in result.findings if f.rule_id == "PTH-002")
    assert finding.confidence is Confidence.MEDIUM
    assert finding.severity is Severity.HIGH


def test_dockerfile_workdir_and_image_paths_are_not_reported() -> None:
    dockerfile = "\n".join(
        [
            "FROM python:3.12-slim",
            "WORKDIR /app",
            "COPY . /home/app/src",
            "RUN useradd -m app",
            "COPY C:\\tools\\helper.exe /usr/local/bin/helper.exe",
        ]
    )
    result = scan({"Dockerfile": dockerfile})
    rule_ids = {finding.rule_id for finding in result.findings}
    assert rule_ids == {"PTH-001"}
    # /home/app inside an image is not a host path; the Windows literal still is.
    assert all(f.rule_id != "PTH-003" for f in result.findings)


def test_comment_only_occurrences_are_ignored() -> None:
    result = scan(
        {
            "app/service.py": "\n".join(
                [
                    "# old local checkout: /Users/developer/project/app",
                    "value = 1  # was /home/developer/project",
                    'active = "/Users/developer/project/app"',
                ]
            )
        }
    )
    findings = [f for f in result.findings if f.rule_id == "PTH-002"]
    assert len(findings) == 1
    assert findings[0].occurrence_count == 1
    assert findings[0].evidence[0].start_line == 3


def test_same_path_repeated_is_one_finding_with_many_occurrences() -> None:
    result = scan(
        {
            "a.py": f"{MAC_LINE}\n{MAC_LINE}\n",
            "b.py": f"{MAC_LINE}\n",
        }
    )
    findings = [f for f in result.findings if f.rule_id == "PTH-002"]
    assert len(findings) == 1
    assert findings[0].occurrence_count == 3
    assert len(findings[0].evidence) == 3
    assert {evidence.file_path for evidence in findings[0].evidence} == {"a.py", "b.py"}


def test_urls_and_relative_paths_do_not_produce_findings() -> None:
    result = scan(
        {
            "app/net.py": "\n".join(
                [
                    'ENDPOINT = "https://example.com/home/index.html"',
                    'DOCS = "https://github.com/Users/example/repo"',
                    'RELATIVE = "src/app/main.py"',
                    'SYSTEM = "/usr/bin/env"',
                ]
            )
        }
    )
    assert result.findings == ()
    assert all(res.status is RuleStatus.PASS for res in result.rule_results)


def test_rule_status_and_coverage_are_consistent() -> None:
    entries = [
        make_file_entry("app/config.py", size_bytes=len(MAC_LINE), line_count=1),
        make_file_entry("requirements.txt", size_bytes=16, line_count=1),
        make_file_entry(
            "assets/logo.png",
            size_bytes=8,
            extension=".png",
            is_text=False,
            eligible=False,
            excluded_reason=ExcludedReason.BINARY,
        ),
    ]
    context = make_scan_context(
        inventory=make_inventory(entries),
        reader=InMemoryFileReader({"app/config.py": MAC_LINE, "requirements.txt": "fastapi\n"}),
    )
    result = PortabilityScanner(FakeRedactor()).scan(context)
    assert result.coverage.files_considered == 2
    assert result.coverage.files_scanned == 2
    assert result.coverage.files_unscanned == 0
    assert result.coverage.files_excluded == 1
    assert result.coverage.engine_statuses["builtin"] is EngineStatus.OK
    failed = [res for res in result.rule_results if res.status is RuleStatus.FAIL]
    passed = [res for res in result.rule_results if res.status is RuleStatus.PASS]
    assert [res.rule_id for res in failed] == ["PTH-002"]
    assert len(passed) == 4
    assert failed[0].evidence_count == 1


def test_binary_inventory_entry_is_excluded_from_scanning() -> None:
    entries = [
        make_file_entry("app/config.py", size_bytes=len(MAC_LINE), line_count=1),
        make_file_entry(
            "logo.png",
            size_bytes=10,
            extension=".png",
            is_text=False,
            eligible=False,
            excluded_reason=ExcludedReason.BINARY,
        ),
    ]
    context = make_scan_context(
        inventory=make_inventory(entries),
        reader=InMemoryFileReader({"app/config.py": MAC_LINE}),
    )
    result = PortabilityScanner(FakeRedactor()).scan(context)
    assert result.coverage.files_considered == 1
    assert result.coverage.files_excluded == 1
    assert result.findings


def test_unreadable_file_degrades_to_partial() -> None:
    result = scan(
        {
            "app/ok.py": f"{MAC_LINE}\n",
            "app/broken.py": "x = 1\n",
        },
        too_large=["app/broken.py"],
    )
    assert result.status is ScannerStatus.partial
    assert result.coverage.files_unscanned == 1
    assert result.coverage.skipped_reasons == {"TOO_LARGE": 1}
    assert result.coverage.engine_statuses["builtin"] is EngineStatus.OK
    assert result.coverage.limitations


def test_deadline_exhaustion_marks_rules_not_evaluated() -> None:
    result = scan({"app/config.py": f"{MAC_LINE}\n"}, deadline_seconds=-1.0)
    assert result.status is ScannerStatus.partial
    assert result.coverage.files_scanned == 0
    assert result.coverage.files_unscanned == 1
    assert "DEADLINE_EXCEEDED" in result.coverage.skipped_reasons
    assert result.coverage.engine_statuses["builtin"] is EngineStatus.DEGRADED
    assert all(res.status is RuleStatus.NOT_EVALUATED for res in result.rule_results)
    assert result.diagnostics


def test_disabled_rules_are_not_applicable() -> None:
    context = build_context({"app/config.py": f"{MAC_LINE}\n"})
    context = make_scan_context(
        inventory=context.inventory,
        reader=context.reader,
        rule_config=make_rule_config(disabled_rules=("PTH-002",)),
    )
    result = PortabilityScanner(FakeRedactor()).scan(context)
    statuses = {res.rule_id: res.status for res in result.rule_results}
    assert statuses["PTH-002"] is RuleStatus.NOT_APPLICABLE


def test_snippet_is_redacted_before_entering_the_domain() -> None:
    line = '"/Users/developer/app"  # AWS_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"'
    result = scan({"app/config.py": f"{line}\n"})
    finding = next(f for f in result.findings if f.rule_id == "PTH-002")
    snippet = finding.evidence[0].snippet or ""
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in snippet
    assert "<REDACTED>" in snippet


def test_classify_path_covers_expected_classes() -> None:
    assert classify_path("Dockerfile") == "dockerfile"
    assert classify_path("docker/app.dockerfile") == "dockerfile"
    assert classify_path("README.md") == "documentation"
    assert classify_path("docs/guide.txt") == "documentation"
    assert classify_path("examples/demo.py") == "example"
    assert classify_path("tests/test_app.py") == "test"
    assert classify_path("app/main.py") == "source"


def test_inventory_without_text_files_is_successful_and_empty() -> None:
    entries = [
        make_file_entry(
            "assets/logo.png",
            size_bytes=8,
            extension=".png",
            is_text=False,
            eligible=False,
            excluded_reason=ExcludedReason.BINARY,
        )
    ]
    context = make_scan_context(inventory=make_inventory(entries), reader=InMemoryFileReader({}))
    result = PortabilityScanner(FakeRedactor()).scan(context)
    assert result.findings == ()
    assert result.coverage.files_considered == 0
    assert result.coverage.files_excluded == 1
    assert result.status is ScannerStatus.success


def test_quoted_windows_profile_path_in_json_is_reported() -> None:
    config = '{"artifact_dir": "C:\\\\Program Files\\\\My App\\\\dist"}'
    result = scan({"config/build.json": config + "\n"})
    finding = next(f for f in result.findings if f.rule_id == "PTH-001")
    assert finding.severity is Severity.HIGH
    assert "My App" in (finding.evidence[0].snippet or "")


def test_dockerfile_workdir_is_image_internal_even_for_windows_paths() -> None:
    dockerfile = "\n".join(
        [
            "FROM mcr.microsoft.com/windows/servercore:ltsc2022",
            r"WORKDIR C:\app",
            r"RUN dir C:\Users\developer\project",
        ]
    )
    result = scan({"Dockerfile": dockerfile})
    findings = [f for f in result.findings if f.rule_id == "PTH-001"]
    assert len(findings) == 1
    assert findings[0].occurrence_count == 1
    snippet = findings[0].evidence[0].snippet or ""
    assert "RUN dir" in snippet
    assert "WORKDIR" not in snippet


def test_quoted_posix_project_folder_is_reported() -> None:
    result = scan({"scripts/deploy.sh": 'cd "/home/developer/My Project/app"\n'})
    finding = next(f for f in result.findings if f.rule_id == "PTH-003")
    assert finding.evidence[0].start_line == 1
    assert "My Project" in (finding.evidence[0].snippet or "")
