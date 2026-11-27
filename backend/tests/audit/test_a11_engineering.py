"""A11 — engineering quality invariants (static, read-only).

These are structural checks from CONTRACTS.md §1 and AGENT_OWNERSHIP.md, not
style preferences.
"""

from __future__ import annotations

import re
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"


def _python_files(root: Path) -> list[Path]:
    return sorted(path for path in root.rglob("*.py") if "__pycache__" not in path.parts)


def _relative(path: Path) -> str:
    return str(path.relative_to(APP))


def test_domain_layer_does_not_depend_on_outer_layers():
    """D1/D2: ``app/domain`` must not import infrastructure, api or application."""
    forbidden = re.compile(
        r"^\s*(?:from|import)\s+(app\.(?:infrastructure|api|application|composition)|fastapi|"
        r"starlette|sqlalchemy|httpx|uvicorn)\b",
        re.MULTILINE,
    )
    offenders = {
        _relative(path): forbidden.findall(path.read_text(encoding="utf-8"))
        for path in _python_files(APP / "domain")
        if forbidden.search(path.read_text(encoding="utf-8"))
    }
    assert offenders == {}, offenders


def test_production_code_does_not_import_test_doubles():
    pattern = re.compile(r"^\s*(?:from|import)\s+tests\b", re.MULTILINE)
    offenders = [
        _relative(path)
        for path in _python_files(APP)
        if pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders


def test_no_fake_or_stub_reaches_the_production_graph():
    naming = re.compile(r"\b(?:Fake|Stub)[A-Z]\w*")
    offenders: dict[str, list[str]] = {}
    for path in _python_files(APP):
        text = path.read_text(encoding="utf-8")
        matches = naming.findall(text)
        # The AI layer legitimately provides ``UnavailableRealProvider``; the
        # word "Stub" must not appear as an executed collaborator at all.
        if matches:
            offenders[_relative(path)] = matches
    assert offenders == {}, offenders


def test_no_unfinished_production_code():
    # ``except NotImplementedError`` for an unsupported ZIP compression method
    # is legitimate; a ``raise NotImplementedError`` is not.
    pattern = re.compile(r"\b(?:TODO|FIXME|XXX)\b|raise\s+NotImplementedError")
    offenders = {
        _relative(path): sorted(set(pattern.findall(path.read_text(encoding="utf-8"))))
        for path in _python_files(APP)
        if pattern.search(path.read_text(encoding="utf-8"))
    }
    assert offenders == {}, offenders


def test_exactly_one_fingerprint_implementation():
    definitions = [
        _relative(path)
        for path in _python_files(APP)
        if re.search(r"^def build_fingerprint\b", path.read_text(encoding="utf-8"), re.MULTILINE)
    ]
    assert definitions == ["domain/rules/canonical.py"], definitions

    duplicate_sha = [
        _relative(path)
        for path in _python_files(APP)
        if 'CATEGORY + "|"' in path.read_text(encoding="utf-8")
    ]
    assert duplicate_sha in ([], ["domain/rules/canonical.py"]), duplicate_sha


def test_exactly_one_scoring_implementation():
    """Only the frozen scoring package may import the frozen constants."""
    pattern = re.compile(r"^\s*from\s+app\.domain\.scoring\.constants\s+import\b", re.MULTILINE)
    importers = {
        _relative(path)
        for path in _python_files(APP)
        if pattern.search(path.read_text(encoding="utf-8"))
    }
    assert importers <= {
        # The scoring package itself plus the two legitimate consumers of the
        # frozen *precision* constant (ratio quantisation) and the re-export.
        "domain/scoring/__init__.py",
        "domain/scoring/deduction.py",
        "domain/scoring/engine.py",
        "domain/models/scoring.py",
        "domain/rules/aggregation/coverage_merge.py",
    }, importers
    assert "domain/scoring/engine.py" in importers
    # No second weighted-sum implementation outside the scoring package.
    weight_literal = re.compile(r"Decimal\(\"0\.30\"\)|0\.3\s*\*\s*score", re.IGNORECASE)
    offenders = [
        _relative(path)
        for path in _python_files(APP)
        if weight_literal.search(path.read_text(encoding="utf-8"))
        and not _relative(path).startswith("domain/scoring/")
    ]
    assert offenders == [], offenders


def test_no_real_llm_sdk_is_wired_in():
    sdk = re.compile(
        r"^\s*(?:from|import)\s+(?:openai|anthropic|google\.generativeai)\b", re.MULTILINE
    )
    offenders = [
        _relative(path)
        for path in _python_files(APP)
        if sdk.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders
    factory = (APP / "infrastructure/llm/factory.py").read_text(encoding="utf-8")
    assert "UnavailableRealProvider" in factory


def test_rule_catalogue_has_27_unique_ids():
    import importlib

    modules = {
        "completeness": "app.domain.scanners.completeness.rules",
        "platform": "app.domain.scanners.platform.rules",
        "portability": "app.domain.scanners.portability.patterns",
        "security": "app.domain.scanners.security.rules",
    }
    collected: list[str] = []
    for module_name in modules.values():
        module = importlib.import_module(module_name)
        if hasattr(module, "ALL_COMPLETENESS_RULES"):
            collected.extend(rule.rule_id for rule in module.ALL_COMPLETENESS_RULES)
        elif hasattr(module, "ALL_PLATFORM_RULES"):
            collected.extend(rule.rule_id for rule in module.ALL_PLATFORM_RULES)
        elif hasattr(module, "ALL_RULES"):
            values = module.ALL_RULES
            collected.extend(values.keys() if isinstance(values, dict) else values)
    assert len(collected) == 27, collected
    assert len(set(collected)) == 27, collected


def test_api_routes_do_not_touch_persistence_directly():
    pattern = re.compile(r"app\.infrastructure\.persistence", re.MULTILINE)
    offenders = [
        _relative(path)
        for path in _python_files(APP / "api" / "routes")
        if pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders


def test_domain_models_do_not_use_untyped_mappings():
    """D3: ``dict[str, Any]`` is forbidden in the public models."""
    pattern = re.compile(r"dict\[str,\s*Any\]")
    offenders = [
        _relative(path)
        for path in _python_files(APP / "domain")
        if pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders
