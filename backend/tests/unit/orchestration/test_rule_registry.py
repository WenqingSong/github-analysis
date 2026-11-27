"""Rule registry: registration, ordering, selection and guards."""

from __future__ import annotations

import pytest

from app.application.orchestration.rule_registry import RuleRegistry
from app.domain.enums import RiskCategory
from tests.factories.builders import make_rule_config, make_scanner_result
from tests.fakes.fakes import FakeScanner


def _scanner(category: RiskCategory, scanner_id: str | None = None) -> FakeScanner:
    return FakeScanner(
        make_scanner_result(
            scanner_id=scanner_id or f"{category.value.lower()}-scanner",
            category=category,
        )
    )


@pytest.mark.unit
def test_registry_preserves_registration_order_and_categories() -> None:
    registry = RuleRegistry()
    for category in RiskCategory:
        registry.register(_scanner(category))

    assert len(registry) == 4
    assert registry.categories() == tuple(RiskCategory)
    assert registry.missing_categories() == ()
    assert [item.scanner_id for item in registry.registrations] == [
        f"{category.value.lower()}-scanner" for category in RiskCategory
    ]
    assert [item.order for item in registry.registrations] == [0, 1, 2, 3]


@pytest.mark.unit
def test_registry_rejects_duplicates_and_non_scanners() -> None:
    registry = RuleRegistry()
    registry.register(_scanner(RiskCategory.SECURITY))
    with pytest.raises(ValueError, match="already registered"):
        registry.register(_scanner(RiskCategory.SECURITY))
    with pytest.raises(TypeError):
        registry.register(object())  # type: ignore[arg-type]


@pytest.mark.unit
def test_registry_reports_missing_categories() -> None:
    registry = RuleRegistry()
    registry.register(_scanner(RiskCategory.SECURITY))
    assert registry.missing_categories() == (
        RiskCategory.COMPLETENESS,
        RiskCategory.PLATFORM,
        RiskCategory.PORTABILITY,
    )


@pytest.mark.unit
def test_registry_selects_enabled_and_disabled_scanners() -> None:
    registry = RuleRegistry()
    for category in RiskCategory:
        registry.register(_scanner(category))

    enabled = make_rule_config(enabled_rules=("security-scanner",))
    assert [item.scanner_id for item in registry.select(enabled)] == ["security-scanner"]

    disabled = make_rule_config(disabled_rules=("security-scanner", "platform-scanner"))
    selected = [item.scanner_id for item in registry.select(disabled)]
    assert "security-scanner" not in selected
    assert len(selected) == 2

    # Rule ids that are not scanner ids are left to the scanners themselves.
    unrelated = make_rule_config(enabled_rules=("COMP-README-001",))
    assert len(registry.select(unrelated)) == 4


@pytest.mark.unit
def test_registry_records_process_isolation() -> None:
    registry = RuleRegistry()
    isolated = registry.register(
        _scanner(RiskCategory.SECURITY, "isolated"),
        process_factory="tests.unit.orchestration._proc_targets:echo_scan",
    )
    assert isolated.is_process_isolated
    assert isolated.describe()["execution"] == "process"
    with pytest.raises(ValueError, match="module:qualname"):
        registry.register(_scanner(RiskCategory.PLATFORM, "bad"), process_factory="nope")


@pytest.mark.unit
def test_registry_category_lookup() -> None:
    registry = RuleRegistry()
    registry.register(_scanner(RiskCategory.SECURITY, "sec"))
    registry.register(_scanner(RiskCategory.PLATFORM, "plat"))
    assert [item.scanner_id for item in registry.for_category(RiskCategory.PLATFORM)] == ["plat"]
    assert "sec" in registry
    assert registry.by_id("missing") is None
