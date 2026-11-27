"""Rule/scanner registry.

The single place where scanners are declared. The pipeline never instantiates
or selects a scanner itself: it asks the registry, the registry hands back an
ordered, de-duplicated set of :class:`~app.domain.ports.Scanner` implementations.

Detection rules live inside the scanners (BE-03/BE-04); this module only holds
identities, ordering and enable/disable selection, so orchestration can never
grow a second copy of the detection logic.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from app.domain.enums import RiskCategory
from app.domain.models.scanning import RuleConfig
from app.domain.ports.scanner import Scanner


@dataclass(frozen=True, slots=True)
class ScannerRegistration:
    """One scanner plus how the engine should execute it.

    ``process_factory`` (``"package.module:callable"``) switches the execution
    to a killable child process instead of a cooperative worker thread. It is
    only used for scanners whose ``ScanContext`` is picklable.
    """

    scanner: Scanner
    order: int = 0
    process_factory: str | None = None

    @property
    def scanner_id(self) -> str:
        return self.scanner.scanner_id

    @property
    def category(self) -> RiskCategory:
        return self.scanner.category

    @property
    def version(self) -> str:
        return self.scanner.version

    @property
    def is_process_isolated(self) -> bool:
        return self.process_factory is not None

    def describe(self) -> dict[str, Any]:
        return {
            "scanner_id": self.scanner_id,
            "category": self.category.value,
            "version": self.version,
            "execution": "process" if self.is_process_isolated else "thread",
        }


class RuleRegistry:
    """Ordered registry of scanner implementations."""

    def __init__(self) -> None:
        self._registrations: list[ScannerRegistration] = []
        self._by_id: dict[str, ScannerRegistration] = {}

    # --- registration -----------------------------------------------------
    def register(
        self,
        scanner: Scanner,
        *,
        process_factory: str | None = None,
    ) -> ScannerRegistration:
        if not isinstance(scanner, Scanner):
            raise TypeError("registered object does not implement the Scanner port")
        scanner_id = scanner.scanner_id
        if not scanner_id:
            raise ValueError("scanner_id must not be empty")
        if scanner_id in self._by_id:
            raise ValueError(f"scanner {scanner_id!r} is already registered")
        if not isinstance(scanner.category, RiskCategory):
            raise TypeError(f"scanner {scanner_id!r} declares an invalid category")
        if process_factory is not None and ":" not in process_factory:
            raise ValueError("process_factory must look like 'module:qualname'")
        registration = ScannerRegistration(
            scanner=scanner,
            order=len(self._registrations),
            process_factory=process_factory,
        )
        self._registrations.append(registration)
        self._by_id[scanner_id] = registration
        return registration

    def register_all(self, scanners: Iterator[Scanner] | list[Scanner]) -> None:
        for scanner in scanners:
            self.register(scanner)

    # --- lookup -----------------------------------------------------------
    @property
    def registrations(self) -> tuple[ScannerRegistration, ...]:
        return tuple(self._registrations)

    def by_id(self, scanner_id: str) -> ScannerRegistration | None:
        return self._by_id.get(scanner_id)

    def for_category(self, category: RiskCategory) -> tuple[ScannerRegistration, ...]:
        return tuple(item for item in self._registrations if item.category is category)

    def categories(self) -> tuple[RiskCategory, ...]:
        seen: list[RiskCategory] = []
        for item in self._registrations:
            if item.category not in seen:
                seen.append(item.category)
        return tuple(seen)

    def missing_categories(self) -> tuple[RiskCategory, ...]:
        """Categories without a scanner. Used by startup diagnostics."""
        present = set(self.categories())
        return tuple(category for category in RiskCategory if category not in present)

    def scanners(self) -> tuple[Scanner, ...]:
        return tuple(item.scanner for item in self._registrations)

    def __len__(self) -> int:
        return len(self._registrations)

    def __iter__(self) -> Iterator[ScannerRegistration]:
        return iter(self._registrations)

    def __contains__(self, scanner_id: object) -> bool:
        return isinstance(scanner_id, str) and scanner_id in self._by_id

    # --- selection --------------------------------------------------------
    def select(self, rule_config: RuleConfig | None = None) -> tuple[ScannerRegistration, ...]:
        """Apply server-side rule selection.

        ``RuleConfig`` addresses *rules*; scanners own their rule ids. The
        registry therefore only honours entries that name a known scanner id and
        leaves per-rule filtering to the scanner implementation.
        """
        if rule_config is None:
            return self.registrations
        known = set(self._by_id)
        if rule_config.enabled_rules:
            wanted = {rule_id for rule_id in rule_config.enabled_rules if rule_id in known}
            if wanted:
                return tuple(item for item in self._registrations if item.scanner_id in wanted)
        disabled = {rule_id for rule_id in rule_config.disabled_rules if rule_id in known}
        if disabled:
            return tuple(item for item in self._registrations if item.scanner_id not in disabled)
        return self.registrations


__all__ = ["RuleRegistry", "ScannerRegistration"]
