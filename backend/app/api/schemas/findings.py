"""Finding query pagination contract."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.core.limits import DEFAULT_PAGE, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE
from app.domain.enums import Confidence, RiskCategory, Severity
from app.domain.models.common import Page
from app.domain.models.risk import Finding
from app.domain.ports.persistence import FindingQuery

FindingPage = Page[Finding]


class FindingQueryParams(BaseModel):
    """Query string contract for ``GET /reports/{id}/findings``."""

    model_config = ConfigDict(extra="forbid")

    page: int = Field(default=DEFAULT_PAGE, ge=1)
    page_size: int = Field(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    category: RiskCategory | None = None
    severity: Severity | None = None
    confidence: Confidence | None = None

    def to_domain(self) -> FindingQuery:
        return FindingQuery(
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            page=self.page,
            page_size=self.page_size,
        )


__all__ = ["FindingPage", "FindingQueryParams"]
