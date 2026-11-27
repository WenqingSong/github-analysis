"""JSON report exporter.

Serialises the frozen public :class:`~app.domain.models.report.Report` exactly
as stored (``model_dump(mode="json")``): fixed commit SHA, every version field,
coverage, score with its deduction audit trail and the full redacted findings
with their evidence. Nothing is recomputed, no clock is read, no network or
snapshot access happens.

When an :class:`~app.domain.models.ai.AIAdvice` is supplied it is embedded under
``ai_advice`` together with an explicit ``ai_advice_source`` block, so simulated
mock advice can never be mistaken for model output.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from app.domain.enums import ExportFormat
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report

JSON_INDENT = 2

#: Resolves the newest advice for a report at export time (``None`` when none).
AdviceResolver = Callable[[Report], AIAdvice | None]


class JsonReportExporter:
    """``ReportExporter`` implementation for ``format=json``.

    ``advice`` binds one advice object (tests, one-shot exports);
    ``advice_resolver`` is preferred for a long-lived exporter instance because
    BE-07's ``ReportService`` reuses the same exporter for every report.
    """

    exporter_id = "report-json"
    format = ExportFormat.json
    media_type = "application/json"

    def __init__(
        self,
        *,
        advice: AIAdvice | None = None,
        advice_resolver: AdviceResolver | None = None,
    ) -> None:
        self._advice = advice
        self._advice_resolver = advice_resolver

    def _resolve_advice(self, report: Report) -> AIAdvice | None:
        advice = self._advice
        if advice is None and self._advice_resolver is not None:
            advice = self._advice_resolver(report)
        if advice is not None and advice.report_id != report.id:
            raise ValueError("AI advice does not belong to this report")
        return advice

    def export(self, report: Report) -> str:
        document: dict[str, object] = {"report": report.model_dump(mode="json")}
        advice = self._resolve_advice(report)
        if advice is not None:
            document["ai_advice"] = advice.model_dump(mode="json")
            document["ai_advice_source"] = {
                "provider_mode": advice.provider_mode.value,
                "model": advice.model,
                "simulated": advice.simulated,
                "prompt_version": advice.prompt_version,
                "status": advice.status.value,
            }
        return json.dumps(document, ensure_ascii=False, indent=JSON_INDENT, sort_keys=False)


__all__ = ["JsonReportExporter"]
