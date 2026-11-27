"""Export registry: one call from a route to a rendered document.

``GET /api/v1/reports/{id}/export?format=json|markdown`` (BE-07) uses
:meth:`ReportExportRegistry.export`, which:

* resolves the format and raises ``EXPORT_UNSUPPORTED`` (HTTP 422) for anything
  else — never a silent default;
* binds the optional AI advice to the exporter that will render it;
* returns the media type and a deterministic filename in addition to the body.

The registry is stateless and performs no IO.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

from app.application.export.json_exporter import AdviceResolver, JsonReportExporter
from app.application.export.markdown_exporter import MarkdownReportExporter
from app.core.errors import AppError, ErrorCode
from app.domain.enums import ExportFormat
from app.domain.models.ai import AIAdvice
from app.domain.models.report import Report
from app.domain.ports.support import ReportExporter

ExporterFactory = Callable[[AIAdvice | None], ReportExporter]

_EXTENSIONS: Final[dict[ExportFormat, str]] = {
    ExportFormat.json: "json",
    ExportFormat.markdown: "md",
}


@dataclass(frozen=True, slots=True)
class ExportResult:
    """Rendered document plus transport metadata."""

    format: ExportFormat
    media_type: str
    content: str
    exporter_id: str
    filename: str


def _default_factories(
    advice_resolver: AdviceResolver | None,
) -> dict[ExportFormat, ExporterFactory]:
    return {
        ExportFormat.json: lambda advice: JsonReportExporter(
            advice=advice, advice_resolver=advice_resolver
        ),
        ExportFormat.markdown: lambda advice: MarkdownReportExporter(
            advice=advice, advice_resolver=advice_resolver
        ),
    }


class ReportExportRegistry:
    """Resolves ``ExportFormat`` to a concrete :class:`ReportExporter`.

    ``advice_resolver`` is consulted at export time so that a single exporter
    instance (the shape BE-07's ``ReportService`` needs) always renders the
    newest advice of the report being exported.
    """

    def __init__(
        self,
        factories: Mapping[ExportFormat, ExporterFactory] | None = None,
        *,
        advice_resolver: AdviceResolver | None = None,
    ) -> None:
        self._factories: dict[ExportFormat, ExporterFactory] = dict(
            factories if factories is not None else _default_factories(advice_resolver)
        )

    @property
    def formats(self) -> tuple[ExportFormat, ...]:
        return tuple(self._factories)

    def register(self, format: ExportFormat, factory: ExporterFactory) -> None:
        self._factories[format] = factory

    def get_exporter(
        self, format: ExportFormat | str, *, advice: AIAdvice | None = None
    ) -> ReportExporter:
        resolved = _coerce_format(format)
        factory = self._factories.get(resolved)
        if factory is None:
            raise AppError(ErrorCode.EXPORT_UNSUPPORTED)
        return factory(advice)

    def export(
        self,
        report: Report,
        format: ExportFormat | str,
        *,
        advice: AIAdvice | None = None,
    ) -> ExportResult:
        exporter = self.get_exporter(format, advice=advice)
        content = exporter.export(report)
        return ExportResult(
            format=exporter.format,
            media_type=exporter.media_type,
            content=content,
            exporter_id=exporter.exporter_id,
            filename=_filename(report, exporter.format),
        )


def _coerce_format(format: ExportFormat | str) -> ExportFormat:
    if isinstance(format, ExportFormat):
        return format
    try:
        return ExportFormat(str(format).strip().lower())
    except ValueError as exc:
        raise AppError(ErrorCode.EXPORT_UNSUPPORTED) from exc


def _filename(report: Report, format: ExportFormat) -> str:
    return f"repolens-report-{report.commit_sha[:7]}-{report.id.hex[:8]}.{_EXTENSIONS[format]}"


__all__ = ["ExportResult", "ExporterFactory", "ReportExportRegistry"]
