"""Report export layer (BE-08).

Two frozen formats (``ExportFormat.json`` / ``ExportFormat.markdown``), both
implementing :class:`~app.domain.ports.support.ReportExporter`. The registry is
the single entry point for BE-07's ``GET /reports/{id}/export`` route.
"""

from __future__ import annotations

from app.application.export.escaping import (
    escape_blockquote,
    escape_cell,
    escape_code_literal,
    escape_inline,
)
from app.application.export.json_exporter import AdviceResolver, JsonReportExporter
from app.application.export.markdown_exporter import MarkdownReportExporter
from app.application.export.registry import (
    ExporterFactory,
    ExportResult,
    ReportExportRegistry,
)

__all__ = [
    "AdviceResolver",
    "ExportResult",
    "ExporterFactory",
    "JsonReportExporter",
    "MarkdownReportExporter",
    "ReportExportRegistry",
    "escape_blockquote",
    "escape_cell",
    "escape_code_literal",
    "escape_inline",
]
