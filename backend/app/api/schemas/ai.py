"""AI advice request DTOs."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class CreateAIAdviceRequest(BaseModel):
    """``POST /api/v1/reports/{id}/ai`` body.

    ``force_regenerate`` bypasses an existing advice for the same
    ``prompt_version``; it never changes the report itself.
    """

    model_config = ConfigDict(extra="forbid")

    force_regenerate: bool = False


__all__ = ["CreateAIAdviceRequest"]
