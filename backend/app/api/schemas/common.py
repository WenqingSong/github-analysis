"""Uniform API envelope.

Success and error responses share exactly this shape::

    {"code": "OK", "message": "success", "data": {...}, "request_id": "uuid"}

SSE streams and binary/markdown exports are the only documented exceptions.
"""

from __future__ import annotations

from typing import Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")

SUCCESS_CODE = "OK"
SUCCESS_MESSAGE = "success"


class ApiEnvelope(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(default=SUCCESS_CODE, max_length=64)
    message: str = Field(default=SUCCESS_MESSAGE, max_length=500)
    data: T | None = None
    request_id: UUID


__all__ = ["SUCCESS_CODE", "SUCCESS_MESSAGE", "ApiEnvelope"]
