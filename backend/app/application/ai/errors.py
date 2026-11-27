"""AI specific exceptions.

The public error codes stay frozen (``AI_NOT_CONFIGURED``,
``AI_PROVIDER_FAILED``, ``AI_RESPONSE_INVALID``). ``kind`` is an internal,
non-contract discriminator used for tests and for the human readable limitation
attached to a failed advice.
"""

from __future__ import annotations

from app.core.errors import ErrorCode

#: Internal discriminators for ``AI_RESPONSE_INVALID``.
RESPONSE_INVALID_KINDS: frozenset[str] = frozenset(
    {
        "invalid_json",
        "invalid_schema",
        "empty_summary",
        "invalid_reference",
        "invalid_priority",
        "unsafe_directive",
        "unproven_conclusion",
        "provenance",
    }
)


class AIResponseInvalidError(Exception):
    """The model output failed parsing, schema or business validation."""

    def __init__(self, kind: str, reason: str) -> None:
        self.kind = kind
        self.reason = reason
        super().__init__(f"{kind}: {reason}")

    @property
    def error_code(self) -> ErrorCode:
        return ErrorCode.AI_RESPONSE_INVALID


__all__ = ["RESPONSE_INVALID_KINDS", "AIResponseInvalidError"]
