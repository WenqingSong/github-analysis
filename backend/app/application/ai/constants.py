"""Frozen AI prompt/context constants (BE-08).

``PROMPT_VERSION`` participates in the AI cache key. Any change to the system
prompt, to the user payload layout or to the output contract requires a bump of
``AI_PROMPT_VERSION`` (``app/core/versions.py``) so that cached advice is never
reused across incompatible prompts.
"""

from __future__ import annotations

from typing import Final

from app.core.versions import AI_PROMPT_VERSION

PROMPT_VERSION: Final[str] = AI_PROMPT_VERSION

#: Identifier of the structured JSON contract the model must satisfy.
RESPONSE_SCHEMA_ID: Final[str] = "ai_advice.v1"

#: Context budget. Keeps every prompt far below ``LLMRequest.user_prompt`` (100k).
MAX_PAYLOAD_CHARS: Final[int] = 40_000
MAX_PROMPT_FINDINGS: Final[int] = 25
MAX_PROMPT_FILES: Final[int] = 200
MAX_CONTEXT_LIMITATIONS: Final[int] = 10
MAX_DESCRIPTION_CHARS: Final[int] = 400
MAX_TITLE_CHARS: Final[int] = 160

#: Response budget enforced by the validator (not only by the model).
MAX_REMEDIATION_ITEMS: Final[int] = 8
MAX_ADVICE_LIMITATIONS: Final[int] = 10
MAX_SUMMARY_CHARS: Final[int] = 4000
MAX_CODING_PROMPT_CHARS: Final[int] = 20_000
MAX_PLAN_ITEM_DESCRIPTION_CHARS: Final[int] = 4000
MAX_PLAN_ITEM_TITLE_CHARS: Final[int] = 200
MAX_ENVIRONMENT_NOTE_CHARS: Final[int] = 2000
MAX_LIMITATION_CHARS: Final[int] = 500

__all__ = [
    "MAX_ADVICE_LIMITATIONS",
    "MAX_CODING_PROMPT_CHARS",
    "MAX_CONTEXT_LIMITATIONS",
    "MAX_DESCRIPTION_CHARS",
    "MAX_ENVIRONMENT_NOTE_CHARS",
    "MAX_LIMITATION_CHARS",
    "MAX_PAYLOAD_CHARS",
    "MAX_PLAN_ITEM_DESCRIPTION_CHARS",
    "MAX_PLAN_ITEM_TITLE_CHARS",
    "MAX_PROMPT_FILES",
    "MAX_PROMPT_FINDINGS",
    "MAX_REMEDIATION_ITEMS",
    "MAX_SUMMARY_CHARS",
    "MAX_TITLE_CHARS",
    "PROMPT_VERSION",
    "RESPONSE_SCHEMA_ID",
]
