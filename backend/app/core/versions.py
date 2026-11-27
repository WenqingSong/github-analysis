"""Frozen version constants.

Every value that can change report output is versioned here. A change to any of
``rule_version`` / ``scoring_version`` / ``scan_policy_version`` /
``engine_version`` invalidates report cache entries (see CONTRACTS.md).
"""

from __future__ import annotations

from typing import Final

SCHEMA_VERSION: Final[str] = "1.1.0"
ENGINE_VERSION: Final[str] = "1.0.0"
RULE_VERSION: Final[str] = "1.0.0"
SCORING_VERSION: Final[str] = "1.0.0"
SCAN_POLICY_VERSION: Final[str] = "1.0.0"
AI_PROMPT_VERSION: Final[str] = "1.0.0"

#: Previously released database schemas that may be adopted *in place*.
#:
#: Membership only says "this version label is recognised"; it is never enough
#: on its own. ``Database.initialize`` still inspects the physical structure and
#: rewrites the metadata row only when the structure is byte-for-byte what the
#: current build creates (``1.0.0`` databases exist in both shapes because the
#: ``findings`` composite primary key shipped without a version bump).
COMPATIBLE_SCHEMA_VERSIONS: Final[tuple[str, ...]] = ("1.0.0",)

#: Pinned Gitleaks release used by the container image.
GITLEAKS_VERSION: Final[str] = "8.30.1"

VERSION_FIELDS: Final[tuple[str, ...]] = (
    "schema_version",
    "engine_version",
    "rule_version",
    "scoring_version",
    "scan_policy_version",
)

__all__ = [
    "AI_PROMPT_VERSION",
    "COMPATIBLE_SCHEMA_VERSIONS",
    "ENGINE_VERSION",
    "GITLEAKS_VERSION",
    "RULE_VERSION",
    "SCAN_POLICY_VERSION",
    "SCHEMA_VERSION",
    "SCORING_VERSION",
    "VERSION_FIELDS",
]
