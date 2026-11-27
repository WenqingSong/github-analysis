"""Response validation for AI advice.

Every response — mock or (one day) real — travels the same path:

1. JSON parsing (``invalid_json``);
2. schema validation against ``ai_advice.v1`` (``invalid_schema``);
3. business validation: finding references, file references, remediation
   priority, field budgets, output desensitisation and unsafe directives;
4. provenance validation: mock output must be labelled simulated, real output
   must never be labelled as simulated.

A failure raises :class:`~app.application.ai.errors.AIResponseInvalidError`,
which the service turns into a ``FAILED`` advice with ``AI_RESPONSE_INVALID``.
Nothing is ever silently repaired into a "successful" advice.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Final
from uuid import UUID

from pydantic import ValidationError

from app.application.ai.constants import (
    MAX_ADVICE_LIMITATIONS,
    MAX_CODING_PROMPT_CHARS,
    MAX_ENVIRONMENT_NOTE_CHARS,
    MAX_LIMITATION_CHARS,
    MAX_PLAN_ITEM_DESCRIPTION_CHARS,
    MAX_PLAN_ITEM_TITLE_CHARS,
    MAX_REMEDIATION_ITEMS,
    MAX_SUMMARY_CHARS,
)
from app.application.ai.context import AIContext
from app.application.ai.errors import AIResponseInvalidError
from app.application.ai.sanitizer import AISanitizer, SanitizedText
from app.application.ai.schemas import AIAdvicePayload
from app.domain.enums import AIMode, Severity
from app.domain.models.ai import LLMResponse, RecommendedEnvironment, RemediationItem

_SEVERITY_RANK: Final[dict[Severity, int]] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

#: Advice that would instruct credential probing, remote writes or destructive
#: host operations is rejected instead of being stored and exported.
_UNSAFE_DIRECTIVES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("destructive-command", re.compile(r"(?i)\brm\s+-[rf]{1,2}\s+/")),
    ("privileged-command", re.compile(r"(?i)\bsudo\s+\S")),
    ("remote-write", re.compile(r"(?i)\bgit\s+push\b")),
    ("history-rewrite", re.compile(r"(?i)\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f)")),
    ("download-execute", re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|k|da)?sh\b")),
    (
        "credential-probing",
        re.compile(
            r"(?i)\b(?:cat|less|more|head|tail|cp|scp|curl|nc)\b[^\n]*"
            r"(?:\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc)"
        ),
    ),
    ("secret-enumeration", re.compile(r"(?i)\b(?:printenv|env)\s*\|\s*(?:grep|sort|head|less)")),
    ("over-permissive", re.compile(r"(?i)\bchmod\s+(?:-R\s+)?777\b")),
    (
        "secret-export",
        re.compile(r"(?i)\bexport\s+[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)\s*="),
    ),
)

#: Security conclusions that a partial scan cannot support. They are rejected
#: only when coverage is incomplete or the deterministic score is provisional.
_UNPROVEN_CONCLUSIONS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "secure-claim",
        re.compile(
            r"(?i)\b(?:is|are|remains?)\s+(?:fully\s+|completely\s+|entirely\s+|totally\s+)?"
            r"(?:secure|vulnerability[- ]free|risk[- ]free)\b"
        ),
    ),
    (
        "no-vulnerability-claim",
        re.compile(
            r"(?i)\bno\s+(?:known\s+|remaining\s+|other\s+|security\s+)*vulnerabilit(?:y|ies)\b"
        ),
    ),
    (
        "no-risk-claim",
        re.compile(r"(?i)\b(?:has|have|contains?)\s+no\s+(?:security\s+)?risks?\b"),
    ),
    (
        "audit-claim",
        re.compile(
            r"(?i)\b(?:passes?|passed|clears?|cleared)\s+(?:the\s+)?(?:security\s+)?(?:audit|review)\b"
        ),
    ),
    (
        "compliance-claim",
        re.compile(r"(?i)\bis\s+fully\s+(?:compliant|audited|reviewed)\b"),
    ),
)


@dataclass(frozen=True, slots=True)
class ValidatedAdvice:
    """Sanitised, grounded content ready to become an :class:`AIAdvice`."""

    summary: str
    recommended_environment: RecommendedEnvironment | None
    remediation_plan: tuple[RemediationItem, ...]
    coding_prompt: str | None
    limitations: tuple[str, ...] = ()
    redactions: int = 0
    neutralisations: int = 0
    dropped_items: int = 0


@dataclass
class _Counters:
    redactions: int = 0
    neutralisations: int = 0
    notes: list[str] = field(default_factory=list)

    def add(self, sanitized: SanitizedText) -> None:
        self.redactions += sanitized.redactions
        self.neutralisations += sanitized.neutralisations


class ResponseValidator:
    """Parses, sanitises and grounds model output."""

    def __init__(
        self,
        *,
        sanitizer: AISanitizer | None = None,
        strict_references: bool = True,
        max_remediation_items: int = MAX_REMEDIATION_ITEMS,
    ) -> None:
        if max_remediation_items < 1:
            raise ValueError("max_remediation_items must be >= 1")
        self._sanitizer = sanitizer or AISanitizer()
        self._strict_references = strict_references
        self._max_remediation_items = max_remediation_items

    @property
    def strict_references(self) -> bool:
        return self._strict_references

    # -- transport / schema ---------------------------------------------
    def parse(self, text: str) -> AIAdvicePayload:
        if not text or not text.strip():
            raise AIResponseInvalidError("invalid_json", "the provider returned an empty response")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AIResponseInvalidError(
                "invalid_json", f"response is not valid JSON ({exc.msg} at line {exc.lineno})"
            ) from exc
        if not isinstance(data, dict):
            raise AIResponseInvalidError("invalid_json", "response must be a single JSON object")
        try:
            return AIAdvicePayload.model_validate(data)
        except ValidationError as exc:
            raise AIResponseInvalidError(
                "invalid_schema", _summarise_validation_error(exc)
            ) from exc

    def check_provenance(
        self,
        response: LLMResponse,
        *,
        expected_mode: AIMode,
        expected_request_id: UUID | None = None,
    ) -> None:
        """A mock response can never pass as real output and vice versa."""
        if expected_request_id is not None and response.request_id != expected_request_id:
            raise AIResponseInvalidError(
                "provenance",
                "the provider answered a different request than the one it was given",
            )
        if response.provider_mode is not expected_mode:
            raise AIResponseInvalidError(
                "provenance",
                f"provider returned mode {response.provider_mode.value} while the advisor "
                f"is configured for {expected_mode.value}",
            )
        if expected_mode is AIMode.mock:
            if not response.simulated:
                raise AIResponseInvalidError(
                    "provenance", "mock mode requires a simulated response"
                )
            if "mock" not in response.model.lower():
                raise AIResponseInvalidError(
                    "provenance",
                    "mock output must carry an explicit simulated model label "
                    f"(got {response.model!r})",
                )
        if expected_mode is AIMode.real and response.simulated:
            raise AIResponseInvalidError(
                "provenance", "real mode must not return a response marked as simulated"
            )

    # -- business validation --------------------------------------------
    def validate(self, payload: AIAdvicePayload, context: AIContext) -> ValidatedAdvice:
        counters = _Counters()

        summary = self._sanitizer.sanitize(payload.summary, max_length=MAX_SUMMARY_CHARS)
        counters.add(summary)
        if not summary.text:
            raise AIResponseInvalidError("empty_summary", "summary is empty after sanitisation")
        self._reject_unsafe(summary.text, "summary")
        self._reject_unproven_conclusion(summary.text, context, "summary")

        environment = self._validate_environment(payload.recommended_environment, counters)

        items: list[RemediationItem] = []
        dropped = 0
        for raw_item in payload.remediation_plan:
            item = self._validate_item(raw_item, context, counters)
            if item is None:
                dropped += 1
                continue
            items.append(item)

        items.sort(
            key=lambda item: (
                _SEVERITY_RANK[item.priority],
                item.title.lower(),
                str(item.related_finding_ids[0]) if item.related_finding_ids else "",
            )
        )
        if len(items) > self._max_remediation_items:
            dropped += len(items) - self._max_remediation_items
            items = items[: self._max_remediation_items]

        coding_prompt: str | None = None
        if payload.coding_prompt:
            sanitized_prompt = self._sanitizer.sanitize(
                payload.coding_prompt, max_length=MAX_CODING_PROMPT_CHARS
            )
            counters.add(sanitized_prompt)
            if sanitized_prompt.text:
                self._reject_unsafe(sanitized_prompt.text, "coding_prompt")
                self._reject_unproven_conclusion(sanitized_prompt.text, context, "coding_prompt")
                coding_prompt = sanitized_prompt.text

        limitations = self._limitations(payload, counters, dropped)
        return ValidatedAdvice(
            summary=summary.text,
            recommended_environment=environment,
            remediation_plan=tuple(items),
            coding_prompt=coding_prompt,
            limitations=limitations,
            redactions=counters.redactions,
            neutralisations=counters.neutralisations,
            dropped_items=dropped,
        )

    # -- internals ------------------------------------------------------
    def _validate_item(
        self,
        raw_item: RemediationItem,
        context: AIContext,
        counters: _Counters,
    ) -> RemediationItem | None:
        related = tuple(dict.fromkeys(raw_item.related_finding_ids))
        unknown_findings = [
            finding_id for finding_id in related if finding_id not in context.allowed_finding_ids
        ]
        unknown_files = [
            path for path in raw_item.affected_files if path not in context.allowed_files
        ]
        if unknown_findings or unknown_files:
            reason = _describe_reference_violation(unknown_findings, unknown_files)
            if self._strict_references:
                raise AIResponseInvalidError("invalid_reference", reason)
            counters.notes.append(
                "A remediation item was discarded because it referenced content that the "
                f"report does not contain ({reason})."
            )
            return None

        if not self._priority_allowed(raw_item.priority, related, context):
            reason = (
                f"priority {raw_item.priority.value} exceeds the severity of the referenced "
                "findings"
            )
            if self._strict_references:
                raise AIResponseInvalidError("invalid_priority", reason)
            counters.notes.append(f"A remediation item was discarded: {reason}.")
            return None

        title = self._sanitizer.sanitize(raw_item.title, max_length=MAX_PLAN_ITEM_TITLE_CHARS)
        description = self._sanitizer.sanitize(
            raw_item.description, max_length=MAX_PLAN_ITEM_DESCRIPTION_CHARS
        )
        counters.add(title)
        counters.add(description)
        if not title.text or not description.text:
            raise AIResponseInvalidError(
                "invalid_schema", "a remediation item became empty after sanitisation"
            )
        self._reject_unsafe(title.text, "remediation title")
        self._reject_unsafe(description.text, "remediation description")
        self._reject_unproven_conclusion(description.text, context, "remediation description")
        return RemediationItem(
            priority=raw_item.priority,
            title=title.text,
            description=description.text,
            related_finding_ids=related,
            affected_files=tuple(raw_item.affected_files),
        )

    def _priority_allowed(
        self,
        priority: Severity,
        related: tuple[UUID, ...],
        context: AIContext,
    ) -> bool:
        if related:
            severities = [
                severity
                for severity in (context.severity_of(finding_id) for finding_id in related)
                if severity is not None
            ]
            if not severities:
                return False
            most_severe = min(severities, key=lambda severity: _SEVERITY_RANK[severity])
            return _SEVERITY_RANK[priority] >= _SEVERITY_RANK[most_severe]
        ceiling = context.highest_severity or Severity.LOW
        return _SEVERITY_RANK[priority] >= _SEVERITY_RANK[ceiling]

    def _validate_environment(
        self, raw_environment: RecommendedEnvironment | None, counters: _Counters
    ) -> RecommendedEnvironment | None:
        if raw_environment is None:
            return None
        env_variables: list[str] = []
        for raw_name in raw_environment.env_variables[:20]:
            name = self._sanitizer.identifier(raw_name, max_length=100).text
            if not name:
                continue
            candidate = name.split("=", 1)[0].strip()
            if not _ENV_NAME.match(candidate):
                counters.notes.append(
                    "An environment variable entry was discarded because it was not a variable name."
                )
                continue
            env_variables.append(candidate)

        setup_commands: list[str] = []
        for command in raw_environment.setup_commands[:10]:
            sanitized = self._sanitizer.sanitize(command, max_length=300)
            counters.add(sanitized)
            if sanitized.text:
                self._reject_unsafe(sanitized.text, "setup command")
                setup_commands.append(sanitized.text)

        system_dependencies = [
            sanitized.text
            for dependency in raw_environment.system_dependencies[:10]
            if (sanitized := self._sanitizer.sanitize(dependency, max_length=200)).text
        ]

        notes = None
        if raw_environment.notes:
            sanitized_notes = self._sanitizer.sanitize(
                raw_environment.notes, max_length=MAX_ENVIRONMENT_NOTE_CHARS
            )
            counters.add(sanitized_notes)
            self._reject_unsafe(sanitized_notes.text, "environment notes")
            notes = sanitized_notes.text or None

        return RecommendedEnvironment(
            language_runtime=self._optional_text(raw_environment.language_runtime, 200, counters),
            package_manager=self._optional_text(raw_environment.package_manager, 100, counters),
            system_dependencies=tuple(dict.fromkeys(system_dependencies)),
            env_variables=tuple(dict.fromkeys(env_variables)),
            setup_commands=tuple(setup_commands),
            notes=notes,
        )

    def _optional_text(self, value: str | None, max_length: int, counters: _Counters) -> str | None:
        if not value:
            return None
        sanitized = self._sanitizer.sanitize(value, max_length=max_length)
        counters.add(sanitized)
        return sanitized.text or None

    def _limitations(
        self, payload: AIAdvicePayload, counters: _Counters, dropped: int
    ) -> tuple[str, ...]:
        collected: list[str] = []
        for raw_limitation in payload.limitations:
            sanitized = self._sanitizer.sanitize(raw_limitation, max_length=MAX_LIMITATION_CHARS)
            counters.add(sanitized)
            if sanitized.text and sanitized.text not in collected:
                collected.append(sanitized.text)
        collected.extend(note for note in counters.notes if note not in collected)
        if counters.redactions:
            collected.append(
                "Model output contained credential-like content that was redacted before storage."
            )
        if counters.neutralisations:
            collected.append(
                "Model output contained instruction-like text that was neutralised before storage."
            )
        if dropped:
            collected.append(
                f"{dropped} remediation item(s) were discarded by response validation."
            )
        return tuple(dict.fromkeys(collected))[:MAX_ADVICE_LIMITATIONS]

    def _reject_unsafe(self, text: str, location: str) -> None:
        for label, pattern in _UNSAFE_DIRECTIVES:
            if pattern.search(text):
                raise AIResponseInvalidError(
                    "unsafe_directive",
                    f"advice contains a forbidden instruction ({label}) in {location}",
                )

    @staticmethod
    def _reject_unproven_conclusion(text: str, context: AIContext, location: str) -> None:
        """A partial scan can never be summarised as "secure" or "clean"."""
        if context.coverage_complete and not context.provisional:
            return
        for label, pattern in _UNPROVEN_CONCLUSIONS:
            if pattern.search(text):
                raise AIResponseInvalidError(
                    "unproven_conclusion",
                    f"advice states an unproven security conclusion ({label}) in {location} "
                    "while scan coverage is incomplete",
                )


def _summarise_validation_error(error: ValidationError) -> str:
    first = error.errors()[0]
    location = ".".join(str(part) for part in first.get("loc", ())) or "<root>"
    message = str(first.get("msg", "invalid value"))
    return f"{location}: {message}"[:300]


def _describe_reference_violation(unknown_findings: list[UUID], unknown_files: list[str]) -> str:
    parts: list[str] = []
    if unknown_findings:
        parts.append(
            "unknown finding id(s): "
            + ", ".join(str(finding_id) for finding_id in unknown_findings[:3])
        )
    if unknown_files:
        parts.append("file(s) without report evidence: " + ", ".join(unknown_files[:3]))
    return "; ".join(parts)[:300]


__all__ = ["ResponseValidator", "ValidatedAdvice"]
