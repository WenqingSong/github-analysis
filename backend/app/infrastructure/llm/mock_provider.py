"""Deterministic mock LLM provider (default ``AI_MODE=mock``).

The mock is a *transport*, exactly like a future real provider: it receives an
:class:`~app.domain.models.ai.LLMRequest`, returns an
:class:`~app.domain.models.ai.LLMResponse` (or raises a provider error) and its
text goes through the same parsing, schema validation, reference validation and
output sanitisation as real output. It never returns a pre-built
:class:`~app.domain.models.ai.AIAdvice` and never bypasses the advisor.

Response content is derived from the structured prompt payload, so advice stays
consistent with the real report:

* recommended environment follows the detected technology/manifests;
* remediation items reference only finding ids the payload declared allowed;
* priorities mirror the reported severities;
* affected files are the evidence paths of the referenced findings;
* limitations repeat every coverage limitation of the scan.

Scenarios exist for internal configuration and tests only
(``AI_MOCK_SCENARIO``); they are not part of the public API.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from enum import StrEnum
from typing import Final

from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse
from app.domain.ports.llm import LLMProviderError, LLMProviderTimeoutError

MOCK_PROVIDER_NAME: Final[str] = "mock"
MOCK_MODEL_NAME: Final[str] = "repolens-mock-advice-1"
DEFAULT_SLOW_RESPONSE_DELAY_MS: Final[int] = 500

_SEVERITIES: Final[tuple[str, ...]] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_RANK: Final[dict[str, int]] = {name: index for index, name in enumerate(_SEVERITIES)}
_CONFIDENCE_RANK: Final[dict[str, int]] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

_PACKAGE_MANAGER_BY_ECOSYSTEM: Final[dict[str, str]] = {
    "PYTHON": "pip",
    "NODE": "npm",
    "GO": "go modules",
    "JAVA": "maven",
    "RUST": "cargo",
    "PHP": "composer",
    "RUBY": "bundler",
    "DOTNET": "nuget",
}

#: Language name (as reported by the technology detector) -> ecosystem.
_ECOSYSTEM_BY_LANGUAGE: Final[dict[str, str]] = {
    "python": "PYTHON",
    "javascript": "NODE",
    "typescript": "NODE",
    "node": "NODE",
    "go": "GO",
    "java": "JAVA",
    "kotlin": "JAVA",
    "rust": "RUST",
    "php": "PHP",
    "ruby": "RUBY",
    "c#": "DOTNET",
    "f#": "DOTNET",
}

_SETUP_BY_MANIFEST_KIND: Final[dict[str, str]] = {
    "REQUIREMENTS": "pip install -r {path}",
    "PYPROJECT": "pip install -e .",
    "PIPFILE": "pipenv install",
    "PACKAGE_JSON": "npm ci",
    "GO_MOD": "go mod download",
    "CARGO": "cargo build",
    "POM": "mvn -q -DskipTests package",
    "GRADLE": "./gradlew build",
    "COMPOSER": "composer install",
    "GEMFILE": "bundle install",
    "DOCKERFILE": "docker build .",
    "COMPOSE": "docker compose up --build",
}

_MAX_PLAN_ITEMS: Final[int] = 8
_MAX_DESCRIPTION: Final[int] = 4000


class MockScenario(StrEnum):
    """Internal mock behaviour switch (``AI_MOCK_SCENARIO``)."""

    success = "success"
    slow_response = "slow_response"
    timeout = "timeout"
    rate_limited = "rate_limited"
    invalid_json = "invalid_json"
    invalid_schema = "invalid_schema"
    provider_error = "provider_error"
    hallucination = "hallucination"


SCENARIOS: Final[tuple[str, ...]] = tuple(scenario.value for scenario in MockScenario)


class MockRateLimitedError(LLMProviderError):
    """Provider level rate limiting (mapped to ``AI_PROVIDER_FAILED``)."""


def _as_dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _text(value: object, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


def _int(value: object, default: int = 0) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return default


def _severity_rank(value: str) -> int:
    return _SEVERITY_RANK.get(value.upper(), len(_SEVERITIES))


class MockLLMProvider:
    """``LLMProvider`` implementation that never touches the network."""

    mode: AIMode = AIMode.mock

    def __init__(
        self,
        *,
        scenario: str = MockScenario.success.value,
        delay_ms: int = 0,
        model: str = MOCK_MODEL_NAME,
    ) -> None:
        try:
            self._scenario = MockScenario(scenario)
        except ValueError as exc:
            raise ValueError(
                f"unknown mock scenario {scenario!r}; expected one of {', '.join(SCENARIOS)}"
            ) from exc
        if delay_ms < 0:
            raise ValueError("delay_ms must be >= 0")
        self._delay_ms = delay_ms
        self._model = model
        self._requests: list[LLMRequest] = []

    @property
    def provider(self) -> str:
        return MOCK_PROVIDER_NAME

    @property
    def scenario(self) -> MockScenario:
        return self._scenario

    @property
    def requests(self) -> tuple[LLMRequest, ...]:
        """Requests seen so far (test/diagnostics only; never logged)."""
        return tuple(self._requests)

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self._requests.append(request)
        scenario = self._scenario

        if scenario is MockScenario.timeout:
            raise LLMProviderTimeoutError("mock provider timed out")
        if scenario is MockScenario.rate_limited:
            raise MockRateLimitedError("mock provider rate limited, retry later")
        if scenario is MockScenario.provider_error:
            raise LLMProviderError("mock provider failed")

        delay_ms = self._delay_ms
        if scenario is MockScenario.slow_response and delay_ms == 0:
            delay_ms = DEFAULT_SLOW_RESPONSE_DELAY_MS
        if delay_ms:
            await asyncio.sleep(delay_ms / 1000)

        text = self._render(request)
        return LLMResponse(
            request_id=request.request_id,
            provider=MOCK_PROVIDER_NAME,
            model=self._model,
            provider_mode=AIMode.mock,
            simulated=True,
            text=text,
            finish_reason="stop",
            prompt_tokens=max(len(request.user_prompt) // 4, 1),
            completion_tokens=max(len(text) // 4, 1),
            latency_ms=float(delay_ms),
        )

    # -- rendering -------------------------------------------------------
    def _render(self, request: LLMRequest) -> str:
        data = self._repository_data(request.user_prompt)
        if self._scenario is MockScenario.invalid_json:
            return '{"summary": "the mock cut this sentence in the middle'
        if self._scenario is MockScenario.invalid_schema:
            return json.dumps({"remediation_plan": []})
        if self._scenario is MockScenario.hallucination:
            payload = self._hallucinated_payload(data)
        else:
            payload = self._payload(data)
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    @staticmethod
    def _repository_data(user_prompt: str) -> dict[str, object]:
        try:
            document = json.loads(user_prompt)
        except (json.JSONDecodeError, TypeError):
            return {}
        if not isinstance(document, dict):
            return {}
        return _as_dict(document.get("repository_data"))

    def _payload(self, data: dict[str, object]) -> dict[str, object]:
        plan = self._remediation_plan(data)
        return {
            "summary": self._summary(data),
            "recommended_environment": self._environment(data),
            "remediation_plan": plan,
            "coding_prompt": self._coding_prompt(data, plan),
            "limitations": self._limitations(data),
        }

    def _hallucinated_payload(self, data: dict[str, object]) -> dict[str, object]:
        """Simulates a model that invents references (must be rejected)."""
        ghost_finding = str(uuid.uuid5(uuid.NAMESPACE_URL, "repolens/mock/hallucinated-finding"))
        return {
            "summary": self._summary(data),
            "recommended_environment": self._environment(data),
            "remediation_plan": [
                {
                    "priority": "HIGH",
                    "title": "Remediate the hallucinated finding",
                    "description": (
                        "This item references a finding id and a file path that the scan never "
                        "reported, so it must not be accepted."
                    ),
                    "related_finding_ids": [ghost_finding],
                    "affected_files": ["src/ghost_module.py"],
                }
            ],
            "coding_prompt": "Apply the hallucinated change to src/ghost_module.py.",
            "limitations": ["Simulated hallucination scenario."],
        }

    # -- content builders ------------------------------------------------
    @staticmethod
    def _summary(data: dict[str, object]) -> str:
        repository = _as_dict(data.get("repository"))
        scoring = _as_dict(data.get("scoring"))
        coverage = _as_dict(data.get("coverage"))
        risk = _as_dict(data.get("risk_summary"))
        constraints = _as_dict(data.get("constraints"))

        provider = _text(repository.get("provider"), "repository")
        provider_id = _text(repository.get("provider_repository_id"), "unknown")
        commit = _text(repository.get("commit_sha"))
        short_commit = commit[:12] or "unknown-commit"
        total = _int(risk.get("total_findings"))
        highest = _text(risk.get("highest_severity"), "none")
        coverage_status = _text(coverage.get("status"), "UNKNOWN")
        complete = bool(constraints.get("coverage_complete"))
        provisional = bool(scoring.get("provisional")) or not complete

        if provisional:
            score_clause = (
                "no official readiness score exists because scan coverage is "
                f"{coverage_status} (the deterministic score is provisional)"
            )
        else:
            score_clause = (
                f"the deterministic readiness score is {scoring.get('final_score')}/100 "
                f"({_text(scoring.get('readiness_level'), 'UNKNOWN')})"
            )
        if total:
            findings_clause = (
                f"{total} finding(s) were reported, with {highest} as the highest severity"
            )
        else:
            findings_clause = "no findings were reported by the executed rules"

        tail = (
            "Coverage limitations apply, so no absolute security conclusion is claimed."
            if provisional
            else "The score itself is authoritative and is not re-evaluated here."
        )
        return (
            f"Deterministic scan of {provider}:{provider_id} at commit {short_commit}: "
            f"{score_clause}; {findings_clause}. {tail}"
        )

    @staticmethod
    def _environment(data: dict[str, object]) -> dict[str, object] | None:
        technology = _as_dict(data.get("technology"))
        technologies = [_as_dict(item) for item in _as_list(technology.get("technologies"))]
        projects = [_as_dict(item) for item in _as_list(technology.get("projects"))]
        if not technologies and not projects:
            return None

        language = next(
            (item for item in technologies if _text(item.get("kind")) == "LANGUAGE"), None
        )
        runtime = next(
            (item for item in technologies if _text(item.get("kind")) == "RUNTIME"), None
        )
        package_manager = next(
            (item for item in technologies if _text(item.get("kind")) == "PACKAGE_MANAGER"),
            None,
        )

        language_runtime = None
        if language is not None:
            version = _text(language.get("version"))
            language_runtime = (
                f"{_text(language.get('name'))} {version}".strip()
                if version
                else _text(language.get("name")) or None
            )
        elif runtime is not None:
            language_runtime = _text(runtime.get("name")) or None

        manifests: list[dict[str, object]] = []
        for project in projects:
            manifests.extend(_as_dict(item) for item in _as_list(project.get("manifests")))

        resolved_package_manager = _text(package_manager.get("name")) if package_manager else ""
        if not resolved_package_manager and manifests:
            ecosystem = _text(manifests[0].get("ecosystem"))
            resolved_package_manager = _PACKAGE_MANAGER_BY_ECOSYSTEM.get(ecosystem, "")
        if not resolved_package_manager and language is not None:
            ecosystem = _ECOSYSTEM_BY_LANGUAGE.get(_text(language.get("name")).strip().lower(), "")
            resolved_package_manager = _PACKAGE_MANAGER_BY_ECOSYSTEM.get(ecosystem, "")

        system_dependencies: list[str] = []
        database_names = [
            _text(item.get("name"))
            for item in technologies
            if _text(item.get("kind")) == "DATABASE" and _text(item.get("name"))
        ]
        for name in database_names[:3]:
            system_dependencies.append(f"{name} server")
        if any(_text(item.get("kind")) == "CONTAINER" for item in technologies):
            system_dependencies.append("Docker Engine")

        env_variables = ["DATABASE_URL"] if database_names else []

        setup_commands: list[str] = []
        if resolved_package_manager == "pip":
            setup_commands.append("python -m venv .venv")
        for manifest in manifests:
            path = _text(manifest.get("path"))
            template = _SETUP_BY_MANIFEST_KIND.get(_text(manifest.get("kind")))
            if not template:
                continue
            command = template.format(path=path) if "{path}" in template else template
            if command not in setup_commands:
                setup_commands.append(command)
            if len(setup_commands) >= 6:
                break

        return {
            "language_runtime": language_runtime,
            "package_manager": resolved_package_manager or None,
            "system_dependencies": system_dependencies,
            "env_variables": env_variables,
            "setup_commands": setup_commands,
            "notes": (
                "Environment derived from manifests detected in the scanned commit; "
                "no repository code was executed and no dependency was installed."
            ),
        }

    def _remediation_plan(self, data: dict[str, object]) -> list[dict[str, object]]:
        constraints = _as_dict(data.get("constraints"))
        allowed_ids = {_text(value) for value in _as_list(constraints.get("allowed_finding_ids"))}
        allowed_files = {_text(value) for value in _as_list(constraints.get("allowed_files"))}
        try:
            limit = _int(constraints.get("max_remediation_items"), _MAX_PLAN_ITEMS)
        except (TypeError, ValueError):  # pragma: no cover - defensive
            limit = _MAX_PLAN_ITEMS
        limit = min(max(limit, 1), _MAX_PLAN_ITEMS)

        findings = [_as_dict(item) for item in _as_list(data.get("findings"))]
        ordered = sorted(
            findings,
            key=lambda finding: (
                _severity_rank(_text(finding.get("severity"), "INFO")),
                _CONFIDENCE_RANK.get(_text(finding.get("confidence"), "LOW"), 2),
                _text(finding.get("rule_id")),
            ),
        )

        coverage = _as_dict(data.get("coverage"))
        constraints_complete = bool(constraints.get("coverage_complete"))
        coverage_item: dict[str, object] | None = None
        if not constraints_complete:
            coverage_item = {
                "priority": "LOW",
                "title": "Re-run the scan to obtain complete coverage",
                "description": (
                    f"Coverage is {_text(coverage.get('status'), 'incomplete')} with "
                    f"{_int(coverage.get('unscanned_files'))} of "
                    f"{_int(coverage.get('eligible_files'))} eligible files not scanned. "
                    "Re-run the scan before treating these results as exhaustive."
                ),
                "related_finding_ids": [],
                "affected_files": [],
            }

        # Reserve a slot for the coverage item so the plan never exceeds the
        # advertised limit (otherwise the validator would have to drop items).
        finding_budget = limit - (1 if coverage_item is not None else 0)
        items: list[dict[str, object]] = []
        for finding in ordered:
            if len(items) >= finding_budget:
                break
            finding_id = _text(finding.get("finding_id"))
            if not finding_id or finding_id not in allowed_ids:
                continue
            severity = _text(finding.get("severity"), "MEDIUM").upper()
            if severity not in _SEVERITIES:
                severity = "MEDIUM"
            files = [
                path
                for evidence in _as_list(finding.get("evidence"))
                if (path := _text(_as_dict(evidence).get("file_path"))) in allowed_files
            ][:3]
            description = self._item_description(finding, files)
            items.append(
                {
                    "priority": severity,
                    "title": self._item_title(finding, severity),
                    "description": description[:_MAX_DESCRIPTION],
                    "related_finding_ids": [finding_id],
                    "affected_files": files,
                }
            )

        if coverage_item is not None:
            items.append(coverage_item)
        return items[:limit]

    @staticmethod
    def _item_title(finding: dict[str, object], severity: str) -> str:
        rule_id = _text(finding.get("rule_id"), "rule")
        title = _text(finding.get("title"), "reported finding")
        return f"[{severity}] {rule_id}: {title}"[:200]

    @staticmethod
    def _item_description(finding: dict[str, object], files: list[str]) -> str:
        action = _text(finding.get("remediation")) or (
            "Review the affected code and apply the rule-specific fix."
        )
        evidence = ", ".join(files) if files else "no file was attached to the evidence"
        return (
            f"{action} Reported finding: {_text(finding.get('title'), 'unnamed finding')} "
            f"(rule {_text(finding.get('rule_id'), 'unknown')}, "
            f"severity {_text(finding.get('severity'), 'UNKNOWN')}, "
            f"confidence {_text(finding.get('confidence'), 'UNKNOWN')}, "
            f"occurrences {_int(finding.get('occurrence_count'), 1)}). "
            f"Evidence files: {evidence}. This item explains an already reported finding and "
            "does not add a new vulnerability claim."
        )

    @staticmethod
    def _coding_prompt(data: dict[str, object], plan: list[dict[str, object]]) -> str | None:
        if not plan:
            return None
        repository = _as_dict(data.get("repository"))
        scoring = _as_dict(data.get("scoring"))
        lines = [
            "Remediation brief derived from a deterministic RepoLens scan.",
            f"Repository: {_text(repository.get('provider'), 'unknown')}:"
            f"{_text(repository.get('provider_repository_id'), 'unknown')} "
            f"at commit {_text(repository.get('commit_sha'), 'unknown')}.",
            f"Deterministic readiness score: {_text(scoring.get('final_score'), 'not available')}.",
            "Apply the following changes in this order, as guidance only:",
        ]
        for index, item in enumerate(plan, start=1):
            finding_ids = ", ".join(
                _text(value) for value in _as_list(item.get("related_finding_ids"))
            )
            files = ", ".join(_text(value) for value in _as_list(item.get("affected_files")))
            lines.append(
                f"{index}. [{_text(item.get('priority'), 'INFO')}] {_text(item.get('title'))}"
                f" | findings: {finding_ids or 'none'} | files: {files or 'none'}"
            )
        lines.extend(
            (
                "Constraints: keep the change scoped to the files listed above, do not read or",
                "transmit credentials, do not run repository code and stop for human review",
                "before touching anything outside that list.",
            )
        )
        return "\n".join(lines)[:20000]

    @staticmethod
    def _limitations(data: dict[str, object]) -> list[str]:
        """Coverage limitations of the scan, restated for the reader.

        Provenance (mock label, simulated flag) and the commit-scope sentence are
        owned by the advisor: repeating them here would duplicate the advice's
        ``limitations`` list.
        """
        limitations = [
            "Derived only from the deterministic scan summary in the request; "
            "no repository code was read.",
        ]
        for entry in _as_list(data.get("limitations"))[:5]:
            text = _text(entry)
            if text:
                limitations.append(text)
        repository = _as_dict(data.get("repository"))
        commit = _text(repository.get("commit_sha"))
        if commit:
            limitations.append(f"Only findings reported for commit {commit[:12]} are referenced.")
        return limitations


__all__ = [
    "DEFAULT_SLOW_RESPONSE_DELAY_MS",
    "MOCK_MODEL_NAME",
    "MOCK_PROVIDER_NAME",
    "SCENARIOS",
    "MockLLMProvider",
    "MockRateLimitedError",
    "MockScenario",
]
