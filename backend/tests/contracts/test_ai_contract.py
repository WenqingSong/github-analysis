"""Acceptance tests 9 and 10: AI defaults to mock and mock output is labelled."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.versions import AI_PROMPT_VERSION
from app.domain.enums import AIMode, AIStatus
from app.domain.models import AIAdvice, LLMResponse
from tests.factories import make_ai_advice, make_llm_request, make_llm_response


def test_ai_defaults_to_mock() -> None:
    settings = Settings(_env_file=None)
    assert settings.ai_mode is AIMode.mock
    assert settings.ai_provider_configured is False
    assert settings.ai_real_available is False


def test_ai_mode_is_normalised() -> None:
    assert Settings(_env_file=None, ai_mode="REAL").ai_mode is AIMode.real


def test_mock_advice_must_be_simulated() -> None:
    payload = make_ai_advice(mode=AIMode.mock).model_dump()
    payload["simulated"] = False
    with pytest.raises(ValidationError):
        AIAdvice(**payload)


def test_real_advice_cannot_be_simulated() -> None:
    payload = make_ai_advice(mode=AIMode.real).model_dump()
    payload["simulated"] = True
    with pytest.raises(ValidationError):
        AIAdvice(**payload)


def test_real_provider_is_not_available_without_credentials() -> None:
    settings = Settings(_env_file=None, ai_mode="real")
    assert settings.ai_real_available is False


def test_failed_advice_requires_error_code(report) -> None:
    payload = make_ai_advice(report_id=report.id, status=AIStatus.COMPLETED).model_dump()
    payload["status"] = AIStatus.FAILED
    payload["error_code"] = None
    with pytest.raises(ValidationError):
        AIAdvice(**payload)


def test_mock_llm_response_is_labelled() -> None:
    response = make_llm_response()
    assert response.provider_mode is AIMode.mock
    assert response.simulated is True


def test_real_llm_response_cannot_be_simulated() -> None:
    request = make_llm_request()
    payload = make_llm_response(request=request, mode=AIMode.real).model_dump()
    payload["simulated"] = True
    with pytest.raises(ValidationError):
        LLMResponse(**payload)


def test_advice_can_reference_findings(finding) -> None:
    advice = make_ai_advice(finding_ids=(finding.id,))
    assert advice.referenced_finding_ids == {finding.id}


def test_prompt_version_is_frozen() -> None:
    assert AI_PROMPT_VERSION == "1.0.0"
    assert make_llm_request().prompt_version == AI_PROMPT_VERSION


def test_llm_request_metadata_is_bounded() -> None:
    from app.domain.models import LLMRequest

    base = make_llm_request().model_dump()
    base["metadata"] = {f"k{index}": "v" for index in range(25)}
    with pytest.raises(ValidationError):
        LLMRequest(**base)
