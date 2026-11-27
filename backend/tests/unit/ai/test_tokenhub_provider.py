from __future__ import annotations

import json

import httpx
import pytest
import respx

from app.core.config import Settings
from app.domain.enums import AIMode
from app.domain.ports.llm import LLMProviderError, LLMProviderTimeoutError
from app.infrastructure.llm.factory import ProviderFactory
from tests.factories.builders import make_llm_request

BASE_URL = "https://tokenhub.example.test/v1"
MODEL = "deepseek-v4.1-flash-1017"


def _factory(base_url: str = BASE_URL) -> ProviderFactory:
    return ProviderFactory.from_settings(
        Settings(
            _env_file=None,
            ai_mode="real",
            ai_base_url=base_url,
            ai_api_key="test-only",
            ai_model=MODEL,
        )
    )


@pytest.mark.parametrize("base_url", [BASE_URL, BASE_URL + "/chat/completions/"])
@respx.mock
async def test_real_mode_sends_structured_request(base_url: str) -> None:
    route = respx.post(BASE_URL + "/chat/completions").respond(
        json={
            "choices": [{"message": {"content": '{"summary":"先检查启动说明"}'}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10},
        }
    )
    factory = _factory(base_url)
    request = make_llm_request()
    response = await factory.create(AIMode.real).generate(request)

    assert factory.is_available(AIMode.real)
    assert response.request_id == request.request_id
    assert response.provider == factory.resolve(AIMode.real).provider
    assert response.model == MODEL
    assert response.simulated is False
    assert response.prompt_tokens == 100
    assert json.loads(response.text)["summary"] == "先检查启动说明"
    sent = route.calls.last.request
    assert sent.headers["authorization"] == "Bearer test-only"
    body = json.loads(sent.content)
    assert body["messages"][1] == {"role": "user", "content": request.user_prompt}
    assert body["response_format"] == {"type": "json_object"}
    assert body["thinking"] == {"type": "disabled"}


@respx.mock
async def test_provider_error_never_echoes_upstream_body() -> None:
    respx.post(BASE_URL + "/chat/completions").respond(401, text="test-only echoed by provider")

    with pytest.raises(LLMProviderError, match=r"^TokenHub returned HTTP 401$"):
        await _factory().create(AIMode.real).generate(make_llm_request())


@respx.mock
async def test_invalid_shape_and_timeout_map_to_provider_errors() -> None:
    route = respx.post(BASE_URL + "/chat/completions").respond(json={"choices": []})
    provider = _factory().create(AIMode.real)

    with pytest.raises(LLMProviderError, match="invalid completion"):
        await provider.generate(make_llm_request())

    route.side_effect = httpx.ReadTimeout("upstream timeout details")
    with pytest.raises(LLMProviderTimeoutError, match="TokenHub request timed out"):
        await provider.generate(make_llm_request())
