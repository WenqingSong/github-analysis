"""TokenHub Chat Completions transport for the opt-in real AI mode."""

from __future__ import annotations

from time import perf_counter

import httpx
from pydantic import SecretStr

from app.domain.enums import AIMode
from app.domain.models.ai import LLMRequest, LLMResponse
from app.domain.ports.llm import LLMProviderError, LLMProviderTimeoutError


class TokenHubProvider:
    provider = "tencent-tokenhub"
    mode = AIMode.real

    def __init__(self, *, base_url: str, api_key: SecretStr, model: str, timeout: float) -> None:
        url = httpx.URL(base_url)
        if url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError(
                "AI_BASE_URL must be an HTTPS URL without credentials, query or fragment"
            )
        path = url.path.rstrip("/")
        if not path.endswith("/chat/completions"):
            path += "/chat/completions"
        self._url = url.copy_with(path=path)
        self._api_key = api_key
        self._model = model
        self._timeout = timeout

    async def generate(self, request: LLMRequest) -> LLMResponse:
        payload = {
            "model": self._model,
            "messages": [
                {
                    "role": "system",
                    "content": request.system_prompt
                    + "\nWrite user-facing advice in Simplified Chinese. Keep JSON keys unchanged.",
                },
                {"role": "user", "content": request.user_prompt},
            ],
            "stream": False,
            "response_format": {"type": "json_object"},
            "thinking": {"type": "disabled"},
        }
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.temperature is not None:
            payload["temperature"] = request.temperature

        started = perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self._timeout, trust_env=False) as client:
                response = await client.post(
                    self._url,
                    headers={"Authorization": f"Bearer {self._api_key.get_secret_value().strip()}"},
                    json=payload,
                )
        except httpx.TimeoutException:
            raise LLMProviderTimeoutError("TokenHub request timed out") from None
        except httpx.HTTPError:
            raise LLMProviderError("TokenHub could not be reached") from None

        if not response.is_success:
            # Provider error bodies can echo credentials or request content.
            raise LLMProviderError(f"TokenHub returned HTTP {response.status_code}")
        try:
            result = response.json()
            choice = result["choices"][0]
            text = choice["message"]["content"]
            if not isinstance(text, str) or not text.strip():
                raise ValueError("empty completion")
            usage = result.get("usage") or {}
            return LLMResponse(
                request_id=request.request_id,
                provider=self.provider,
                model=self._model,
                provider_mode=self.mode,
                simulated=False,
                text=text,
                finish_reason=choice.get("finish_reason") or "stop",
                prompt_tokens=usage.get("prompt_tokens"),
                completion_tokens=usage.get("completion_tokens"),
                latency_ms=(perf_counter() - started) * 1000,
            )
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            raise LLMProviderError("TokenHub returned an invalid completion") from None
