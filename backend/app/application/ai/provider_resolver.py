"""Provider selection boundary owned by the AI application layer.

The AI advisor never imports ``app.infrastructure``: it depends on this small
protocol, which the concrete :class:`~app.infrastructure.llm.factory.ProviderFactory`
satisfies structurally. That keeps the dependency arrow pointing inwards and
gives BE-11 a single seam for registering a real provider.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from app.domain.enums import AIMode
from app.domain.ports.llm import LLMProvider


@dataclass(frozen=True, slots=True)
class ProviderIdentity:
    """``(provider, model)`` pair that participates in the AI cache key."""

    provider: str
    model: str
    mode: AIMode

    def __post_init__(self) -> None:
        if not self.provider:
            raise ValueError("provider identity requires a provider name")
        if self.model:
            return
        raise ValueError("provider identity requires a model name")


@runtime_checkable
class ProviderResolver(Protocol):
    """Mode aware provider lookup performed by :class:`ProviderFactory`."""

    def is_available(self, mode: AIMode) -> bool:
        """True when ``mode`` can actually produce model output."""
        ...

    def resolve(self, mode: AIMode) -> ProviderIdentity: ...

    def create(self, mode: AIMode) -> LLMProvider:
        """Build a provider. Unavailable modes raise on ``generate``, never mock."""
        ...


__all__ = ["ProviderIdentity", "ProviderResolver"]
