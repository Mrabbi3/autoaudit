"""Provider registry. A model is named "provider:model", for example:

    anthropic:claude-opus-5-5        openai:gpt-5.1
    openrouter:qwen/qwen3-coder      nvidia:meta/llama-3.3-70b-instruct
    ollama:qwen2.5-coder:32b         gemini:gemini-2.5-pro
    custom:my-model  (AUTOAUDIT_BASE_URL + AUTOAUDIT_API_KEY)
    mock:heuristic   (offline, no API)
"""

from __future__ import annotations

import os

from .base import Budget, Provider, ProviderError, ToolCall, ToolResult, ToolSpec, Turn, Usage

DEFAULT_MODEL = "anthropic:claude-opus-5-5"


def default_model() -> str:
    return os.environ.get("AUTOAUDIT_MODEL", DEFAULT_MODEL)


def get_provider(spec: str | None = None) -> Provider:
    spec = spec or default_model()
    if ":" not in spec:
        # bare Claude model ids are allowed
        if spec.startswith("claude-"):
            spec = "anthropic:" + spec
        else:
            raise ProviderError(f"model must look like provider:model, got '{spec}'")
    provider, model = spec.split(":", 1)
    provider = provider.lower()
    if provider in ("anthropic", "claude"):
        from .anthropic_provider import AnthropicProvider

        return AnthropicProvider(model)
    if provider == "mock":
        from .mock import MockProvider

        return MockProvider(model or "heuristic")
    from .openai_compat import OpenAICompatProvider

    return OpenAICompatProvider(provider, model)


__all__ = [
    "Budget", "Provider", "ProviderError", "ToolCall", "ToolResult", "ToolSpec", "Turn", "Usage",
    "get_provider", "default_model", "DEFAULT_MODEL",
]
