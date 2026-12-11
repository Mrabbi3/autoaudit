"""Claude via the official Anthropic SDK.

Notes that matter for this loop:
- Thinking blocks are kept by appending the full ``response.content`` back to
  the history, unchanged, so the history is append-only.
- Forced tool_choice is rejected on Claude Opus 5.5 / Sonnet 5.5 / Fable 5.x,
  so the loop uses tool_choice auto and steers from the prompt.
- On models that support it, a refused turn is retried on another model by the
  server (``fallbacks: "default"``). Security review can trip the cyber
  classifier, so this matters here.
"""

from __future__ import annotations

import os
from typing import Any

from .base import ProviderError, ToolCall, ToolResult, ToolSpec, Turn, Usage

# USD per million tokens: (input, output, cache read). Source: Anthropic pricing, cached 2026-11.
PRICES: dict[str, tuple[float, float, float]] = {
    "claude-fable-5-2": (8.0, 40.0, 0.20),
    "claude-fable-5-1": (10.0, 50.0, 1.0),
    "claude-opus-5-5": (4.0, 20.0, 0.20),
    "claude-opus-5": (5.0, 25.0, 0.50),
    "claude-opus-4-8": (5.0, 25.0, 0.50),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10),
    "claude-sonnet-5": (2.0, 10.0, 0.20),
    "claude-sonnet-4-6": (3.0, 15.0, 0.30),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-haiku-4-5": (1.0, 5.0, 0.10),
}

# Models that take the server-side refusal fallback ("default" routing).
FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicConversation:
    def __init__(self, provider: "AnthropicProvider", system: str, user: str, tools: list[ToolSpec], max_tokens: int, effort: str | None):
        self.p = provider
        self.system = system
        self.tools = [{"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools]
        self.messages: list[dict[str, Any]] = [{"role": "user", "content": user}]
        self.max_tokens = max_tokens
        self.effort = effort

    def send(self) -> Turn:
        import anthropic

        kwargs: dict[str, Any] = dict(
            model=self.p.model,
            max_tokens=self.max_tokens,
            system=self.system,
            messages=self.messages,
            cache_control={"type": "ephemeral"},  # automatic prompt caching: tools + system repeat across agents
        )
        if self.tools:
            kwargs["tools"] = self.tools
        if self.effort and "haiku-4-5" not in self.p.model:
            kwargs["output_config"] = {"effort": self.effort}
        if self.p.model in FALLBACK_MODELS:
            kwargs["betas"] = [FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
        try:
            resp = self.p.client.beta.messages.create(**kwargs)
        except anthropic.BadRequestError as e:
            raise ProviderError(f"anthropic bad request: {e.message}") from e
        except anthropic.AuthenticationError as e:
            raise ProviderError("anthropic: invalid or missing credentials (set ANTHROPIC_API_KEY or run `ant auth login`)") from e
        except anthropic.NotFoundError as e:
            raise ProviderError(f"anthropic: unknown model {self.p.model}") from e
        except anthropic.RateLimitError as e:
            raise ProviderError("anthropic: still rate limited after retries", retryable=True) from e
        except anthropic.APIStatusError as e:
            raise ProviderError(f"anthropic API error {e.status_code}: {e.message}", retryable=e.status_code >= 500) from e
        except anthropic.APIConnectionError as e:
            raise ProviderError("anthropic: network error", retryable=True) from e

        u = resp.usage
        usage = Usage(
            input_tokens=u.input_tokens or 0,
            output_tokens=u.output_tokens or 0,
            cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
            cache_write_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
        )
        # Keep the full content (thinking, fallback and tool_use blocks) so history stays append-only.
        self.messages.append({"role": "assistant", "content": resp.content})

        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        calls = [
            ToolCall(id=b.id, name=b.name, arguments=dict(b.input) if isinstance(b.input, dict) else {})
            for b in resp.content
            if getattr(b, "type", "") == "tool_use"
        ]
        stop_map = {"end_turn": "end", "tool_use": "tool_use", "max_tokens": "max_tokens", "refusal": "refusal", "stop_sequence": "end"}
        stop = stop_map.get(resp.stop_reason or "", "end")
        if calls and stop == "end":
            stop = "tool_use"
        note = ""
        if stop == "refusal":
            det = getattr(resp, "stop_details", None)
            note = f"refused ({getattr(det, 'category', None)})"
        return Turn(text=text, tool_calls=calls, usage=usage, stop=stop, note=note)

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[ToolResult], followup: str | None = None) -> None:
        blocks: list[dict[str, Any]] = [
            {"type": "tool_result", "tool_use_id": r.call_id, "content": r.content, "is_error": r.is_error} for r in results
        ]
        if followup:
            blocks.append({"type": "text", "text": followup})
        self.messages.append({"role": "user", "content": blocks})


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str, api_key: str | None = None):
        import anthropic

        self.model = model
        # Zero-arg client resolves ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an `ant auth login` profile.
        self.client = anthropic.Anthropic(api_key=api_key, max_retries=4) if api_key else anthropic.Anthropic(max_retries=4)

    def conversation(self, system: str, user: str, tools: list[ToolSpec], *, max_tokens: int = 16000, effort: str | None = None):
        return AnthropicConversation(self, system, user, tools, max_tokens, effort)

    def price(self) -> tuple[float, float, float]:
        env = os.environ.get("AUTOAUDIT_PRICE")  # "in,out,cache" override
        if env:
            a, b, c = (float(x) for x in env.split(","))
            return (a, b, c)
        return PRICES.get(self.model, (0.0, 0.0, 0.0))
