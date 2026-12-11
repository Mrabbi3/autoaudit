"""Provider-neutral types for the agent loop.

Every provider adapter turns its own wire format into these types, and keeps
its native message history private, so provider-specific blocks (for example
Claude thinking blocks) are always sent back unchanged.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema (object)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    parse_error: str | None = None  # set when the model sent arguments we could not parse


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: "Usage") -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens


@dataclass
class Turn:
    text: str
    tool_calls: list[ToolCall]
    usage: Usage
    stop: str  # "end", "tool_use", "max_tokens", "refusal", "error"
    note: str = ""


class Conversation(Protocol):
    """One agent conversation with a provider. Holds the native history."""

    def send(self) -> Turn: ...

    def add_user(self, text: str) -> None: ...

    def add_tool_results(self, results: list[ToolResult], followup: str | None = None) -> None: ...


class Provider(Protocol):
    name: str
    model: str

    def conversation(self, system: str, user: str, tools: list[ToolSpec], *, max_tokens: int, effort: str | None) -> Conversation: ...

    def price(self) -> tuple[float, float, float]:
        """USD per million tokens: (input, output, cache read)."""
        ...


@dataclass
class Budget:
    """Shared, thread-safe spending cap for one audit (or one benchmark case)."""

    max_usd: float | None = None
    max_tokens: int | None = None
    usage: Usage = field(default_factory=Usage)
    usd: float = 0.0
    calls: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def charge(self, usage: Usage, price: tuple[float, float, float]) -> None:
        pin, pout, pcache = price
        cost = (
            usage.input_tokens * pin
            + usage.output_tokens * pout
            + usage.cache_read_tokens * pcache
            + usage.cache_write_tokens * pin * 1.25
        ) / 1_000_000
        with self._lock:
            self.usage.add(usage)
            self.usd += cost
            self.calls += 1

    @property
    def total_tokens(self) -> int:
        u = self.usage
        return u.input_tokens + u.output_tokens + u.cache_read_tokens + u.cache_write_tokens

    def exhausted(self) -> bool:
        if self.max_usd is not None and self.usd >= self.max_usd:
            return True
        if self.max_tokens is not None and self.total_tokens >= self.max_tokens:
            return True
        return False

    def fraction_left(self) -> float:
        fr = 1.0
        if self.max_usd:
            fr = min(fr, max(0.0, 1 - self.usd / self.max_usd))
        if self.max_tokens:
            fr = min(fr, max(0.0, 1 - self.total_tokens / self.max_tokens))
        return fr

    def summary(self) -> dict[str, Any]:
        return {
            "usd": round(self.usd, 4),
            "calls": self.calls,
            "input_tokens": self.usage.input_tokens,
            "output_tokens": self.usage.output_tokens,
            "cache_read_tokens": self.usage.cache_read_tokens,
            "total_tokens": self.total_tokens,
            "max_usd": self.max_usd,
            "max_tokens": self.max_tokens,
        }


class ProviderError(RuntimeError):
    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable
