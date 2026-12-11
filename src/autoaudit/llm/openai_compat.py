"""Any OpenAI-compatible chat API: OpenAI, OpenRouter, NVIDIA NIM, Ollama, Groq,
Together, Gemini (OpenAI endpoint), DeepSeek, Mistral, vLLM, LM Studio...

Two tool modes:
- native: the API's function calling.
- text:   tools described in the prompt, calls parsed from <tool_call> tags.
          For models or servers without function calling.
"auto" starts native and drops to text if the server rejects tools.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from typing import Any

from .base import ProviderError, ToolCall, ToolResult, ToolSpec, Turn, Usage

PRESETS: dict[str, dict[str, str | None]] = {
    "openai": {"base_url": None, "key_env": "OPENAI_API_KEY"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "key_env": "OPENROUTER_API_KEY"},
    "nvidia": {"base_url": "https://integrate.api.nvidia.com/v1", "key_env": "NVIDIA_API_KEY"},
    "ollama": {"base_url": "http://localhost:11434/v1", "key_env": None},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "key_env": "GROQ_API_KEY"},
    "together": {"base_url": "https://api.together.xyz/v1", "key_env": "TOGETHER_API_KEY"},
    "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai/", "key_env": "GEMINI_API_KEY"},
    "deepseek": {"base_url": "https://api.deepseek.com/v1", "key_env": "DEEPSEEK_API_KEY"},
    "mistral": {"base_url": "https://api.mistral.ai/v1", "key_env": "MISTRAL_API_KEY"},
    "custom": {"base_url": None, "key_env": "AUTOAUDIT_API_KEY"},  # base URL from AUTOAUDIT_BASE_URL
}

TOOL_CALL_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)


def _text_tools_prompt(tools: list[ToolSpec]) -> str:
    lines = [
        "",
        "## Tools",
        "You can call tools. To call one, write a block exactly like this (one block per call, several allowed):",
        '<tool_call>{"name": "TOOL_NAME", "arguments": {...}}</tool_call>',
        "Then stop and wait: results come back in <tool_result> blocks. Arguments must be valid JSON.",
        "Available tools:",
    ]
    for t in tools:
        lines.append(f"- {t.name}: {t.description}\n  arguments schema: {json.dumps(t.parameters)}")
    return "\n".join(lines)


class OpenAIConversation:
    def __init__(self, provider: "OpenAICompatProvider", system: str, user: str, tools: list[ToolSpec], max_tokens: int, effort: str | None):
        self.p = provider
        self.tool_specs = tools
        self.mode = provider.tool_mode if tools else "native"
        self.max_tokens = max_tokens
        self.system = system
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": self._system()}, {"role": "user", "content": user}]

    def _system(self) -> str:
        return self.system + (_text_tools_prompt(self.tool_specs) if self.mode == "text" else "")

    def _switch_to_text(self) -> None:
        self.mode = "text"
        self.messages[0] = {"role": "system", "content": self._system()}

    def send(self) -> Turn:
        import openai

        kwargs: dict[str, Any] = dict(model=self.p.model, messages=self.messages)
        if self.p.preset == "openai":
            kwargs["max_completion_tokens"] = self.max_tokens
        else:
            kwargs["max_tokens"] = self.max_tokens
        if self.mode in ("native", "auto") and self.tool_specs:
            kwargs["tools"] = [
                {"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}
                for t in self.tool_specs
            ]
        try:
            resp = self.p.client.chat.completions.create(**kwargs)
        except openai.BadRequestError as e:
            msg = str(e)
            if self.mode == "auto" and "tool" in msg.lower():
                self._switch_to_text()
                return self.send()
            raise ProviderError(f"{self.p.preset}: bad request: {msg[:500]}") from e
        except openai.AuthenticationError as e:
            raise ProviderError(f"{self.p.preset}: invalid or missing API key") from e
        except openai.NotFoundError as e:
            raise ProviderError(f"{self.p.preset}: unknown model {self.p.model}") from e
        except openai.RateLimitError as e:
            raise ProviderError(f"{self.p.preset}: rate limited after retries", retryable=True) from e
        except openai.APIStatusError as e:
            raise ProviderError(f"{self.p.preset}: API error {e.status_code}: {str(e)[:300]}", retryable=e.status_code >= 500 or e.status_code == 429) from e
        except openai.APIConnectionError as e:
            raise ProviderError(f"{self.p.preset}: network error ({self.p.base_url})", retryable=True) from e

        if self.mode == "auto":
            self.mode = "native"
        choice = resp.choices[0]
        msg = choice.message
        text = msg.content or ""
        u = resp.usage
        cached = 0
        if u is not None and getattr(u, "prompt_tokens_details", None) is not None:
            cached = getattr(u.prompt_tokens_details, "cached_tokens", 0) or 0
        usage = Usage(
            input_tokens=max(0, (getattr(u, "prompt_tokens", 0) or 0) - cached),
            output_tokens=getattr(u, "completion_tokens", 0) or 0,
            cache_read_tokens=cached,
        )

        calls: list[ToolCall] = []
        assistant: dict[str, Any] = {"role": "assistant", "content": text}
        if self.mode == "native" and msg.tool_calls:
            native = []
            for tc in msg.tool_calls:
                raw = tc.function.arguments or "{}"
                try:
                    args = json.loads(raw)
                    err = None if isinstance(args, dict) else "arguments must be a JSON object"
                    args = args if isinstance(args, dict) else {}
                except json.JSONDecodeError as e:
                    args, err = {}, f"invalid JSON arguments: {e}"
                calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args, parse_error=err))
                native.append({"id": tc.id, "type": "function", "function": {"name": tc.function.name, "arguments": raw}})
            assistant["tool_calls"] = native
        elif self.mode == "text":
            for m in TOOL_CALL_RE.finditer(text):
                try:
                    obj = json.loads(m.group(1))
                    calls.append(ToolCall(id=uuid.uuid4().hex[:12], name=str(obj.get("name", "")), arguments=obj.get("arguments") or {}))
                except json.JSONDecodeError as e:
                    calls.append(ToolCall(id=uuid.uuid4().hex[:12], name="?", arguments={}, parse_error=f"invalid JSON: {e}"))
        self.messages.append(assistant)

        finish = choice.finish_reason or "stop"
        if calls:
            stop = "tool_use"
        elif finish == "length":
            stop = "max_tokens"
        elif finish == "content_filter":
            stop = "refusal"
        else:
            stop = "end"
        return Turn(text=text, tool_calls=calls, usage=usage, stop=stop)

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[ToolResult], followup: str | None = None) -> None:
        if self.mode == "text":
            parts = []
            for r in results:
                attr = ' error="true"' if r.is_error else ""
                parts.append(f'<tool_result id="{r.call_id}"{attr}>\n{r.content}\n</tool_result>')
            body = "\n".join(parts)
            self.messages.append({"role": "user", "content": body + (f"\n\n{followup}" if followup else "")})
            return
        for r in results:
            content = ("ERROR: " + r.content) if r.is_error else r.content
            self.messages.append({"role": "tool", "tool_call_id": r.call_id, "content": content})
        if followup:
            self.messages.append({"role": "user", "content": followup})


class OpenAICompatProvider:
    def __init__(self, preset: str, model: str, tool_mode: str = "auto", base_url: str | None = None, api_key: str | None = None):
        import openai

        if preset not in PRESETS:
            raise ProviderError(f"unknown provider '{preset}'. Known: {', '.join(PRESETS)}")
        cfg = PRESETS[preset]
        self.preset = preset
        self.name = preset
        self.model = model
        self.tool_mode = os.environ.get("AUTOAUDIT_TOOL_MODE", tool_mode)
        self.base_url = base_url or (os.environ.get("AUTOAUDIT_BASE_URL") if preset == "custom" else cfg["base_url"])
        key_env = cfg["key_env"]
        key = api_key or (os.environ.get(key_env) if key_env else None) or ("ollama" if preset == "ollama" else None)
        if not key:
            raise ProviderError(f"{preset}: set {key_env}")
        self.client = openai.OpenAI(api_key=key, base_url=self.base_url, max_retries=4, timeout=600)

    def conversation(self, system: str, user: str, tools: list[ToolSpec], *, max_tokens: int = 8000, effort: str | None = None):
        return OpenAIConversation(self, system, user, tools, max_tokens, effort)

    def price(self) -> tuple[float, float, float]:
        env = os.environ.get("AUTOAUDIT_PRICE")  # "in,out,cache" USD per 1M tokens
        if env:
            a, b, c = (float(x) for x in env.split(","))
            return (a, b, c)
        return (0.0, 0.0, 0.0)  # unknown: tokens are still counted and capped
