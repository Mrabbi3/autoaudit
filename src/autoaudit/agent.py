"""The provider-neutral agent loop: send, run tool calls, return all results in
one message, repeat until a terminal tool is called, turns run out, or the
shared budget is spent."""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .llm import Budget, Provider, ProviderError, ToolResult, ToolSpec

log = logging.getLogger("autoaudit.agent")

MAX_RESULT_CHARS = 14_000
RETRIES = 4  # on rate limits / network / 5xx, after the SDK's own quick retries
RETRY_WAIT = float(os.environ.get("AUTOAUDIT_RETRY_WAIT", "8"))  # seconds, doubles each attempt


@dataclass
class Tool:
    spec: ToolSpec
    fn: Callable[..., str]
    terminal: bool = False  # calling it ends the run (after this turn's other calls)


@dataclass
class AgentRun:
    turns: int = 0
    stop: str = ""
    final_text: str = ""
    errors: list[str] = field(default_factory=list)
    tool_calls: int = 0


def run_agent(
    provider: Provider,
    system: str,
    user: str,
    tools: list[Tool],
    budget: Budget,
    *,
    max_turns: int = 30,
    max_tokens: int = 16000,
    effort: str | None = None,
    label: str = "agent",
) -> AgentRun:
    run = AgentRun()
    by_name = {t.spec.name: t for t in tools}
    convo = provider.conversation(system, user, [t.spec for t in tools], max_tokens=max_tokens, effort=effort)
    nudged = False
    warned = False
    has_terminal = any(t.terminal for t in tools)

    while run.turns < max_turns:
        if budget.exhausted():
            run.stop = "budget"
            break
        run.turns += 1
        turn = None
        for attempt in range(RETRIES + 1):
            try:
                turn = convo.send()
                break
            except ProviderError as e:
                if not e.retryable or attempt == RETRIES:
                    run.errors.append(str(e))
                    log.warning("%s: %s", label, e)
                    break
                time.sleep(RETRY_WAIT * (2 ** attempt))
        if turn is None:
            run.stop = "error"
            break
        budget.charge(turn.usage, provider.price())
        if turn.text:
            run.final_text = turn.text

        if turn.stop == "refusal":
            run.stop = "refusal"
            run.errors.append(f"{label}: model declined ({turn.note})")
            break

        if not turn.tool_calls:
            if turn.stop == "max_tokens":
                convo.add_user("Your reply was cut off. Continue, and keep each step shorter.")
                continue
            if has_terminal and not nudged:
                nudged = True
                convo.add_user("Use the tools to record your results, then call the finishing tool. Do not answer in plain text.")
                continue
            run.stop = "end"
            break

        results: list[ToolResult] = []
        finished = False
        for call in turn.tool_calls:
            run.tool_calls += 1
            tool = by_name.get(call.name)
            if call.parse_error:
                results.append(ToolResult(call.id, f"Could not parse your arguments: {call.parse_error}. Send valid JSON.", True))
                continue
            if tool is None:
                results.append(ToolResult(call.id, f"Unknown tool '{call.name}'. Available: {', '.join(by_name)}", True))
                continue
            try:
                out = tool.fn(**call.arguments)
                out = out if isinstance(out, str) else json.dumps(out)
                if len(out) > MAX_RESULT_CHARS:
                    out = out[:MAX_RESULT_CHARS] + f"\n... [truncated {len(out) - MAX_RESULT_CHARS} chars; narrow the request]"
                results.append(ToolResult(call.id, out))
                if tool.terminal:
                    finished = True
            except TypeError as e:
                results.append(ToolResult(call.id, f"Bad arguments for {call.name}: {e}", True))
            except (ValueError, OSError, KeyError) as e:
                results.append(ToolResult(call.id, f"{call.name} failed: {e}", True))

        followup = None
        if not finished and not warned and budget.fraction_left() < 0.15:
            warned = True
            followup = "Budget almost spent. Record anything important now and call the finishing tool."
        elif not finished and run.turns == max_turns - 2:
            followup = "Two turns left. Record your remaining results and call the finishing tool."
        convo.add_tool_results(results, followup)
        if finished:
            run.stop = "finished"
            break
    else:
        run.stop = "max_turns"
    return run


def tool(name: str, description: str, properties: dict[str, Any], required: list[str], fn: Callable[..., str], terminal: bool = False) -> Tool:
    return Tool(
        spec=ToolSpec(name=name, description=description, parameters={"type": "object", "properties": properties, "required": required}),
        fn=fn,
        terminal=terminal,
    )


def repo_tools(fs) -> list[Tool]:
    """list_files / read_file / grep bound to a RepoFS."""
    return [
        tool("list_files", "List source files under a directory of the repository (vendored, binary and lock files are hidden).",
             {"path": {"type": "string", "description": "Directory relative to the repo root. Default '.'"}}, [],
             lambda path=".": fs.list_files(path)),
        tool("read_file", "Read a file with line numbers. Reads up to 500 lines per call.",
             {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}, ["path"],
             lambda path, start_line=1, end_line=None: fs.read_file(path, start_line, end_line)),
        tool("grep", "Search the repository with a Python regular expression. Returns file:line: text.",
             {"pattern": {"type": "string"}, "path": {"type": "string", "description": "File or directory. Default '.'"},
              "glob": {"type": "string", "description": "Optional filename filter like *.py"},
              "ignore_case": {"type": "boolean"}}, ["pattern"],
             lambda pattern, path=".", glob=None, ignore_case=False: fs.grep(pattern, path, glob, ignore_case=bool(ignore_case))),
    ]
