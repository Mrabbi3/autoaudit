"""Offline, deterministic stand-in for an LLM. It follows the same tool protocol
as a real model with simple regex heuristics, so the whole pipeline, the batch
runner and the benchmark can be tested without an API key or spend.
It is deliberately naive: its benchmark score is the floor a real model must beat.
"""

from __future__ import annotations

import re

from .base import ToolCall, ToolResult, ToolSpec, Turn, Usage

RULES = [
    (r"execute\(\s*f[\"']|execute\([^)]*%\s|execute\([^)]*\+\s*\w", "CWE-89", "SQL built from user input", "high"),
    (r"shell\s*=\s*True|os\.system\(|os\.popen\(", "CWE-78", "Shell command with untrusted input", "high"),
    (r"pickle\.loads?\(|yaml\.load\((?!.*SafeLoader)", "CWE-502", "Unsafe deserialization", "high"),
    (r"\beval\(|\bexec\(", "CWE-95", "Dynamic code evaluation", "high"),
    (r"(?i:secret|api_key|password|token)\s*=\s*[\"'][A-Za-z0-9_\-]{12,}[\"']", "CWE-798", "Hardcoded credential", "medium"),
    (r"hashlib\.md5\(|hashlib\.sha1\(", "CWE-327", "Weak hash", "medium"),
    (r"verify\s*=\s*False|verify_signature\"?\s*:\s*False", "CWE-295", "Verification disabled", "medium"),
    (r"render_template_string\(|innerHTML\s*=", "CWE-79", "Possible XSS sink", "medium"),
]


class MockConversation:
    def __init__(self, system: str, user: str, tools: list[ToolSpec]):
        self.system, self.user = system, user
        self.tools = {t.name for t in tools}
        self.step = 0
        self.last_results: list[ToolResult] = []
        self.task = self._task()

    def _task(self) -> str:
        m = re.search(r"TASK:\s*(\w+)", self.user)
        return m.group(1).lower() if m else "review"

    def _turn(self, calls: list[dict], text: str = "") -> Turn:
        tcs = [ToolCall(id=f"m{self.step}_{i}", name=c["name"], arguments=c["arguments"]) for i, c in enumerate(calls)]
        return Turn(text=text, tool_calls=tcs, usage=Usage(input_tokens=500, output_tokens=100), stop="tool_use" if tcs else "end")

    def send(self) -> Turn:
        self.step += 1
        if self.task == "verify":
            return self._verify()
        if self.task == "business":
            return self._business()
        return self._review()

    def _scope(self) -> list[str]:
        return re.findall(r"^- (\S+)", self.user.split("FILES:", 1)[1], re.M) if "FILES:" in self.user else ["."]

    def _review(self) -> Turn:
        if self.step == 1:
            pattern = "|".join(f"(?:{r[0]})" for r in RULES)
            return self._turn([{"name": "grep", "arguments": {"pattern": pattern, "path": p}} for p in self._scope()[:20]])
        if self.step == 2:
            calls = []
            seen = set()
            for res in self.last_results:
                for line in res.content.splitlines():
                    m = re.match(r"^(.+?):(\d+):\s?(.*)$", line)
                    if not m:
                        continue
                    path, ln, code = m.group(1), int(m.group(2)), m.group(3)
                    for rx, cwe, title, sev in RULES:
                        if re.search(rx, code) and (path, ln) not in seen:
                            seen.add((path, ln))
                            calls.append({"name": "report_finding", "arguments": {
                                "title": title, "severity": sev, "cwe": cwe, "file": path, "line": ln,
                                "description": f"Pattern match: {title}.", "evidence": code.strip()[:200],
                                "recommendation": "Review and fix.", "confidence": 0.5}})
                            break
            calls.append({"name": "finish", "arguments": {"summary": f"mock review, {len(calls)} findings"}})
            return self._turn(calls)
        return self._turn([], "done")

    def _verify(self) -> Turn:
        m = re.search(r"evidence quoted by the reviewer:\s*(.*)", self.user)
        snippet = m.group(1) if m else self.user
        # Decoy-aware heuristics: parameterized queries, list-form subprocess, safe loaders.
        safe = re.search(r"execute\([^)]*,\s*\(|shell\s*=\s*False|SafeLoader|safe_load", snippet)
        return self._turn([{"name": "submit_verdict", "arguments": {
            "verdict": "false_positive" if safe else "confirmed", "confidence": 0.6,
            "reasoning": "mock verifier", "severity": "high"}}])

    def _business(self) -> Turn:
        payload = {
            "product_summary": "Software project (mock analysis).",
            "category": "developer tool", "target_customers": ["engineering teams"],
            "value_proposition": "n/a (mock)", "maturity": "prototype",
            "monetization": ["open core"], "growth_levers": ["documentation", "integrations"],
            "go_to_market": ["developer community"], "competitors_or_alternatives": [],
            "business_risks": ["mock"], "plan_30_60_90": {"30": ["fix critical findings"], "60": ["add tests"], "90": ["launch"]},
            "readiness_scores": {"product": 50, "engineering": 50, "security": 50, "go_to_market": 50},
            "investor_view": "mock", "confidence": "low",
        }
        if self.step > 1:
            return self._turn([], "done")
        return self._turn([{"name": "submit_business", "arguments": payload}])

    def add_user(self, text: str) -> None:
        pass

    def add_tool_results(self, results: list[ToolResult], followup: str | None = None) -> None:
        self.last_results = results


class MockProvider:
    name = "mock"

    def __init__(self, model: str = "heuristic"):
        self.model = model

    def conversation(self, system: str, user: str, tools: list[ToolSpec], *, max_tokens: int = 8000, effort: str | None = None):
        return MockConversation(system, user, tools)

    def price(self) -> tuple[float, float, float]:
        return (0.0, 0.0, 0.0)

