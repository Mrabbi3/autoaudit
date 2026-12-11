"""Data model for findings and audit results (plain dataclasses, JSON-serialisable)."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 0.5, "info": 0}


@dataclass
class Finding:
    title: str
    severity: str
    category: str
    file: str
    line: int
    description: str
    cwe: str = ""
    end_line: int | None = None
    evidence: str = ""
    impact: str = ""
    recommendation: str = ""
    confidence: float = 0.5
    source: str = "agent"
    verified: bool | None = None  # None = not checked, True = confirmed, False = rejected
    verdict_notes: str = ""
    votes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        raw = f"{self.file}:{self.line // 4}:{normalize_cwe(self.cwe) or self.category}"
        return hashlib.sha1(raw.encode()).hexdigest()[:10]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["id"] = self.key
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        fields = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**fields)


def normalize_cwe(cwe: str | None) -> str:
    if not cwe:
        return ""
    s = str(cwe).upper().strip()
    digits = "".join(ch for ch in s if ch.isdigit())
    return f"CWE-{int(digits)}" if digits else ""


@dataclass
class AuditResult:
    repo: str
    name: str
    commit: str = ""
    model: str = ""
    started_at: str = ""
    finished_at: str = ""
    recon: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)          # verified (or unverifiable but high confidence)
    rejected: list[Finding] = field(default_factory=list)          # failed verification
    scanner_summary: dict[str, Any] = field(default_factory=dict)
    scores: dict[str, Any] = field(default_factory=dict)
    business: dict[str, Any] = field(default_factory=dict)
    executive_summary: str = ""
    cost: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    strategy_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        d["rejected"] = [f.to_dict() for f in self.rejected]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AuditResult":
        d = dict(d)
        d["findings"] = [Finding.from_dict(x) for x in d.get("findings", [])]
        d["rejected"] = [Finding.from_dict(x) for x in d.get("rejected", [])]
        fields = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**fields)


LIST_KEYS = ("target_customers", "monetization", "pricing_ideas", "growth_levers", "go_to_market",
             "competitors_or_alternatives", "business_risks", "evidence")
DICT_KEYS = ("plan_30_60_90", "readiness_scores")


def _parse_jsonish(v: str) -> Any:
    try:
        return json.loads(v)
    except (json.JSONDecodeError, TypeError):
        return None


def normalize_business(b: dict[str, Any]) -> dict[str, Any]:
    """Models sometimes send nested lists/objects as JSON text. Coerce them back."""
    b = dict(b or {})
    for k in LIST_KEYS:
        v = b.get(k)
        if isinstance(v, str):
            parsed = _parse_jsonish(v)
            if isinstance(parsed, list):
                b[k] = [str(x) for x in parsed]
            else:
                items = re.findall(r'"\s*([^"\]\[]{3,}?)\s*"(?=\s*[,\]])', v) if v.strip().startswith("[") else []
                b[k] = items or [x.strip(" -*") for x in re.split(r"\n|;", v) if x.strip(" -*")]
        elif v is not None and not isinstance(v, list):
            b[k] = [str(v)]
    for k in DICT_KEYS:
        v = b.get(k)
        if isinstance(v, str):
            parsed = _parse_jsonish(v)
            b[k] = parsed if isinstance(parsed, dict) else {}
        elif v is not None and not isinstance(v, dict):
            b[k] = {}
    plan = b.get("plan_30_60_90") or {}
    for d in ("30", "60", "90"):
        if isinstance(plan.get(d), str):
            plan[d] = [plan[d]]
    rs = b.get("readiness_scores") or {}
    for key, val in list(rs.items()):
        try:
            rs[key] = int(float(val))
        except (TypeError, ValueError):
            rs.pop(key)
    return b
