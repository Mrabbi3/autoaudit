"""Audit one repository: recon -> scanners -> parallel review agents ->
skeptical verification -> business analysis -> scores."""

from __future__ import annotations

import importlib
import importlib.util
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any

from .agent import repo_tools, run_agent, tool
from .llm import Budget, Provider, get_provider
from .models import SEVERITIES, AuditResult, Finding, normalize_business, normalize_cwe
from .recon import run_recon
from .repo import RepoFS
from .scanners import external_scans, lead_scan, secrets_scan

log = logging.getLogger("autoaudit")

SEV_ENUM = ["critical", "high", "medium", "low"]


def load_strategy(path: str | None = None) -> ModuleType:
    if not path:
        return importlib.import_module("autoaudit.strategy")
    spec = importlib.util.spec_from_file_location(f"autoaudit_strategy_{abs(hash(path))}", path)
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot load strategy from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


def _overview(recon: dict[str, Any], fs: RepoFS, max_files: int = 120) -> str:
    langs = ", ".join(f"{k} ({v} lines)" for k, v in list(recon["languages"].items())[:6])
    lines = [
        f"files: {recon['file_count']}, code lines: {recon['code_loc']}",
        f"languages: {langs}",
        f"frameworks: {', '.join(recon['frameworks']) or 'none detected'}",
        f"infrastructure: {', '.join(recon['infrastructure']) or 'none detected'}",
        f"tests: {recon['test_files']} files; CI: {recon['has_ci']}; license: {recon['has_license']}",
    ]
    if recon["committed_env_files"]:
        lines.append(f"committed env files: {', '.join(recon['committed_env_files'])}")
    files = fs.files()
    lines.append(f"file tree (first {min(max_files, len(files))} of {len(files)}):")
    lines += [f"  {f}" for f in files[:max_files]]
    return "\n".join(lines)


class Collector:
    """Thread-safe store for findings reported by review agents, with validation."""

    def __init__(self, fs: RepoFS, window: int):
        self.fs = fs
        self.window = window
        self.items: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.rejected_reports = 0

    def report(self, unit: str):
        def _report(title: str, severity: str, file: str, line: int, description: str, cwe: str = "", category: str = "",
                    evidence: str = "", impact: str = "", recommendation: str = "", confidence: float = 0.6,
                    end_line: int | None = None) -> str:
            file = file.strip().removeprefix("./").lstrip("/")
            if file not in set(self.fs.files()):
                self.rejected_reports += 1
                matches = [f for f in self.fs.files() if f.endswith("/" + file) or f.endswith(file)]
                hint = f" Did you mean {matches[0]}?" if matches else ""
                return f"Rejected: file '{file}' is not in the repository.{hint} Report again with the exact path."
            try:
                lines = self.fs.read_text(file).splitlines()
            except (ValueError, OSError) as e:
                return f"Rejected: cannot read {file}: {e}"
            try:
                line = int(line)
            except (TypeError, ValueError):
                return "Rejected: line must be an integer."
            if not 1 <= line <= len(lines):
                self.rejected_reports += 1
                return f"Rejected: {file} has {len(lines)} lines; line {line} is out of range."
            ev = _norm(evidence)
            if ev:
                lo, hi = max(0, line - 1 - self.window), min(len(lines), line + self.window)
                window_text = _norm("".join(lines[lo:hi]))
                if ev[:120] not in window_text:
                    self.rejected_reports += 1
                    near = "\n".join(f"{i + 1}: {lines[i]}" for i in range(max(0, line - 4), min(len(lines), line + 3)))
                    return (f"Rejected: the evidence text does not appear near {file}:{line}. Lines there are:\n{near}\n"
                            "Re-read the file and report the exact line and a verbatim excerpt.")
            else:
                evidence = lines[line - 1].strip()
            sev = (severity or "medium").lower()
            sev = sev if sev in SEVERITIES else "medium"
            item = dict(title=title.strip()[:200], severity=sev, file=file, line=line, end_line=end_line,
                        description=description.strip(), cwe=normalize_cwe(cwe), category=(category or "security").lower(),
                        evidence=evidence.strip()[:400], impact=impact.strip(), recommendation=recommendation.strip(),
                        confidence=max(0.0, min(1.0, float(confidence or 0.6))), source=f"agent:{unit}")
            with self.lock:
                self.items.append(item)
            return f"Recorded finding #{len(self.items)} at {file}:{line}."
        return _report


FINDING_PROPS = {
    "title": {"type": "string", "description": "Short, specific title"},
    "severity": {"type": "string", "enum": SEV_ENUM},
    "cwe": {"type": "string", "description": "CWE id like CWE-89"},
    "category": {"type": "string", "description": "e.g. injection, access-control, secrets, crypto, config, reliability"},
    "file": {"type": "string", "description": "Path relative to repo root, exactly as list_files shows it"},
    "line": {"type": "integer", "description": "Line of the dangerous operation"},
    "end_line": {"type": "integer"},
    "description": {"type": "string", "description": "What is wrong and how untrusted input reaches it"},
    "evidence": {"type": "string", "description": "Verbatim code excerpt from that line"},
    "impact": {"type": "string", "description": "What an attacker gains"},
    "recommendation": {"type": "string", "description": "Concrete fix"},
    "confidence": {"type": "number", "description": "0 to 1"},
}

BUSINESS_PROPS: dict[str, Any] = {
    "executive_summary": {"type": "string", "description": "5-8 sentences for a founder or investor: what it is, state, biggest risks, top 3 actions"},
    "product_summary": {"type": "string"},
    "category": {"type": "string"},
    "target_customers": {"type": "array", "items": {"type": "string"}},
    "value_proposition": {"type": "string"},
    "maturity": {"type": "string", "enum": ["idea", "prototype", "mvp", "production", "scaling"]},
    "monetization": {"type": "array", "items": {"type": "string"}},
    "pricing_ideas": {"type": "array", "items": {"type": "string"}},
    "growth_levers": {"type": "array", "items": {"type": "string"}},
    "go_to_market": {"type": "array", "items": {"type": "string"}},
    "competitors_or_alternatives": {"type": "array", "items": {"type": "string"}},
    "business_risks": {"type": "array", "items": {"type": "string"}},
    "technical_debt_impact": {"type": "string"},
    "plan_30_60_90": {"type": "object", "properties": {"30": {"type": "array", "items": {"type": "string"}},
                                                        "60": {"type": "array", "items": {"type": "string"}},
                                                        "90": {"type": "array", "items": {"type": "string"}}}},
    "readiness_scores": {"type": "object", "description": "0-100 each",
                         "properties": {"product": {"type": "integer"}, "engineering": {"type": "integer"},
                                        "security": {"type": "integer"}, "go_to_market": {"type": "integer"}}},
    "investor_view": {"type": "string"},
    "evidence": {"type": "array", "items": {"type": "string"}, "description": "Files that support the conclusions"},
    "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
}



def verify_candidate(fs: RepoFS, vprov: Provider, S: ModuleType, c: dict[str, Any], budget: Budget) -> tuple[list[dict[str, Any]], list[str]]:
    """Run the skeptical verifier VERIFY_VOTES times. A run that ends without a verdict is retried."""
    votes: list[dict[str, Any]] = []
    errors: list[str] = []
    attempts_left = max(1, S.VERIFY_VOTES) + getattr(S, "VERIFY_RETRIES", 1)
    while len(votes) < max(1, S.VERIFY_VOTES) and attempts_left > 0 and not budget.exhausted():
        attempts_left -= 1
        vote: dict[str, Any] = {}

        def submit(verdict: str, reasoning: str = "", severity: str | None = None, confidence: float = 0.6,
                   exploit_scenario: str = "", _vote: dict[str, Any] = vote) -> str:
            _vote.update(verdict=verdict, reasoning=reasoning, severity=severity, confidence=confidence,
                         exploit_scenario=exploit_scenario)
            return "verdict recorded"

        user = S.VERIFY_USER.format(title=c["title"], severity=c["severity"], cwe=c.get("cwe", ""), category=c.get("category", ""),
                                    file=c["file"], line=c["line"], description=c["description"], evidence=c.get("evidence", ""),
                                    snippet=fs.snippet(c["file"], c["line"]))
        tools = repo_tools(fs) + [tool("submit_verdict", "Record your verdict on the finding.", {
            "verdict": {"type": "string", "enum": ["confirmed", "false_positive", "uncertain"]},
            "severity": {"type": "string", "enum": SEV_ENUM, "description": "Corrected severity if confirmed"},
            "confidence": {"type": "number"}, "reasoning": {"type": "string"},
            "exploit_scenario": {"type": "string", "description": "If confirmed: how an attacker triggers it"}},
            ["verdict", "reasoning"], submit, terminal=True)]
        run = run_agent(vprov, S.VERIFY_SYSTEM, user, tools, budget, max_turns=S.VERIFY_MAX_TURNS,
                        effort=S.VERIFY_EFFORT, label=f"verify[{c['file']}:{c['line']}]")
        errors.extend(run.errors)
        if vote:
            votes.append(vote)
    return votes, errors


def decide(S: ModuleType, c: dict[str, Any], votes: list[dict[str, Any]]) -> tuple[Finding, bool]:
    """Turn a candidate plus verifier votes into a Finding, and say whether it belongs in the report."""
    f = Finding(**{k: c.get(k) for k in ("title", "severity", "category", "file", "line", "description", "cwe", "end_line",
                                          "evidence", "impact", "recommendation", "confidence", "source") if c.get(k) is not None})
    f.votes = [v.get("verdict", "") for v in votes]
    decision = S.accept(votes)
    conf_votes = [v for v in votes if v.get("verdict") == "confirmed"]
    if conf_votes:
        sev = conf_votes[0].get("severity")
        if sev in SEVERITIES:
            f.severity = sev
        f.verdict_notes = (conf_votes[0].get("exploit_scenario") or conf_votes[0].get("reasoning") or "")[:800]
    elif votes:
        f.verdict_notes = (votes[0].get("reasoning") or "")[:800]
    else:
        f.verdict_notes = "Not verified: the verifier returned no verdict."
    f.verified = decision
    keep = decision is True or (decision is None and not votes and getattr(S, "KEEP_UNVERIFIED", False))
    return f, keep


def compute_scores(recon: dict[str, Any], findings: list[Finding], business: dict[str, Any]) -> dict[str, Any]:
    penalty = {"critical": 25, "high": 12, "medium": 5, "low": 1.5, "info": 0}
    sec = 100.0
    for f in findings:
        w = penalty.get(f.severity, 0)
        sec -= w * (0.5 if f.category == "dependency" else 1.0) * (0.7 if f.verified is None else 1.0)
    sec = max(0.0, sec)
    eng_parts = {
        "base": 35,
        "tests": round(min(25.0, recon.get("test_ratio", 0) * 60), 1),
        "ci": 10 if recon.get("has_ci") else 0,
        "readme": 10 if (recon.get("readme_excerpt") or recon.get("readme_chars")) else 0,
        "license": 5 if recon.get("has_license") else 0,
        "security_policy": 5 if recon.get("has_security_policy") else 0,
        "no_committed_env": 10 if not recon.get("committed_env_files") else 0,
    }
    eng = min(100.0, float(sum(eng_parts.values())))
    rs = business.get("readiness_scores") or {}
    biz_vals = [v for k, v in rs.items() if k in ("product", "go_to_market") and isinstance(v, (int, float))]
    biz = round(sum(biz_vals) / len(biz_vals), 1) if biz_vals else None
    overall = round(0.45 * sec + 0.30 * eng + 0.25 * (biz if biz is not None else (sec + eng) / 2), 1)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    return {"overall": overall, "security": round(sec, 1), "engineering": round(eng, 1), "engineering_breakdown": eng_parts,
            "business_readiness": biz, "finding_counts": counts}


def audit_repo(
    root: str | Path,
    *,
    model: str | None = None,
    verify_model: str | None = None,
    business_model: str | None = None,
    budget_usd: float | None = 5.0,
    budget_tokens: int | None = None,
    business: bool = True,
    external_tools: bool = True,
    strategy_path: str | None = None,
    workers: int | None = None,
    name: str | None = None,
    repo_url: str = "",
    progress=None,
) -> AuditResult:
    S = load_strategy(strategy_path)
    say = progress or (lambda msg: log.info(msg))
    root = Path(root).resolve()
    fs = RepoFS(root)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    provider: Provider = get_provider(model)
    vprov: Provider = get_provider(verify_model) if verify_model else provider
    bprov: Provider = get_provider(business_model) if business_model else provider
    result = AuditResult(repo=repo_url or str(root), name=name or root.name, model=f"{provider.name}:{provider.model}",
                         started_at=started, strategy_version=getattr(S, "VERSION", "?"))

    split = dict(S.BUDGET_SPLIT)
    if not business:
        b = split.pop("business", 0)
        tot = sum(split.values()) or 1
        split = {k: v + b * v / tot for k, v in split.items()}

    def phase_budget(key: str) -> Budget:
        return Budget(max_usd=None if budget_usd is None else budget_usd * split.get(key, 0),
                      max_tokens=None if budget_tokens is None else int(budget_tokens * split.get(key, 0)))

    budgets = {k: phase_budget(k) for k in ("review", "verify", "business")}
    workers = workers or S.PARALLEL_AGENTS

    # 1. recon + scanners -------------------------------------------------------
    say("recon")
    recon = run_recon(root)
    result.recon = {k: v for k, v in recon.items() if k != "readme_excerpt"}
    result.recon["readme_chars"] = len(recon.get("readme_excerpt", ""))
    result.commit = recon["git"].get("commit", "")
    leads = lead_scan(fs, S.LEAD_RULES)
    secrets = secrets_scan(fs)
    ext_signals, advisories, status = external_scans(root) if external_tools else ([], [], {"external": "disabled"})
    result.scanner_summary = {"leads": len(leads), "secrets": len(secrets), "external": status,
                              "external_signals": len(ext_signals), "dependency_advisories": len(advisories)}
    all_signals = leads + ext_signals
    by_file: dict[str, list[dict[str, Any]]] = {}
    for s in all_signals + secrets:
        by_file.setdefault(s["file"], []).append(s)

    # 2. rank files and plan review units -----------------------------------------
    ranked = []
    for f in fs.files():
        try:
            text = fs.read_text(f)
        except (ValueError, OSError):
            continue
        ranked.append((f, S.risk_score(f, text, len(by_file.get(f, []))), len(text)))
    ranked.sort(key=lambda r: -r[1])
    units = S.plan_units(ranked)
    overview = _overview(recon, fs)
    result.recon["review_units"] = [{"name": u["name"], "files": len(u["files"])} for u in units]
    say(f"review: {len(units)} agents over {sum(len(u['files']) for u in units)} files")

    # 3. parallel review agents ---------------------------------------------------
    collector = Collector(fs, S.EVIDENCE_WINDOW)

    def review(idx_unit: tuple[int, dict[str, Any]]) -> None:
        idx, unit = idx_unit
        unit_leads = [s for f in unit["files"] for s in by_file.get(f, [])][:60]
        lead_txt = "\n".join(f"- {s['file']}:{s['line']} [{s['tool']}:{s['rule']}] {s.get('message', '')} :: {s.get('snippet', '')}"
                             for s in unit_leads) or "(none)"
        user = S.REVIEW_USER.format(
            name=result.name, language=recon.get("primary_language"), frameworks=", ".join(recon["frameworks"]) or "none",
            focus=S.REVIEW_FOCUS, unit_index=idx + 1, unit_total=len(units), unit_name=unit["name"],
            file_list="\n".join(f"- {f}" for f in unit["files"]), leads=lead_txt, overview=overview)
        tools = repo_tools(fs) + [
            tool("report_finding", "Record one verified-by-reading security or reliability finding.", FINDING_PROPS,
                 ["title", "severity", "file", "line", "description", "evidence", "cwe"], collector.report(unit["name"])),
            tool("finish", "Call when your assigned files are covered.", {"summary": {"type": "string"}}, [],
                 lambda summary="": "ok", terminal=True),
        ]
        run = run_agent(provider, S.REVIEW_SYSTEM, user, tools, budgets["review"], max_turns=S.REVIEW_MAX_TURNS,
                        effort=S.REVIEW_EFFORT, label=f"review[{unit['name']}]")
        result.errors.extend(run.errors)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(review, enumerate(units)))

    # Secrets from the scanner become candidates too (they still get verified).
    cands = list(collector.items)
    for s in secrets:
        cands.append(dict(title=f"Possible committed secret ({s['rule']})", severity="high", file=s["file"], line=s["line"],
                          description="A credential-like value is committed to the repository.", cwe="CWE-798",
                          category="secrets", evidence=s.get("snippet", ""), impact="Anyone with repo access can use it.",
                          recommendation="Revoke and rotate it, remove it from history, load it from a secret store.",
                          confidence=0.6, source="scanner:secrets"))
    cands = S.filter_candidates(cands)
    say(f"verify: {len(cands)} candidates ({collector.rejected_reports} reports bounced by evidence checks)")

    # 4. skeptical verification -------------------------------------------------------
    def verify(c: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        votes, errors = verify_candidate(fs, vprov, S, c, budgets["verify"])
        result.errors.extend(errors)
        return c, votes

    with ThreadPoolExecutor(max_workers=workers) as ex:
        verified = list(ex.map(verify, cands))

    for c, votes in verified:
        f, keep = decide(S, c, votes)
        (result.findings if keep else result.rejected).append(f)

    for a in advisories:
        result.findings.append(Finding(
            title=f"Vulnerable dependency {a['package']} {a['version']} ({a['id']})", severity=a["severity"], category="dependency",
            file=a["source"], line=1, description=a["summary"] or "Known vulnerability in a dependency.",
            cwe="", evidence=f"{a['ecosystem']} {a['package']}@{a['version']}", recommendation="Upgrade to a fixed version.",
            confidence=0.95, source="scanner:osv", verified=True))

    order = {s: i for i, s in enumerate(SEVERITIES)}
    result.findings.sort(key=lambda f: (order.get(f.severity, 9), -f.confidence))

    # 5. business analysis ---------------------------------------------------------------
    if business:
        say("business analysis")
        out: dict[str, Any] = {}

        def submit_business(**kw: Any) -> str:
            out.update(kw)
            return "recorded"

        fsum = "\n".join(f"- [{f.severity}] {f.title} ({f.file}:{f.line})" for f in result.findings[:40]) or "(none)"
        user = S.BUSINESS_USER.format(name=result.name, overview=overview, readme=recon.get("readme_excerpt", "")[:7000] or "(no README)",
                                      n_findings=len(result.findings), findings=fsum)
        tools = repo_tools(fs) + [tool("submit_business", "Record the business and growth analysis.", BUSINESS_PROPS,
                                       ["executive_summary", "product_summary", "target_customers", "maturity", "growth_levers",
                                        "readiness_scores"], submit_business, terminal=True)]
        run = run_agent(bprov, S.BUSINESS_SYSTEM, user, tools, budgets["business"], max_turns=S.BUSINESS_MAX_TURNS,
                        effort=S.BUSINESS_EFFORT, label="business")
        result.errors.extend(run.errors)
        result.business = normalize_business(out)
        result.executive_summary = str(out.get("executive_summary", ""))

    result.scores = compute_scores(recon, result.findings, result.business)
    total = Budget()
    for b in budgets.values():
        total.usage.add(b.usage)
        total.usd += b.usd
        total.calls += b.calls
    result.cost = {"total": total.summary(), "phases": {k: b.summary() for k, b in budgets.items()},
                   "budget_usd": budget_usd, "budget_tokens": budget_tokens}
    result.errors = sorted(set(result.errors))[:50]
    result.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result


def reverify(
    result: AuditResult,
    root: str | Path,
    *,
    include: list[AuditResult] | None = None,
    model: str | None = None,
    budget_usd: float | None = 2.0,
    budget_tokens: int | None = None,
    strategy_path: str | None = None,
    workers: int | None = None,
    progress=None,
) -> AuditResult:
    """Re-run verification on findings nobody ruled on (for example after rate limits), plus any
    candidates from other runs of the same repo given in `include`, then rebuild the result."""
    S = load_strategy(strategy_path)
    say = progress or (lambda msg: log.info(msg))
    fs = RepoFS(Path(root).resolve())
    vprov = get_provider(model)
    budget = Budget(max_usd=budget_usd, max_tokens=budget_tokens)

    keep = [f for f in result.findings if f.verified is True or f.category == "dependency"]
    pool = [f for f in result.findings + result.rejected if f.verified is None and f.category != "dependency"]
    for other in include or []:
        pool += [f for f in other.findings + other.rejected if f.category != "dependency" and f.verified is not False]
    settled = {f.key for f in keep} | {f.key for f in result.rejected if f.verified is False}
    todo: dict[str, Finding] = {}
    for f in pool:
        if f.key not in settled and f.key not in todo and f.file in set(fs.files()):
            todo[f.key] = f
    say(f"reverify: {len(todo)} findings to check")

    def one(f: Finding) -> tuple[Finding, bool, list[str]]:
        c = {k: getattr(f, k) for k in ("title", "severity", "category", "file", "line", "description", "cwe", "end_line",
                                         "evidence", "impact", "recommendation", "confidence", "source")}
        votes, errors = verify_candidate(fs, vprov, S, c, budget)
        nf, ok = decide(S, c, votes)
        return nf, ok, errors

    with ThreadPoolExecutor(max_workers=workers or S.PARALLEL_AGENTS) as ex:
        outcomes = list(ex.map(one, todo.values()))

    rejected = [f for f in result.rejected if f.verified is False]
    errors: list[str] = []
    for nf, ok, errs in outcomes:
        (keep if ok else rejected).append(nf)
        errors += errs
    order = {s: i for i, s in enumerate(SEVERITIES)}
    keep.sort(key=lambda f: (order.get(f.severity, 9), -f.confidence))
    result.findings, result.rejected = keep, rejected
    result.scores = compute_scores(result.recon, result.findings, result.business)
    phases = result.cost.setdefault("phases", {})
    phases["reverify"] = budget.summary()
    tot = result.cost.setdefault("total", {})
    tot["usd"] = round(tot.get("usd", 0) + budget.usd, 4)
    tot["total_tokens"] = tot.get("total_tokens", 0) + budget.total_tokens
    tot["calls"] = tot.get("calls", 0) + budget.calls
    result.errors = sorted(set(result.errors + errors))[:50]
    result.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result
