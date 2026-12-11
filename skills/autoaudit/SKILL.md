---
name: autoaudit
description: Audit one or many code repositories for security vulnerabilities, engineering health and business/growth readiness, and produce a client-ready report (HTML, Markdown, JSON). Use when the user asks to audit, review, assess or do due diligence on a codebase or GitHub repo, or a list of them (for example "audit these 30 repos", "security review of this repo", "business audit of this codebase").
---

# autoaudit

The engine is a Python project. Call its folder `$AA` below and run it with `uv run --project $AA autoaudit ...`. Find `$AA` in this order, taking the first that contains `pyproject.toml`:

1. `${CLAUDE_PLUGIN_ROOT}` (installed as a Claude Code plugin)
2. `${CLAUDE_SKILL_DIR}/../..` (this skill inside a clone of the repo)
3. the current directory, if it is a clone of autoaudit

If none works, run it without a local copy: `uvx --from git+https://github.com/Mrabbi3/autoaudit autoaudit ...` (for a private repo, the user's git must already have access).

It needs `uv` (https://docs.astral.sh/uv/). If `uv` is missing, tell the user how to install it and stop.

Pick one of two modes.

## Mode 1: engine (any LLM API, batches, cheapest per repo)

Use when the user has an API key for some provider, wants many repos, or wants the run to continue unattended.

1. Check keys: `uv run --project $AA autoaudit providers`. Models are `provider:model`, for example `anthropic:claude-opus-5-5`, `openai:<model>`, `openrouter:<model>`, `nvidia:<model>`, `ollama:<model>`, `gemini:<model>`.
2. Tell the user the per-repo budget before spending (default $5, set with `--budget`). For a batch, also set `--max-total-usd`.
3. One repo:
   `uv run --project $AA autoaudit audit <url-or-path> --model <m> --budget 5 --out audits/<name>`
4. Many repos (file with one URL per line, or several args):
   `uv run --project $AA autoaudit batch repos.txt --model <m> --budget 3 --max-total-usd 100 --out audits`
   Run long batches in the background. Finished repos are skipped on re-run, so an interrupted batch resumes.
5. Read `audit.md` (or `portfolio.md`) and summarise for the user: scores, the verified critical/high findings with file:line, and the top business recommendations. Link the HTML report.

## Mode 2: native (no API key; Claude Code does the audit itself)

Use when there is no provider key, or the user wants this session to do it. Follow the same method the engine uses, so the results are comparable:

1. **Recon.** List files, languages, frameworks, dependency manifests, infra, tests, CI, license, README. Skip vendored and generated code.
2. **Rank and split.** Rank files by risk (auth, admin, routes/handlers, payments, uploads, crypto, config, command execution). Group related files (a route with the helpers it calls) into review units of about 10-15 files.
3. **Review.** For each unit (use parallel subagents for large repos), read the code and report only issues where you can trace attacker-controlled input to a dangerous operation, or the flaw is unconditional (a committed live secret). Check for the defence first (parameterised queries, list-form subprocess, auth middleware higher up, ownership checks, escaping, allowlists, safe loaders). Record file, exact line, CWE, severity, verbatim evidence and a concrete fix.
4. **Verify.** Re-check every candidate with a skeptical second pass that tries to disprove it. Keep only confirmed findings. Correct overstated severity.
5. **Business audit.** From the README, routes, pricing/landing code and configs: what the product is, who pays, maturity, monetization, growth levers, go-to-market, risks, a 30/60/90 day plan, readiness scores (0-100). Mark what is inferred.
6. **Write `audit.json`** in this shape, then render it:
   `uv run --project $AA autoaudit render <dir>/audit.json` (writes audit.html and audit.md next to it).

```json
{
  "repo": "https://github.com/org/name", "name": "org__name", "commit": "abc1234", "model": "claude-code:native",
  "finished_at": "2026-12-12T10:00:00+00:00", "strategy_version": "native",
  "executive_summary": "...",
  "scores": {"overall": 0, "security": 0, "engineering": 0, "business_readiness": 0,
             "finding_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
  "findings": [{"title": "...", "severity": "high", "category": "injection", "cwe": "CWE-89", "file": "app/db.py", "line": 42,
                "description": "...", "evidence": "verbatim line", "impact": "...", "recommendation": "...",
                "confidence": 0.9, "source": "native", "verified": true, "verdict_notes": "how an attacker triggers it"}],
  "rejected": [],
  "business": {"executive_summary": "...", "product_summary": "...", "category": "...", "target_customers": [],
               "value_proposition": "...", "maturity": "mvp", "monetization": [], "pricing_ideas": [], "growth_levers": [],
               "go_to_market": [], "competitors_or_alternatives": [], "business_risks": [], "technical_debt_impact": "...",
               "plan_30_60_90": {"30": [], "60": [], "90": []},
               "readiness_scores": {"product": 0, "engineering": 0, "security": 0, "go_to_market": 0},
               "investor_view": "...", "confidence": "medium"},
  "recon": {"file_count": 0, "code_loc": 0, "languages": {}, "frameworks": [], "infrastructure": [], "test_files": 0,
            "has_ci": false, "has_license": false, "has_security_policy": false, "git": {}},
  "scanner_summary": {}, "cost": {"total": {"usd": 0, "total_tokens": 0, "calls": 0}}, "errors": []
}
```

Security scoring used by the engine (apply it in native mode too): start at 100 and subtract 25 per critical, 12 per high, 5 per medium and 1.5 per low, with a floor of 0. Overall = 0.45 security + 0.30 engineering + 0.25 business readiness.

## Rules for both modes

- Never run the audited code, its install scripts or its tests. Read only.
- Only audit repositories the user is entitled to review. If an audit of a third party's code is going to be sent to anyone, say so to the user first.
- Say plainly that the business section is inferred from code and README, not market research.
- Improving the auditor itself is a separate task: see `$AA/program.md` (the research loop).
