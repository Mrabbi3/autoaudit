"""Write audit results as JSON, Markdown and a self-contained HTML page, plus a
portfolio summary across many repositories."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import SEVERITIES, AuditResult, Finding, normalize_business

SEV_COLOR = {"critical": "#9b1c1c", "high": "#c2410c", "medium": "#a16207", "low": "#4b5563", "info": "#6b7280"}


def _li(items: Any) -> str:
    if not items:
        return "_none_"
    if isinstance(items, str):
        return items
    return "\n".join(f"- {x}" for x in items)


def to_markdown(r: AuditResult) -> str:
    s = r.scores
    b = r.business or {}
    out = [f"# Audit: {r.name}", ""]
    out.append(f"Repository: {r.repo}  ")
    out.append(f"Commit: `{r.commit or 'n/a'}` · Model: {r.model} · Strategy: {r.strategy_version} · Finished: {r.finished_at}")
    out.append("")
    out.append("## Scores")
    out.append("")
    out.append("| Overall | Security | Engineering | Business readiness |")
    out.append("|---|---|---|---|")
    out.append(f"| {s.get('overall')} | {s.get('security')} | {s.get('engineering')} | {s.get('business_readiness') if s.get('business_readiness') is not None else 'n/a'} |")
    out.append("")
    counts = s.get("finding_counts", {})
    out.append("Findings: " + ", ".join(f"{counts.get(k, 0)} {k}" for k in SEVERITIES if counts.get(k)) if any(counts.values()) else "Findings: none verified")
    out.append("")
    if r.executive_summary:
        out += ["## Executive summary", "", r.executive_summary, ""]

    out += ["## Security findings", ""]
    if not r.findings:
        out.append("No findings survived verification.")
    for i, f in enumerate(r.findings, 1):
        status = "verified" if f.verified else ("unverified" if f.verified is None else "rejected")
        out.append(f"### {i}. [{f.severity.upper()}] {f.title}")
        out.append("")
        out.append(f"`{f.file}:{f.line}` · {f.cwe or f.category} · confidence {f.confidence:.2f} · {status} · source {f.source}")
        out.append("")
        out.append(f.description)
        if f.evidence:
            out += ["", "```", f.evidence, "```"]
        if f.impact:
            out += ["", f"**Impact.** {f.impact}"]
        if f.verdict_notes:
            out += ["", f"**Verifier.** {f.verdict_notes}"]
        if f.recommendation:
            out += ["", f"**Fix.** {f.recommendation}"]
        out.append("")

    if b:
        out += ["## Business and growth audit", "", "_Inferred from the code, README and configuration. Not market research._", ""]
        out += [f"**Product.** {b.get('product_summary', '')}", "", f"**Category.** {b.get('category', '')} · **Maturity.** {b.get('maturity', '')} · **Confidence.** {b.get('confidence', '')}", ""]
        if b.get("value_proposition"):
            out += [f"**Value proposition.** {b['value_proposition']}", ""]
        for title, key in [("Target customers", "target_customers"), ("Monetization", "monetization"), ("Pricing ideas", "pricing_ideas"),
                           ("Growth levers", "growth_levers"), ("Go-to-market", "go_to_market"),
                           ("Competitors and alternatives", "competitors_or_alternatives"), ("Business risks", "business_risks")]:
            if b.get(key):
                out += [f"### {title}", "", _li(b[key]), ""]
        if b.get("technical_debt_impact"):
            out += ["### How the code affects the business", "", b["technical_debt_impact"], ""]
        plan = b.get("plan_30_60_90") or {}
        if plan:
            out += ["### 30 / 60 / 90 day plan", ""]
            for k in ("30", "60", "90"):
                if plan.get(k):
                    out += [f"**Day {k}**", "", _li(plan[k]), ""]
        if b.get("readiness_scores"):
            out += ["### Readiness", "", " · ".join(f"{k}: {v}" for k, v in b["readiness_scores"].items()), ""]
        if b.get("investor_view"):
            out += ["### Investor view", "", b["investor_view"], ""]

    rc = r.recon
    out += ["## Codebase facts", ""]
    out.append(f"- {rc.get('file_count')} files, {rc.get('code_loc')} lines of code; primary language {rc.get('primary_language')}")
    out.append(f"- Frameworks: {', '.join(rc.get('frameworks', [])) or 'none detected'}")
    out.append(f"- Infrastructure: {', '.join(rc.get('infrastructure', [])) or 'none detected'}")
    out.append(f"- Tests: {rc.get('test_files')} files · CI: {rc.get('has_ci')} · License: {rc.get('has_license')} · Security policy: {rc.get('has_security_policy')}")
    g = rc.get("git", {})
    if g.get("commit_count"):
        out.append(f"- History: {g.get('commit_count')} commits by {g.get('contributors')} contributors, {g.get('first_commit_date')} to {g.get('last_commit_date')}")
    eb = s.get("engineering_breakdown") or {}
    if eb:
        out.append("- Engineering score parts: " + ", ".join(f"{k} {v}" for k, v in eb.items()))
    out.append(f"- Scanners: {json.dumps(r.scanner_summary.get('external', {}))}; {r.scanner_summary.get('leads', 0)} regex leads, {r.scanner_summary.get('secrets', 0)} secret hits")
    out.append("")

    if r.rejected:
        out += [f"## Candidates rejected by verification ({len(r.rejected)})", "",
                "Listed for transparency; these are believed to be false positives or undecided.", ""]
        for f in r.rejected[:40]:
            out.append(f"- [{f.severity}] {f.title} `{f.file}:{f.line}` votes={','.join(f.votes) or 'none'} {('· ' + f.verdict_notes[:160]) if f.verdict_notes else ''}")
        out.append("")
    c = r.cost.get("total", {})
    out += ["## Run cost", "", f"${c.get('usd', 0):.2f} · {c.get('total_tokens', 0):,} tokens · {c.get('calls', 0)} model calls (budget ${r.cost.get('budget_usd')})", ""]
    if r.errors:
        out += ["## Run notes", ""] + [f"- {e}" for e in r.errors[:20]] + [""]
    return "\n".join(out)


CSS = """
:root{--ink:#111827;--muted:#4b5563;--line:#e5e7eb;--bg:#ffffff;--soft:#f9fafb}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:48px 24px 96px}
h1{font-size:30px;line-height:1.2;margin:0 0 6px}h2{font-size:21px;margin:44px 0 12px;padding-top:20px;border-top:1px solid var(--line)}
h3{font-size:16px;margin:22px 0 6px}.meta{color:var(--muted);font-size:13px}
.scores{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}
.score{border:1px solid var(--line);border-radius:10px;padding:14px 16px;background:var(--soft)}
.score b{display:block;font-size:28px;line-height:1.1}.score span{color:var(--muted);font-size:13px}
.f{border:1px solid var(--line);border-radius:10px;padding:14px 18px;margin:12px 0}
.sev{display:inline-block;font-size:12px;font-weight:600;color:#fff;border-radius:5px;padding:1px 8px;margin-right:8px}
code,pre{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}pre{background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:10px 12px;overflow:auto;white-space:pre-wrap}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
.two{display:grid;grid-template-columns:1fr 1fr;gap:8px 32px}ul{padding-left:20px;margin:6px 0}
.note{color:var(--muted);font-size:13px}
@media(max-width:720px){.scores{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}}
"""


def _e(x: Any) -> str:
    return html.escape(str(x if x is not None else ""))


def _ul(items: Any) -> str:
    if not items:
        return "<p class='note'>none</p>"
    if isinstance(items, str):
        return f"<p>{_e(items)}</p>"
    return "<ul>" + "".join(f"<li>{_e(i)}</li>" for i in items) + "</ul>"


def _finding_html(i: int, f: Finding) -> str:
    status = "verified" if f.verified else ("unverified" if f.verified is None else "rejected")
    parts = [f"<div class='f'><h3><span class='sev' style='background:{SEV_COLOR.get(f.severity, '#6b7280')}'>{_e(f.severity)}</span>{i}. {_e(f.title)}</h3>",
             f"<div class='meta'><code>{_e(f.file)}:{f.line}</code> · {_e(f.cwe or f.category)} · confidence {f.confidence:.2f} · {status}</div>",
             f"<p>{_e(f.description)}</p>"]
    if f.evidence:
        parts.append(f"<pre>{_e(f.evidence)}</pre>")
    if f.impact:
        parts.append(f"<p><b>Impact.</b> {_e(f.impact)}</p>")
    if f.verdict_notes:
        parts.append(f"<p><b>Verifier.</b> {_e(f.verdict_notes)}</p>")
    if f.recommendation:
        parts.append(f"<p><b>Fix.</b> {_e(f.recommendation)}</p>")
    parts.append("</div>")
    return "".join(parts)


def to_html(r: AuditResult) -> str:
    s, b, rc = r.scores, r.business or {}, r.recon
    biz = s.get("business_readiness")
    h = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
         f"<title>Audit: {_e(r.name)}</title><style>{CSS}</style></head><body><main>",
         f"<h1>Audit: {_e(r.name)}</h1><div class='meta'>{_e(r.repo)} · commit {_e(r.commit or 'n/a')} · {_e(r.model)} · strategy {_e(r.strategy_version)} · {_e(r.finished_at)}</div>",
         "<div class='scores'>"]
    for label, val in [("Overall", s.get("overall")), ("Security", s.get("security")), ("Engineering", s.get("engineering")),
                       ("Business readiness", biz if biz is not None else "n/a")]:
        h.append(f"<div class='score'><b>{_e(val)}</b><span>{label}</span></div>")
    h.append("</div>")
    if r.executive_summary:
        h.append(f"<h2>Executive summary</h2><p>{_e(r.executive_summary)}</p>")
    h.append(f"<h2>Security findings ({len(r.findings)})</h2>")
    if not r.findings:
        h.append("<p>No findings survived verification.</p>")
    h += [_finding_html(i, f) for i, f in enumerate(r.findings, 1)]
    if b:
        h.append("<h2>Business and growth audit</h2><p class='note'>Inferred from the code, README and configuration. Not market research.</p>")
        h.append(f"<p><b>Product.</b> {_e(b.get('product_summary'))}</p>")
        h.append(f"<p class='meta'>Category: {_e(b.get('category'))} · Maturity: {_e(b.get('maturity'))} · Confidence: {_e(b.get('confidence'))}</p>")
        if b.get("value_proposition"):
            h.append(f"<p><b>Value proposition.</b> {_e(b['value_proposition'])}</p>")
        h.append("<div class='two'>")
        for title, key in [("Target customers", "target_customers"), ("Monetization", "monetization"), ("Growth levers", "growth_levers"),
                           ("Go-to-market", "go_to_market"), ("Pricing ideas", "pricing_ideas"), ("Business risks", "business_risks"),
                           ("Competitors and alternatives", "competitors_or_alternatives")]:
            if b.get(key):
                h.append(f"<div><h3>{title}</h3>{_ul(b[key])}</div>")
        h.append("</div>")
        if b.get("technical_debt_impact"):
            h.append(f"<h3>How the code affects the business</h3><p>{_e(b['technical_debt_impact'])}</p>")
        plan = b.get("plan_30_60_90") or {}
        if plan:
            h.append("<h3>30 / 60 / 90 day plan</h3><table><tr><th>Day 30</th><th>Day 60</th><th>Day 90</th></tr><tr>")
            h += [f"<td>{_ul(plan.get(k))}</td>" for k in ("30", "60", "90")]
            h.append("</tr></table>")
        if b.get("investor_view"):
            h.append(f"<h3>Investor view</h3><p>{_e(b['investor_view'])}</p>")
    g = rc.get("git", {})
    h.append("<h2>Codebase facts</h2><table>")
    rows = [("Size", f"{rc.get('file_count')} files, {rc.get('code_loc')} lines of code"),
            ("Languages", ", ".join(list(rc.get("languages", {}).keys())[:8])),
            ("Frameworks", ", ".join(rc.get("frameworks", [])) or "none detected"),
            ("Infrastructure", ", ".join(rc.get("infrastructure", [])) or "none detected"),
            ("Tests / CI", f"{rc.get('test_files')} test files · CI {rc.get('has_ci')}"),
            ("License / security policy", f"{rc.get('has_license')} / {rc.get('has_security_policy')}"),
            ("History", f"{g.get('commit_count')} commits, {g.get('contributors')} contributors, {g.get('first_commit_date')} to {g.get('last_commit_date')}"),
            ("Scanners", ", ".join(f"{k}: {v}" for k, v in (r.scanner_summary.get('external') or {}).items()))]
    h += [f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in rows]
    h.append("</table>")
    if r.rejected:
        h.append(f"<h2>Rejected candidates ({len(r.rejected)})</h2><p class='note'>Believed to be false positives or undecided after verification.</p><table>")
        h += [f"<tr><td>{_e(f.severity)}</td><td>{_e(f.title)}<br><code>{_e(f.file)}:{f.line}</code></td><td class='note'>{_e(f.verdict_notes[:200])}</td></tr>" for f in r.rejected[:40]]
        h.append("</table>")
    c = r.cost.get("total", {})
    h.append(f"<p class='note' style='margin-top:40px'>Run cost ${c.get('usd', 0):.2f} · {c.get('total_tokens', 0):,} tokens · {c.get('calls', 0)} model calls.</p>")
    h.append("</main></body></html>")
    return "".join(h)


def write_report(r: AuditResult, out_dir: str | Path) -> dict[str, str]:
    r.business = normalize_business(r.business)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "audit.json", "md": out / "audit.md", "html": out / "audit.html"}
    paths["json"].write_text(json.dumps(r.to_dict(), indent=2))
    paths["md"].write_text(to_markdown(r))
    paths["html"].write_text(to_html(r))
    return {k: str(v) for k, v in paths.items()}


def portfolio(results: list[AuditResult], out_dir: str | Path) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = sorted(results, key=lambda r: -(r.scores.get("overall") or 0))
    md = ["# Portfolio audit", "", f"{len(rows)} repositories.", "",
          "| Repo | Overall | Security | Engineering | Business | Critical | High | Medium | Maturity | Cost |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        c = r.scores.get("finding_counts", {})
        md.append(f"| [{r.name}]({r.name}/audit.md) | {r.scores.get('overall')} | {r.scores.get('security')} | {r.scores.get('engineering')} | "
                  f"{r.scores.get('business_readiness') if r.scores.get('business_readiness') is not None else 'n/a'} | {c.get('critical', 0)} | {c.get('high', 0)} | "
                  f"{c.get('medium', 0)} | {(r.business or {}).get('maturity', '')} | ${r.cost.get('total', {}).get('usd', 0):.2f} |")
    total = sum(r.cost.get("total", {}).get("usd", 0) for r in rows)
    md += ["", f"Total cost ${total:.2f}."]
    (out / "portfolio.md").write_text("\n".join(md))
    h = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Portfolio audit</title><style>{CSS}</style></head><body><main>",
         f"<h1>Portfolio audit</h1><p class='meta'>{len(rows)} repositories · total cost ${total:.2f}</p><table>",
         "<tr><th>Repo</th><th>Overall</th><th>Security</th><th>Engineering</th><th>Business</th><th>Crit / High / Med</th><th>Maturity</th></tr>"]
    for r in rows:
        c = r.scores.get("finding_counts", {})
        h.append(f"<tr><td><a href='{_e(r.name)}/audit.html'>{_e(r.name)}</a></td><td>{_e(r.scores.get('overall'))}</td><td>{_e(r.scores.get('security'))}</td>"
                 f"<td>{_e(r.scores.get('engineering'))}</td><td>{_e(r.scores.get('business_readiness') if r.scores.get('business_readiness') is not None else 'n/a')}</td>"
                 f"<td>{c.get('critical', 0)} / {c.get('high', 0)} / {c.get('medium', 0)}</td><td>{_e((r.business or {}).get('maturity', ''))}</td></tr>")
    h.append("</table></main></body></html>")
    (out / "portfolio.html").write_text("".join(h))
    (out / "portfolio.json").write_text(json.dumps([{"name": r.name, "repo": r.repo, "scores": r.scores,
                                                     "maturity": (r.business or {}).get("maturity"), "cost": r.cost.get("total")} for r in rows], indent=2))
    return {"md": str(out / "portfolio.md"), "html": str(out / "portfolio.html")}
