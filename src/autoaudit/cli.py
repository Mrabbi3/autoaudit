"""autoaudit command line."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .llm import default_model


def _audit_kwargs(a: argparse.Namespace) -> dict:
    return dict(model=a.model, verify_model=a.verify_model, business_model=a.business_model, budget_usd=a.budget,
                budget_tokens=a.budget_tokens, business=not a.no_business, external_tools=not a.no_external,
                strategy_path=a.strategy, workers=a.workers)


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", default=None, help=f"provider:model for review (default {default_model()}, or AUTOAUDIT_MODEL)")
    p.add_argument("--verify-model", default=None, help="provider:model for verification (default: same as --model)")
    p.add_argument("--business-model", default=None, help="provider:model for the business audit (default: same as --model)")
    p.add_argument("--budget", type=float, default=5.0, help="USD cap per repo (default 5). Use 0 for no USD cap.")
    p.add_argument("--budget-tokens", type=int, default=None, help="token cap per repo (useful for free/unknown-price models)")
    p.add_argument("--no-business", action="store_true", help="security/engineering audit only")
    p.add_argument("--no-external", action="store_true", help="skip semgrep/bandit/gitleaks/osv-scanner even if installed")
    p.add_argument("--strategy", default=None, help="path to an alternative strategy.py")
    p.add_argument("--workers", type=int, default=None, help="parallel agents per repo")
    p.add_argument("-v", "--verbose", action="store_true")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="autoaudit", description="Agentic code, security and business auditor for any LLM API.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="audit one repository (local path or git URL)")
    a.add_argument("target")
    a.add_argument("--out", default=None, help="output directory (default ./audits/<name>)")
    _add_common(a)

    b = sub.add_parser("batch", help="audit many repositories (URLs/paths, or a file with one per line)")
    b.add_argument("targets", nargs="+")
    b.add_argument("--out", default="audits")
    b.add_argument("--workspace", default=None, help="where to clone repos (default <out>/_repos)")
    b.add_argument("--parallel-repos", type=int, default=2)
    b.add_argument("--max-total-usd", type=float, default=None, help="stop starting new repos after this much spend")
    b.add_argument("--force", action="store_true", help="re-audit repos that already have a report")
    _add_common(b)

    r = sub.add_parser("render", help="re-render HTML/Markdown from an audit.json")
    r.add_argument("json_path")
    r.add_argument("--out", default=None)

    v = sub.add_parser("reverify", help="re-check unverified findings in an audit.json (and candidates from other runs)")
    v.add_argument("json_path")
    v.add_argument("--repo", default=None, help="local checkout (default: <audits>/_repos/<name>)")
    v.add_argument("--include", nargs="*", default=[], help="other audit.json files of the same repo to pool candidates from")
    v.add_argument("--model", default=None)
    v.add_argument("--budget", type=float, default=2.0, help="USD cap (0 = none)")
    v.add_argument("--budget-tokens", type=int, default=None)
    v.add_argument("--workers", type=int, default=None)
    v.add_argument("--strategy", default=None)

    sub.add_parser("providers", help="show supported providers and which keys are set")

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if getattr(args, "verbose", False) else logging.WARNING, format="%(message)s")

    if args.cmd == "providers":
        from .llm.openai_compat import PRESETS

        print(f"default model: {default_model()}")
        print(f"  anthropic   ANTHROPIC_API_KEY / ant auth login  {'set' if os.environ.get('ANTHROPIC_API_KEY') else '-'}")
        for k, v in PRESETS.items():
            env = v["key_env"]
            print(f"  {k:<11} {env or '(no key needed)':<34} {'set' if env and os.environ.get(env) else ('n/a' if not env else '-')}")
        print("  mock        offline heuristic model for tests")
        return 0

    if args.cmd == "render":
        from .models import AuditResult
        from .report import write_report

        res = AuditResult.from_dict(json.loads(Path(args.json_path).read_text()))
        paths = write_report(res, args.out or Path(args.json_path).parent)
        print(json.dumps(paths, indent=2))
        return 0

    if args.budget == 0:
        args.budget = None

    if args.cmd == "reverify":
        from .models import AuditResult
        from .pipeline import reverify
        from .report import write_report

        jp = Path(args.json_path)
        res = AuditResult.from_dict(json.loads(jp.read_text()))
        repo = Path(args.repo) if args.repo else jp.parent.parent / "_repos" / res.name
        if not repo.is_dir():
            print(f"no checkout at {repo}; pass --repo", file=sys.stderr)
            return 2
        others = [AuditResult.from_dict(json.loads(Path(p).read_text())) for p in args.include]
        res = reverify(res, repo, include=others, model=args.model, budget_usd=args.budget, budget_tokens=args.budget_tokens,
                       strategy_path=args.strategy, workers=args.workers, progress=lambda m: print(m, file=sys.stderr))
        paths = write_report(res, jp.parent)
        print(f"{len(res.findings)} findings kept, {len(res.rejected)} rejected or undecided · security {res.scores.get('security')}")
        print(paths["html"])
        return 0

    if args.cmd == "audit":
        from .batch import is_remote, materialize, slug_for
        from .pipeline import audit_repo
        from .report import write_report

        slug = slug_for(args.target)
        out = Path(args.out or Path("audits") / slug)
        path = materialize(args.target, out.parent / "_repos")
        res = audit_repo(path, name=slug, repo_url=args.target if is_remote(args.target) else str(path),
                         progress=lambda m: print(f"[{slug}] {m}", file=sys.stderr), **_audit_kwargs(args))
        paths = write_report(res, out)
        c = res.cost.get("total", {})
        print(f"overall {res.scores.get('overall')} · security {res.scores.get('security')} · {len(res.findings)} findings "
              f"({len(res.rejected)} rejected) · ${c.get('usd', 0):.2f} · {c.get('total_tokens', 0):,} tokens")
        for e in res.errors[:5]:
            print(f"note: {e}", file=sys.stderr)
        print(paths["html"])
        return 0

    if args.cmd == "batch":
        from .batch import read_targets, run_batch

        targets = read_targets(args.targets)
        run_batch(targets, args.out, workspace=args.workspace, parallel_repos=args.parallel_repos,
                  max_total_usd=args.max_total_usd, force=args.force, **_audit_kwargs(args))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
