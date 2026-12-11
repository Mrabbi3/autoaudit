"""Run the auditor on a benchmark split and print the score (FROZEN).

    uv run bench/run.py --split dev --model anthropic:claude-haiku-5-5
    uv run bench/run.py --split dev --model mock:heuristic           # offline floor

Prints a summary block ending with `audit_score:` (higher is better) and
writes per-case details (matches, misses, false positives) to runs/.
The test split is held out from the research loop: it needs AUTOAUDIT_ALLOW_TEST=1.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

from score import aggregate, score_case  # noqa: E402

from autoaudit.pipeline import audit_repo, load_strategy  # noqa: E402

DEFAULT_BENCH = Path.home() / ".cache" / "autoaudit" / "bench"


def run_split(cases: list[Path], model: str, budget: float | None, budget_tokens: int | None, strategy: str | None,
              parallel_cases: int, agent_workers: int) -> tuple[list[dict], dict]:
    def one(case: Path) -> dict:
        meta = json.loads((case / "labels.json").read_text())
        t0 = time.time()
        try:
            res = audit_repo(case / "repo", model=model, budget_usd=budget, budget_tokens=budget_tokens, business=False,
                             external_tools=False, strategy_path=strategy, workers=agent_workers, name=case.name,
                             progress=lambda m: None)
            findings = [f.to_dict() for f in res.findings]
            cost = res.cost.get("total", {})
            errors = res.errors
        except Exception as e:  # count a crash as zero findings, keep going
            findings, cost, errors = [], {}, [f"crash: {e}"]
        sc = score_case(findings, meta)
        sc.update(case=case.name, n_labels=len(meta["labels"]), usd=cost.get("usd", 0.0), tokens=cost.get("total_tokens", 0),
                  seconds=round(time.time() - t0, 1), errors=errors[:5])
        return sc

    with ThreadPoolExecutor(max_workers=parallel_cases) as ex:
        per_case = list(ex.map(one, cases))
    agg = aggregate(per_case)
    agg["usd"] = round(sum(c["usd"] for c in per_case), 4)
    agg["tokens"] = sum(c["tokens"] for c in per_case)
    return per_case, agg


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev", choices=["dev", "test"])
    ap.add_argument("--bench", default=str(DEFAULT_BENCH))
    ap.add_argument("--model", default=os.environ.get("AUTOAUDIT_BENCH_MODEL"), help="fixed provider:model for the whole run")
    ap.add_argument("--budget-per-case", type=float, default=0.60, help="USD cap per case (fixed budget, like the 5-minute rule)")
    ap.add_argument("--tokens-per-case", type=int, default=600_000, help="token cap per case (applies to free/unknown-price models)")
    ap.add_argument("--strategy", default=None, help="alternative strategy.py (default: src/autoaudit/strategy.py)")
    ap.add_argument("--repeats", type=int, default=1, help="repeat the split to measure noise")
    ap.add_argument("--limit", type=int, default=None, help="only the first N cases (smoke tests)")
    ap.add_argument("--parallel-cases", type=int, default=3)
    ap.add_argument("--agent-workers", type=int, default=3)
    a = ap.parse_args()

    if not a.model:
        sys.exit("set --model or AUTOAUDIT_BENCH_MODEL (the model is fixed per research run)")
    if a.split == "test" and os.environ.get("AUTOAUDIT_ALLOW_TEST") != "1":
        sys.exit("the test split is held out from the research loop. A human sets AUTOAUDIT_ALLOW_TEST=1 to run it.")
    root = Path(a.bench) / a.split
    if not root.exists():
        sys.exit(f"no benchmark at {root}: run `uv run bench/prepare.py` first")
    cases = sorted(p for p in root.iterdir() if (p / "labels.json").exists())[: a.limit]

    t0 = time.time()
    runs = []
    for _ in range(max(1, a.repeats)):
        per_case, agg = run_split(cases, a.model, a.budget_per_case, a.tokens_per_case, a.strategy, a.parallel_cases, a.agent_workers)
        runs.append({"per_case": per_case, "aggregate": agg})
    scores = [r["aggregate"]["audit_score"] for r in runs]
    last = runs[-1]["aggregate"]
    S = load_strategy(a.strategy)

    out_dir = HERE.parent / "runs"
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    detail = out_dir / f"{stamp}-{a.split}.json"
    detail.write_text(json.dumps({"split": a.split, "model": a.model, "strategy": getattr(S, "VERSION", "?"), "runs": runs}, indent=2))

    print("---")
    print(f"audit_score:      {statistics.mean(scores):.6f}")
    if len(scores) > 1:
        print(f"score_stdev:      {statistics.stdev(scores):.6f}")
    print(f"precision:        {last['precision']:.4f}")
    print(f"recall:           {last['recall']:.4f}")
    print(f"tp_fp_fn:         {last['tp']} {last['fp']} {last['fn']}")
    print(f"decoy_fp:         {last['decoy_fp']}")
    print(f"clean_case_fp:    {last['clean_case_fp']}")
    print(f"infra_errors:     {sum(len(c['errors']) for r in runs for c in r['per_case'])}")
    print(f"cost_usd:         {sum(r['aggregate']['usd'] for r in runs):.4f}")
    print(f"tokens_M:         {sum(r['aggregate']['tokens'] for r in runs) / 1e6:.3f}")
    print(f"cases:            {len(cases)}")
    print(f"seconds:          {time.time() - t0:.1f}")
    print(f"strategy:         {getattr(S, 'VERSION', '?')}")
    print(f"model:            {a.model}")
    print(f"details:          {detail}")


if __name__ == "__main__":
    main()
