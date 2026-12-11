# autoaudit research loop

This is an experiment in having an AI agent improve a code auditor by itself, in the style of karpathy/autoresearch. You change the auditor's strategy, measure it on a benchmark of apps with known planted vulnerabilities, keep what helps, and discard what doesn't.

## Setup

Work with the human to:

1. **Agree on a run tag**, based on today's date (for example `dec12`). The branch `research/<tag>` must not already exist.
2. **Create the branch**: `git checkout -b research/<tag>` from the current main branch.
3. **Agree on the model.** It is fixed for the whole run, for example `anthropic:claude-haiku-5-5` (cheap, good for long loops) or `nvidia:meta/llama-3.3-70b-instruct` (free). Export it: `export AUTOAUDIT_BENCH_MODEL=<model>`. Never change it mid-run: "use a bigger model" is not a research result.
4. **Agree on a spending cap** for the night, and stop when it is reached. One dev run costs roughly `cost_usd` from the baseline.
5. **Read the in-scope files** for full context:
   - `README.md`: what the auditor does.
   - `src/autoaudit/strategy.py`: **the only file you edit.** Prompts, risk ranking, how files are grouped into review units, lead rules, filtering, verification votes, acceptance rules, effort and turn limits.
   - `src/autoaudit/pipeline.py`: how the strategy is used (read-only).
   - `bench/score.py`: how findings are matched to labels (read-only).
6. **Check the benchmark exists**: `~/.cache/autoaudit/bench/dev` should contain cases. If not, run `uv run bench/prepare.py`.
7. **Initialise `results.tsv`** with just the header row (below). Leave it untracked.
8. **Confirm and go.**

## What you may and may not do

You CAN:
- Edit `src/autoaudit/strategy.py`, anything in it: prompts, hooks, thresholds, the number of verifier votes, which leads are shown, how units are planned, effort levels, turn limits.

You CANNOT:
- Edit anything else: providers, the agent loop, repo tools, the pipeline, `bench/` (prepare, templates, score, run). They are the fixed harness and the ground truth.
- Read files under `~/.cache/autoaudit/bench/*/` to copy labels into prompts, or write anything specific to individual benchmark cases (file names, product names, line numbers, template code). The goal is an auditor that works on real repositories. The held-out test split, which has vulnerability families you never see, exists to catch exactly this.
- Run the test split. It is for the human at the end.
- Install packages or change the model.

You MAY read `runs/*.json` from your own dev runs to see which kinds of bugs were missed and which false positives were reported. Use that to understand failure modes, then make general changes.

**The goal: the highest `audit_score` on the dev split.** It is F0.5 of findings against labels: precision counts twice as much as recall, because a false alarm in a client audit costs more than a minor miss. The budget per case is fixed by `bench/run.py`, so a strategy cannot win by spending more.

**Simplicity criterion.** All else being equal, simpler is better. A tiny gain that adds a page of special-case prompt text is probably not worth it. Removing something and scoring the same or better is a great outcome.

**Noise.** Model outputs vary between runs. Treat a change as an improvement only if it beats the current best by more than **0.02**, or if it beats it by less and a second run (`--repeats 2`) confirms it. When in doubt, discard.

## Output format

`bench/run.py` ends with a block like:

```
---
audit_score:      0.612345
precision:        0.7100
recall:           0.5500
tp_fp_fn:         15 6 13
decoy_fp:         3
clean_case_fp:    1
cost_usd:         1.8400
tokens_M:         2.310
cases:            16
seconds:          412.3
strategy:         s3-dataflow-prompt
model:            anthropic:claude-haiku-5-5
details:          runs/20261212-013000-dev.json
```

Read the key numbers with: `grep "^audit_score:\|^precision:\|^recall:\|^cost_usd:" run.log`

## Logging results

Append each experiment to `results.tsv` (tab-separated):

```
commit	audit_score	precision	recall	cost_usd	status	description
```

1. short commit hash (7 chars)
2. audit_score (0.000000 for crashes)
3. precision
4. recall
5. cost_usd of the run
6. status: `keep`, `discard` or `crash`
7. short description of what you tried

## The experiment loop

LOOP until the spending cap is reached or the human stops you:

1. Look at the git state: the current branch and commit.
2. Change `src/autoaudit/strategy.py` with one idea. Update `VERSION` to a short name for it.
3. `git commit -am "<VERSION>: <idea>"`
4. Run: `uv run bench/run.py --split dev > run.log 2>&1` (redirect everything; do not flood your context).
5. Read the results with the grep above. If empty, the run crashed: `tail -n 50 run.log`. Fix typos and retry; give up on an idea after a few attempts.
6. Record the result in `results.tsv` (do not commit it).
7. If `audit_score` beat the best so far by the noise margin, keep the commit and advance.
8. Otherwise `git reset --hard HEAD~1`.

Ideas worth trying, roughly from cheap to expensive:
- Prompt wording: how strongly to demand a traced data flow; listing the defences to check for; asking for one finding per root cause.
- Better leads: rules that point at sinks, plus rules that point at the *missing* defence (routes with no auth middleware next to ones that have it).
- Unit planning: putting routes together with the helpers they call so the data flow is in view.
- Verification: two votes with a tie-break; a verifier prompt that must name the source of the input and the missing defence; dropping the verifier for scanner-only findings.
- Filtering: confidence thresholds, deduplication keys.
- Effort and turn budgets: fewer turns per agent but more agents, or the reverse.

**Never stop to ask** whether to continue once the loop has begun. The human may be asleep. If you run out of ideas, re-read the failure details in `runs/`, combine near-misses, or try something more radical. Stop only at the spending cap or when interrupted.

## At the end (human)

Run the held-out test split on the best commit and on the baseline, and compare:

```
AUTOAUDIT_ALLOW_TEST=1 uv run bench/run.py --split test --repeats 2
```

If dev improved but test did not, the loop overfitted: keep the baseline or the simpler variants.
