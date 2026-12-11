# autoaudit

An agentic auditor for code repositories that works with any LLM API. See README.md for the full picture.

## If someone asks you to audit a repository

Use the `autoaudit` skill in `skills/autoaudit/SKILL.md`. In this checkout, the engine runs with `uv run autoaudit ...` from the repo root.

- One repo: `uv run autoaudit audit <url-or-path> --model <provider:model> --budget 5`
- Many: `uv run autoaudit batch repos.txt --model <provider:model> --budget 3 --max-total-usd 100`
- Which keys are set: `uv run autoaudit providers`
- No key at all: follow "Mode 2: native" in the skill and render with `uv run autoaudit render <dir>/audit.json`.

Never run the audited code. Reports go to `audits/`, which is gitignored: don't commit audits of other people's code.

## If someone asks you to improve the auditor

Follow `program.md`. You may edit only `src/autoaudit/strategy.py`. `bench/` is the frozen ground truth, and the test split is held out (it only runs with `AUTOAUDIT_ALLOW_TEST=1`, set by a human).

## Working on the code itself

- Tests: `uv run pytest -q`. They run offline with the `mock:heuristic` model.
- Benchmark: `uv run bench/prepare.py`, then `uv run bench/run.py --split dev --model <m>`.
- Layout: `src/autoaudit/llm/` (providers), `agent.py` (tool loop), `pipeline.py` (audit flow), `strategy.py` (prompts and tactics), `report.py`, `batch.py`, `cli.py`. Plugin files are in `.claude-plugin/`, `commands/` and `skills/`.
