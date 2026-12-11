# autoaudit

An agentic auditor for code repositories that works with any LLM API. It reads a codebase, finds security vulnerabilities and verifies them, scores engineering health, writes a business and growth audit, and does this for one repository or a batch of 40.

It also improves itself. A benchmark of apps with planted vulnerabilities and safe look-alikes gives one number, `audit_score`. An agent following `program.md` edits the auditor's strategy overnight and keeps only the changes that raise that number, the same loop as [karpathy/autoresearch](https://github.com/karpathy/autoresearch).

## Use it with Claude Code (easiest)

In Claude Code, run:

```
/plugin marketplace add Mrabbi3/autoaudit
/plugin install autoaudit@autoaudit
```

Then:

```
/autoaudit:audit https://github.com/org/repo
/autoaudit:audit-batch repos.txt anthropic:claude-opus-5-5 3 100
```

Or just ask: "audit this repo for security and business readiness". Without an API key, Claude does the audit itself in native mode. With a key for any provider, it runs the engine, which is cheaper per repo and runs unattended for big batches. You need [uv](https://docs.astral.sh/uv/) installed.

To improve the auditor itself, clone the repo, open Claude Code in it, and run `/autoaudit:research`.

## Use it from the command line

```bash
git clone https://github.com/Mrabbi3/autoaudit && cd autoaudit
uv sync
uv run autoaudit providers                       # which API keys are set
uv run autoaudit audit https://github.com/org/repo --model anthropic:claude-opus-5-5 --budget 5
uv run autoaudit batch repos.txt --model openrouter:qwen/qwen3-coder --budget 2 --max-total-usd 80
```

Reports go to `audits/<owner>__<repo>/audit.{html,md,json}`. A batch also writes `audits/portfolio.{html,md}`.

## Any model

A model is named `provider:model`.

| Provider | Key | Example |
|---|---|---|
| anthropic | `ANTHROPIC_API_KEY` or `ant auth login` | `anthropic:claude-opus-5-5` (default) |
| openai | `OPENAI_API_KEY` | `openai:<model>` |
| openrouter | `OPENROUTER_API_KEY` | `openrouter:qwen/qwen3-coder` |
| nvidia | `NVIDIA_API_KEY` | `nvidia:meta/llama-3.3-70b-instruct` |
| gemini | `GEMINI_API_KEY` | `gemini:gemini-2.5-pro` |
| groq, together, deepseek, mistral | `<NAME>_API_KEY` | |
| ollama | none | `ollama:qwen2.5-coder:32b` |
| custom | `AUTOAUDIT_BASE_URL`, `AUTOAUDIT_API_KEY` | any OpenAI-compatible server |
| mock | none | offline heuristic model for tests |

Models without function calling still work: the tool protocol falls back to tagged JSON in plain text (`AUTOAUDIT_TOOL_MODE=text` forces it). You can use different models per phase: `--verify-model` and `--business-model`. Unknown prices count as $0, so cap free or unpriced models with `--budget-tokens`, or set `AUTOAUDIT_PRICE=in,out,cache` (USD per million tokens).

## How an audit works

1. **Recon**, no model calls: languages, frameworks, dependencies, infrastructure, tests, CI, license, git history.
2. **Scanners**: a built-in secrets scan and regex leads, plus semgrep, bandit, gitleaks and osv-scanner when installed. Their output is treated as noisy leads, except OSV dependency advisories, which are database facts.
3. **Parallel review agents.** Files are ranked by risk and grouped into units. Each agent gets read-only tools (`list_files`, `read_file`, `grep`) and reports findings with a file, line, CWE and a verbatim evidence excerpt. A report whose file, line or evidence doesn't match the actual code is bounced back to the agent to correct.
4. **Skeptical verification.** A second agent tries to disprove each candidate. Only confirmed findings reach the report; rejected ones are listed separately for transparency.
5. **Business audit**: product, customers, maturity, monetization, growth levers, go-to-market, risks, a 30/60/90 day plan, readiness scores. It is inferred from the code and README, and the report says so.
6. **Scores and report**: security, engineering, business readiness, overall.

Audited code is never executed, and agents cannot read outside the repository.

## The research loop (self-improvement)

| autoresearch | autoaudit |
|---|---|
| `prepare.py` (fixed data + eval) | `bench/prepare.py`, `bench/templates.py`, `bench/score.py`, `bench/run.py` |
| `train.py` (the agent edits it) | `src/autoaudit/strategy.py` |
| `val_bpb` | `audit_score` (F0.5 of findings vs labels; precision counts double) |
| 5-minute budget | fixed USD and token budget per case |
| `program.md` | `program.md` |

```bash
uv run bench/prepare.py                                   # 16 dev + 16 test cases in ~/.cache/autoaudit/bench
uv run bench/run.py --split dev --model mock:heuristic    # offline floor (about 0.50)
export AUTOAUDIT_BENCH_MODEL=anthropic:claude-haiku-5-5
uv run bench/run.py --split dev                           # baseline for the real model
```

Then point Claude Code (or any coding agent) at `program.md`. The test split holds vulnerability families the loop never sees, and it only runs with `AUTOAUDIT_ALLOW_TEST=1`. A human runs it at the end to check that dev gains carry over.

## Claude plugin layout

`.claude-plugin/` holds the plugin and marketplace manifests. `skills/autoaudit/SKILL.md` lets Claude drive the engine, or audit by itself when no API key is set ("native mode", which writes the same JSON and renders it with `autoaudit render`). `commands/` holds `/autoaudit:audit`, `/autoaudit:audit-batch` and `/autoaudit:research`. Without the plugin system, symlink the skill instead: `ln -s "$PWD/skills/autoaudit" ~/.claude/skills/autoaudit`.

## Limits

- It reads code only, so bugs that only show up at runtime are out of reach.
- The business section is inference from the repository, not market data.
- The synthetic benchmark measures web-app vulnerability finding in Python and JavaScript. Real CVEs and other languages need their own cases.
- Only audit code you are entitled to review.
