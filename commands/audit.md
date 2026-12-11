---
description: Audit one repository (GitHub URL or local path) for security, engineering health and business readiness
argument-hint: <repo-url-or-path> [provider:model] [budget-usd]
---

Audit this repository with the autoaudit skill: $ARGUMENTS

- The first argument is the repository. If a `provider:model` is given, use it; otherwise check which keys are set and pick the best available model, or use native mode if there is none.
- If a budget is given, use it as `--budget`; otherwise use $5 and say so before starting.
- When it finishes, summarise the scores, every verified critical or high finding with `file:line`, and the top three business recommendations, and give the path to `audit.html`.
