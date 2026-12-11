---
description: Audit many repositories (a file with one URL per line, or several URLs) and build a portfolio summary
argument-hint: <repos.txt or URLs...> [provider:model] [budget-per-repo] [max-total-usd]
---

Run a batch audit with the autoaudit skill (engine mode): $ARGUMENTS

- Before starting, state the per-repo budget and the total cap, and confirm them with me if I did not give them.
- Run it in the background: it can take a long time, and it resumes where it left off if interrupted.
- When it finishes, summarise `audits/portfolio.md`: the ranking, the repos with critical or high findings, and the total cost. Give the path to `audits/portfolio.html`.
