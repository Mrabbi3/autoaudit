---
description: Start the autoresearch-style loop that improves the auditor's strategy against the benchmark
argument-hint: [provider:model] [spending cap]
---

Start the autoaudit research loop. $ARGUMENTS

The loop edits `src/autoaudit/strategy.py` and commits to git, so it must run in the user's own clone of the autoaudit repository, not in the installed plugin folder. If the current directory is not a git clone of autoaudit (it has no `program.md` and `src/autoaudit/strategy.py`), tell the user to clone the repository and open Claude Code in it, then stop.

Otherwise read `program.md` and follow its Setup section with the user: run tag, branch, the fixed model, the spending cap and the baseline run. Then run the loop as `program.md` describes.
