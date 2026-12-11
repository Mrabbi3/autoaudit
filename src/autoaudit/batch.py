"""Audit many repositories: clone, audit each, write a portfolio summary.

Repository code is only read, never executed. Agents get read-only tools.
"""

from __future__ import annotations

import json
import re
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from .models import AuditResult
from .pipeline import audit_repo
from .report import portfolio, write_report


def slug_for(target: str) -> str:
    t = target.rstrip("/").removesuffix(".git")
    m = re.search(r"(?:github\.com|gitlab\.com|bitbucket\.org)[/:]([^/]+)/([^/]+)$", t)
    if m:
        return f"{m.group(1)}__{m.group(2)}"
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(t).name) or "repo"


def is_remote(target: str) -> bool:
    return bool(re.match(r"^(https?://|git@|ssh://)", target))


def materialize(target: str, workspace: Path) -> Path:
    """Return a local path for a URL (cloned with full history, no blobs until needed) or a local dir."""
    if not is_remote(target):
        p = Path(target).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"not a directory: {target}")
        return p
    dest = workspace / slug_for(target)
    if not (dest / ".git").exists():
        workspace.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["git", "-c", "core.symlinks=false", "clone", "--quiet", "--filter=blob:none", target, str(dest)],
            capture_output=True, text=True, timeout=900,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed for {target}: {proc.stderr.strip()[:300]}")
    return dest


def read_targets(items: list[str]) -> list[str]:
    out: list[str] = []
    for it in items:
        p = Path(it).expanduser()
        if p.is_file() and p.suffix in (".txt", ".list", ""):
            for line in p.read_text().splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    out.append(line)
        else:
            out.append(it)
    seen = set()
    return [t for t in out if not (t in seen or seen.add(t))]


def run_batch(
    targets: list[str],
    out_dir: str | Path,
    *,
    workspace: str | Path | None = None,
    parallel_repos: int = 2,
    max_total_usd: float | None = None,
    force: bool = False,
    log: Callable[[str], None] = print,
    **audit_kwargs: Any,
) -> list[AuditResult]:
    out = Path(out_dir)
    ws = Path(workspace) if workspace else out / "_repos"
    results: list[AuditResult] = []
    spent = 0.0
    lock = threading.Lock()

    def one(target: str) -> None:
        nonlocal spent
        slug = slug_for(target)
        rdir = out / slug
        done = rdir / "audit.json"
        if done.exists() and not force:
            r = AuditResult.from_dict(json.loads(done.read_text()))
            with lock:
                results.append(r)
            log(f"[{slug}] already audited, skipping (use --force to redo)")
            return
        with lock:
            if max_total_usd is not None and spent >= max_total_usd:
                log(f"[{slug}] skipped: total budget ${max_total_usd} reached")
                return
        try:
            path = materialize(target, ws)
            log(f"[{slug}] auditing {path}")
            r = audit_repo(path, name=slug, repo_url=target if is_remote(target) else str(path),
                           progress=lambda m: log(f"[{slug}] {m}"), **audit_kwargs)
            write_report(r, rdir)
            cost = r.cost.get("total", {}).get("usd", 0.0)
            with lock:
                results.append(r)
                spent += cost
            log(f"[{slug}] done: overall {r.scores.get('overall')}, {len(r.findings)} findings, ${cost:.2f}")
        except Exception as e:  # one bad repo must not stop the batch
            log(f"[{slug}] FAILED: {e}")
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "error.txt").write_text(str(e))

    with ThreadPoolExecutor(max_workers=max(1, parallel_repos)) as ex:
        list(ex.map(one, targets))
    if results:
        p = portfolio(results, out)
        log(f"portfolio: {p['html']}")
    return results
