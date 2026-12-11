"""Scanners: a built-in secrets scan plus optional external tools (used when on PATH).

Output is a list of "signals": cheap, noisy leads. Agents review them; only the
dependency-advisory results (OSV) become findings directly, because they are
facts from a vulnerability database rather than guesses.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .repo import RepoFS

SECRET_RULES = [
    ("aws-access-key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("private-key", r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("github-token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("stripe-live-key", r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("openai-key", r"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}\b"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ("generic-secret-assignment", r"(?i)\b(secret|passwd|password|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"),
]
PLACEHOLDER_RX = re.compile(r"(?i)(example|placeholder|changeme|your[_-]|xxx+|<[^>]+>|\$\{|dummy|test|fake|sample|redacted|\*\*\*)")


def secrets_scan(fs: RepoFS, max_hits: int = 200) -> list[dict[str, Any]]:
    out = []
    compiled = [(n, re.compile(rx)) for n, rx in SECRET_RULES]
    for f in fs.files():
        try:
            text = fs.read_text(f)
        except (ValueError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            for name, rx in compiled:
                m = rx.search(line)
                if m and not PLACEHOLDER_RX.search(m.group(0)):
                    out.append({"tool": "secrets", "rule": name, "file": f, "line": i, "severity": "high",
                                "message": f"possible {name}", "snippet": _mask(line.strip())[:200]})
                    break
            if len(out) >= max_hits:
                return out
    return out


def _mask(s: str) -> str:
    return re.sub(r"([A-Za-z0-9_\-]{4})[A-Za-z0-9_\-]{8,}", r"\1********", s)


def lead_scan(fs: RepoFS, rules: list[tuple[str, str, str]], max_hits: int = 400) -> list[dict[str, Any]]:
    """Regex leads from strategy.LEAD_RULES: (name, regex, cwe)."""
    out = []
    compiled = []
    for name, rx, cwe in rules:
        try:
            compiled.append((name, re.compile(rx), cwe))
        except re.error:
            continue
    for f in fs.files():
        try:
            text = fs.read_text(f)
        except (ValueError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 1500:
                continue
            for name, rx, cwe in compiled:
                if rx.search(line):
                    out.append({"tool": "leads", "rule": name, "cwe": cwe, "file": f, "line": i, "severity": "info",
                                "message": name, "snippet": line.strip()[:200]})
                    break
            if len(out) >= max_hits:
                return out
    return out


def _run(cmd: list[str], timeout: int = 600) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def external_scans(root: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    """Returns (signals, dependency_advisories, tool_status)."""
    root = str(Path(root).resolve())
    signals: list[dict[str, Any]] = []
    advisories: list[dict[str, Any]] = []
    status: dict[str, str] = {}

    def rel(p: str) -> str:
        p = str(p)
        return p[len(root) + 1:] if p.startswith(root + "/") else p

    if shutil.which("semgrep"):
        raw = _run(["semgrep", "scan", "--config", "p/default", "--json", "--quiet", "--metrics", "off", root], 900)
        try:
            for r in json.loads(raw or "{}").get("results", [])[:300]:
                sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(r.get("extra", {}).get("severity", ""), "low")
                cwe = (r.get("extra", {}).get("metadata", {}).get("cwe") or [""])
                signals.append({"tool": "semgrep", "rule": r.get("check_id", ""), "file": rel(r.get("path", "")),
                                "line": r.get("start", {}).get("line", 0), "severity": sev,
                                "cwe": (cwe[0] if isinstance(cwe, list) else str(cwe)).split(":")[0],
                                "message": r.get("extra", {}).get("message", "")[:300]})
            status["semgrep"] = "ran"
        except json.JSONDecodeError:
            status["semgrep"] = "failed"
    else:
        status["semgrep"] = "not installed"

    if shutil.which("bandit"):
        raw = _run(["bandit", "-r", root, "-f", "json", "-q", "-x", ".venv,venv,node_modules,tests"], 600)
        try:
            for r in json.loads(raw or "{}").get("results", [])[:300]:
                signals.append({"tool": "bandit", "rule": r.get("test_id", ""), "file": rel(r.get("filename", "")),
                                "line": r.get("line_number", 0), "severity": r.get("issue_severity", "LOW").lower(),
                                "cwe": f"CWE-{r.get('issue_cwe', {}).get('id', '')}", "message": r.get("issue_text", "")[:300]})
            status["bandit"] = "ran"
        except json.JSONDecodeError:
            status["bandit"] = "failed"
    else:
        status["bandit"] = "not installed"

    if shutil.which("gitleaks"):
        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "gl.json"
            _run(["gitleaks", "detect", "--no-git", "-s", root, "-f", "json", "-r", str(rep), "--no-banner"], 600)
            try:
                for r in json.loads(rep.read_text() or "[]")[:200]:
                    signals.append({"tool": "gitleaks", "rule": r.get("RuleID", ""), "file": rel(r.get("File", "")),
                                    "line": r.get("StartLine", 0), "severity": "high", "cwe": "CWE-798",
                                    "message": r.get("Description", "")[:200]})
                status["gitleaks"] = "ran"
            except (OSError, json.JSONDecodeError):
                status["gitleaks"] = "failed"
    else:
        status["gitleaks"] = "not installed"

    if shutil.which("osv-scanner"):
        raw = _run(["osv-scanner", "scan", "source", "-r", root, "--format", "json"], 900)
        try:
            for res in json.loads(raw or "{}").get("results", []):
                src = rel(res.get("source", {}).get("path", ""))
                for pkg in res.get("packages", []):
                    p = pkg.get("package", {})
                    for v in pkg.get("vulnerabilities", [])[:20]:
                        advisories.append({"source": src, "package": p.get("name"), "version": p.get("version"),
                                           "ecosystem": p.get("ecosystem"), "id": v.get("id"),
                                           "aliases": v.get("aliases", []), "summary": (v.get("summary") or "")[:200],
                                           "severity": _osv_severity(v)})
            status["osv-scanner"] = "ran"
        except json.JSONDecodeError:
            status["osv-scanner"] = "failed"
    else:
        status["osv-scanner"] = "not installed"
    return signals, advisories, status


def _osv_severity(v: dict[str, Any]) -> str:
    ds = (v.get("database_specific") or {}).get("severity", "")
    if isinstance(ds, str) and ds.lower() in ("critical", "high", "medium", "moderate", "low"):
        return "medium" if ds.lower() == "moderate" else ds.lower()
    return "medium"
