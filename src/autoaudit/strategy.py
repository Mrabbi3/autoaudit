"""THE STRATEGY FILE: everything here is fair game for the research loop.

Like train.py in karpathy/autoresearch, this is the one file the improvement
agent edits (see program.md). Prompts, how the repo is split into review units,
which leads are surfaced, how findings are filtered, verified and accepted.

The harness (providers, agent loop, repo tools, benchmark, scorer) is frozen.
The model is fixed by whoever runs the benchmark, so "use a bigger model" is
not a strategy.
"""

from __future__ import annotations

import re
from typing import Any

VERSION = "s0.1-baseline"

# ---------------------------------------------------------------------------
# Effort, sizes and budget split
# ---------------------------------------------------------------------------
REVIEW_EFFORT = "high"        # Claude effort level; ignored by providers without it
VERIFY_EFFORT = "medium"
BUSINESS_EFFORT = "medium"
REVIEW_MAX_TURNS = 28
VERIFY_MAX_TURNS = 12
BUSINESS_MAX_TURNS = 14
PARALLEL_AGENTS = 4

BUDGET_SPLIT = {"review": 0.62, "verify": 0.26, "business": 0.12}

MAX_UNITS = 12                # review agents per repo
UNIT_MAX_FILES = 14
UNIT_MAX_CHARS = 160_000      # rough size of the files listed for one agent
MIN_RISK_TO_REVIEW = 1.0      # files below this are only reachable by exploring

VERIFY_VOTES = 1              # independent verifier runs per finding
VERIFY_RETRIES = 1            # extra attempts when a verifier run ends without a verdict
KEEP_UNVERIFIED = False       # report findings the verifier never ruled on (off: precision first)
ACCEPT_IF_UNCERTAIN = False   # keep findings the verifier could not decide on
MIN_CONFIDENCE = 0.35         # drop candidates the reviewer itself doubts
EVIDENCE_WINDOW = 12          # evidence must appear within +/- this many lines of the reported line
MAX_FINDINGS_TO_VERIFY = 60

# ---------------------------------------------------------------------------
# Risk ranking: which files deserve an agent's attention first
# ---------------------------------------------------------------------------
PATH_HINTS = [
    (r"auth|login|logout|session|oauth|sso|saml|jwt|token|password|passwd|credential", 4.0),
    (r"admin|permission|rbac|acl|role|policy|guard|middleware", 3.0),
    (r"api|route|router|controller|handler|endpoint|view|resolver|graphql|webhook", 2.5),
    (r"upload|download|file|storage|s3|blob|export|import", 2.0),
    (r"pay|billing|stripe|checkout|invoice|wallet|subscription", 3.0),
    (r"crypto|encrypt|decrypt|hash|sign|secret|key", 2.5),
    (r"db|database|query|sql|orm|model|repository|dao", 1.5),
    (r"config|settings|env|deploy|docker|terraform|\.tf$|k8s|helm|workflow", 1.5),
    (r"exec|shell|command|process|subprocess|worker|task|job|queue", 2.0),
    (r"server|app\.|main\.|index\.|wsgi|asgi", 1.0),
]
PATH_PENALTIES = [
    (r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|docs?|demo|samples?|benchmarks?)/", -2.5),
    (r"\.(md|rst|txt|json|lock|svg|css|scss|html)$", -2.0),
    (r"(\.min\.js|\.d\.ts)$", -5.0),
]

# Regex leads. Cheap and noisy: they point agents at lines worth reading.
LEAD_RULES: list[tuple[str, str, str]] = [
    ("sql-string-building", r"(execute|executemany|raw|query|cursor\.execute)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))", "CWE-89"),
    ("sql-template-literal", r"(query|execute|raw)\s*\(\s*`[^`]*\$\{", "CWE-89"),
    ("shell-exec", r"shell\s*=\s*True|os\.system\(|os\.popen\(|child_process|execSync\(|exec\(\s*[`\"'].*\$\{|Runtime\.getRuntime\(\)\.exec", "CWE-78"),
    ("code-eval", r"(?<![\w.])eval\(|new Function\(|(?<![\w.])exec\(", "CWE-95"),
    ("deserialization", r"pickle\.loads?\(|yaml\.load\(|marshal\.loads|ObjectInputStream|unserialize\(|jsonpickle", "CWE-502"),
    ("path-join-user", r"(open|send_file|sendFile|readFile|createReadStream|join)\s*\(.*(request|req\.|params|query|args|filename|path)", "CWE-22"),
    ("ssrf", r"(requests\.(get|post)|urlopen|fetch|axios\.(get|post)|http\.Get)\s*\(.*(request|req\.|params|query|args|url)", "CWE-918"),
    ("xss-sink", r"render_template_string|innerHTML\s*=|dangerouslySetInnerHTML|\|\s*safe\b|v-html|mark_safe\(", "CWE-79"),
    ("weak-crypto", r"hashlib\.(md5|sha1)\(|createHash\(\s*[\"'](md5|sha1)|DES|ECB|Math\.random\(\).*(token|secret|password|id)", "CWE-327"),
    ("tls-verify-off", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE", "CWE-295"),
    ("jwt-weak", r"verify_signature[\"']?\s*:\s*False|algorithms\s*=\s*\[\s*[\"']none|jwt\.decode\([^)]*verify\s*=\s*False|ignoreExpiration", "CWE-347"),
    ("debug-on", r"debug\s*=\s*True|DEBUG\s*=\s*True|app\.run\(.*debug", "CWE-489"),
    ("cors-wildcard", r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|origins?\s*=\s*[\"']\*|cors\(\s*\)", "CWE-942"),
    ("open-redirect", r"redirect\(\s*(request|req\.|params|query|args)", "CWE-601"),
    ("mass-assignment", r"\*\*request\.(json|form|data)|Object\.assign\([^,]+,\s*req\.body|\.update\(\s*req\.body", "CWE-915"),
    ("no-auth-marker", r"(?i)#\s*todo.*auth|//\s*todo.*auth|skip.?auth|auth.?disabled|no.?auth", "CWE-306"),
]

REVIEW_FOCUS = """\
Look for vulnerabilities an attacker could actually exploit, roughly in this order:
1. Injection: SQL/NoSQL, OS command, code eval, template injection, LDAP/XPath.
2. Broken access control: missing authentication or authorization on sensitive routes, IDOR (object IDs from the request used without an ownership check), privilege escalation, mass assignment.
3. Secrets and credentials committed in code or config; weak or disabled crypto; JWT/session flaws; TLS verification turned off.
4. Unsafe deserialization, path traversal, SSRF, open redirects, XSS sinks fed by user data, file-upload flaws.
5. Dangerous configuration: debug mode in production, permissive CORS with credentials, public buckets, wildcard IAM, containers running as root with secrets.
6. Business-logic flaws: payments, quotas, invites, password reset, race conditions on balances.
Also note serious reliability risks (data loss, unbounded resource use, crash on untrusted input) as category "reliability".
"""

REVIEW_SYSTEM = """\
You are a senior application security engineer auditing a codebase for a client.
You have read-only tools: list_files, read_file, grep. Use them; never guess what a file contains.

Precision matters more than volume: a false alarm costs the client more than a minor miss.
Report a finding ONLY when you have read the code and can trace how untrusted input (or an attacker) reaches the dangerous behaviour, or the flaw is unconditional (for example a committed live secret).
Before reporting, check for the defence that would make it safe: parameterised queries, list-form subprocess calls, escaping, an auth decorator or middleware applied higher up, an ownership check, allowlists, safe loaders. If the defence exists, it is not a finding.
Do not report: code style, missing tests, theoretical issues with no reachable input, test/example code (unless it ships), or the same root cause twice.

For each real issue call report_finding with the exact file and the line where the dangerous operation happens, a short verbatim code excerpt from that line as evidence, the CWE id, severity (critical/high/medium/low) and a concrete fix.
When you have covered your assigned files, call finish.
"""

REVIEW_USER = """\
TASK: review
Repository: {name}
Primary language: {language}; frameworks: {frameworks}

{focus}
Your assignment is unit {unit_index} of {unit_total}: "{unit_name}". Start with these files (you may open any other file in the repo to follow data flow, for example to find where a route's input comes from or whether auth middleware applies):
FILES:
{file_list}

Leads from automated scanners in your area (noisy; confirm or ignore each):
{leads}

Repository overview:
{overview}
"""

VERIFY_SYSTEM = """\
You are a skeptical reviewer checking another auditor's security finding before it goes to a client.
Your job is to try to disprove it. Read the code around the reported line and trace the data flow with the tools.
Verdict "confirmed" only if: the code at that location really does what the finding says, an attacker-controlled input (or an unconditional condition) reaches it, and no defence (validation, parameterisation, auth check, escaping, safe API) neutralises it.
Verdict "false_positive" if the code is safe, unreachable, test-only, or the finding misreads it.
Verdict "uncertain" only if the deciding code is genuinely not in the repository.
Also correct the severity if it is overstated. Call submit_verdict exactly once.
"""

VERIFY_USER = """\
TASK: verify
Finding to check:
- title: {title}
- claimed severity: {severity}; CWE: {cwe}; category: {category}
- location: {file}:{line}
- description: {description}
- evidence quoted by the reviewer: {evidence}

Code at that location:
{snippet}
"""

BUSINESS_SYSTEM = """\
You are a technical due-diligence partner who also advises startups on growth.
You are given a repository overview, its README, and the verified security findings. Use list_files/read_file/grep to look at whatever else you need (pricing pages, routes, landing copy, docs, configs).
Infer what the product is, who would pay for it, and how ready it is. Be specific to THIS codebase and say what is inferred versus visible in the code. No generic advice that would fit any company.
Call submit_business once with your analysis.
"""

BUSINESS_USER = """\
TASK: business
Repository: {name}
Overview:
{overview}

README (excerpt):
{readme}

Verified findings ({n_findings}):
{findings}
"""


# ---------------------------------------------------------------------------
# Hooks called by the pipeline
# ---------------------------------------------------------------------------

def risk_score(path: str, text: str, leads_in_file: int) -> float:
    p = path.lower()
    score = 0.0
    for rx, w in PATH_HINTS:
        if re.search(rx, p):
            score += w
    for rx, w in PATH_PENALTIES:
        if re.search(rx, p):
            score += w
    score += min(6.0, 1.5 * leads_in_file)
    # request-handling code gets a bump
    if re.search(r"@(app|router|bp|api)\.(route|get|post|put|delete|patch)|app\.(get|post|put|delete)\(|router\.(get|post|put|delete)\(|HandleFunc\(|@(Get|Post|Put|Delete)Mapping", text):
        score += 3.0
    if re.search(r"request\.|req\.(body|query|params)|r\.URL\.Query|@RequestParam|sys\.argv|input\(", text):
        score += 1.0
    return score


def plan_units(ranked: list[tuple[str, float, int]]) -> list[dict[str, Any]]:
    """ranked: (path, risk, chars) sorted by risk desc. Returns units of related files.

    Groups files by their top two directory levels so one agent sees a module
    together (routes next to their helpers), then fills units by risk.
    """
    candidates = [r for r in ranked if r[1] >= MIN_RISK_TO_REVIEW]
    if not candidates:
        candidates = ranked[: UNIT_MAX_FILES]
    groups: dict[str, list[tuple[str, float, int]]] = {}
    for path, risk, chars in candidates:
        parts = path.split("/")
        key = "/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) > 1 else ".")
        groups.setdefault(key, []).append((path, risk, chars))
    ordered = sorted(groups.items(), key=lambda kv: -max(r for _, r, _ in kv[1]))
    units: list[dict[str, Any]] = []
    for key, files in ordered:
        files.sort(key=lambda x: -x[1])
        cur: list[str] = []
        size = 0
        for path, _risk, chars in files:
            if cur and (len(cur) >= UNIT_MAX_FILES or size + chars > UNIT_MAX_CHARS):
                units.append({"name": key, "files": cur})
                cur, size = [], 0
            cur.append(path)
            size += chars
        if cur:
            units.append({"name": key, "files": cur})
    # Merge tiny trailing units so agents are not wasted on one low-risk file each.
    merged: list[dict[str, Any]] = []
    for u in units:
        if merged and len(u["files"]) <= 2 and len(merged[-1]["files"]) + len(u["files"]) <= UNIT_MAX_FILES:
            merged[-1]["files"] += u["files"]
            merged[-1]["name"] += f" + {u['name']}"
        else:
            merged.append(u)
    return merged[:MAX_UNITS]


def filter_candidates(cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Runs before verification. Drop low-confidence and test-only noise, dedupe."""
    out = []
    seen = set()
    for c in sorted(cands, key=lambda c: -float(c.get("confidence", 0.5))):
        if float(c.get("confidence", 0.5)) < MIN_CONFIDENCE:
            continue
        if re.search(r"(^|/)(tests?|__tests__|spec)/|_test\.\w+$|\.spec\.\w+$|test_[^/]+\.py$", c["file"]) and c.get("severity") not in ("critical",):
            continue
        key = (c["file"], int(c["line"]) // 6, (c.get("cwe") or c.get("category") or "").upper())
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out[:MAX_FINDINGS_TO_VERIFY]


def accept(votes: list[dict[str, Any]]) -> bool | None:
    """Decide from verifier votes. True keep, False drop, None undecided."""
    if not votes:
        return None
    confirmed = sum(1 for v in votes if v.get("verdict") == "confirmed")
    rejected = sum(1 for v in votes if v.get("verdict") == "false_positive")
    if confirmed > rejected:
        return True
    if rejected > confirmed:
        return False
    return True if ACCEPT_IF_UNCERTAIN else None
