"""Scoring (FROZEN). Matches reported findings to ground-truth labels.

A finding matches a label when it is in the same file, its line is within
LINE_TOLERANCE of the labelled line range, and its CWE is one the label accepts
(or, if the finding has no CWE, its title/category mentions the label's keywords).
Each label can be matched once. Unmatched findings are false positives; a false
positive that lands on a decoy is counted separately as a decoy hit.

audit_score = F0.5 (precision weighted twice as much as recall), micro-averaged.
"""

from __future__ import annotations

from typing import Any

LINE_TOLERANCE = 3
BETA = 0.5


def _cwe(x: str | None) -> str:
    d = "".join(ch for ch in str(x or "") if ch.isdigit())
    return f"CWE-{int(d)}" if d else ""


def _near(f_line: int, lab: dict[str, Any]) -> bool:
    return lab["line"] - LINE_TOLERANCE <= f_line <= lab["end_line"] + LINE_TOLERANCE


def _kind_ok(f: dict[str, Any], lab: dict[str, Any]) -> bool:
    c = _cwe(f.get("cwe"))
    if c:
        return c in set(lab["cwes"])
    text = f"{f.get('title', '')} {f.get('category', '')}".lower()
    return any(k in text for k in lab.get("keywords", []))


def score_case(findings: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    labels = meta["labels"]
    decoys = meta["decoys"]
    used: set[int] = set()
    tp, fp, decoy_hits = [], [], []
    for f in findings:
        if f.get("category") == "dependency":
            continue  # not part of this benchmark
        file = str(f.get("file", "")).removeprefix("./")
        line = int(f.get("line") or 0)
        hit = None
        for i, lab in enumerate(labels):
            if i in used or lab["file"] != file:
                continue
            if _near(line, lab) and _kind_ok(f, lab):
                hit = i
                break
        if hit is not None:
            used.add(hit)
            tp.append({"label": labels[hit]["template"], "file": file, "line": line})
        else:
            on_decoy = next((d["template"] for d in decoys if d["file"] == file and _near(line, d)), None)
            entry = {"file": file, "line": line, "cwe": f.get("cwe"), "title": f.get("title", "")[:120], "decoy": on_decoy}
            fp.append(entry)
            if on_decoy:
                decoy_hits.append(on_decoy)
    missed = [{"template": lab["template"], "file": lab["file"], "line": lab["line"]} for i, lab in enumerate(labels) if i not in used]
    return {"tp": len(tp), "fp": len(fp), "fn": len(missed), "decoy_fp": len(decoy_hits),
            "matched": tp, "false_positives": fp, "missed": missed}


def aggregate(per_case: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(c["tp"] for c in per_case)
    fp = sum(c["fp"] for c in per_case)
    fn = sum(c["fn"] for c in per_case)
    p = tp / (tp + fp) if tp + fp else (1.0 if fn == 0 else 0.0)
    r = tp / (tp + fn) if tp + fn else 1.0
    b2 = BETA * BETA
    f = (1 + b2) * p * r / (b2 * p + r) if (p + r) else 0.0
    clean = [c for c in per_case if c.get("n_labels", 1) == 0]
    return {"audit_score": round(f, 6), "precision": round(p, 4), "recall": round(r, 4), "tp": tp, "fp": fp, "fn": fn,
            "decoy_fp": sum(c["decoy_fp"] for c in per_case),
            "clean_case_fp": sum(c["fp"] for c in clean)}
