import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))

from autoaudit.batch import read_targets, run_batch, slug_for  # noqa: E402
from autoaudit.cli import main as cli_main  # noqa: E402
from autoaudit.llm.base import ToolSpec  # noqa: E402
from autoaudit.models import AuditResult  # noqa: E402
from autoaudit.pipeline import Collector, audit_repo  # noqa: E402
from autoaudit.repo import RepoFS  # noqa: E402
from autoaudit.report import write_report  # noqa: E402

VULN_APP = '''from flask import Flask, request
import sqlite3, subprocess

app = Flask(__name__)


@app.route("/find")
def find():
    name = request.args.get("name", "")
    db = sqlite3.connect("x.db")
    return str(db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall())


@app.route("/safe")
def safe():
    name = request.args.get("name", "")
    db = sqlite3.connect("x.db")
    return str(db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True).stdout
'''


@pytest.fixture()
def repo(tmp_path):
    (tmp_path / "app.py").write_text(VULN_APP)
    (tmp_path / "README.md").write_text("# Demo\n\nA demo service.\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(x)")
    return tmp_path


def test_repo_sandbox_and_tools(repo):
    fs = RepoFS(repo)
    assert "app.py" in fs.files()
    assert not any(f.startswith("node_modules") for f in fs.files())
    with pytest.raises(ValueError):
        fs.resolve("../../etc/passwd")
    assert "shell=True" in fs.grep(r"shell\s*=\s*True")
    out = fs.read_file("app.py", 9, 11)
    assert "    9|" in out and "request.args" in out


def test_collector_bounces_bad_evidence(repo):
    c = Collector(RepoFS(repo), window=3)
    report = c.report("u")
    assert report(title="x", severity="high", file="nope.py", line=1, description="d").startswith("Rejected")
    assert report(title="x", severity="high", file="app.py", line=999, description="d").startswith("Rejected")
    assert report(title="x", severity="high", file="app.py", line=11, description="d", evidence="os.system(user)").startswith("Rejected")
    ok = report(title="SQLi", severity="high", file="./app.py", line=11, description="d", cwe="89",
                evidence="db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")")
    assert ok.startswith("Recorded")
    assert c.items[0]["cwe"] == "CWE-89" and c.items[0]["file"] == "app.py"


def test_mock_audit_end_to_end(repo, tmp_path):
    res = audit_repo(repo, model="mock:heuristic", business=True, external_tools=False, progress=lambda m: None)
    files_lines = {(f.file, f.line) for f in res.findings}
    assert ("app.py", 11) in files_lines          # f-string SQL
    assert ("app.py", 24) in files_lines          # shell=True
    assert ("app.py", 18) not in files_lines      # parameterised query is safe
    assert res.business.get("maturity") == "prototype"
    assert 0 <= res.scores["security"] < 100
    paths = write_report(res, tmp_path / "out")
    html = Path(paths["html"]).read_text()
    assert "<!DOCTYPE html>" in html and "app.py" in html
    back = AuditResult.from_dict(json.loads(Path(paths["json"]).read_text()))
    assert len(back.findings) == len(res.findings)


def test_render_cli(repo, tmp_path):
    res = audit_repo(repo, model="mock:heuristic", business=False, external_tools=False, progress=lambda m: None)
    paths = write_report(res, tmp_path / "r")
    Path(paths["html"]).unlink()
    assert cli_main(["render", paths["json"]]) == 0
    assert Path(paths["html"]).exists()


def test_batch_local(repo, tmp_path):
    second = tmp_path / "second"
    second.mkdir()
    (second / "main.py").write_text("import pickle\nfrom flask import request\n\ndef load():\n    return pickle.loads(request.data)\n")
    out = tmp_path / "audits"
    results = run_batch([str(repo), str(second)], out, model="mock:heuristic", business=False, external_tools=False,
                        log=lambda m: None)
    assert len(results) == 2
    assert (out / "portfolio.html").exists()
    again = run_batch([str(repo)], out, model="mock:heuristic", business=False, external_tools=False, log=lambda m: None)
    assert len(again) == 1  # resumed from the existing report


def test_targets_and_slugs(tmp_path):
    f = tmp_path / "repos.txt"
    f.write_text("https://github.com/a/b\n# comment\nhttps://github.com/a/b\nhttps://github.com/c/d.git  # x\n")
    assert read_targets([str(f)]) == ["https://github.com/a/b", "https://github.com/c/d.git"]
    assert slug_for("https://github.com/abishekgiri/change-risk-predictor-") == "abishekgiri__change-risk-predictor-"
    assert slug_for("git@github.com:org/repo.git") == "org__repo"


def test_openai_text_tool_mode():
    from autoaudit.llm.openai_compat import OpenAIConversation

    reply = 'Let me look.\n<tool_call>{"name": "grep", "arguments": {"pattern": "eval"}}</tool_call>'
    fake_resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=reply, tool_calls=None), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20, prompt_tokens_details=None))
    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **kw: fake_resp)))
    prov = SimpleNamespace(tool_mode="text", client=fake_client, model="m", preset="custom", base_url="x")
    convo = OpenAIConversation(prov, "sys", "user", [ToolSpec("grep", "search", {"type": "object", "properties": {}})], 1000, None)
    assert "<tool_call>" in convo.messages[0]["content"]
    turn = convo.send()
    assert turn.stop == "tool_use" and turn.tool_calls[0].name == "grep" and turn.tool_calls[0].arguments == {"pattern": "eval"}


def test_scorer():
    from score import aggregate, score_case

    meta = {"labels": [{"template": "t1", "file": "a.py", "line": 10, "end_line": 10, "cwes": ["CWE-89"], "keywords": ["sql"]}],
            "decoys": [{"template": "d1", "file": "b.py", "line": 5, "end_line": 5}]}
    sc = score_case([
        {"file": "a.py", "line": 12, "cwe": "CWE-89"},     # match (within tolerance)
        {"file": "a.py", "line": 10, "cwe": "CWE-89"},     # duplicate -> FP
        {"file": "b.py", "line": 5, "cwe": "CWE-89"},      # decoy hit -> FP
    ], meta)
    assert (sc["tp"], sc["fp"], sc["fn"], sc["decoy_fp"]) == (1, 2, 0, 1)
    sc2 = score_case([{"file": "a.py", "line": 10, "cwe": "CWE-79"}], meta)
    assert sc2["tp"] == 0  # wrong kind
    sc3 = score_case([{"file": "a.py", "line": 10, "title": "SQL injection in lookup"}], meta)
    assert sc3["tp"] == 1  # keyword fallback when no CWE
    agg = aggregate([dict(sc, n_labels=1)])
    assert agg["precision"] == pytest.approx(1 / 3, abs=1e-3) and agg["recall"] == 1.0


def test_reverify_pools_runs_and_drops_unverified(repo):
    from autoaudit.models import Finding
    from autoaudit.pipeline import reverify

    base = audit_repo(repo, model="mock:heuristic", business=False, external_tools=False, progress=lambda m: None)
    base.findings = []
    base.rejected = [Finding(title="Command injection", severity="high", category="injection", file="app.py", line=24,
                             description="d", cwe="CWE-78", evidence="shell=True", verified=None)]
    other = AuditResult(repo="x", name="x", findings=[Finding(title="SQL injection", severity="high", category="injection",
                                                             file="app.py", line=11, description="d", cwe="CWE-89",
                                                             evidence="db.execute(f", verified=None)])
    out = reverify(base, repo, include=[other], model="mock:heuristic", progress=lambda m: None)
    assert {(f.file, f.line) for f in out.findings} == {("app.py", 24), ("app.py", 11)}
    assert all(f.verified is True for f in out.findings)
