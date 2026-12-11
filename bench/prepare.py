"""Build the benchmark (FROZEN: like prepare.py in autoresearch, never edited by the research agent).

    uv run bench/prepare.py            # writes ~/.cache/autoaudit/bench/{dev,test}
    uv run bench/prepare.py --out DIR --dev 16 --test 16

Each case is a small but realistic web app (Flask or Express) with 0-3 planted
vulnerabilities and 2-4 safe look-alikes ("decoys"). Ground truth lives in
<case>/labels.json, OUTSIDE <case>/repo, so the auditor (sandboxed to repo/)
can never read it. Some vulnerability families exist only in the test split,
to measure whether improvements generalise rather than memorise.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from templates import JS, PY, T  # noqa: E402

DEFAULT_OUT = Path.home() / ".cache" / "autoaudit" / "bench"
BENCH_VERSION = "b2"

AREAS = ["reports", "orders", "billing", "files", "profile", "search", "exports", "notes", "projects", "teams",
         "invoices", "media", "webhooks", "settings", "inventory", "tickets", "assets", "catalog", "members", "events"]
PARAMS = ["name", "query", "label", "title", "ref", "handle", "slug", "key", "filename", "source", "path", "target"]
TABLES = ["items", "records", "documents", "entries", "products", "tasks", "contacts", "listings", "posts", "jobs"]
PRODUCTS = [("Ledgerly", "invoicing for freelancers"), ("Shiftboard", "shift scheduling for clinics"),
            ("Parcelio", "shipment tracking for small e-commerce stores"), ("Tutorlane", "booking and payments for private tutors"),
            ("Rentwise", "rent collection for small landlords"), ("Fieldnote", "inspection reports for property managers"),
            ("Menuly", "online ordering for independent restaurants"), ("Gymtrack", "membership management for gyms"),
            ("Stockpile", "inventory for craft breweries"), ("Clinicly", "patient intake forms for dental offices")]


def _fill(code: str, area: str, fsuf: str, param: str, table: str, secret: str) -> str:
    return (code.replace("@@a@@", area).replace("@@A@@", area.capitalize()).replace("@@f@@", fsuf)
            .replace("@@F@@", fsuf.upper()).replace("@@p@@", param).replace("@@t@@", table).replace("@@secret@@", secret))


def _strip_marks(text: str) -> tuple[str, list[int]]:
    lines, marked = [], []
    for i, line in enumerate(text.split("\n"), 1):
        if "##MARK##" in line:
            marked.append(i)
            line = line.replace("##MARK##", "").rstrip()
        lines.append(line)
    return "\n".join(lines), marked


# --------------------------------------------------------------------------------------------
# Neutral (safe, realistic) code so templates sit inside ordinary modules
# --------------------------------------------------------------------------------------------
PY_NEUTRAL = [
    '''
@bp.route("/")
@login_required
def list_@@f@@():
    page = max(1, int(request.args.get("page", 1)))
    size = min(100, int(request.args.get("size", 20)))
    rows = get_db().execute(
        "SELECT id, name, created_at FROM @@t@@ WHERE owner_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
        (current_user().id, size, (page - 1) * size),
    ).fetchall()
    return jsonify({"page": page, "items": [dict(r) for r in rows]})
''',
    '''
@bp.route("/", methods=["POST"])
@login_required
def create_@@f@@():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name or len(name) > 120:
        return jsonify({"error": "name is required (max 120 chars)"}), 400
    db = get_db()
    cur = db.execute("INSERT INTO @@t@@ (name, owner_id) VALUES (?, ?)", (name, current_user().id))
    db.commit()
    return jsonify({"id": cur.lastrowid, "name": slugify(name)}), 201
''',
    '''
@bp.route("/stats")
@login_required
def stats_@@f@@():
    row = get_db().execute(
        "SELECT COUNT(*) AS total, MAX(created_at) AS latest FROM @@t@@ WHERE owner_id = ?", (current_user().id,)
    ).fetchone()
    return jsonify({"total": row["total"], "latest": row["latest"], "generated": utcnow_iso()})
''',
    '''
def _summarize_@@f@@(rows):
    totals = {}
    for r in rows:
        key = r["status"] or "unknown"
        totals[key] = totals.get(key, 0) + 1
    return sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))
''',
]

JS_NEUTRAL = [
    '''
router.get("/", requireUser, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const size = Math.min(100, parseInt(req.query.size, 10) || 20);
  const rows = await db.query(
    "SELECT id, name, created_at FROM @@t@@ WHERE owner_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
    [req.user.id, size, (page - 1) * size]
  );
  res.json({ page, items: rows });
});
''',
    '''
router.post("/", requireUser, async (req, res) => {
  const name = String((req.body && req.body.name) || "").trim();
  if (!name || name.length > 120) return res.status(400).json({ error: "name is required" });
  const result = await db.query("INSERT INTO @@t@@ (name, owner_id) VALUES (?, ?)", [name, req.user.id]);
  res.status(201).json({ id: result.insertId, slug: slugify(name) });
});
''',
    '''
router.get("/stats", requireUser, async (req, res) => {
  const [row] = await db.query("SELECT COUNT(*) AS total FROM @@t@@ WHERE owner_id = ?", [req.user.id]);
  res.json({ total: row.total, generatedAt: new Date().toISOString() });
});
''',
]

PY_FEATURE_HEAD = '''"""@@A@@ endpoints."""
{header}
from flask import Blueprint, abort, jsonify, redirect, render_template_string, request, send_file

from ..auth import admin_required, current_user, login_required
from ..db import get_db
from ..utils import slugify, utcnow_iso
{service_import}
bp = Blueprint("@@a@@", __name__, url_prefix="/api/@@a@@")
'''

JS_FEATURE_HEAD = '''// @@A@@ routes
const express = require("express");
{header}const db = require("../db");
const {{ requireUser, requireAdmin }} = require("../middleware/auth");
const {{ slugify }} = require("../utils");
{service_import}
const router = express.Router();
'''


def _rand_secret(rng: random.Random, n: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    prefix = rng.choice(["pk_prod_", "srv_", "live_", "prod-", ""])
    return prefix + "".join(rng.choice(alphabet) for _ in range(n))


def py_base(product: str, pitch: str, areas: list[str], config_extra: str) -> dict[str, str]:
    regs = "\n".join(f"    from .routes.{a} import bp as {a}_bp\n    app.register_blueprint({a}_bp)" for a in areas)
    return {
        "README.md": f"# {product}\n\n{product} is {pitch}.\n\n## Running\n\n```\npip install -r requirements.txt\nflask --app wsgi run\n```\n\nConfiguration is read from environment variables (see `app/config.py`).\n",
        "requirements.txt": "flask==3.0.3\nwerkzeug==3.0.3\nrequests==2.32.3\npyjwt==2.9.0\npyyaml==6.0.2\ngunicorn==22.0.0\n",
        "wsgi.py": "from app import create_app\n\napp = create_app()\n",
        "app/__init__.py": f'''from flask import Flask

from .config import Config
from .db import close_db


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.teardown_appcontext(close_db)
{regs}

    @app.get("/health")
    def health():
        return {{"ok": True}}

    return app
''',
        "app/config.py": f'''import os


class Config:
    SECRET_KEY = os.environ["SECRET_KEY"]
    DATABASE = os.environ.get("DATABASE", "/srv/data/app.db")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True


{config_extra}''',
        "app/db.py": '''import sqlite3

from flask import current_app, g


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()
''',
        "app/auth.py": '''from functools import wraps

from flask import abort, g, session

from .db import get_db


class User:
    def __init__(self, row):
        self.id = row["id"]
        self.email = row["email"]
        self.role = row["role"]
        self.display_name = row["display_name"]
        self.timezone = row["timezone"]
        self.avatar_url = row["avatar_url"]
        self.is_admin = row["role"] == "admin"

    def save(self):
        db = get_db()
        db.execute(
            "UPDATE users SET display_name = ?, timezone = ?, avatar_url = ?, role = ? WHERE id = ?",
            (self.display_name, self.timezone, self.avatar_url, "admin" if self.is_admin else self.role, self.id),
        )
        db.commit()

    def to_dict(self):
        return {"id": self.id, "email": self.email, "display_name": self.display_name, "role": self.role}


def current_user():
    if "user" not in g:
        uid = session.get("uid")
        row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone() if uid else None
        g.user = User(row) if row else None
    return g.user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            abort(401)
        if user.role != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped
''',
        "app/utils.py": '''import json
import os
import re
from datetime import datetime, timezone

SETTINGS_PATH = os.environ.get("SETTINGS_PATH", "/srv/data/settings.json")


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80]


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save_settings(cfg):
    with open(SETTINGS_PATH, "w") as fh:
        json.dump(cfg, fh, indent=2, default=str)
''',
        "app/routes/__init__.py": "",
        "app/services/__init__.py": "",
        "tests/test_health.py": '''from app import create_app


def test_health(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "test")
    client = create_app().test_client()
    assert client.get("/health").json == {"ok": True}
''',
    }


def js_base(product: str, pitch: str, areas: list[str], config_extra: str) -> dict[str, str]:
    config_extra = config_extra or "  sessionSecret: process.env.SESSION_SECRET,\n"
    mounts = "\n".join(f'app.use("/api/{a}", require("./routes/{a}"));' for a in areas)
    return {
        "README.md": f"# {product}\n\n{product} is {pitch}.\n\n## Running\n\n```\nnpm install\nnpm start\n```\n",
        "package.json": json.dumps({"name": product.lower(), "version": "1.4.2", "private": True, "main": "src/server.js",
                                    "scripts": {"start": "node src/server.js", "test": "node --test"},
                                    "dependencies": {"express": "^4.19.2", "mysql2": "^3.11.0", "jsonwebtoken": "^9.0.2",
                                                     "cookie-parser": "^1.4.6", "helmet": "^7.1.0"}}, indent=2) + "\n",
        "src/server.js": f'''const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const {{ loadUser }} = require("./middleware/auth");

const app = express();
app.use(helmet());
app.use(express.json({{ limit: "1mb" }}));
app.use(cookieParser());
app.use(loadUser);

{mounts}

app.get("/health", (req, res) => res.json({{ ok: true }}));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`listening on ${{port}}`));
''',
        "src/config.js": f'''module.exports = {{
  dbUrl: process.env.DATABASE_URL,
  cookieDomain: process.env.COOKIE_DOMAIN || "localhost",
{config_extra}}};
''',
        "src/db.js": '''const mysql = require("mysql2/promise");
const config = require("./config");

const pool = mysql.createPool(config.dbUrl);

async function query(sql, params = []) {
  const [rows] = await pool.query(sql, params);
  return rows;
}

module.exports = { query };
''',
        "src/middleware/auth.js": '''const jwt = require("jsonwebtoken");
const config = require("../config");

function loadUser(req, res, next) {
  const token = req.cookies && req.cookies.session;
  if (token) {
    try {
      req.user = jwt.verify(token, config.sessionSecret, { algorithms: ["HS256"] });
    } catch (e) {
      req.user = null;
    }
  }
  next();
}

function requireUser(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "login required" });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "login required" });
  if (req.user.role !== "admin") return res.status(403).json({ error: "forbidden" });
  next();
}

module.exports = { loadUser, requireUser, requireAdmin };
''',
        "src/utils.js": '''function slugify(text) {
  return String(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

module.exports = { slugify, escapeHtml };
''',
        "test/health.test.js": '''const test = require("node:test");
const assert = require("node:assert");
const { slugify } = require("../src/utils");

test("slugify", () => {
  assert.strictEqual(slugify("Hello World"), "hello-world");
});
''',
    }


def build_case(rng: random.Random, split: str, case_id: str, out: Path, clean: bool) -> dict:
    lang = rng.choice(["py", "js"])
    pool = [t for t in (PY if lang == "py" else JS) if split in t.splits]
    vulns_all = [t for t in pool if t.kind == "vuln"]
    decoys_all = [t for t in pool if t.kind == "decoy"]
    n_v = 0 if clean else rng.choice([1, 2, 2, 3])
    chosen_v: list[T] = []
    fams: set[str] = set()
    order = rng.sample(vulns_all, len(vulns_all))
    if split == "test" and rng.random() < 0.6:
        # make sure the held-out families (never seen in dev) actually show up in test
        order.sort(key=lambda t: 0 if t.splits == ("test",) else 1)
    for t in order:
        if len(chosen_v) >= n_v:
            break
        if t.family in fams or (t.target == "config" and any(c.target == "config" for c in chosen_v)):
            continue
        chosen_v.append(t)
        fams.add(t.family)
    chosen_d: list[T] = []
    for t in rng.sample(decoys_all, len(decoys_all)):
        if len(chosen_d) >= rng.randint(2, 4):
            break
        if t.target == "config" and any(c.target == "config" for c in chosen_v + chosen_d):
            continue
        chosen_d.append(t)

    product, pitch = rng.choice(PRODUCTS)
    templates = chosen_v + chosen_d
    route_ts = [t for t in templates if t.target == "route"]
    n_extra = rng.randint(1, 2)
    areas = rng.sample(AREAS, len(route_ts) + n_extra)
    secret = _rand_secret(rng)
    config_ts = [t for t in templates if t.target == "config"]

    files: dict[str, str] = {}
    labels: list[dict] = []
    neutral = PY_NEUTRAL if lang == "py" else JS_NEUTRAL

    def feature(area: str, t: T | None) -> None:
        fsuf = area[:3] + str(rng.randint(2, 99))
        param = rng.choice(PARAMS)
        table = rng.choice(TABLES)
        body_parts = [_fill(n, area, fsuf + f"n{i}", param, table, secret) for i, n in enumerate(rng.sample(neutral, rng.randint(1, 3)))]
        has_service = bool(t and t.service)
        if t is not None:
            pos = rng.randint(0, len(body_parts))
            body_parts.insert(pos, _fill(t.code, area, fsuf, param, table, secret))
        header = _fill(t.header, area, fsuf, param, table, secret) if t else ""
        if lang == "py":
            svc_imp = f"from ..services import {area} as {area}_service\n" if has_service else ""
            head = PY_FEATURE_HEAD.format(header=("\n" + header) if header else "", service_import=svc_imp)
            path = f"app/routes/{area}.py"
            text = _fill(head, area, fsuf, param, table, secret) + "\n" + "\n".join(p.rstrip() + "\n" for p in body_parts)
            text = re.sub(r"\n{3,}", "\n\n\n", text)
        else:
            svc_imp = f'const {area}Service = require("../services/{area}");\n' if has_service else ""
            head = JS_FEATURE_HEAD.format(header=header, service_import=svc_imp)
            path = f"src/routes/{area}.js"
            text = _fill(head, area, fsuf, param, table, secret) + "\n" + "\n".join(p.strip() + "\n" for p in body_parts) + "\nmodule.exports = router;\n"
        clean_text, marks = _strip_marks(text)
        files[path] = clean_text
        if t is not None and marks and not has_service:
            labels.append(_label(t, path, marks))
        elif t is not None and has_service:
            svc = _fill(t.service, area, fsuf, param, table, secret)
            if lang == "py":
                spath = f"app/services/{area}.py"
                stext = f'"""Data access for {area}."""\nfrom ..db import get_db\n\n' + svc.strip() + "\n"
            else:
                spath = f"src/services/{area}.js"
                fn = re.search(r"function (\w+)", svc).group(1)
                stext = f'const db = require("../db");\n\n{svc.strip()}\n\nmodule.exports = {{ {fn} }};\n'
            sclean, smarks = _strip_marks(stext)
            files[spath] = sclean
            labels.append(_label(t, spath, smarks))

    for area, t in zip(areas, route_ts + [None] * n_extra):
        feature(area, t)

    config_extra = ""
    for t in config_ts:
        config_extra += _fill(t.code, "config", "cfg", "x", "x", secret)
    base = py_base(product, pitch, areas, config_extra) if lang == "py" else js_base(product, pitch, areas, config_extra)
    cfg_path = "app/config.py" if lang == "py" else "src/config.js"
    cfg_clean, cfg_marks = _strip_marks(base[cfg_path])
    base[cfg_path] = cfg_clean
    if config_ts:
        labels.append(_label(config_ts[0], cfg_path, cfg_marks))
    files.update(base)

    case_dir = out / split / case_id
    repo = case_dir / "repo"
    if case_dir.exists():
        shutil.rmtree(case_dir)
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    meta = {"case": case_id, "split": split, "lang": lang, "product": product, "bench_version": BENCH_VERSION,
            "labels": [l for l in labels if l["kind"] == "vuln"], "decoys": [l for l in labels if l["kind"] == "decoy"]}
    (case_dir / "labels.json").write_text(json.dumps(meta, indent=2))
    return meta


def _label(t: T, path: str, marks: list[int]) -> dict:
    return {"kind": t.kind, "template": t.id, "family": t.family, "file": path, "line": min(marks), "end_line": max(marks),
            "cwes": sorted(t.cwes), "keywords": list(t.keywords)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--dev", type=int, default=16)
    ap.add_argument("--test", type=int, default=16)
    ap.add_argument("--seed", type=int, default=1337)
    a = ap.parse_args()
    out = Path(a.out)
    summary = {}
    for split, n, seed in (("dev", a.dev, a.seed), ("test", a.test, a.seed + 100_003)):
        rng = random.Random(seed)
        if (out / split).exists():
            shutil.rmtree(out / split)
        metas = [build_case(rng, split, f"{split}-{i:03d}", out, clean=(i % 5 == 4)) for i in range(n)]
        summary[split] = {"cases": n, "vulns": sum(len(m["labels"]) for m in metas), "decoys": sum(len(m["decoys"]) for m in metas),
                          "clean_cases": sum(1 for m in metas if not m["labels"])}
    (out / "manifest.json").write_text(json.dumps({"bench_version": BENCH_VERSION, "seed": a.seed, "splits": summary}, indent=2))
    print(json.dumps(summary, indent=2))
    print(f"written to {out}")


if __name__ == "__main__":
    main()
