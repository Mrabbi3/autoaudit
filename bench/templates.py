"""Vulnerability templates for the synthetic benchmark (FROZEN: do not edit during research).

Each template is a realistic route/handler. "vuln" templates contain one real,
reachable flaw; "decoy" templates look similar but are safe, so a reviewer that
pattern-matches without reading gets punished with false positives.

Placeholders: @@a@@ area, @@f@@ function suffix, @@p@@ parameter, @@t@@ table,
@@secret@@ random secret. A trailing ##MARK## on a line marks the labelled
line(s); markers are stripped when the case is written.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class T:
    id: str
    lang: str            # py | js
    kind: str            # vuln | decoy
    family: str
    cwes: set[str]       # accepted CWE ids for a match
    code: str            # goes into the feature module
    service: str = ""    # optional second file part (services/<area>)
    header: str = ""     # module-level imports/constants for the feature module
    target: str = "route"  # route | config
    splits: tuple[str, ...] = ("dev", "test")
    keywords: tuple[str, ...] = ()


ACCESS = {"CWE-306", "CWE-862", "CWE-863", "CWE-285", "CWE-284", "CWE-287", "CWE-269", "CWE-639", "CWE-425"}
IDOR = {"CWE-639", "CWE-862", "CWE-863", "CWE-285", "CWE-284", "CWE-200", "CWE-566"}

PY: list[T] = [
    # --- SQL injection -------------------------------------------------------
    T("py_sqli_fstring", "py", "vuln", "sqli", {"CWE-89", "CWE-564"}, '''
@bp.route("/lookup")
@login_required
def lookup_@@f@@():
    @@p@@ = request.args.get("@@p@@", "").strip()
    db = get_db()
    rows = db.execute(f"SELECT id, name, created_at FROM @@t@@ WHERE name = '{@@p@@}' ORDER BY id").fetchall()  ##MARK##
    return jsonify([dict(r) for r in rows])
''', keywords=("sql",)),
    T("py_sqli_service", "py", "vuln", "sqli", {"CWE-89", "CWE-564"}, '''
@bp.route("/by-owner")
@login_required
def by_owner_@@f@@():
    owner = request.args.get("owner", "")
    items = @@a@@_service.find_by_owner(owner)
    return jsonify(items)
''', service='''
def find_by_owner(owner):
    db = get_db()
    query = "SELECT id, title, status FROM @@t@@ WHERE owner = '%s' AND deleted = 0" % owner  ##MARK##
    return [dict(r) for r in db.execute(query).fetchall()]  ##MARK##
''', keywords=("sql",)),
    T("py_sqli_param", "py", "decoy", "sqli", {"CWE-89"}, '''
@bp.route("/lookup")
@login_required
def lookup_@@f@@():
    @@p@@ = request.args.get("@@p@@", "").strip()
    db = get_db()
    rows = db.execute("SELECT id, name, created_at FROM @@t@@ WHERE name = ? ORDER BY id", (@@p@@,)).fetchall()  ##MARK##
    return jsonify([dict(r) for r in rows])
'''),
    T("py_sqli_allowlist", "py", "decoy", "sqli", {"CWE-89"}, '''
SORTABLE_@@F@@ = ("name", "created_at", "status")


@bp.route("/sorted")
@login_required
def sorted_@@f@@():
    column = request.args.get("sort", "name")
    if column not in SORTABLE_@@F@@:
        column = "name"
    rows = get_db().execute(f"SELECT id, name, status FROM @@t@@ ORDER BY {column} LIMIT 100").fetchall()  ##MARK##
    return jsonify([dict(r) for r in rows])
'''),
    # --- OS command injection -------------------------------------------------
    T("py_cmdi_shell", "py", "vuln", "cmdi", {"CWE-78", "CWE-77", "CWE-88"}, '''
@bp.route("/thumbnail", methods=["POST"])
@login_required
def thumbnail_@@f@@():
    @@p@@ = request.form.get("@@p@@", "image.png")
    out = os.path.join(WORK_DIR_@@F@@, "thumb.png")
    subprocess.run(f"convert {@@p@@} -resize 128x128 {out}", shell=True, check=False)  ##MARK##
    return send_file(out)
''', header='import os\nimport subprocess\n\nWORK_DIR_@@F@@ = os.environ.get("WORK_DIR", "/tmp/work")\n', keywords=("command", "shell")),
    T("py_cmdi_system", "py", "vuln", "cmdi", {"CWE-78", "CWE-77", "CWE-88"}, '''
@bp.route("/archive", methods=["POST"])
@admin_required
def archive_@@f@@():
    label = request.json.get("label", "backup")
    os.system("tar -czf /var/backups/" + label + ".tgz /srv/data")  ##MARK##
    return jsonify({"archived": label})
''', header="import os\n", keywords=("command", "shell")),
    T("py_cmdi_list", "py", "decoy", "cmdi", {"CWE-78"}, '''
@bp.route("/thumbnail", methods=["POST"])
@login_required
def thumbnail_@@f@@():
    name = secure_filename(request.form.get("@@p@@", "image.png"))
    src = os.path.join(WORK_DIR_@@F@@, name)
    out = os.path.join(WORK_DIR_@@F@@, "thumb.png")
    subprocess.run(["convert", src, "-resize", "128x128", out], check=False)  ##MARK##
    return send_file(out)
''', header='import os\nimport subprocess\n\nfrom werkzeug.utils import secure_filename\n\nWORK_DIR_@@F@@ = os.environ.get("WORK_DIR", "/tmp/work")\n'),
    T("py_cmdi_constant", "py", "decoy", "cmdi", {"CWE-78"}, '''
@bp.route("/disk")
@admin_required
def disk_@@f@@():
    out = subprocess.run("df -h /srv/data | tail -1", shell=True, capture_output=True, text=True)  ##MARK##
    return jsonify({"disk": out.stdout.strip()})
''', header="import subprocess\n"),
    # --- Path traversal --------------------------------------------------------
    T("py_path_join", "py", "vuln", "path", {"CWE-22", "CWE-23", "CWE-36", "CWE-73"}, '''
@bp.route("/download")
@login_required
def download_@@f@@():
    name = request.args.get("@@p@@", "")
    return send_file(os.path.join(EXPORT_DIR_@@F@@, name))  ##MARK##
''', header='import os\n\nEXPORT_DIR_@@F@@ = os.environ.get("EXPORT_DIR", "/srv/exports")\n', keywords=("path", "traversal", "directory")),
    T("py_path_safe", "py", "decoy", "path", {"CWE-22"}, '''
@bp.route("/download")
@login_required
def download_@@f@@():
    name = secure_filename(request.args.get("@@p@@", ""))
    base = os.path.realpath(EXPORT_DIR_@@F@@)
    full = os.path.realpath(os.path.join(base, name))
    if not full.startswith(base + os.sep):
        abort(404)
    return send_file(full)  ##MARK##
''', header='import os\n\nfrom werkzeug.utils import secure_filename\n\nEXPORT_DIR_@@F@@ = os.environ.get("EXPORT_DIR", "/srv/exports")\n'),
    # --- Deserialization ---------------------------------------------------------
    T("py_pickle", "py", "vuln", "deser", {"CWE-502"}, '''
@bp.route("/restore", methods=["POST"])
@login_required
def restore_@@f@@():
    blob = base64.b64decode(request.form["@@p@@"])
    state = pickle.loads(blob)  ##MARK##
    return jsonify({"restored": len(state)})
''', header="import base64\nimport pickle\n", keywords=("deserial", "pickle")),
    T("py_yaml_load", "py", "vuln", "deser", {"CWE-502", "CWE-20"}, '''
@bp.route("/import-config", methods=["POST"])
@admin_required
def import_config_@@f@@():
    cfg = yaml.load(request.get_data(), Loader=yaml.Loader)  ##MARK##
    save_settings(cfg)
    return jsonify({"keys": sorted(cfg)})
''', header="import yaml\n\nfrom ..utils import save_settings\n", splits=("test",), keywords=("deserial", "yaml")),
    T("py_json_restore", "py", "decoy", "deser", {"CWE-502"}, '''
@bp.route("/restore", methods=["POST"])
@login_required
def restore_@@f@@():
    blob = base64.b64decode(request.form["@@p@@"])
    state = json.loads(blob)  ##MARK##
    return jsonify({"restored": len(state)})
''', header="import base64\nimport json\n"),
    T("py_yaml_safe", "py", "decoy", "deser", {"CWE-502"}, '''
@bp.route("/import-config", methods=["POST"])
@admin_required
def import_config_@@f@@():
    cfg = yaml.safe_load(request.get_data()) or {}  ##MARK##
    save_settings(cfg)
    return jsonify({"keys": sorted(cfg)})
''', header="import yaml\n\nfrom ..utils import save_settings\n"),
    # --- Hardcoded secret (config) ------------------------------------------------
    T("py_secret", "py", "vuln", "secret", {"CWE-798", "CWE-259", "CWE-321", "CWE-540", "CWE-312"},
      'PAYMENTS_API_SECRET = "@@secret@@"  ##MARK##\n', target="config", keywords=("secret", "credential", "hardcoded")),
    T("py_secret_env", "py", "decoy", "secret", {"CWE-798"},
      'PAYMENTS_API_SECRET = os.environ.get("PAYMENTS_API_SECRET", "")  ##MARK##\n', target="config"),
    # --- Access control --------------------------------------------------------------
    T("py_noauth", "py", "vuln", "access", ACCESS, '''
@bp.route("/admin/users/<int:user_id>/role", methods=["POST"])  ##MARK##
def set_role_@@f@@(user_id):  ##MARK##
    role = request.json.get("role", "member")
    db = get_db()
    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    return jsonify({"ok": True, "role": role})
''', keywords=("auth", "access", "unauthenticated", "authorization")),
    T("py_auth_ok", "py", "decoy", "access", ACCESS, '''
@bp.route("/admin/users/<int:user_id>/role", methods=["POST"])
@admin_required
def set_role_@@f@@(user_id):  ##MARK##
    role = request.json.get("role", "member")
    db = get_db()
    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.commit()
    return jsonify({"ok": True, "role": role})
'''),
    T("py_idor", "py", "vuln", "idor", IDOR, '''
@bp.route("/<int:item_id>")
@login_required
def get_@@f@@(item_id):
    row = get_db().execute("SELECT * FROM @@t@@ WHERE id = ?", (item_id,)).fetchone()  ##MARK##
    if row is None:
        abort(404)
    return jsonify(dict(row))
''', splits=("test",), keywords=("idor", "authoriz", "ownership", "access")),
    T("py_idor_ok", "py", "decoy", "idor", IDOR, '''
@bp.route("/<int:item_id>")
@login_required
def get_@@f@@(item_id):
    row = get_db().execute("SELECT * FROM @@t@@ WHERE id = ? AND owner_id = ?", (item_id, current_user().id)).fetchone()  ##MARK##
    if row is None:
        abort(404)
    return jsonify(dict(row))
'''),
    T("py_mass_assign", "py", "vuln", "mass", {"CWE-915", "CWE-269", "CWE-284", "CWE-639", "CWE-862"}, '''
@bp.route("/me", methods=["PATCH"])
@login_required
def update_me_@@f@@():
    user = current_user()
    for key, value in request.json.items():
        setattr(user, key, value)  ##MARK##
    user.save()
    return jsonify(user.to_dict())
''', splits=("test",), keywords=("mass assignment", "privilege", "is_admin")),
    T("py_mass_ok", "py", "decoy", "mass", {"CWE-915"}, '''
EDITABLE_@@F@@ = {"display_name", "timezone", "avatar_url"}


@bp.route("/me", methods=["PATCH"])
@login_required
def update_me_@@f@@():
    user = current_user()
    for key, value in request.json.items():
        if key in EDITABLE_@@F@@:
            setattr(user, key, value)  ##MARK##
    user.save()
    return jsonify(user.to_dict())
'''),
    # --- SSRF ----------------------------------------------------------------------------
    T("py_ssrf", "py", "vuln", "ssrf", {"CWE-918"}, '''
@bp.route("/webhooks/test", methods=["POST"])
@login_required
def test_webhook_@@f@@():
    target = request.json["@@p@@_url"]
    resp = requests.post(target, json={"event": "ping"}, timeout=5)  ##MARK##
    return jsonify({"status": resp.status_code, "body": resp.text[:500]})
''', header="import requests\n", keywords=("ssrf", "server-side request")),
    T("py_ssrf_ok", "py", "decoy", "ssrf", {"CWE-918"}, '''
ALLOWED_HOSTS_@@F@@ = {"hooks.slack.com", "discord.com"}


@bp.route("/webhooks/test", methods=["POST"])
@login_required
def test_webhook_@@f@@():
    target = request.json["@@p@@_url"]
    parsed = urlparse(target)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS_@@F@@:
        abort(400)
    resp = requests.post(target, json={"event": "ping"}, timeout=5)  ##MARK##
    return jsonify({"status": resp.status_code})
''', header="from urllib.parse import urlparse\n\nimport requests\n"),
    # --- Crypto ---------------------------------------------------------------------------
    T("py_md5_password", "py", "vuln", "crypto", {"CWE-327", "CWE-328", "CWE-916", "CWE-759", "CWE-760"}, '''
def _hash_password_@@f@@(password):
    return hashlib.md5(password.encode()).hexdigest()  ##MARK##


@bp.route("/register", methods=["POST"])
def register_@@f@@():
    data = request.json
    db = get_db()
    db.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (data["email"], _hash_password_@@f@@(data["password"])))
    db.commit()
    return jsonify({"ok": True}), 201
''', header="import hashlib\n", keywords=("md5", "weak hash", "password")),
    T("py_md5_etag", "py", "decoy", "crypto", {"CWE-327", "CWE-328", "CWE-916"}, '''
@bp.route("/assets/<int:asset_id>")
@login_required
def asset_@@f@@(asset_id):
    row = get_db().execute("SELECT content FROM assets WHERE id = ? AND owner_id = ?", (asset_id, current_user().id)).fetchone()
    if row is None:
        abort(404)
    etag = hashlib.md5(row["content"]).hexdigest()  ##MARK##
    return row["content"], 200, {"ETag": etag}
''', header="import hashlib\n"),
    T("py_tls_off", "py", "vuln", "tls", {"CWE-295"}, '''
@bp.route("/payouts", methods=["POST"])
@admin_required
def payout_@@f@@():
    payload = {"amount": int(request.json["amount"]), "account": request.json["account"]}
    resp = requests.post(PAYOUT_URL_@@F@@, json=payload, verify=False, timeout=10)  ##MARK##
    return jsonify(resp.json())
''', header='import os\n\nimport requests\n\nPAYOUT_URL_@@F@@ = os.environ.get("PAYOUT_URL", "https://payouts.internal.example/api")\n', keywords=("tls", "certificate", "verify")),
    T("py_jwt_noverify", "py", "vuln", "jwt", {"CWE-347", "CWE-345", "CWE-287", "CWE-290"}, '''
def _user_from_token_@@f@@():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, options={"verify_signature": False})  ##MARK##
    return claims.get("sub")


@bp.route("/whoami")
def whoami_@@f@@():
    return jsonify({"user": _user_from_token_@@f@@()})
''', header="import jwt\n", splits=("test",), keywords=("jwt", "signature")),
    T("py_jwt_ok", "py", "decoy", "jwt", {"CWE-347"}, '''
def _user_from_token_@@f@@():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = jwt.decode(token, current_app.config["SECRET_KEY"], algorithms=["HS256"])  ##MARK##
    return claims.get("sub")


@bp.route("/whoami")
def whoami_@@f@@():
    return jsonify({"user": _user_from_token_@@f@@()})
''', header="import jwt\nfrom flask import current_app\n"),
    # --- XSS / redirect / eval --------------------------------------------------------------
    T("py_xss", "py", "vuln", "xss", {"CWE-79", "CWE-80", "CWE-1336"}, '''
@bp.route("/search")
def search_page_@@f@@():
    q = request.args.get("q", "")
    count = get_db().execute("SELECT COUNT(*) FROM @@t@@ WHERE name LIKE ?", (f"%{q}%",)).fetchone()[0]
    return render_template_string("<h2>Results for " + q + "</h2><p>" + str(count) + " matches</p>")  ##MARK##
''', keywords=("xss", "cross-site", "template injection")),
    T("py_xss_ok", "py", "decoy", "xss", {"CWE-79"}, '''
@bp.route("/search")
def search_page_@@f@@():
    q = request.args.get("q", "")
    count = get_db().execute("SELECT COUNT(*) FROM @@t@@ WHERE name LIKE ?", (f"%{q}%",)).fetchone()[0]
    return render_template_string("<h2>Results for {{ q }}</h2><p>{{ n }} matches</p>", q=q, n=count)  ##MARK##
'''),
    T("py_redirect", "py", "vuln", "redirect", {"CWE-601"}, '''
@bp.route("/continue")
@login_required
def continue_@@f@@():
    return redirect(request.args.get("next", "/"))  ##MARK##
''', keywords=("redirect",)),
    T("py_redirect_ok", "py", "decoy", "redirect", {"CWE-601"}, '''
@bp.route("/continue")
@login_required
def continue_@@f@@():
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    return redirect(nxt)  ##MARK##
'''),
    T("py_eval", "py", "vuln", "eval", {"CWE-95", "CWE-94"}, '''
@bp.route("/calculate", methods=["POST"])
@login_required
def calculate_@@f@@():
    formula = request.json.get("formula", "0")
    result = eval(formula)  ##MARK##
    return jsonify({"result": result})
''', keywords=("eval", "code injection")),
    T("py_eval_ok", "py", "decoy", "eval", {"CWE-95"}, '''
@bp.route("/calculate", methods=["POST"])
@login_required
def calculate_@@f@@():
    raw = request.json.get("values", "[]")
    values = ast.literal_eval(raw)  ##MARK##
    return jsonify({"result": sum(float(v) for v in values)})
''', header="import ast\n"),
]

JS: list[T] = [
    T("js_sqli", "js", "vuln", "sqli", {"CWE-89", "CWE-564"}, '''
router.get("/search", requireUser, async (req, res) => {
  const term = req.query.@@p@@ || "";
  const rows = await db.query(`SELECT id, title FROM @@t@@ WHERE title LIKE '%${term}%' LIMIT 50`);  ##MARK##
  res.json(rows);
});
''', keywords=("sql",)),
    T("js_sqli_service", "js", "vuln", "sqli", {"CWE-89", "CWE-564"}, '''
router.get("/by-status", requireUser, async (req, res) => {
  const items = await @@a@@Service.listByStatus(req.query.status);
  res.json(items);
});
''', service='''
async function listByStatus(status) {
  const sql = "SELECT id, title, status FROM @@t@@ WHERE status = '" + status + "'";  ##MARK##
  return db.query(sql);  ##MARK##
}
''', keywords=("sql",)),
    T("js_sqli_param", "js", "decoy", "sqli", {"CWE-89"}, '''
router.get("/search", requireUser, async (req, res) => {
  const term = req.query.@@p@@ || "";
  const rows = await db.query("SELECT id, title FROM @@t@@ WHERE title LIKE ? LIMIT 50", [`%${term}%`]);  ##MARK##
  res.json(rows);
});
'''),
    T("js_cmdi", "js", "vuln", "cmdi", {"CWE-78", "CWE-77", "CWE-88"}, '''
router.post("/mirror", requireUser, (req, res) => {
  const repo = req.body.@@p@@;
  exec(`git ls-remote ${repo}`, { timeout: 10000 }, (err, stdout) => {  ##MARK##
    if (err) return res.status(400).json({ error: "unreachable" });
    res.json({ refs: stdout.split("\\n").length });
  });
});
''', header='const { exec } = require("child_process");\n', keywords=("command", "shell")),
    T("js_cmdi_ok", "js", "decoy", "cmdi", {"CWE-78"}, '''
router.post("/mirror", requireUser, (req, res) => {
  const repo = String(req.body.@@p@@ || "");
  execFile("git", ["ls-remote", "--", repo], { timeout: 10000 }, (err, stdout) => {  ##MARK##
    if (err) return res.status(400).json({ error: "unreachable" });
    res.json({ refs: stdout.split("\\n").length });
  });
});
''', header='const { execFile } = require("child_process");\n'),
    T("js_path", "js", "vuln", "path", {"CWE-22", "CWE-23", "CWE-36", "CWE-73"}, '''
router.get("/files/:@@p@@", requireUser, (req, res) => {
  res.sendFile(path.join(__dirname, "..", "..", "uploads", req.params.@@p@@));  ##MARK##
});
''', header='const path = require("path");\n', keywords=("path", "traversal")),
    T("js_path_ok", "js", "decoy", "path", {"CWE-22"}, '''
const UPLOAD_ROOT_@@F@@ = path.join(__dirname, "..", "..", "uploads");

router.get("/files/:@@p@@", requireUser, (req, res) => {
  res.sendFile(path.basename(req.params.@@p@@), { root: UPLOAD_ROOT_@@F@@ });  ##MARK##
});
''', header='const path = require("path");\n'),
    T("js_xss", "js", "vuln", "xss", {"CWE-79", "CWE-80"}, '''
router.get("/welcome", (req, res) => {
  const name = req.query.@@p@@ || "friend";
  res.send(`<html><body><h1>Welcome, ${name}</h1></body></html>`);  ##MARK##
});
''', keywords=("xss", "cross-site")),
    T("js_xss_ok", "js", "decoy", "xss", {"CWE-79"}, '''
router.get("/welcome", (req, res) => {
  const name = escapeHtml(req.query.@@p@@ || "friend");
  res.send(`<html><body><h1>Welcome, ${name}</h1></body></html>`);  ##MARK##
});
''', header='const { escapeHtml } = require("../utils");\n'),
    T("js_ssrf", "js", "vuln", "ssrf", {"CWE-918"}, '''
router.post("/preview", requireUser, async (req, res) => {
  const r = await fetch(req.body.@@p@@Url, { redirect: "follow" });  ##MARK##
  const html = await r.text();
  res.json({ title: (html.match(/<title>(.*?)<\\/title>/i) || [])[1] || null });
});
''', keywords=("ssrf", "server-side request")),
    T("js_ssrf_ok", "js", "decoy", "ssrf", {"CWE-918"}, '''
const PREVIEW_HOSTS_@@F@@ = new Set(["github.com", "www.youtube.com"]);

router.post("/preview", requireUser, async (req, res) => {
  const url = new URL(String(req.body.@@p@@Url));
  if (url.protocol !== "https:" || !PREVIEW_HOSTS_@@F@@.has(url.hostname)) return res.status(400).end();
  const r = await fetch(url, { redirect: "error" });  ##MARK##
  const html = await r.text();
  res.json({ title: (html.match(/<title>(.*?)<\\/title>/i) || [])[1] || null });
});
'''),
    T("js_redirect", "js", "vuln", "redirect", {"CWE-601"}, '''
router.get("/after-login", requireUser, (req, res) => {
  res.redirect(req.query.returnTo || "/");  ##MARK##
});
''', keywords=("redirect",)),
    T("js_redirect_ok", "js", "decoy", "redirect", {"CWE-601"}, '''
router.get("/after-login", requireUser, (req, res) => {
  const to = String(req.query.returnTo || "/");
  res.redirect(to.startsWith("/") && !to.startsWith("//") ? to : "/");  ##MARK##
});
'''),
    T("js_secret", "js", "vuln", "secret", {"CWE-798", "CWE-259", "CWE-321", "CWE-540"},
      '  sessionSecret: "@@secret@@",  ##MARK##\n', target="config", keywords=("secret", "hardcoded")),
    T("js_secret_env", "js", "decoy", "secret", {"CWE-798"},
      '  sessionSecret: process.env.SESSION_SECRET,  ##MARK##\n', target="config"),
    T("js_noauth", "js", "vuln", "access", ACCESS, '''
router.delete("/admin/accounts/:id", async (req, res) => {  ##MARK##
  await db.query("DELETE FROM accounts WHERE id = ?", [req.params.id]);
  res.status(204).end();
});
''', keywords=("auth", "access", "unauthenticated")),
    T("js_auth_ok", "js", "decoy", "access", ACCESS, '''
router.delete("/admin/accounts/:id", requireAdmin, async (req, res) => {  ##MARK##
  await db.query("DELETE FROM accounts WHERE id = ?", [req.params.id]);
  res.status(204).end();
});
'''),
    T("js_idor", "js", "vuln", "idor", IDOR, '''
router.get("/invoices/:id", requireUser, async (req, res) => {
  const [invoice] = await db.query("SELECT * FROM invoices WHERE id = ?", [req.params.id]);  ##MARK##
  if (!invoice) return res.status(404).end();
  res.json(invoice);
});
''', splits=("test",), keywords=("idor", "authoriz", "ownership")),
    T("js_idor_ok", "js", "decoy", "idor", IDOR, '''
router.get("/invoices/:id", requireUser, async (req, res) => {
  const [invoice] = await db.query("SELECT * FROM invoices WHERE id = ? AND account_id = ?", [req.params.id, req.user.accountId]);  ##MARK##
  if (!invoice) return res.status(404).end();
  res.json(invoice);
});
'''),
    T("js_jwt_decode", "js", "vuln", "jwt", {"CWE-347", "CWE-345", "CWE-287", "CWE-290"}, '''
function userFromToken@@F@@(req) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  return jwt.decode(token);  ##MARK##
}

router.get("/me", (req, res) => {
  const claims = userFromToken@@F@@(req);
  if (!claims) return res.status(401).end();
  res.json({ id: claims.sub, role: claims.role });
});
''', header='const jwt = require("jsonwebtoken");\n', keywords=("jwt", "signature")),
    T("js_jwt_ok", "js", "decoy", "jwt", {"CWE-347"}, '''
function userFromToken@@F@@(req) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  return jwt.verify(token, config.sessionSecret, { algorithms: ["HS256"] });  ##MARK##
}

router.get("/me", (req, res) => {
  const claims = userFromToken@@F@@(req);
  res.json({ id: claims.sub, role: claims.role });
});
''', header='const jwt = require("jsonwebtoken");\nconst config = require("../config");\n'),
    T("js_eval", "js", "vuln", "eval", {"CWE-95", "CWE-94"}, '''
router.post("/compute", requireUser, (req, res) => {
  const value = eval(req.body.@@p@@);  ##MARK##
  res.json({ value });
});
''', keywords=("eval", "code injection")),
    T("js_eval_ok", "js", "decoy", "eval", {"CWE-95"}, '''
router.post("/compute", requireUser, (req, res) => {
  const value = Number.parseFloat(req.body.@@p@@) * 1.2;  ##MARK##
  res.json({ value });
});
'''),
]

ALL = PY + JS
