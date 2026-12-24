"""Pharma QMS Intelligence Platform — prototype web app.

Python standard library only (http.server + SQLite). Run:
    python3 src/app.py            # http://127.0.0.1:8770

Demo logins (seed data, change before any real use):
    director / Director@123   (quality_director)
    qamanager / Qa@123        (qa_manager)
    trainer  / Trainer@123    (trainer)
    viewer   / Viewer@123     (viewer, read-only)

PROTOTYPE ONLY — not a validated GMP system (no IQ/OQ/PQ, SOPs, backup/
archive qualification, or Part 11 / Annex 11 validation package).
The "AI Quality Intelligence Engine" is rule-based scoring + keyword
search over a controlled knowledge base; it calls no external AI service
and every recommendation requires human approval.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import sys
from datetime import date, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import (dashboard_kpis, document_status, knowledge_search,  # noqa: E402
                    next_version, risk_assessment, supplier_audit_status,
                    supplier_impact_assessment, svg_bar_chart,
                    training_status, workflow_rules)

DB_PATH = os.environ.get("QMS_DB", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "qms.db"))
ROLES = ("quality_director", "qa_manager", "trainer", "viewer")
WRITE_ROLES = ("quality_director", "qa_manager", "trainer")

# ------------------------------------------------------------------ db

def connect(path: str = DB_PATH) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                 bytes.fromhex(salt), 120_000).hex()
    return f"{salt}${digest}"


def check_password(password: str, stored: str) -> bool:
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, password TEXT, role TEXT, full_name TEXT);
CREATE TABLE IF NOT EXISTS suppliers(
  id INTEGER PRIMARY KEY, name TEXT, type TEXT, country TEXT,
  criticality INTEGER, risk_rating INTEGER, last_audit TEXT,
  next_audit_due TEXT, agreement_status TEXT);
CREATE TABLE IF NOT EXISTS supplier_changes(
  id INTEGER PRIMARY KEY, supplier TEXT, change_type TEXT, description TEXT,
  score INTEGER, level TEXT, guidance TEXT, status TEXT, raised_by TEXT,
  created TEXT);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY, doc_number TEXT, title TEXT, doc_type TEXT,
  version TEXT, status TEXT, effective_date TEXT, review_due TEXT,
  owner TEXT);
CREATE TABLE IF NOT EXISTS training(
  id INTEGER PRIMARY KEY, person TEXT, role TEXT, course TEXT,
  completed TEXT, expiry TEXT, score REAL);
CREATE TABLE IF NOT EXISTS capas(
  id INTEGER PRIMARY KEY, reference TEXT, title TEXT, source TEXT,
  owner TEXT, due_date TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS risks(
  id INTEGER PRIMARY KEY, reference TEXT, title TEXT, severity INTEGER,
  occurrence INTEGER, detection INTEGER, rpn INTEGER, level TEXT,
  status TEXT);
CREATE TABLE IF NOT EXISTS kb_articles(
  id INTEGER PRIMARY KEY, title TEXT, body TEXT, source_doc TEXT,
  approved INTEGER);
CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY, title TEXT, detail TEXT, requested_by TEXT,
  approver_role TEXT, status TEXT, decided_by TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS workflow_tasks(
  id INTEGER PRIMARY KEY, task TEXT, owner_role TEXT, due_date TEXT,
  status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS audit_trail(
  id INTEGER PRIMARY KEY, ts TEXT, username TEXT, action TEXT,
  detail TEXT, prev_hash TEXT, hash TEXT);
"""


def audit(conn, username: str, action: str, detail: str) -> None:
    prev = conn.execute(
        "SELECT hash FROM audit_trail ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev["hash"] if prev else "GENESIS"
    ts = date.today().isoformat()
    digest = hashlib.sha256(
        f"{prev_hash}|{ts}|{username}|{action}|{detail}".encode()).hexdigest()
    conn.execute("INSERT INTO audit_trail(ts,username,action,detail,"
                 "prev_hash,hash) VALUES(?,?,?,?,?,?)",
                 (ts, username, action, detail, prev_hash, digest))


def seed(conn) -> None:
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]:
        return
    today = date.today()
    d = lambda days: (today + timedelta(days=days)).isoformat()  # noqa: E731
    users = [("director", "Director@123", "quality_director", "Quality Director"),
             ("qamanager", "Qa@123", "qa_manager", "QA Manager"),
             ("trainer", "Trainer@123", "trainer", "Training Lead"),
             ("viewer", "Viewer@123", "viewer", "Read-only Viewer")]
    conn.executemany("INSERT INTO users VALUES(?,?,?,?)",
                     [(u, hash_password(p), r, n) for u, p, r, n in users])
    conn.executemany("INSERT INTO suppliers(name,type,country,criticality,"
                     "risk_rating,last_audit,next_audit_due,agreement_status)"
                     " VALUES(?,?,?,?,?,?,?,?)", [
        ("Acme Sterile CMO", "CMO - sterile fill/finish", "UK", 5, 4,
         d(-400), d(-35), "Current"),
        ("BetaPack Ltd", "CMO - packaging", "Ireland", 3, 2, d(-200), d(160),
         "Current"),
        ("Gamma API Pvt Ltd", "API supplier", "India", 5, 3, d(-300), d(65),
         "Renewal in progress"),
        ("Delta Excipients GmbH", "Excipient supplier", "Germany", 2, 2,
         d(-500), d(230), "Current")])
    conn.executemany("INSERT INTO documents(doc_number,title,doc_type,"
                     "version,status,effective_date,review_due,owner)"
                     " VALUES(?,?,?,?,?,?,?,?)", [
        ("SOP-QA-001", "Deviation Management", "SOP", "4.2", "effective",
         d(-700), d(-20), "QA Manager"),
        ("SOP-QA-014", "CAPA Management", "SOP", "3.0", "effective",
         d(-400), d(40), "QA Manager"),
        ("SOP-PR-007", "Batch Record Review", "SOP", "5.1", "effective",
         d(-300), d(300), "Production QA"),
        ("POL-Q-002", "Supplier & CMO Oversight Policy", "Policy", "2.0",
         "effective", d(-600), d(120), "Quality Director"),
        ("SOP-TR-003", "GMP Training & Competency", "SOP", "2.4", "draft",
         None, d(365), "Training Lead")])
    conn.executemany("INSERT INTO training(person,role,course,completed,"
                     "expiry,score) VALUES(?,?,?,?,?,?)", [
        ("A. Patel", "QA Specialist", "SOP-QA-001 Deviation Mgmt",
         d(-380), d(-15), 92),
        ("A. Patel", "QA Specialist", "Data Integrity", d(-100), d(265), 88),
        ("B. Smith", "Operator", "SOP-PR-007 Batch Record Review",
         d(-60), d(305), 95),
        ("C. Jones", "QC Analyst", "HPLC Competency", d(-340), d(25), 90),
        ("D. Khan", "Operator", "Aseptic Gowning", d(-30), d(335), 72),
        ("E. Brown", "QA Specialist", "SOP-QA-014 CAPA Mgmt",
         None, None, None)])
    conn.executemany("INSERT INTO capas(reference,title,source,owner,"
                     "due_date,status) VALUES(?,?,?,?,?,?)", [
        ("CAPA-2026-041", "Repeat blend uniformity OOT", "Deviation",
         "QA Manager", d(-12), "open"),
        ("CAPA-2026-052", "CMO audit finding: audit-trail review gaps",
         "Supplier audit", "Quality Director", d(-3), "open"),
        ("CAPA-2026-058", "Training records incomplete for new starters",
         "Internal audit", "Training Lead", d(21), "open"),
        ("CAPA-2026-033", "Label reconciliation improvement", "Complaint",
         "QA Manager", d(-60), "closed")])
    for ref, title, s, o, det in [
            ("RISK-101", "Sterile CMO aseptic process failure", 5, 3, 3),
            ("RISK-102", "API nitrosamine contamination", 5, 2, 3),
            ("RISK-103", "SOP review overdue across QA docs", 3, 4, 2),
            ("RISK-104", "Packaging line mix-up", 4, 2, 2)]:
        r = risk_assessment(s, o, det)
        conn.execute("INSERT INTO risks(reference,title,severity,occurrence,"
                     "detection,rpn,level,status) VALUES(?,?,?,?,?,?,?,"
                     "'open')", (ref, title, s, o, det, r["rpn"], r["level"]))
    conn.executemany("INSERT INTO kb_articles(title,body,source_doc,"
                     "approved) VALUES(?,?,?,1)", [
        ("CMO change notification",
         "Contract acceptors must notify changes to process, equipment, "
         "materials, key personnel or subcontracting in advance under the "
         "quality agreement. Impact assessment and written approval are "
         "required before implementation (EU GMP Chapter 7).",
         "POL-Q-002 v2.0"),
        ("CAPA effectiveness check",
         "Every CAPA requires a defined effectiveness check with objective "
         "evidence and a due date. Overdue CAPAs escalate to the Quality "
         "Director and are reviewed in management review (ICH Q10).",
         "SOP-QA-014 v3.0"),
        ("Retraining and competency",
         "Personnel must be trained and assessed competent before "
         "independent GMP work. Failed assessment or expired training "
         "means supervised work only until retrained (EU GMP Chapter 2).",
         "SOP-TR-003 (draft)"),
        ("Document review period",
         "Controlled SOPs are reviewed periodically, normally every two "
         "years, and after any significant change. Obsolete versions are "
         "removed from points of use (EU GMP Chapter 4).",
         "SOP-QA-001 v4.2")])
    conn.executemany("INSERT INTO approvals(title,detail,requested_by,"
                     "approver_role,status,created) VALUES(?,?,?,?,"
                     "'pending',?)", [
        ("Approve CAPA-2026-041 extension (14 days)",
         "Engine rule: overdue CAPA escalated; extension needs human "
         "approval.", "qamanager", "quality_director", d(0)),
        ("Approve supplier change: Gamma API material source",
         "Impact level HIGH per engine scoring; QA Manager decision "
         "required.", "qamanager", "qa_manager", d(0))])
    audit(conn, "system", "seed", "Demo data seeded")
    conn.commit()


def rows(conn, table: str) -> list[dict]:
    return [dict(r) for r in conn.execute(f"SELECT * FROM {table}")]


def get_kpis(conn) -> dict:
    return dashboard_kpis(rows(conn, "capas"), rows(conn, "risks"),
                          rows(conn, "documents"), rows(conn, "training"),
                          rows(conn, "suppliers"))


# ------------------------------------------------------------------ web

SESSIONS: dict[str, dict] = {}
NAV = [("/", "Director Dashboard"), ("/suppliers", "CMO & Suppliers"),
       ("/documents", "Document Control"), ("/training", "Training"),
       ("/engine", "AI Quality Engine"), ("/approvals", "Human Approvals"),
       ("/audit", "Audit Trail")]


def page(title: str, user: dict, body: str) -> bytes:
    nav = " | ".join(f'<a href="{u}">{n}</a>' for u, n in NAV)
    return f"""<!doctype html><html><head><meta charset=utf-8>
<title>{html.escape(title)} — Pharma QMS Intelligence</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:1100px}}
table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:4px 8px}}
.red{{color:#c0392b;font-weight:bold}}.amber{{color:#e67e22;font-weight:bold}}
.green{{color:#1e8449;font-weight:bold}} .card{{display:inline-block;
border:1px solid #ccc;border-radius:8px;padding:10px 16px;margin:4px}}
</style></head><body><h1>Pharma QMS Intelligence Platform</h1>
<p>{nav} | {html.escape(user['full_name'])} ({user['role']}) |
<a href="/logout">Logout</a></p><h2>{html.escape(title)}</h2>{body}
<hr><small>Prototype — not a validated GMP system. Engine is rule-based;
all recommendations require human approval.</small></body></html>
""".encode()


def table(headers, data) -> str:
    head = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
                   for row in data)
    return f"<table><tr>{head}</tr>{body}</table>"


def esc(v) -> str:
    return html.escape("" if v is None else str(v))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep console quiet
        pass

    # -- helpers
    def user(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        token = jar["session"].value if "session" in jar else None
        return SESSIONS.get(token)

    def send_html(self, body: bytes, status=200, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, path, extra=None):
        self.send_html(b"", 303, {"Location": path, **(extra or {})})

    def form(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode()
        return {k: v[0] for k, v in parse_qs(raw).items()}

    # -- GET
    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        conn = connect()
        seed(conn)
        if path == "/logout":
            return self.redirect("/login",
                                 {"Set-Cookie": "session=; Max-Age=0"})
        user = self.user()
        if path == "/login":
            return self.send_html(b"""<!doctype html><title>Login</title>
<h1>Pharma QMS Intelligence - Login</h1>
<form method=post action=/login>
<p>Username <input name=username required></p>
<p>Password <input name=password type=password required></p>
<button>Log in</button></form>
<p>Demo: director/Director@123, qamanager/Qa@123,
trainer/Trainer@123, viewer/Viewer@123</p>""")
        if not user:
            return self.redirect("/login")
        if path == "/api/dashboard":
            body = json.dumps(get_kpis(conn)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            return self.wfile.write(body)
        if path == "/":
            k = get_kpis(conn)
            cards = "".join(
                f'<span class=card><b>{v}</b><br>{label}</span>' for label, v in [
                    ("Overall compliance", f"{k['overall_compliance_pct']}%"),
                    ("RAG", k["rag"]), ("Open CAPAs", k["open_capas"]),
                    ("Overdue CAPAs", k["overdue_capas"]),
                    ("Critical risks", k["critical_risks"]),
                    ("High risks", k["high_risks"]),
                    ("Docs review overdue", k["documents_review_overdue"]),
                    ("Supplier audits overdue",
                     k["supplier_audits_overdue"])])
            chart = svg_bar_chart("Compliance by area (%)", {
                "Documents": k["document_compliance_pct"],
                "Training": k["training_compliance_pct"],
                "CAPA on-time": k["capa_on_time_pct"]})
            overdue = [c for c in rows(conn, "capas")
                       if c["status"] != "closed"
                       and c["due_date"] < date.today().isoformat()]
            crit = [r for r in rows(conn, "risks")
                    if r["level"] == "CRITICAL" and r["status"] != "closed"]
            body = (f"<p>{cards}</p>{chart}<h3>Overdue CAPAs</h3>" + table(
                ["Ref", "Title", "Owner", "Due"],
                [[esc(c["reference"]), esc(c["title"]), esc(c["owner"]),
                  f'<span class=red>{esc(c["due_date"])}</span>']
                 for c in overdue])
                + "<h3>Critical risks</h3>" + table(
                ["Ref", "Title", "RPN", "Level"],
                [[esc(r["reference"]), esc(r["title"]), r["rpn"],
                  f'<span class=red>{r["level"]}</span>'] for r in crit]))
            return self.send_html(page("Management & Quality Director "
                                       "Dashboard", user, body))
        if path == "/suppliers":
            sup = rows(conn, "suppliers")
            body = table(["Supplier", "Type", "Country", "Criticality",
                          "Risk", "Next audit", "Audit status", "Agreement"],
                         [[esc(s["name"]), esc(s["type"]), esc(s["country"]),
                           s["criticality"], s["risk_rating"],
                           esc(s["next_audit_due"]),
                           esc(supplier_audit_status(s["next_audit_due"])),
                           esc(s["agreement_status"])] for s in sup])
            changes = rows(conn, "supplier_changes")
            body += "<h3>Change impact assessments</h3>" + table(
                ["Supplier", "Change", "Score", "Level", "Status"],
                [[esc(c["supplier"]), esc(c["change_type"]), c["score"],
                  esc(c["level"]), esc(c["status"])] for c in changes])
            if user["role"] in WRITE_ROLES:
                opts = "".join(f"<option>{esc(s['name'])}</option>"
                               for s in sup)
                body += f"""<h3>Raise CMO/supplier change (Ch.7)</h3>
<form method=post action=/suppliers/change>
Supplier <select name=supplier>{opts}</select>
Change type <select name=change_type>
<option>site_transfer</option><option>process_change</option>
<option>material_source_change</option><option>subcontracting</option>
<option>specification_change</option><option>equipment_change</option>
<option>key_personnel_change</option><option>it_system_change</option>
<option>minor_documentation</option></select>
Regulatory impact <input type=checkbox name=regulatory_impact>
Description <input name=description required>
<button>Assess impact</button></form>"""
            return self.send_html(page("CMO & Supplier Oversight", user, body))
        if path == "/documents":
            docs = rows(conn, "documents")
            body = table(["Number", "Title", "Type", "Version", "Status",
                          "Effective", "Review due", "Review status",
                          "Next version", "Owner"],
                         [[esc(d["doc_number"]), esc(d["title"]),
                           esc(d["doc_type"]), esc(d["version"]),
                           esc(d["status"]), esc(d["effective_date"]),
                           esc(d["review_due"]),
                           esc(document_status(d["review_due"], d["status"])),
                           esc(next_version(d["version"])), esc(d["owner"])]
                          for d in docs])
            return self.send_html(page("Document Control (EU GMP Ch.4)",
                                       user, body))
        if path == "/training":
            recs = rows(conn, "training")
            out = []
            for t in recs:
                s = training_status(t["completed"], t["expiry"], t["score"])
                out.append([esc(t["person"]), esc(t["role"]),
                            esc(t["course"]), esc(t["completed"]),
                            esc(t["expiry"]), esc(t["score"]),
                            esc(s["status"]), esc(s["action"])])
            body = table(["Person", "Role", "Course", "Completed", "Expiry",
                          "Score", "Competency", "Action"], out)
            return self.send_html(page("Training, Competency & Retraining "
                                       "(EU GMP Ch.2)", user, body))
        if path == "/engine":
            q = query.get("q", [""])[0]
            results = knowledge_search(
                [a for a in rows(conn, "kb_articles") if a["approved"]], q)
            body = f"""<p>Rule-based engine: controlled knowledge-base search,
ICH Q9 risk scoring, workflow automation. <b>No external AI service;
human approval required for every recommendation.</b></p>
<form method=get action=/engine>Search controlled KB
<input name=q value="{esc(q)}"><button>Search</button></form>"""
            body += table(["Article", "Source document", "Score", "Extract"],
                          [[esc(r["title"]), esc(r["source_doc"]), r["score"],
                            esc(r["body"][:160]) + "…"] for r in results])
            body += """<h3>Risk assessment (ICH Q9 FMEA, 1–5 each)</h3>
<form method=post action=/engine/risk>Title <input name=title required>
Severity <input name=severity type=number min=1 max=5 value=5>
Occurrence <input name=occurrence type=number min=1 max=5 value=3>
Detection <input name=detection type=number min=1 max=5 value=3>
<button>Score risk</button></form>"""
            tasks = rows(conn, "workflow_tasks")
            body += "<h3>Workflow automation tasks</h3>" + table(
                ["Task", "Owner role", "Due", "Status"],
                [[esc(t["task"]), esc(t["owner_role"]), esc(t["due_date"]),
                  esc(t["status"])] for t in tasks])
            return self.send_html(page("Central AI Quality Intelligence "
                                       "Engine (rule-based)", user, body))
        if path == "/approvals":
            apps = rows(conn, "approvals")
            out = []
            for a in apps:
                action = ""
                if a["status"] == "pending" and (
                        user["role"] == a["approver_role"]
                        or user["role"] == "quality_director"):
                    action = (f'<form method=post action=/approvals/decide>'
                              f'<input type=hidden name=id value={a["id"]}>'
                              f'<button name=decision value=approved>'
                              f'Approve</button> <button name=decision '
                              f'value=rejected>Reject</button></form>')
                out.append([esc(a["title"]), esc(a["detail"]),
                            esc(a["requested_by"]), esc(a["approver_role"]),
                            esc(a["status"]), esc(a["decided_by"]), action])
            body = table(["Item", "Detail", "Requested by", "Approver role",
                          "Status", "Decided by", "Decision"], out)
            return self.send_html(page("Human Approvals Queue", user, body))
        if path == "/audit":
            entries = rows(conn, "audit_trail")
            body = table(["#", "Date", "User", "Action", "Detail", "Hash"],
                         [[e["id"], esc(e["ts"]), esc(e["username"]),
                           esc(e["action"]), esc(e["detail"]),
                           esc(e["hash"][:12]) + "…"] for e in entries])
            return self.send_html(page("Audit Trail (hash-chained)", user,
                                       body))
        return self.send_html(page("Not found", user, "<p>404</p>"), 404)

    # -- POST
    def do_POST(self):
        path = urlparse(self.path).path
        conn = connect()
        seed(conn)
        form = self.form()
        if path == "/login":
            row = conn.execute("SELECT * FROM users WHERE username=?",
                               (form.get("username", ""),)).fetchone()
            if row and check_password(form.get("password", ""),
                                      row["password"]):
                token = secrets.token_urlsafe(24)
                SESSIONS[token] = dict(row)
                audit(conn, row["username"], "login", "Successful login")
                conn.commit()
                return self.redirect(
                    "/", {"Set-Cookie": f"session={token}; HttpOnly; Path=/"})
            return self.send_html(b"<p>Invalid login. <a href=/login>"
                                  b"Retry</a></p>", 401)
        user = self.user()
        if not user:
            return self.redirect("/login")
        if user["role"] not in WRITE_ROLES:
            return self.send_html(page("Forbidden", user,
                                       "<p>Read-only role.</p>"), 403)
        today = date.today()
        if path == "/suppliers/change":
            sup = conn.execute("SELECT * FROM suppliers WHERE name=?",
                               (form["supplier"],)).fetchone()
            result = supplier_impact_assessment(
                form["change_type"], sup["criticality"], sup["risk_rating"],
                regulatory_impact="regulatory_impact" in form)
            conn.execute("INSERT INTO supplier_changes(supplier,change_type,"
                         "description,score,level,guidance,status,raised_by,"
                         "created) VALUES(?,?,?,?,?,?,'pending approval',?,?)",
                         (form["supplier"], form["change_type"],
                          form["description"], result["score"],
                          result["level"], result["guidance"],
                          user["username"], today.isoformat()))
            for t in workflow_rules("supplier_change_raised", {
                    "reference": form["supplier"],
                    "approver_role": "quality_director"
                    if result["approver_role"] == "Quality Director"
                    else "qa_manager"}):
                conn.execute("INSERT INTO workflow_tasks(task,owner_role,"
                             "due_date,status,created) VALUES(?,?,?,"
                             "'open',?)",
                             (t["task"], t["owner_role"],
                              (today + timedelta(t["due_days"])).isoformat(),
                              today.isoformat()))
            conn.execute("INSERT INTO approvals(title,detail,requested_by,"
                         "approver_role,status,created) VALUES(?,?,?,?,"
                         "'pending',?)",
                         (f"Supplier change: {form['supplier']} — "
                          f"{form['change_type']}",
                          f"Impact {result['level']} (score "
                          f"{result['score']}). {result['guidance']}",
                          user["username"],
                          "quality_director" if result["approver_role"]
                          == "Quality Director" else "qa_manager",
                          today.isoformat()))
            audit(conn, user["username"], "supplier_change",
                  f"{form['supplier']} {form['change_type']} "
                  f"{result['level']}")
            conn.commit()
            return self.redirect("/suppliers")
        if path == "/engine/risk":
            r = risk_assessment(int(form["severity"]),
                                int(form["occurrence"]),
                                int(form["detection"]))
            ref = f"RISK-{int(today.strftime('%j'))}{secrets.randbelow(900)+100}"
            conn.execute("INSERT INTO risks(reference,title,severity,"
                         "occurrence,detection,rpn,level,status) VALUES"
                         "(?,?,?,?,?,?,?,'open')",
                         (ref, form["title"], r["severity"], r["occurrence"],
                          r["detection"], r["rpn"], r["level"]))
            if r["level"] == "CRITICAL":
                for t in workflow_rules("critical_risk_raised",
                                        {"reference": ref}):
                    conn.execute("INSERT INTO workflow_tasks(task,"
                                 "owner_role,due_date,status,created) "
                                 "VALUES(?,?,?,'open',?)",
                                 (t["task"], t["owner_role"],
                                  (today + timedelta(t["due_days"]))
                                  .isoformat(), today.isoformat()))
                conn.execute("INSERT INTO approvals(title,detail,"
                             "requested_by,approver_role,status,created) "
                             "VALUES(?,?,?,?, 'pending',?)",
                             (f"Containment decision: {form['title']}",
                              r["recommended_action"], user["username"],
                              "quality_director", today.isoformat()))
            audit(conn, user["username"], "risk_scored",
                  f"{ref} {r['level']} RPN {r['rpn']}")
            conn.commit()
            return self.redirect("/engine")
        if path == "/approvals/decide":
            row = conn.execute("SELECT * FROM approvals WHERE id=?",
                               (form["id"],)).fetchone()
            if not row or row["status"] != "pending":
                return self.redirect("/approvals")
            if user["role"] not in (row["approver_role"],
                                    "quality_director"):
                return self.send_html(page("Forbidden", user,
                                           "<p>Wrong approver role.</p>"),
                                      403)
            conn.execute("UPDATE approvals SET status=?, decided_by=? "
                         "WHERE id=?", (form["decision"], user["username"],
                                        form["id"]))
            audit(conn, user["username"], "approval_decision",
                  f"#{form['id']} {form['decision']}: {row['title']}")
            conn.commit()
            return self.redirect("/approvals")
        return self.send_html(page("Not found", user, "<p>404</p>"), 404)


def main(port: int = 8770):
    conn = connect()
    seed(conn)
    conn.close()
    print(f"Pharma QMS Intelligence at http://127.0.0.1:{port} "
          f"(demo: director/Director@123)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8770)
