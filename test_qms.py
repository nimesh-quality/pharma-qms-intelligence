"""Tests: run with `python3 -m pytest tests/` or `python3 tests/test_qms.py`."""
import os
import sys
import tempfile
from datetime import date, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from engine import (dashboard_kpis, document_status, knowledge_search,  # noqa: E402
                    next_version, risk_assessment,
                    supplier_impact_assessment, svg_bar_chart,
                    training_status, workflow_rules)

TODAY = date(2026, 12, 24)
d = lambda n: (TODAY + timedelta(days=n)).isoformat()  # noqa: E731


def test_risk_scoring_and_severity_gate():
    assert risk_assessment(5, 3, 3)["level"] == "CRITICAL"
    assert risk_assessment(5, 3, 1)["level"] == "CRITICAL"  # severity gate
    assert risk_assessment(1, 1, 1) == {**risk_assessment(1, 1, 1),
                                        "rpn": 1, "level": "LOW"}
    assert risk_assessment(4, 3, 3)["level"] == "HIGH"
    try:
        risk_assessment(6, 1, 1)
        raise AssertionError("should reject >5")
    except ValueError:
        pass


def test_supplier_impact():
    hi = supplier_impact_assessment("site_transfer", 5, 4,
                                    regulatory_impact=True)
    assert hi["level"] == "CRITICAL"
    assert hi["approver_role"] == "Quality Director"
    assert "Chapter 7" in hi["guidance"] or "Ch.7" in hi["guidance"]
    lo = supplier_impact_assessment("minor_documentation", 1, 1)
    assert lo["level"] == "LOW" and lo["human_approval_required"]


def test_document_control():
    assert document_status(d(-1), today=TODAY) == "REVIEW_OVERDUE"
    assert document_status(d(30), today=TODAY) == "REVIEW_DUE_SOON"
    assert document_status(d(300), today=TODAY) == "EFFECTIVE"
    assert document_status(d(300), "draft", TODAY) == "DRAFT"
    assert next_version("2.3") == "2.4"
    assert next_version("2.3", major=True) == "3.0"


def test_training_competency():
    assert training_status(None, None, None, today=TODAY)["status"] \
        == "NOT_TRAINED"
    assert training_status(d(-30), d(335), 72, today=TODAY)["status"] \
        == "FAILED_ASSESSMENT"
    assert training_status(d(-380), d(-15), 92, today=TODAY)["status"] \
        == "RETRAINING_OVERDUE"
    ok = training_status(d(-60), d(305), 95, today=TODAY)
    assert ok["status"] == "COMPETENT" and ok["competent"]


def test_knowledge_search_cites_source():
    articles = [
        {"title": "CMO change notification", "source_doc": "POL-Q-002",
         "body": "Contract acceptors must notify changes in advance."},
        {"title": "CAPA effectiveness", "source_doc": "SOP-QA-014",
         "body": "CAPA needs an effectiveness check with evidence."}]
    hits = knowledge_search(articles, "supplier change notification")
    assert hits and hits[0]["source_doc"] == "POL-Q-002"
    assert knowledge_search(articles, "zzzz") == []


def test_workflow_automation_creates_human_approval():
    tasks = workflow_rules("capa_overdue", {"reference": "CAPA-1"})
    assert any(t.get("approval") for t in tasks)
    assert all(t["owner_role"] for t in tasks)


def test_dashboard_kpis_and_chart():
    k = dashboard_kpis(
        capas=[{"status": "open", "due_date": d(-5)},
               {"status": "open", "due_date": d(10)},
               {"status": "closed", "due_date": d(-50)}],
        risks=[{"level": "CRITICAL", "status": "open"}],
        documents=[{"status": "effective", "review_due": d(-1)},
                   {"status": "effective", "review_due": d(300)}],
        training=[{"completed": d(-10), "expiry": d(300), "score": 90},
                  {"completed": None, "expiry": None, "score": None}],
        suppliers=[{"next_audit_due": d(-10)}], today=TODAY)
    assert k["overdue_capas"] == 1 and k["critical_risks"] == 1
    assert k["documents_review_overdue"] == 1
    assert k["training_compliance_pct"] == 50.0
    assert k["supplier_audits_overdue"] == 1 and k["rag"] == "RED"
    assert "<svg" in svg_bar_chart("Compliance", {"Training": 50.0})


def test_app_seed_login_roles_and_audit():
    import app
    with tempfile.TemporaryDirectory() as tmp:
        conn = app.connect(os.path.join(tmp, "qms.db"))
        app.seed(conn)
        app.seed(conn)  # idempotent
        director = conn.execute("SELECT * FROM users WHERE username="
                                "'director'").fetchone()
        assert director["role"] == "quality_director"
        assert app.check_password("Director@123", director["password"])
        assert not app.check_password("wrong", director["password"])
        kpis = app.get_kpis(conn)
        assert kpis["overdue_capas"] >= 2 and kpis["critical_risks"] >= 1
        assert conn.execute("SELECT COUNT(*) c FROM approvals WHERE "
                            "status='pending'").fetchone()["c"] >= 2
        # hash-chained audit trail verifies
        prev = "GENESIS"
        for e in app.rows(conn, "audit_trail"):
            assert e["prev_hash"] == prev
            prev = e["hash"]
        conn.close()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for t in tests:
        t()
        print(f"PASS {t.__name__}")
    print(f"{len(tests)}/{len(tests)} passed")
