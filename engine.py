"""Central Quality Intelligence Engine — rule-based, no external AI.

Honest labelling: this is a deterministic rules / scoring / keyword-ranking
engine. It does NOT call any external AI/LLM service and makes no autonomous
GMP decisions: every recommendation it produces is routed to a human
approval queue (see workflow_rules / approvals in app.py).

References (design intent, not a compliance claim):
  EU GMP Chapter 2 (Personnel / training), Chapter 4 (Documentation),
  Chapter 7 (Outsourced activities / CMO & supplier oversight),
  ICH Q9 (Quality Risk Management), ICH Q10 (Pharmaceutical Quality System).
"""
from __future__ import annotations

import math
import re
from collections import Counter
from datetime import date

# ---------------------------------------------------------------- risk (Q9)

def risk_assessment(severity: int, occurrence: int, detection: int) -> dict:
    """FMEA-style scoring, each factor 1..5 (ICH Q9 tool). RPN = S x O x D."""
    for name, v in (("severity", severity), ("occurrence", occurrence),
                    ("detection", detection)):
        if not isinstance(v, int) or not 1 <= v <= 5:
            raise ValueError(f"{name} must be an integer 1..5")
    rpn = severity * occurrence * detection
    # Severity gate: a severe harm cannot be averaged away by low occurrence.
    if severity == 5 and occurrence >= 3:
        level = "CRITICAL"
    elif rpn >= 60:
        level = "CRITICAL"
    elif rpn >= 36:
        level = "HIGH"
    elif rpn >= 16:
        level = "MEDIUM"
    else:
        level = "LOW"
    actions = {
        "CRITICAL": "Immediate containment, Quality Director notification, "
                    "CAPA with effectiveness check; consider batch/line hold.",
        "HIGH": "CAPA required, QA Manager approval, enhanced monitoring "
                "until risk reduced and re-scored.",
        "MEDIUM": "Corrective action or documented justification, trend in "
                  "management review (ICH Q10).",
        "LOW": "Accept with routine monitoring; record rationale.",
    }
    return {"severity": severity, "occurrence": occurrence,
            "detection": detection, "rpn": rpn, "level": level,
            "recommended_action": actions[level],
            "human_approval_required": level in ("CRITICAL", "HIGH")}


# ------------------------------------------------- CMO / supplier oversight

CHANGE_TYPES = {
    "site_transfer": 5, "process_change": 4, "equipment_change": 3,
    "material_source_change": 4, "key_personnel_change": 3,
    "specification_change": 4, "subcontracting": 5, "it_system_change": 3,
    "minor_documentation": 1,
}

GUIDANCE = {
    "site_transfer": "EU GMP Ch.7 + Annex 16: new technical/quality "
                     "agreement, site audit, process validation / TT, "
                     "regulatory variation assessment before supply.",
    "process_change": "Change control + impact on CPP/CQA, validation "
                      "status, stability and registered dossier (Ch.7, Q10).",
    "material_source_change": "Supplier qualification, TSE/BSE & nitrosamine "
                              "risk, incoming QC / identity testing review.",
    "subcontracting": "Ch.7: subcontracting must not occur without prior "
                      "written agreement of the contract giver; audit the "
                      "subcontractor.",
    "specification_change": "Assess vs marketing authorisation, pharmacopoeia "
                            "and stability commitments; variation may be needed.",
    "equipment_change": "Qualification (IQ/OQ/PQ), cleaning validation and "
                        "computerised-system (Annex 11) impact.",
    "key_personnel_change": "Competency, training records and QP/RP "
                            "responsibility continuity (Ch.2, Ch.7).",
    "it_system_change": "Annex 11 / 21 CFR Part 11: validation, audit trail, "
                        "access control, data-integrity assessment.",
    "minor_documentation": "Document control review; confirm no GMP impact.",
}


def supplier_impact_assessment(change_type: str, product_criticality: int,
                               supplier_risk_rating: int,
                               regulatory_impact: bool = False) -> dict:
    """Impact score for a CMO/supplier change (EU GMP Chapter 7).

    product_criticality / supplier_risk_rating: 1 (low) .. 5 (high).
    """
    if change_type not in CHANGE_TYPES:
        raise ValueError(f"unknown change_type: {change_type}")
    for name, v in (("product_criticality", product_criticality),
                    ("supplier_risk_rating", supplier_risk_rating)):
        if not 1 <= v <= 5:
            raise ValueError(f"{name} must be 1..5")
    score = (CHANGE_TYPES[change_type] * 2 + product_criticality
             + supplier_risk_rating + (4 if regulatory_impact else 0))
    if score >= 18:
        level, approval = "CRITICAL", "Quality Director"
    elif score >= 14:
        level, approval = "HIGH", "QA Manager"
    elif score >= 9:
        level, approval = "MEDIUM", "QA Manager"
    else:
        level, approval = "LOW", "QA Specialist"
    checks = ["Quality/technical agreement current?",
              "Last audit date & open findings reviewed?",
              "Change notified in advance per agreement?",
              "Impact on validation / stability / dossier assessed?"]
    if regulatory_impact:
        checks.append("Regulatory variation / notification required?")
    if level in ("CRITICAL", "HIGH"):
        checks.append("On-site (re)audit before approval?")
        checks.append("Enhanced incoming testing for first batches?")
    return {"change_type": change_type, "score": score, "level": level,
            "guidance": GUIDANCE[change_type], "checks": checks,
            "approver_role": approval, "human_approval_required": True}


def supplier_audit_status(next_audit_due: str, today: date | None = None) -> str:
    today = today or date.today()
    due = date.fromisoformat(next_audit_due)
    if due < today:
        return "OVERDUE"
    if (due - today).days <= 90:
        return "DUE_SOON"
    return "CURRENT"


# ------------------------------------------------------- document control

def document_status(review_due: str, status: str = "effective",
                    today: date | None = None) -> str:
    """EU GMP Chapter 4: controlled docs must be reviewed periodically."""
    if status != "effective":
        return status.upper()          # DRAFT / OBSOLETE / SUPERSEDED
    today = today or date.today()
    due = date.fromisoformat(review_due)
    if due < today:
        return "REVIEW_OVERDUE"
    if (due - today).days <= 60:
        return "REVIEW_DUE_SOON"
    return "EFFECTIVE"


def next_version(version: str, major: bool = False) -> str:
    """'2.3' -> '2.4' (minor) or '3.0' (major)."""
    try:
        maj, minor = (int(p) for p in version.split("."))
    except (ValueError, AttributeError):
        raise ValueError(f"bad version: {version!r} (expected e.g. '2.3')")
    return f"{maj + 1}.0" if major else f"{maj}.{minor + 1}"


# ------------------------------------------------------------- training

def training_status(completed: str | None, expiry: str | None,
                    score: float | None, pass_mark: float = 80.0,
                    today: date | None = None) -> dict:
    """Competency & retraining logic (EU GMP Chapter 2)."""
    today = today or date.today()
    if not completed:
        return {"status": "NOT_TRAINED", "competent": False,
                "action": "Initial training + assessment required before "
                          "independent GMP work."}
    if score is not None and score < pass_mark:
        return {"status": "FAILED_ASSESSMENT", "competent": False,
                "action": "Retraining and re-assessment; supervised work "
                          "only until competent."}
    if expiry:
        exp = date.fromisoformat(expiry)
        if exp < today:
            return {"status": "RETRAINING_OVERDUE", "competent": False,
                    "action": "Refresher/retraining overdue — remove from "
                              "independent GMP tasks until retrained."}
        if (exp - today).days <= 30:
            return {"status": "RETRAINING_DUE_SOON", "competent": True,
                    "action": "Schedule refresher training within 30 days."}
    return {"status": "COMPETENT", "competent": True,
            "action": "No action; routine periodic retraining."}


# ------------------------------------------- controlled knowledge base

_STOP = set("the a an and or of to in for on is are be with as at by".split())


def _tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", text.lower())
            if t not in _STOP and len(t) > 2]


def knowledge_search(articles: list[dict], query: str,
                     limit: int = 5) -> list[dict]:
    """Keyword/TF-IDF-style ranking over the *controlled* knowledge base.

    Only approved articles are searchable in the app; results cite the
    article + source document so a human can verify (no generated text).
    """
    q = _tokens(query)
    if not q or not articles:
        return []
    docs = [(a, Counter(_tokens(a["title"] + " " + a["body"])))
            for a in articles]
    df = Counter()
    for _, counts in docs:
        df.update(counts.keys())
    n = len(docs)
    scored = []
    for article, counts in docs:
        score = 0.0
        title_tokens = set(_tokens(article["title"]))
        for term in q:
            if counts.get(term):
                idf = math.log((n + 1) / (df[term] + 1)) + 1
                score += (1 + math.log(counts[term])) * idf
                if term in title_tokens:
                    score += 2.0
        if score > 0:
            scored.append({**article, "score": round(score, 3)})
    return sorted(scored, key=lambda a: -a["score"])[:limit]


# ------------------------------------------------- workflow automation

def workflow_rules(event: str, context: dict | None = None) -> list[dict]:
    """Deterministic automation: event -> tasks + human approvals.

    Automation only *creates* tasks/approvals; it never approves, closes
    or signs anything itself.
    """
    ctx = context or {}
    ref = ctx.get("reference", "")
    rules = {
        "supplier_change_raised": [
            {"task": f"Impact assessment for supplier change {ref}",
             "owner_role": "qa_manager", "due_days": 10},
            {"task": f"Human approval of supplier change {ref}",
             "owner_role": ctx.get("approver_role", "qa_manager"),
             "due_days": 15, "approval": True}],
        "document_review_overdue": [
            {"task": f"Review overdue controlled document {ref}",
             "owner_role": "qa_manager", "due_days": 14},
            {"task": f"Assess training impact of revised document {ref}",
             "owner_role": "trainer", "due_days": 21}],
        "training_overdue": [
            {"task": f"Retraining for {ctx.get('person', 'staff member')} "
                     f"on {ref}", "owner_role": "trainer", "due_days": 14}],
        "capa_overdue": [
            {"task": f"Escalate overdue CAPA {ref} to Quality Director",
             "owner_role": "quality_director", "due_days": 3},
            {"task": f"Human approval of CAPA extension {ref}",
             "owner_role": "quality_director", "due_days": 7,
             "approval": True}],
        "critical_risk_raised": [
            {"task": f"Containment decision for critical risk {ref}",
             "owner_role": "quality_director", "due_days": 1,
             "approval": True},
            {"task": f"Open CAPA for critical risk {ref}",
             "owner_role": "qa_manager", "due_days": 5}],
    }
    if event not in rules:
        raise ValueError(f"unknown event: {event}")
    return [dict(t) for t in rules[event]]


# ------------------------------------------------------------- analytics

def dashboard_kpis(capas: list[dict], risks: list[dict],
                   documents: list[dict], training: list[dict],
                   suppliers: list[dict],
                   today: date | None = None) -> dict:
    """Aggregate Quality Director KPIs from module records (dicts)."""
    today = today or date.today()
    open_capas = [c for c in capas if c["status"] != "closed"]
    overdue_capas = [c for c in open_capas
                     if date.fromisoformat(c["due_date"]) < today]
    critical_risks = [r for r in risks
                      if r["level"] == "CRITICAL" and r["status"] != "closed"]
    high_risks = [r for r in risks
                  if r["level"] == "HIGH" and r["status"] != "closed"]
    docs_overdue = [d for d in documents
                    if document_status(d["review_due"], d["status"],
                                       today) == "REVIEW_OVERDUE"]
    effective_docs = [d for d in documents if d["status"] == "effective"]
    train_states = [training_status(t.get("completed"), t.get("expiry"),
                                    t.get("score"), today=today)
                    for t in training]
    competent = sum(1 for s in train_states if s["competent"])
    audits_overdue = [s for s in suppliers
                      if supplier_audit_status(s["next_audit_due"],
                                               today) == "OVERDUE"]

    def pct(part, whole):
        return round(100.0 * part / whole, 1) if whole else 100.0

    doc_compliance = pct(len(effective_docs) - len(docs_overdue),
                         len(effective_docs))
    training_compliance = pct(competent, len(training))
    capa_on_time = pct(len(open_capas) - len(overdue_capas), len(open_capas))
    overall = round((doc_compliance + training_compliance + capa_on_time) / 3, 1)
    if critical_risks or overdue_capas or overall < 80:
        rag = "RED"
    elif high_risks or overall < 95:
        rag = "AMBER"
    else:
        rag = "GREEN"
    return {
        "open_capas": len(open_capas), "overdue_capas": len(overdue_capas),
        "critical_risks": len(critical_risks), "high_risks": len(high_risks),
        "documents_effective": len(effective_docs),
        "documents_review_overdue": len(docs_overdue),
        "training_records": len(training), "training_competent": competent,
        "supplier_audits_overdue": len(audits_overdue),
        "document_compliance_pct": doc_compliance,
        "training_compliance_pct": training_compliance,
        "capa_on_time_pct": capa_on_time,
        "overall_compliance_pct": overall, "rag": rag,
    }


def svg_bar_chart(title: str, data: dict[str, float],
                  max_value: float = 100.0, width: int = 520) -> str:
    """Tiny dependency-free SVG bar chart (values are percentages)."""
    rows, y = [], 28
    for label, value in data.items():
        w = max(0.0, min(value, max_value)) / max_value * (width - 210)
        colour = "#c0392b" if value < 80 else "#e67e22" if value < 95 \
            else "#1e8449"
        rows.append(
            f'<text x="0" y="{y + 13}" font-size="12">{label}</text>'
            f'<rect x="170" y="{y}" width="{w:.0f}" height="16" '
            f'fill="{colour}"/>'
            f'<text x="{178 + w:.0f}" y="{y + 13}" font-size="12">'
            f'{value}%</text>')
        y += 26
    return (f'<svg width="{width}" height="{y + 8}" role="img" '
            f'aria-label="{title}"><text x="0" y="16" font-size="14" '
            f'font-weight="bold">{title}</text>' + "".join(rows) + "</svg>")
