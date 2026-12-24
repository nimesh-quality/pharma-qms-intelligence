# Pharma QMS Intelligence Platform

A pharmaceutical Quality Management System (QMS) prototype that brings
CMO/supplier oversight, document control, training & competency, a
rule-based "Quality Intelligence Engine", human approvals, and a
Management & Quality Director dashboard into one small web application.

> **Honest labelling**
> - **Prototype only — not a validated GMP system.** No IQ/OQ/PQ,
>   validation package, SOPs, backup/archive qualification, or
>   21 CFR Part 11 / EU Annex 11 compliance claim. Do not use for real
>   GMP records without a full computerised-system validation programme.
> - The **"AI Quality Intelligence Engine" is rule-based**: deterministic
>   scoring, guidance rules, workflow automation and keyword (TF-IDF-style)
>   search over a *controlled* knowledge base. It calls **no external AI /
>   LLM service**, generates no free text, and **never approves anything
>   itself** — every recommendation goes to a human approval queue.

## Modules

| Module | What it does | GMP reference (design intent) |
|---|---|---|
| **CMO & Supplier Oversight** | Supplier/CMO register (criticality, risk rating, audit due dates, quality-agreement status); raise a supplier change and get a scored **impact assessment** with Chapter 7 guidance, checks and required approver | EU GMP **Chapter 7** (Outsourced activities), ICH Q10 |
| **Document Control** | SOPs/policies with version, status (draft/effective/obsolete), effective date, periodic **review-due** tracking, next-version calculation | EU GMP **Chapter 4** (Documentation) |
| **Training & Competency** | Training matrix per person/course; competency status, failed-assessment and **retraining overdue / due-soon** logic with required actions | EU GMP **Chapter 2** (Personnel) |
| **Central AI Quality Intelligence Engine** | Controlled knowledge-base search (approved articles only, always citing the source document), **ICH Q9** FMEA risk scoring (S×O×D with severity gate), workflow-automation rules that create tasks/approvals, analytics feeding the dashboard, **human approvals queue** | ICH **Q9** (Quality Risk Management), ICH **Q10** (PQS) |
| **Management & Quality Director Dashboard** | Real-time KPIs: open/overdue CAPAs, critical & high risks, documents review-overdue, supplier audits overdue, compliance % by area with SVG chart, overall RAG status; JSON at `/api/dashboard` | ICH Q10 management review |

Plus: individual login with roles (`quality_director`, `qa_manager`,
`trainer`, read-only `viewer`), PBKDF2-hashed passwords, role-gated
approvals (only the assigned approver role or the Quality Director can
decide), and a **hash-chained audit trail** of logins, changes, risk
scores and approval decisions.

## Architecture

```
 Browser
    |  HTTP (stdlib http.server, session cookie)
    v
 src/app.py ──────────────── routes, auth/roles, HTML pages, JSON API
    |                              |
    v                              v
 src/engine.py                SQLite (data/qms.db)
 (pure, testable logic)       users, suppliers, supplier_changes,
  - risk_assessment (Q9)       documents, training, capas, risks,
  - supplier_impact (Ch.7)     kb_articles, approvals,
  - document_status (Ch.4)     workflow_tasks, audit_trail
  - training_status (Ch.2)
  - knowledge_search (TF-IDF)
  - workflow_rules (automation -> tasks + HUMAN approvals)
  - dashboard_kpis + svg_bar_chart
```

Design principles: engine logic is pure functions (unit-tested without a
server or database); automation only *creates* tasks and approval requests;
seed demo data deliberately includes overdue CAPAs, a critical risk, an
overdue SOP review, expired training and an overdue CMO audit so the
dashboard RAG logic is visible immediately.

## Run

Python 3.10+ standard library only — nothing to install.

```bash
python3 src/app.py            # http://127.0.0.1:8770
python3 tests/test_qms.py     # 8/8 tests (or: python3 -m pytest tests/)
```

Demo logins (seed data — change before any real use):

| Username | Password | Role |
|---|---|---|
| `director` | `Director@123` | quality_director |
| `qamanager` | `Qa@123` | qa_manager |
| `trainer` | `Trainer@123` | trainer |
| `viewer` | `Viewer@123` | viewer (read-only) |

## Regulatory references

- EU GMP Chapter 2 — Personnel (training & competency)
- EU GMP Chapter 4 — Documentation (controlled documents, periodic review)
- EU GMP Chapter 7 — Outsourced Activities (CMO/supplier oversight,
  quality agreements, change notification, subcontracting)
- ICH Q9 — Quality Risk Management (FMEA-style scoring)
- ICH Q10 — Pharmaceutical Quality System (CAPA, management review, KPIs)

These are design references for a prototype, not a compliance claim.
Verify current EudraLex / ICH texts before any GMP use.

## Roadmap / known gaps

- E-signatures with password re-entry and record locking (see the
  companion `apqr-pqr-system` prototype), deviation & change-control
  modules, email notifications/escalations, CSV/PDF export, SSO,
  password policy/expiry, and a real validation (IQ/OQ/PQ) package
  before any GMP deployment.
