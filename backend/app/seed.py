from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db_models import Agent, DemoCustomer, DemoInvoice, DemoWorkspaceRecord, Policy

DEFAULT_V1_RULES = {
    "send_email": {"allowed_domains": ["company.local", "test.local"]},
    "issue_refund": {"max_amount_cents": 50000},
    "delete_record": {"allowed_types": ["draft_note", "temp_export"]},
    "max_token_ttl_seconds": 900,
    "max_delegation_depth_cap": 3,
    "blocked_tools": [],
    "taint_policy": {
        "sensitive_tools": ["send_email", "issue_refund", "delete_record"],
        "declassified_tools": [],
    },
    "ai_guard": {
        "enabled": True,
        "block_on_drift": True,
        "drift_threshold": 0.75,
    },
}


def seed_demo_data(db: Session) -> None:
    """Populate idempotent local-only demo records, active v1 policy, and default agent."""
    active_policy = db.execute(select(Policy).where(Policy.is_active.is_(True))).scalar_one_or_none()
    if active_policy is None:
        v1 = db.get(Policy, "v1")
        if v1 is None:
            db.add(
                Policy(
                    version="v1",
                    description="Default zero-trust baseline policy",
                    rules_json=DEFAULT_V1_RULES,
                    is_active=True,
                )
            )
        else:
            v1.is_active = True

    if not db.get(DemoCustomer, "CUST-1001"):
        db.add_all(
            [
                DemoCustomer(
                    customer_id="CUST-1001",
                    name="Acme Logistics Ltd",
                    email="billing@acme.example.local",
                    tier="enterprise",
                ),
                DemoCustomer(
                    customer_id="CUST-1002",
                    name="Northstar Retail",
                    email="ap@northstar.example.local",
                    tier="standard",
                ),
                DemoCustomer(
                    customer_id="CUST-1003",
                    name="Vanguard Cloud Co",
                    email="finance@vanguard.example.local",
                    tier="enterprise",
                ),
            ]
        )

    if not db.get(DemoInvoice, "INV-202601"):
        db.add_all(
            [
                DemoInvoice(
                    invoice_id="INV-202601",
                    customer_id="CUST-1001",
                    amount_cents=125000,
                    status="paid",
                    summary="Q4 Enterprise Gateway License (Demo)",
                ),
                DemoInvoice(
                    invoice_id="INV-202602",
                    customer_id="CUST-1002",
                    amount_cents=34000,
                    status="open",
                    summary="Monthly Analytics Add-on (Demo)",
                ),
                DemoInvoice(
                    invoice_id="INV-202603",
                    customer_id="CUST-1003",
                    amount_cents=89000,
                    status="paid",
                    summary="Annual Support Retainer (Demo)",
                ),
            ]
        )

    if not db.get(DemoWorkspaceRecord, "NOTE-101"):
        db.add_all(
            [
                DemoWorkspaceRecord(
                    record_id="NOTE-101",
                    record_type="draft_note",
                    title="Q4 Invoice Reconciliation Draft",
                    is_deleted=False,
                ),
                DemoWorkspaceRecord(
                    record_id="EXP-202",
                    record_type="temp_export",
                    title="Temporary Billing CSV Export",
                    is_deleted=False,
                ),
            ]
        )

    if not db.get(Agent, "finance-assistant"):
        db.add(
            Agent(
                id="finance-assistant",
                name="Finance Assistant",
                description="Reads invoices, queries customer summaries, and sends internal billing notices.",
                status="active",
                allowed_tools_ceiling=["read_invoice", "query_customers", "send_email"],
                default_constraints={
                    "send_email": {"allowed_domains": ["company.local", "test.local"]},
                    "issue_refund": {"max_amount_cents": 50000},
                },
            )
        )

    db.commit()
