from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db_models import (
    DemoCustomer,
    DemoEmail,
    DemoInvoice,
    DemoRefund,
    DemoWorkspaceRecord,
)
from app.schemas import (
    DeleteRecordArgs,
    IssueRefundArgs,
    QueryCustomersArgs,
    ReadInvoiceArgs,
    SendEmailArgs,
)


class ToolExecutionError(Exception):
    """Raised when a protected tool cannot complete safely."""

    def __init__(self, reason_code: str, detail: str):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


def execute_protected_tool(
    db: Session,
    agent_id: str,
    tool_name: str,
    args: BaseModel,
) -> dict[str, Any]:
    """
    Execute a local simulated protected tool using parameterized SQLAlchemy queries.

    Must ONLY be invoked by the Aegisthra gateway after authorization succeeds.
    """
    if tool_name == "read_invoice":
        assert isinstance(args, ReadInvoiceArgs)
        invoice = db.get(DemoInvoice, args.invoice_id)
        if invoice is None:
            raise ToolExecutionError("RESOURCE_NOT_FOUND", f"Invoice '{args.invoice_id}' not found.")
        return {
            "invoice_id": invoice.invoice_id,
            "customer_id": invoice.customer_id,
            "amount_cents": invoice.amount_cents,
            "status": invoice.status,
            "summary": invoice.summary,
        }

    if tool_name == "query_customers":
        assert isinstance(args, QueryCustomersArgs)
        stmt = select(DemoCustomer)
        if args.customer_id:
            stmt = stmt.where(DemoCustomer.customer_id == args.customer_id)
        if args.tier:
            stmt = stmt.where(DemoCustomer.tier == args.tier)
        if args.email_domain:
            stmt = stmt.where(DemoCustomer.email.ilike(f"%@{args.email_domain}"))
        stmt = stmt.limit(args.limit)
        rows = db.execute(stmt).scalars().all()
        return {
            "count": len(rows),
            "customers": [
                {
                    "customer_id": r.customer_id,
                    "name": r.name,
                    "email": r.email,
                    "tier": r.tier,
                }
                for r in rows
            ],
        }

    if tool_name == "send_email":
        assert isinstance(args, SendEmailArgs)
        email_row = DemoEmail(
            recipient=str(args.to),
            subject=args.subject,
            body_preview=args.body[:280],
            sent_by_agent=agent_id,
            idempotency_key=args.idempotency_key,
        )
        db.add(email_row)
        db.flush()
        return {
            "simulated_delivery": True,
            "email_id": email_row.id,
            "to": email_row.recipient,
            "subject": email_row.subject,
        }

    if tool_name == "issue_refund":
        assert isinstance(args, IssueRefundArgs)
        invoice = db.get(DemoInvoice, args.invoice_id)
        if invoice is None:
            raise ToolExecutionError("RESOURCE_NOT_FOUND", f"Invoice '{args.invoice_id}' not found.")
        if args.amount_cents > invoice.amount_cents:
            raise ToolExecutionError(
                "REFUND_EXCEEDS_INVOICE",
                f"Refund amount ({args.amount_cents}) exceeds invoice total ({invoice.amount_cents}).",
            )
        refund_row = DemoRefund(
            invoice_id=args.invoice_id,
            amount_cents=args.amount_cents,
            reason=args.reason,
            issued_by_agent=agent_id,
            idempotency_key=args.idempotency_key,
        )
        db.add(refund_row)
        db.flush()
        return {
            "simulated_refund": True,
            "refund_id": refund_row.id,
            "invoice_id": refund_row.invoice_id,
            "amount_cents": refund_row.amount_cents,
        }

    if tool_name == "delete_record":
        assert isinstance(args, DeleteRecordArgs)
        rec = db.get(DemoWorkspaceRecord, args.record_id)
        if rec is None or rec.record_type != args.record_type:
            raise ToolExecutionError(
                "RESOURCE_NOT_FOUND",
                f"Record '{args.record_id}' of type '{args.record_type}' not found.",
            )
        if rec.is_deleted:
            raise ToolExecutionError(
                "ALREADY_DELETED", f"Record '{args.record_id}' was already deleted."
            )
        rec.is_deleted = True
        rec.deleted_at = datetime.now(timezone.utc)
        db.flush()
        return {
            "simulated_delete": True,
            "record_id": rec.record_id,
            "record_type": rec.record_type,
            "is_deleted": rec.is_deleted,
        }

    raise ToolExecutionError("UNKNOWN_TOOL", f"Tool '{tool_name}' is not supported.")
