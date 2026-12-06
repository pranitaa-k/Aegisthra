from pydantic import BaseModel

from app.schemas import (
    DeleteRecordArgs,
    IssueRefundArgs,
    QueryCustomersArgs,
    ReadInvoiceArgs,
    SendEmailArgs,
)

TOOL_ARG_SCHEMAS: dict[str, type[BaseModel]] = {
    "read_invoice": ReadInvoiceArgs,
    "query_customers": QueryCustomersArgs,
    "send_email": SendEmailArgs,
    "issue_refund": IssueRefundArgs,
    "delete_record": DeleteRecordArgs,
}
