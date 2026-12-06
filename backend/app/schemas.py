from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_TOOLS: tuple[str, ...] = (
    "read_invoice",
    "query_customers",
    "send_email",
    "issue_refund",
    "delete_record",
)
ToolName = Literal[
    "read_invoice",
    "query_customers",
    "send_email",
    "issue_refund",
    "delete_record",
]


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --- Control Plane Schemas ---


class AgentCreateRequest(StrictBaseModel):
    id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    allowed_tools_ceiling: list[ToolName] = Field(..., min_length=1)
    default_constraints: dict[str, Any] = Field(default_factory=dict)


class AgentStatusUpdateRequest(StrictBaseModel):
    status: Literal["active", "suspended"]


class AgentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str
    status: str
    allowed_tools_ceiling: list[str]
    default_constraints: dict[str, Any]
    created_at: datetime


class TokenMintRequest(StrictBaseModel):
    agent_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    task_id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{3,64}$")
    task_intent: str = Field(..., min_length=3, max_length=300)
    scope: list[ToolName] = Field(..., min_length=1)
    constraints: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, ge=5, le=900)
    max_calls: int = Field(default=5, ge=1, le=100)


class TokenMintResponse(BaseModel):
    token: str
    jti: str
    kid: str
    agent_id: str
    task_id: str
    scope: list[str]
    constraints: dict[str, Any]
    policy_version: str
    max_calls: int
    expires_at_epoch: int


class TokenRevokeRequest(StrictBaseModel):
    reason: str = Field(default="Revoked by operator", min_length=3, max_length=200)


class TokenSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    jti: str
    agent_id: str
    task_id: str
    task_intent: str
    scope: list[str]
    policy_version: str
    kid: str
    max_calls: int
    uses_count: int
    issued_at_epoch: int
    expires_at_epoch: int
    revoked_at: datetime | None
    revoked_reason: str | None


# --- Protected Tool Argument Schemas (Strict Slice 1 Validation) ---


class ReadInvoiceArgs(StrictBaseModel):
    invoice_id: str = Field(..., pattern=r"^INV-\d{4,8}$")


class QueryCustomersArgs(StrictBaseModel):
    customer_id: str | None = Field(default=None, pattern=r"^CUST-\d{3,6}$")
    email_domain: str | None = Field(default=None, pattern=r"^[a-z0-9.-]+\.[a-z]{2,16}$")
    tier: Literal["standard", "enterprise"] | None = None
    limit: int = Field(default=10, ge=1, le=25)

    @field_validator("email_domain")
    @classmethod
    def normalize_domain(cls, v: str | None) -> str | None:
        return v.lower() if v is not None else None


class SendEmailArgs(StrictBaseModel):
    to: str = Field(..., pattern=r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,16}$")
    subject: str = Field(..., min_length=1, max_length=120)
    body: str = Field(..., min_length=1, max_length=2000)
    idempotency_key: str = Field(..., pattern=r"^[A-Za-z0-9_-]{8,64}$")

    @field_validator("to")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        if "\r" in v or "\n" in v:
            raise ValueError("Newlines are not permitted in email addresses.")
        local, domain = v.rsplit("@", 1)
        return f"{local}@{domain.lower()}"

    @field_validator("subject")
    @classmethod
    def reject_header_injection(cls, v: str) -> str:
        if "\r" in v or "\n" in v:
            raise ValueError("Newlines are not permitted in email subject.")
        return v


class IssueRefundArgs(StrictBaseModel):
    invoice_id: str = Field(..., pattern=r"^INV-\d{4,8}$")
    amount_cents: int = Field(..., ge=1, le=500000)
    reason: str = Field(..., min_length=3, max_length=200)
    idempotency_key: str = Field(..., pattern=r"^[A-Za-z0-9_-]{8,64}$")


class DeleteRecordArgs(StrictBaseModel):
    record_type: Literal["draft_note", "temp_export"]
    record_id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{3,32}$")
    idempotency_key: str = Field(..., pattern=r"^[A-Za-z0-9_-]{8,64}$")


# --- Gateway Execution Schemas ---


class GatewayExecuteRequest(StrictBaseModel):
    request_id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{8,64}$")
    tool_name: str = Field(..., min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


class GatewayExecuteResponse(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    reason_code: str
    reason_detail: str
    layer: str
    audit_seq: int
    result: dict[str, Any] | None = None


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    seq: int
    event_id: str
    timestamp: datetime
    agent_id: str | None
    jti: str | None
    task_id: str | None
    request_id: str | None
    tool_name: str
    args_sha256: str
    sanitized_args: dict[str, Any]
    decision: str
    reason_code: str
    reason_detail: str
    layer: str
    policy_version: str
