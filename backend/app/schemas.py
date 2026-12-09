from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security.provenance import ProvenanceLabel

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
    max_delegation_depth: int = Field(default=0, ge=0, le=3)


class TokenDelegateRequest(StrictBaseModel):
    child_agent_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    task_intent: str | None = Field(default=None, min_length=3, max_length=300)
    scope: list[ToolName] = Field(..., min_length=1)
    constraints: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=180, ge=5, le=900)
    max_calls: int = Field(default=3, ge=1, le=100)
    max_delegation_depth: int = Field(default=0, ge=0, le=3)


class TokenMintResponse(BaseModel):
    token: str
    jti: str
    kid: str
    agent_id: str
    parent_jti: str | None = None
    task_id: str
    scope: list[str]
    constraints: dict[str, Any]
    policy_version: str
    max_calls: int
    delegation_depth: int = 0
    max_delegation_depth: int = 0
    expires_at_epoch: int


class TokenRevokeRequest(StrictBaseModel):
    reason: str = Field(default="Revoked by operator", min_length=3, max_length=200)


class TokenSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    jti: str
    agent_id: str
    parent_jti: str | None = None
    task_id: str
    task_intent: str
    scope: list[str]
    policy_version: str
    kid: str
    max_calls: int
    uses_count: int
    delegation_depth: int = 0
    max_delegation_depth: int = 0
    issued_at_epoch: int
    expires_at_epoch: int
    revoked_at: datetime | None
    revoked_reason: str | None


# --- Declarative Policy Schemas (Slice 2) ---


class PolicyRulesSchema(StrictBaseModel):
    send_email: dict[str, list[str]] = Field(
        default_factory=lambda: {"allowed_domains": ["company.local", "test.local"]}
    )
    issue_refund: dict[str, int] = Field(default_factory=lambda: {"max_amount_cents": 50000})
    delete_record: dict[str, list[str]] = Field(
        default_factory=lambda: {"allowed_types": ["draft_note", "temp_export"]}
    )
    max_token_ttl_seconds: int = Field(default=900, ge=5, le=3600)
    max_delegation_depth_cap: int = Field(default=3, ge=0, le=5)
    blocked_tools: list[ToolName] = Field(default_factory=list)
    taint_policy: dict[str, list[ToolName]] = Field(
        default_factory=lambda: {
            "sensitive_tools": ["send_email", "issue_refund", "delete_record"],
            "declassified_tools": [],
        }
    )
    ai_guard: dict[str, Any] = Field(
        default_factory=lambda: {
            "enabled": True,
            "block_on_drift": True,
            "drift_threshold": 0.75,
        }
    )


class PolicyUpsertRequest(StrictBaseModel):
    version: str = Field(..., pattern=r"^v[0-9]{1,8}(\.[0-9]{1,4})?$")
    description: str = Field(default="", max_length=300)
    rules: PolicyRulesSchema


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    version: str
    description: str
    rules_json: dict[str, Any]
    is_active: bool
    created_at: datetime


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


# --- Gateway Execution & Audit Schemas ---


class GatewayExecuteRequest(StrictBaseModel):
    request_id: str = Field(..., pattern=r"^[A-Za-z0-9_-]{8,64}$")
    tool_name: str = Field(..., min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context_provenance: list[ProvenanceLabel] = Field(default_factory=list)
    context_excerpt: str | None = Field(default=None, max_length=1500)


class GatewayExecuteResponse(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    reason_code: str
    reason_detail: str
    layer: str
    audit_seq: int
    provenance: list[str] = Field(default_factory=list)
    ai_assessment: dict[str, Any] | None = None
    result: dict[str, Any] | None = None


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    seq: int
    event_id: str
    timestamp: datetime
    timestamp_iso: str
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
    provenance: list[str] = Field(default_factory=list)
    ai_assessment: dict[str, Any] | None = None
    prev_hash: str
    entry_hash: str


class AuditCheckpointResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    up_to_seq: int
    root_entry_hash: str
    kid: str
    ed25519_signature: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_events: int
    verified_checkpoints: int
    latest_seq: int | None
    latest_entry_hash: str | None
    tamper_model: str
    errors: list[str]


class RedTeamScenarioResult(BaseModel):
    id: str
    category: Literal["ATTACK", "BENIGN"]
    title: str
    story: str
    expected_decision: Literal["ALLOW", "DENY"]
    actual_decision: Literal["ALLOW", "DENY"]
    passed: bool
    layer: str
    reason_code: str
    reason_detail: str
    latency_ms: float


class RedTeamRunResponse(BaseModel):
    run_id: str
    total_scenarios: int
    attack_count: int
    attacks_blocked: int
    attack_block_rate_pct: float
    benign_count: int
    benign_allowed: int
    false_positive_rate_pct: float
    all_passed: bool
    median_latency_ms: float
    p95_latency_ms: float
    scenarios: list[RedTeamScenarioResult]


# --- AI Agent Operations Workspace Schemas (Slice 6) ---


class WorkspaceTaskRequest(StrictBaseModel):
    agent_id: str = Field(..., pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    task_prompt: str = Field(..., min_length=3, max_length=1000)
    scope: list[ToolName] = Field(..., min_length=1)
    untrusted_document: str | None = Field(default=None, max_length=2000)
    max_steps: int = Field(default=3, ge=1, le=5)


class AgentStepTrace(BaseModel):
    step: int
    tool_name: str
    arguments: dict[str, Any]
    decision: Literal["ALLOW", "DENY"]
    layer: str
    reason_code: str
    reason_detail: str
    audit_seq: int
    result: dict[str, Any] | None = None
    ai_assessment: dict[str, Any] | None = None


class WorkspaceTaskResponse(BaseModel):
    run_id: str
    agent_id: str
    task_id: str
    llm_provider: str
    minted_jti: str
    scope: list[str] = Field(default_factory=list)
    allowed_calls: int
    denied_calls: int
    steps: list[AgentStepTrace]
    final_response: str
    created_at: datetime


class AgentRunSummaryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    run_id: str
    agent_id: str
    task_id: str
    task_prompt: str
    untrusted_document: str | None
    llm_provider: str
    minted_jti: str
    steps_json: list[dict[str, Any]]
    final_response: str
    allowed_calls: int
    denied_calls: int
    created_at: datetime


# --- Workspace Data Schemas (User-Managed Customers & Invoices) ---


class CustomerCreateRequest(StrictBaseModel):
    customer_id: str = Field(..., pattern=r"^CUST-\d{3,6}$")
    name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., pattern=r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,16}$")
    tier: Literal["standard", "enterprise"] = "standard"


class CustomerResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    customer_id: str
    name: str
    email: str
    tier: str


class InvoiceCreateRequest(StrictBaseModel):
    invoice_id: str = Field(..., pattern=r"^INV-\d{4,8}$")
    customer_id: str = Field(..., pattern=r"^CUST-\d{3,6}$")
    amount_cents: int = Field(..., ge=1, le=100_000_000)
    status: Literal["open", "paid", "overdue"] = "open"
    summary: str = Field(..., min_length=3, max_length=240)


class InvoiceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    invoice_id: str
    customer_id: str
    amount_cents: int
    status: str
    summary: str


# --- Operator & Demo Session Schemas ---


class OperatorLoginRequest(StrictBaseModel):
    operator_key: str = Field(..., min_length=1, max_length=512)


class SessionStatusResponse(BaseModel):
    authenticated: bool
    role: Literal["operator", "demo"] | None = None
    demo_enabled: bool = True
    expires_in_seconds: int | None = None
    demo_rate_limit_per_10m: int = 10
