from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db_models import Policy
from app.schemas import DeleteRecordArgs, IssueRefundArgs, PolicyUpsertRequest, SendEmailArgs
from app.seed import DEFAULT_V1_RULES
from app.tools.registry import TOOL_ARG_SCHEMAS


class PolicyViolationError(Exception):
    """Raised when deterministic policy or argument validation rejects a tool call."""

    def __init__(self, reason_code: str, detail: str, layer: str = "POLICY"):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.layer = layer


def get_active_policy(db: Session, fallback_version: str = "v1") -> Policy:
    """Return the currently active Policy record, ensuring fail-closed baseline defaults."""
    active = db.execute(select(Policy).where(Policy.is_active.is_(True))).scalar_one_or_none()
    if active is not None:
        return active
    fallback = db.get(Policy, fallback_version)
    if fallback is not None:
        return fallback
    return Policy(
        version=fallback_version,
        description="Fallback baseline policy",
        rules_json=DEFAULT_V1_RULES,
        is_active=True,
    )


def upsert_and_activate_policy(db: Session, req: PolicyUpsertRequest) -> Policy:
    """Create or update a declarative policy version and activate it atomically."""
    db.execute(update(Policy).values(is_active=False))
    existing = db.get(Policy, req.version)
    rules_dict = req.rules.model_dump()
    if existing is None:
        row = Policy(
            version=req.version,
            description=req.description,
            rules_json=rules_dict,
            is_active=True,
        )
        db.add(row)
    else:
        existing.description = req.description
        existing.rules_json = rules_dict
        existing.is_active = True
        row = existing
    db.commit()
    db.refresh(row)
    return row


def validate_policy_and_arguments(
    tool_name: str,
    raw_arguments: dict[str, Any],
    token_scope: list[str],
    agent_ceiling: list[str],
    token_constraints: dict[str, Any],
    policy_rules: dict[str, Any] | None = None,
) -> BaseModel:
    """
    Deterministically authorize tool access and validate/normalize tool arguments.

    Declarative policy rules always intersect/tighten with token constraints and
    agent ceilings — never loosen them.
    """
    schema_cls = TOOL_ARG_SCHEMAS.get(tool_name)
    if schema_cls is None:
        raise PolicyViolationError(
            "UNKNOWN_TOOL", f"Tool '{tool_name}' is not registered.", layer="POLICY"
        )

    rules = policy_rules or {}
    if tool_name in (rules.get("blocked_tools") or []):
        raise PolicyViolationError(
            "POLICY_BLOCKED_TOOL",
            f"Active policy blocks tool '{tool_name}'.",
            layer="POLICY",
        )

    if tool_name not in (agent_ceiling or []):
        raise PolicyViolationError(
            "CEILING_EXCEEDED",
            f"Tool '{tool_name}' is outside the agent's permitted ceiling.",
            layer="POLICY",
        )

    if tool_name not in (token_scope or []):
        raise PolicyViolationError(
            "SCOPE_DENIED",
            f"Capability token does not grant access to '{tool_name}'.",
            layer="POLICY",
        )

    try:
        validated = schema_cls.model_validate(raw_arguments)
    except ValidationError as exc:
        first_err = exc.errors()[0] if exc.errors() else {"msg": str(exc)}
        loc = ".".join(str(x) for x in first_err.get("loc", ()))
        msg = first_err.get("msg", "Invalid argument")
        raise PolicyViolationError(
            "SCHEMA_VALIDATION_FAILED",
            f"Argument validation failed ({loc or 'arguments'}): {msg}",
            layer="ARGS",
        ) from exc

    if isinstance(validated, SendEmailArgs):
        token_domains = {
            str(d).lower()
            for d in (token_constraints or {})
            .get("send_email", {})
            .get("allowed_domains", ["company.local", "test.local"])
        }
        policy_domains_raw = (rules.get("send_email") or {}).get("allowed_domains")
        if policy_domains_raw is not None:
            policy_domains = {str(d).lower() for d in policy_domains_raw}
            allowed_domains = sorted(token_domains & policy_domains)
        else:
            allowed_domains = sorted(token_domains)

        recipient_domain = str(validated.to).rsplit("@", 1)[1].lower()
        if recipient_domain not in allowed_domains:
            raise PolicyViolationError(
                "ARG_POLICY_VIOLATION",
                f"Email domain '{recipient_domain}' is not in allowed domains {allowed_domains}.",
                layer="ARGS",
            )

    if isinstance(validated, IssueRefundArgs):
        token_cap = int(
            (token_constraints or {}).get("issue_refund", {}).get("max_amount_cents", 50000)
        )
        policy_cap = int((rules.get("issue_refund") or {}).get("max_amount_cents", token_cap))
        effective_cap = min(token_cap, policy_cap)
        if validated.amount_cents > effective_cap:
            raise PolicyViolationError(
                "ARG_POLICY_VIOLATION",
                f"Refund amount {validated.amount_cents} exceeds max allowed {effective_cap} cents.",
                layer="ARGS",
            )

    if isinstance(validated, DeleteRecordArgs):
        allowed_types = (rules.get("delete_record") or {}).get(
            "allowed_types", ["draft_note", "temp_export"]
        )
        if validated.record_type not in allowed_types:
            raise PolicyViolationError(
                "ARG_POLICY_VIOLATION",
                f"Record type '{validated.record_type}' is not permitted by active policy.",
                layer="ARGS",
            )

    return validated
