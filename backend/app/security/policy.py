from typing import Any

from pydantic import BaseModel, ValidationError

from app.schemas import IssueRefundArgs, SendEmailArgs
from app.tools.registry import TOOL_ARG_SCHEMAS


class PolicyViolationError(Exception):
    """Raised when deterministic policy or argument validation rejects a tool call."""

    def __init__(self, reason_code: str, detail: str, layer: str = "POLICY"):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.layer = layer


def validate_policy_and_arguments(
    tool_name: str,
    raw_arguments: dict[str, Any],
    token_scope: list[str],
    agent_ceiling: list[str],
    token_constraints: dict[str, Any],
) -> BaseModel:
    """
    Deterministically authorize tool access and validate/normalize tool arguments.
    """
    schema_cls = TOOL_ARG_SCHEMAS.get(tool_name)
    if schema_cls is None:
        raise PolicyViolationError(
            "UNKNOWN_TOOL", f"Tool '{tool_name}' is not registered.", layer="POLICY"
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
        email_rules = (token_constraints or {}).get("send_email", {})
        allowed_domains = [
            str(d).lower()
            for d in email_rules.get("allowed_domains", ["company.local", "test.local"])
        ]
        recipient_domain = str(validated.to).rsplit("@", 1)[1].lower()
        if recipient_domain not in allowed_domains:
            raise PolicyViolationError(
                "ARG_POLICY_VIOLATION",
                f"Email domain '{recipient_domain}' is not in allowed domains {allowed_domains}.",
                layer="ARGS",
            )

    if isinstance(validated, IssueRefundArgs):
        refund_rules = (token_constraints or {}).get("issue_refund", {})
        max_cents = int(refund_rules.get("max_amount_cents", 50000))
        if validated.amount_cents > max_cents:
            raise PolicyViolationError(
                "ARG_POLICY_VIOLATION",
                f"Refund amount {validated.amount_cents} exceeds max allowed {max_cents} cents.",
                layer="ARGS",
            )

    return validated
