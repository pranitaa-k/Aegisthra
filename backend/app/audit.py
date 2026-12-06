import hashlib
import json
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from app.db_models import AuditEvent

REDACTED_KEYS = {
    "token",
    "jwt",
    "secret",
    "password",
    "authorization",
    "private_key",
    "x-capability-token",
}


def compute_args_sha256(raw_args: dict[str, Any]) -> str:
    canonical = json.dumps(raw_args or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sanitize_args(raw_args: dict[str, Any]) -> dict[str, Any]:
    """Redact secret-like fields and bound value lengths before audit persistence."""
    cleaned: dict[str, Any] = {}
    for key, value in (raw_args or {}).items():
        key_str = str(key)
        if key_str.lower() in REDACTED_KEYS or "token" in key_str.lower() or "secret" in key_str.lower():
            cleaned[key_str] = "[REDACTED]"
        elif isinstance(value, str):
            cleaned[key_str] = value if len(value) <= 120 else f"{value[:80]}...[truncated:{len(value)}]"
        elif isinstance(value, dict):
            cleaned[key_str] = sanitize_args(value)
        else:
            cleaned[key_str] = value
    return cleaned


def _build_audit_event(
    *,
    agent_id: str | None,
    jti: str | None,
    task_id: str | None,
    request_id: str | None,
    tool_name: str,
    raw_args: dict[str, Any],
    decision: str,
    reason_code: str,
    reason_detail: str,
    layer: str,
    policy_version: str,
) -> AuditEvent:
    return AuditEvent(
        event_id=str(uuid4()),
        agent_id=agent_id,
        jti=jti,
        task_id=task_id,
        request_id=request_id,
        tool_name=tool_name or "unknown",
        args_sha256=compute_args_sha256(raw_args),
        sanitized_args=sanitize_args(raw_args),
        decision=decision,
        reason_code=reason_code,
        reason_detail=reason_detail[:300],
        layer=layer,
        policy_version=policy_version,
    )


def stage_allow_audit_in_txn(
    db: Session,
    *,
    agent_id: str,
    jti: str,
    task_id: str,
    request_id: str,
    tool_name: str,
    raw_args: dict[str, Any],
    policy_version: str,
) -> AuditEvent:
    """
    Stage an ALLOW audit record in the SAME transaction as tool execution so tool
    side effects and audit persistence commit atomically.
    """
    row = _build_audit_event(
        agent_id=agent_id,
        jti=jti,
        task_id=task_id,
        request_id=request_id,
        tool_name=tool_name,
        raw_args=raw_args,
        decision="ALLOW",
        reason_code="AUTHORIZED",
        reason_detail="Identity, Ed25519 token, DB binding, replay check, and argument policy passed.",
        layer="GATEWAY",
        policy_version=policy_version,
    )
    db.add(row)
    db.flush()
    return row


def record_deny_audit_isolated(
    session_factory: sessionmaker[Session],
    *,
    agent_id: str | None,
    jti: str | None,
    task_id: str | None,
    request_id: str | None,
    tool_name: str,
    raw_args: dict[str, Any],
    reason_code: str,
    reason_detail: str,
    layer: str,
    policy_version: str,
) -> int:
    """
    Persist a DENY audit record on an independent session/transaction so rollback
    of the execution transaction never discards security denial logs.
    """
    audit_db = session_factory()
    try:
        row = _build_audit_event(
            agent_id=agent_id,
            jti=jti,
            task_id=task_id,
            request_id=request_id,
            tool_name=tool_name,
            raw_args=raw_args,
            decision="DENY",
            reason_code=reason_code,
            reason_detail=reason_detail,
            layer=layer,
            policy_version=policy_version,
        )
        audit_db.add(row)
        audit_db.commit()
        audit_db.refresh(row)
        return row.seq
    finally:
        audit_db.close()
