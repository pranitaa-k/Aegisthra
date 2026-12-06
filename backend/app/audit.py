import base64
from datetime import datetime, timezone
import hashlib
import json
import threading
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.db_models import AuditCheckpoint, AuditEvent
from app.security.keys import KeyRegistry

GENESIS_PREV_HASH = "0" * 64
_AUDIT_CHAIN_LOCK = threading.Lock()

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


def compute_audit_entry_hash(
    *,
    seq: int,
    prev_hash: str,
    event_id: str,
    timestamp_iso: str,
    agent_id: str | None,
    jti: str | None,
    task_id: str | None,
    request_id: str | None,
    tool_name: str,
    args_sha256: str,
    sanitized_args: dict[str, Any],
    decision: str,
    reason_code: str,
    reason_detail: str,
    layer: str,
    policy_version: str,
    provenance: list[str] | None = None,
    ai_assessment: dict[str, Any] | None = None,
) -> str:
    """Compute canonical SHA-256 hash over an audit event and its predecessor hash."""
    payload: dict[str, Any] = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event_id": event_id,
        "timestamp_iso": timestamp_iso,
        "agent_id": agent_id,
        "jti": jti,
        "task_id": task_id,
        "request_id": request_id,
        "tool_name": tool_name,
        "args_sha256": args_sha256,
        "sanitized_args": sanitized_args,
        "decision": decision,
        "reason_code": reason_code,
        "reason_detail": reason_detail,
        "layer": layer,
        "policy_version": policy_version,
    }
    if provenance:
        payload["provenance"] = provenance
    if ai_assessment is not None:
        payload["ai_assessment"] = ai_assessment
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _acquire_pg_advisory_lock_if_postgres(db: Session) -> None:
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(7249101)"))


def _append_hash_chained_event(
    db: Session,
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
    provenance: list[str] | None = None,
    ai_assessment: dict[str, Any] | None = None,
) -> AuditEvent:
    _acquire_pg_advisory_lock_if_postgres(db)
    latest = db.execute(select(AuditEvent).order_by(desc(AuditEvent.seq)).limit(1)).scalar_one_or_none()
    prev_hash = latest.entry_hash if latest and latest.entry_hash else GENESIS_PREV_HASH

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    sanitized = sanitize_args(raw_args)
    args_hash = compute_args_sha256(raw_args)
    event_id = str(uuid4())
    tool_str = tool_name or "unknown"
    detail_str = reason_detail[:300]
    prov_list = list(provenance or [])

    row = AuditEvent(
        event_id=event_id,
        timestamp=now,
        timestamp_iso=now_iso,
        agent_id=agent_id,
        jti=jti,
        task_id=task_id,
        request_id=request_id,
        tool_name=tool_str,
        args_sha256=args_hash,
        sanitized_args=sanitized,
        decision=decision,
        reason_code=reason_code,
        reason_detail=detail_str,
        layer=layer,
        policy_version=policy_version,
        provenance=prov_list,
        ai_assessment=ai_assessment,
        prev_hash=prev_hash,
        entry_hash="",
    )
    db.add(row)
    db.flush()

    row.entry_hash = compute_audit_entry_hash(
        seq=row.seq,
        prev_hash=prev_hash,
        event_id=event_id,
        timestamp_iso=now_iso,
        agent_id=agent_id,
        jti=jti,
        task_id=task_id,
        request_id=request_id,
        tool_name=tool_str,
        args_sha256=args_hash,
        sanitized_args=sanitized,
        decision=decision,
        reason_code=reason_code,
        reason_detail=detail_str,
        layer=layer,
        policy_version=policy_version,
        provenance=prov_list,
        ai_assessment=ai_assessment,
    )
    db.flush()
    return row


def commit_allow_with_audit_chain(
    db: Session,
    *,
    agent_id: str,
    jti: str,
    task_id: str,
    request_id: str,
    tool_name: str,
    raw_args: dict[str, Any],
    policy_version: str,
    provenance: list[str] | None = None,
    ai_assessment: dict[str, Any] | None = None,
) -> AuditEvent:
    """
    Append an ALLOW audit record to the hash chain and commit tool side effects
    and audit persistence atomically under the chain lock.
    """
    with _AUDIT_CHAIN_LOCK:
        row = _append_hash_chained_event(
            db,
            agent_id=agent_id,
            jti=jti,
            task_id=task_id,
            request_id=request_id,
            tool_name=tool_name,
            raw_args=raw_args,
            decision="ALLOW",
            reason_code="AUTHORIZED",
            reason_detail="Identity, Ed25519 token, DB binding, replay, policy, and provenance passed.",
            layer="GATEWAY",
            policy_version=policy_version,
            provenance=provenance,
            ai_assessment=ai_assessment,
        )
        db.commit()
        db.refresh(row)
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
    provenance: list[str] | None = None,
    ai_assessment: dict[str, Any] | None = None,
) -> int:
    """
    Persist a DENY audit record in an independent session/transaction so rollback
    of the execution transaction never discards security denial logs.
    """
    with _AUDIT_CHAIN_LOCK:
        audit_db = session_factory()
        try:
            row = _append_hash_chained_event(
                audit_db,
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
                provenance=provenance,
                ai_assessment=ai_assessment,
            )
            audit_db.commit()
            audit_db.refresh(row)
            return row.seq
        finally:
            audit_db.close()


def _checkpoint_message(up_to_seq: int, root_entry_hash: str) -> bytes:
    return f"aegisthra-checkpoint:v1:{up_to_seq}:{root_entry_hash}".encode("utf-8")


def create_signed_checkpoint(db: Session, key_registry: KeyRegistry) -> AuditCheckpoint | None:
    """Sign an Ed25519 checkpoint over the latest audit sequence & hash."""
    with _AUDIT_CHAIN_LOCK:
        latest = db.execute(select(AuditEvent).order_by(desc(AuditEvent.seq)).limit(1)).scalar_one_or_none()
        if latest is None:
            return None
        msg = _checkpoint_message(latest.seq, latest.entry_hash)
        sig_bytes = key_registry.private_key.sign(msg)
        sig_b64 = base64.urlsafe_b64encode(sig_bytes).decode("ascii")
        cp = AuditCheckpoint(
            up_to_seq=latest.seq,
            root_entry_hash=latest.entry_hash,
            kid=key_registry.active_kid,
            ed25519_signature=sig_b64,
        )
        db.add(cp)
        db.commit()
        db.refresh(cp)
        return cp


def verify_audit_integrity(db: Session, key_registry: KeyRegistry) -> dict[str, Any]:
    """
    Verify sequence continuity, canonical SHA-256 hash chain, and Ed25519 checkpoints.

    Note: This provides tamper-evident detection against row alteration or deletion,
    not tamper-proof guarantees if an adversary controls both DB and signing keys.
    """
    events = list(db.execute(select(AuditEvent).order_by(AuditEvent.seq.asc())).scalars().all())
    checkpoints = list(db.execute(select(AuditCheckpoint).order_by(AuditCheckpoint.id.asc())).scalars().all())

    errors: list[str] = []
    expected_prev = GENESIS_PREV_HASH
    expected_seq = 1
    by_seq: dict[int, AuditEvent] = {}

    for ev in events:
        by_seq[ev.seq] = ev
        if ev.seq != expected_seq:
            errors.append(f"Sequence gap/mismatch: expected seq {expected_seq}, found {ev.seq}.")
        if ev.prev_hash != expected_prev:
            errors.append(f"Hash chain break at seq {ev.seq}: prev_hash mismatch.")
        recomputed = compute_audit_entry_hash(
            seq=ev.seq,
            prev_hash=ev.prev_hash,
            event_id=ev.event_id,
            timestamp_iso=ev.timestamp_iso,
            agent_id=ev.agent_id,
            jti=ev.jti,
            task_id=ev.task_id,
            request_id=ev.request_id,
            tool_name=ev.tool_name,
            args_sha256=ev.args_sha256,
            sanitized_args=ev.sanitized_args or {},
            decision=ev.decision,
            reason_code=ev.reason_code,
            reason_detail=ev.reason_detail,
            layer=ev.layer,
            policy_version=ev.policy_version,
            provenance=ev.provenance or [],
            ai_assessment=ev.ai_assessment,
        )
        if ev.entry_hash != recomputed:
            errors.append(f"Entry hash mismatch at seq {ev.seq}: canonical payload altered.")
        expected_prev = ev.entry_hash
        expected_seq = ev.seq + 1

    verified_checkpoints = 0
    for cp in checkpoints:
        target_ev = by_seq.get(cp.up_to_seq)
        if target_ev is None:
            errors.append(f"Checkpoint #{cp.id} references missing audit seq {cp.up_to_seq}.")
            continue
        if target_ev.entry_hash != cp.root_entry_hash:
            errors.append(
                f"Checkpoint #{cp.id} hash mismatch at seq {cp.up_to_seq}: audit history altered."
            )
            continue
        pub_key = key_registry.get_public_key(cp.kid)
        if pub_key is None:
            errors.append(f"Checkpoint #{cp.id} uses unknown kid '{cp.kid}'.")
            continue
        try:
            sig_bytes = base64.urlsafe_b64decode(cp.ed25519_signature.encode("ascii"))
            pub_key.verify(sig_bytes, _checkpoint_message(cp.up_to_seq, cp.root_entry_hash))
            verified_checkpoints += 1
        except (InvalidSignature, ValueError):
            errors.append(f"Checkpoint #{cp.id} failed Ed25519 signature verification.")

    latest = events[-1] if events else None
    return {
        "valid": len(errors) == 0,
        "total_events": len(events),
        "verified_checkpoints": verified_checkpoints,
        "latest_seq": latest.seq if latest else None,
        "latest_entry_hash": latest.entry_hash if latest else None,
        "tamper_model": "tamper-evident (SHA-256 hash chain + Ed25519 checkpoints)",
        "errors": errors,
    }
