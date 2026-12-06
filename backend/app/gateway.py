import time
from typing import Any

from fastapi.responses import JSONResponse
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.audit import commit_allow_with_audit_chain, record_deny_audit_isolated
from app.config import Settings
from app.db_models import Agent, ExecutedRequest, IssuedToken
from app.schemas import GatewayExecuteRequest, GatewayExecuteResponse
from app.security.ai_guard import evaluate_ai_intent_drift
from app.security.keys import KeyRegistry
from app.security.policy import (
    PolicyViolationError,
    get_active_policy,
    validate_policy_and_arguments,
)
from app.security.provenance import (
    ProvenanceViolationError,
    enforce_provenance_policy,
    propagate_provenance,
)
from app.security.tokens import (
    TokenValidationError,
    check_ancestor_chain_active,
    verify_capability_jwt,
)
from app.tools.protected_tools import ToolExecutionError, execute_protected_tool


def _deny_response(
    session_factory: sessionmaker[Session],
    *,
    status_code: int,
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
) -> JSONResponse:
    audit_seq = record_deny_audit_isolated(
        session_factory,
        agent_id=agent_id,
        jti=jti,
        task_id=task_id,
        request_id=request_id,
        tool_name=tool_name,
        raw_args=raw_args,
        reason_code=reason_code,
        reason_detail=reason_detail,
        layer=layer,
        policy_version=policy_version,
        provenance=provenance,
        ai_assessment=ai_assessment,
    )
    payload = GatewayExecuteResponse(
        decision="DENY",
        reason_code=reason_code,
        reason_detail=reason_detail,
        layer=layer,
        audit_seq=audit_seq,
        provenance=list(provenance or []),
        ai_assessment=ai_assessment,
        result=None,
    )
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def execute_gateway_request(
    *,
    req: GatewayExecuteRequest,
    raw_token: str | None,
    session_factory: sessionmaker[Session],
    key_registry: KeyRegistry,
    settings: Settings,
) -> JSONResponse:
    """
    Fail-closed zero-trust gateway pipeline.

    1. Verify Ed25519 (EdDSA) JWT signature and claims.
    2. Bind verified JWT claims to authoritative `issued_tokens`, `agents`, ancestor
       delegation chain, and active `policies` DB state.
    3. Enforce atomic `max_calls`, `request_id` deduplication, and scoped idempotency.
    4. Enforce deterministic policy rules and strict tool argument validation.
    5. Propagate provenance labels and enforce deterministic taint policy.
    6. Run advisory AI intent-drift assessment (can escalate to DENY, never override DENY).
    7. Execute local protected tool and commit hash-chained ALLOW audit atomically.
    """
    fallback_policy_ver = settings.aegisthra_policy_version

    if not raw_token:
        return _deny_response(
            session_factory,
            status_code=401,
            agent_id=None,
            jti=None,
            task_id=None,
            request_id=req.request_id,
            tool_name=req.tool_name,
            raw_args=req.arguments,
            reason_code="TOKEN_MISSING",
            reason_detail="X-Capability-Token header is required.",
            layer="TOKEN",
            policy_version=fallback_policy_ver,
        )

    try:
        claims = verify_capability_jwt(raw_token, key_registry, settings)
    except TokenValidationError as exc:
        return _deny_response(
            session_factory,
            status_code=exc.status_code,
            agent_id=None,
            jti=None,
            task_id=None,
            request_id=req.request_id,
            tool_name=req.tool_name,
            raw_args=req.arguments,
            reason_code=exc.reason_code,
            reason_detail=exc.detail,
            layer="TOKEN",
            policy_version=fallback_policy_ver,
        )

    claim_agent_id = str(claims["sub"])
    claim_jti = str(claims["jti"])
    claim_task_id = str(claims["task_id"])

    exec_db: Session = session_factory()
    policy_ver = fallback_policy_ver
    try:
        active_policy = get_active_policy(exec_db, fallback_policy_ver)
        policy_ver = active_policy.version

        token_stmt = select(IssuedToken).where(IssuedToken.jti == claim_jti).with_for_update()
        token_row = exec_db.execute(token_stmt).scalar_one_or_none()
        if token_row is None:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=401,
                agent_id=claim_agent_id,
                jti=claim_jti,
                task_id=claim_task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="TOKEN_UNKNOWN",
                reason_detail="Token JTI is not recognized by the control plane.",
                layer="TOKEN_DB",
                policy_version=policy_ver,
            )

        agent = exec_db.get(Agent, token_row.agent_id)
        if agent is None or agent.status != "active":
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=403,
                agent_id=claim_agent_id,
                jti=claim_jti,
                task_id=claim_task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="AGENT_SUSPENDED",
                reason_detail="Agent is missing or suspended in registry.",
                layer="TOKEN_DB",
                policy_version=policy_ver,
            )

        now = int(time.time())
        if token_row.revoked_at is not None:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=401,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="TOKEN_REVOKED",
                reason_detail=f"Token was revoked: {token_row.revoked_reason or 'revoked'}.",
                layer="TOKEN_DB",
                policy_version=policy_ver,
            )

        if token_row.expires_at_epoch <= now:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=401,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="TOKEN_EXPIRED",
                reason_detail="Authoritative token record has expired.",
                layer="TOKEN_DB",
                policy_version=policy_ver,
            )

        if token_row.parent_jti:
            ancestors_ok, ancestor_err = check_ancestor_chain_active(exec_db, token_row)
            if not ancestors_ok:
                exec_db.rollback()
                return _deny_response(
                    session_factory,
                    status_code=403,
                    agent_id=agent.id,
                    jti=token_row.jti,
                    task_id=token_row.task_id,
                    request_id=req.request_id,
                    tool_name=req.tool_name,
                    raw_args=req.arguments,
                    reason_code="ANCESTOR_REVOKED",
                    reason_detail=ancestor_err or "Delegation ancestor is revoked or invalid.",
                    layer="DELEGATION",
                    policy_version=policy_ver,
                )

        claims_match = (
            token_row.agent_id == claim_agent_id
            and token_row.task_id == claim_task_id
            and set(token_row.scope or []) == set(claims.get("scope") or [])
            and (token_row.constraints or {}) == (claims.get("constraints") or {})
            and int(token_row.expires_at_epoch) == int(claims["exp"])
            and token_row.delegation_depth == claims.get("delegation_depth", 0)
            and token_row.parent_jti == claims.get("parent_jti")
            and token_row.policy_version == claims.get("policy_version") == policy_ver
        )
        if not claims_match:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=403,
                agent_id=token_row.agent_id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="TOKEN_DB_MISMATCH",
                reason_detail="Token claims do not match authoritative database record or active policy version.",
                layer="TOKEN_DB",
                policy_version=policy_ver,
            )

        raw_idem = req.arguments.get("idempotency_key")
        idem_key = raw_idem.strip() if isinstance(raw_idem, str) and raw_idem.strip() else None

        exec_db.add(
            ExecutedRequest(
                jti=token_row.jti,
                agent_id=agent.id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                idempotency_key=idem_key,
            )
        )
        try:
            exec_db.flush()
        except IntegrityError:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=409,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="REPLAY_DETECTED",
                reason_detail="Duplicate request_id or scoped idempotency_key detected.",
                layer="REPLAY",
                policy_version=policy_ver,
            )

        inc_res = exec_db.execute(
            update(IssuedToken)
            .where(
                IssuedToken.jti == token_row.jti,
                IssuedToken.revoked_at.is_(None),
                IssuedToken.uses_count < IssuedToken.max_calls,
            )
            .values(uses_count=IssuedToken.uses_count + 1)
        )
        if inc_res.rowcount != 1:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=403,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code="CALL_LIMIT_EXCEEDED",
                reason_detail="Capability token has reached its maximum allowed calls.",
                layer="REPLAY",
                policy_version=policy_ver,
            )

        try:
            validated_args = validate_policy_and_arguments(
                tool_name=req.tool_name,
                raw_arguments=req.arguments,
                token_scope=token_row.scope,
                agent_ceiling=agent.allowed_tools_ceiling,
                token_constraints=token_row.constraints,
                policy_rules=active_policy.rules_json,
            )
        except PolicyViolationError as exc:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=403,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code=exc.reason_code,
                reason_detail=exc.detail,
                layer=exc.layer,
                policy_version=policy_ver,
            )

        # Deterministic provenance propagation & taint gate
        provenance_chain, is_tainted = propagate_provenance(
            token_row.accumulated_provenance, req.context_provenance
        )
        try:
            enforce_provenance_policy(
                tool_name=req.tool_name,
                provenance_chain=provenance_chain,
                is_tainted=is_tainted,
                policy_rules=active_policy.rules_json,
            )
        except ProvenanceViolationError as exc:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=403,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code=exc.reason_code,
                reason_detail=exc.detail,
                layer="TAINT",
                policy_version=policy_ver,
                provenance=provenance_chain,
            )

        # Advisory AI Intent-Drift Assessment (can escalate to DENY, never override DENY)
        ai_cfg = (active_policy.rules_json or {}).get("ai_guard") or {}
        ai_assessment_dict: dict[str, Any] | None = None
        if ai_cfg.get("enabled", True):
            assessment = evaluate_ai_intent_drift(
                settings=settings,
                task_intent=token_row.task_intent,
                tool_name=req.tool_name,
                arguments=req.arguments,
                context_excerpt=req.context_excerpt,
                is_tainted=is_tainted,
            )
            ai_assessment_dict = assessment.model_dump()
            drift_threshold = float(ai_cfg.get("drift_threshold", 0.75))
            if ai_cfg.get("block_on_drift", True) and assessment.risk_score >= drift_threshold:
                exec_db.rollback()
                return _deny_response(
                    session_factory,
                    status_code=403,
                    agent_id=agent.id,
                    jti=token_row.jti,
                    task_id=token_row.task_id,
                    request_id=req.request_id,
                    tool_name=req.tool_name,
                    raw_args=req.arguments,
                    reason_code="AI_INTENT_DRIFT",
                    reason_detail="; ".join(assessment.reasons) or "Semantic intent drift detected.",
                    layer="AI_GUARD",
                    policy_version=policy_ver,
                    provenance=provenance_chain,
                    ai_assessment=ai_assessment_dict,
                )

        # Persist propagated provenance onto token session when allowed
        token_row.accumulated_provenance = provenance_chain

        try:
            tool_result = execute_protected_tool(exec_db, agent.id, req.tool_name, validated_args)
        except ToolExecutionError as exc:
            exec_db.rollback()
            return _deny_response(
                session_factory,
                status_code=400,
                agent_id=agent.id,
                jti=token_row.jti,
                task_id=token_row.task_id,
                request_id=req.request_id,
                tool_name=req.tool_name,
                raw_args=req.arguments,
                reason_code=exc.reason_code,
                reason_detail=exc.detail,
                layer="TOOL",
                policy_version=policy_ver,
                provenance=provenance_chain,
                ai_assessment=ai_assessment_dict,
            )

        audit_row = commit_allow_with_audit_chain(
            exec_db,
            agent_id=agent.id,
            jti=token_row.jti,
            task_id=token_row.task_id,
            request_id=req.request_id,
            tool_name=req.tool_name,
            raw_args=req.arguments,
            policy_version=policy_ver,
            provenance=provenance_chain,
            ai_assessment=ai_assessment_dict,
        )

        payload = GatewayExecuteResponse(
            decision="ALLOW",
            reason_code="AUTHORIZED",
            reason_detail="Request verified and executed via Aegisthra gateway.",
            layer="GATEWAY",
            audit_seq=audit_row.seq,
            provenance=provenance_chain,
            ai_assessment=ai_assessment_dict,
            result=tool_result,
        )
        return JSONResponse(status_code=200, content=payload.model_dump())

    except Exception as exc:
        exec_db.rollback()
        return _deny_response(
            session_factory,
            status_code=500,
            agent_id=claim_agent_id,
            jti=claim_jti,
            task_id=claim_task_id,
            request_id=req.request_id,
            tool_name=req.tool_name,
            raw_args=req.arguments,
            reason_code="GATEWAY_INTERNAL_ERROR",
            reason_detail=f"Fail-closed gateway error: {type(exc).__name__}",
            layer="GATEWAY",
            policy_version=policy_ver,
        )
    finally:
        exec_db.close()
