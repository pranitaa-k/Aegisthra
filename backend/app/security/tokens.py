import time
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import jwt
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.config import Settings
from app.db_models import Agent, IssuedToken, Policy
from app.schemas import TokenDelegateRequest, TokenMintRequest
from app.security.keys import KeyRegistry


class TokenValidationError(Exception):
    """Raised when a capability token fails cryptographic or claim validation."""

    def __init__(self, reason_code: str, detail: str, status_code: int = 401):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.status_code = status_code


def _merge_constraints(
    base_constraints: dict[str, Any], requested: dict[str, Any]
) -> dict[str, Any]:
    """Merge base/parent constraints with requested constraints without ever loosening caps."""
    merged: dict[str, Any] = {
        k: dict(v) if isinstance(v, dict) else v for k, v in (base_constraints or {}).items()
    }
    for tool_name, tool_req in (requested or {}).items():
        if not isinstance(tool_req, dict):
            continue
        existing = merged.get(tool_name, {})
        if not isinstance(existing, dict):
            existing = {}

        updated = dict(existing)
        if tool_name == "issue_refund" and "max_amount_cents" in tool_req:
            req_cap = int(tool_req["max_amount_cents"])
            default_cap = int(existing.get("max_amount_cents", 50000))
            updated["max_amount_cents"] = min(req_cap, default_cap)
        elif tool_name == "send_email" and "allowed_domains" in tool_req:
            req_domains = {str(d).lower() for d in tool_req["allowed_domains"]}
            default_domains = {
                str(d).lower()
                for d in existing.get("allowed_domains", ["company.local", "test.local"])
            }
            updated["allowed_domains"] = sorted(req_domains & default_domains)
        else:
            updated.update(tool_req)
        merged[tool_name] = updated
    return merged


def mint_capability_token(
    db: Session,
    agent: Agent,
    req: TokenMintRequest,
    key_registry: KeyRegistry,
    settings: Settings,
    active_policy: Policy | None = None,
) -> tuple[str, IssuedToken]:
    """Mint an Ed25519 (EdDSA) task-scoped JWT and persist its authoritative DB record."""
    if agent.status != "active":
        raise TokenValidationError(
            "AGENT_SUSPENDED", f"Agent '{agent.id}' is not active.", status_code=403
        )

    ceiling = set(agent.allowed_tools_ceiling or [])
    requested_scope = list(dict.fromkeys(req.scope))
    disallowed = set(requested_scope) - ceiling
    if disallowed:
        raise TokenValidationError(
            "CEILING_EXCEEDED",
            f"Requested scope exceeds agent ceiling: {sorted(disallowed)}",
            status_code=403,
        )

    policy_ver = active_policy.version if active_policy else settings.aegisthra_policy_version
    policy_rules = (active_policy.rules_json or {}) if active_policy else {}
    blocked = set(policy_rules.get("blocked_tools") or [])
    if set(requested_scope) & blocked:
        raise TokenValidationError(
            "POLICY_BLOCKED_TOOL",
            f"Requested scope includes policy-blocked tools: {sorted(set(requested_scope) & blocked)}",
            status_code=403,
        )

    now = int(time.time())
    policy_ttl_cap = int(policy_rules.get("max_token_ttl_seconds", settings.aegisthra_max_token_ttl_seconds))
    ttl = min(req.ttl_seconds, settings.aegisthra_max_token_ttl_seconds, policy_ttl_cap)
    exp = now + ttl
    max_calls = min(req.max_calls, settings.aegisthra_max_calls_cap)
    policy_depth_cap = int(policy_rules.get("max_delegation_depth_cap", 3))
    max_del_depth = min(req.max_delegation_depth, policy_depth_cap)
    jti = str(uuid4())
    kid = key_registry.active_kid
    constraints = _merge_constraints(agent.default_constraints or {}, req.constraints)

    payload: dict[str, Any] = {
        "iss": settings.aegisthra_issuer,
        "sub": agent.id,
        "aud": settings.aegisthra_audience,
        "jti": jti,
        "iat": now,
        "nbf": now,
        "exp": exp,
        "task_id": req.task_id,
        "task_intent": req.task_intent,
        "scope": requested_scope,
        "constraints": constraints,
        "policy_version": policy_ver,
        "delegation_depth": 0,
        "max_delegation_depth": max_del_depth,
        "parent_jti": None,
    }

    encoded_jwt = jwt.encode(
        payload,
        key_registry.private_key,
        algorithm="EdDSA",
        headers={"kid": kid, "typ": "JWT"},
    )

    token_row = IssuedToken(
        jti=jti,
        agent_id=agent.id,
        parent_jti=None,
        task_id=req.task_id,
        task_intent=req.task_intent,
        scope=requested_scope,
        constraints=constraints,
        policy_version=policy_ver,
        kid=kid,
        max_calls=max_calls,
        uses_count=0,
        delegation_depth=0,
        max_delegation_depth=max_del_depth,
        issued_at_epoch=now,
        nbf_epoch=now,
        expires_at_epoch=exp,
    )
    db.add(token_row)
    db.commit()
    db.refresh(token_row)
    return encoded_jwt, token_row


def check_ancestor_chain_active(db: Session, token_row: IssuedToken) -> tuple[bool, str | None]:
    """Verify no ancestor token is revoked/expired and no ancestor agent is suspended."""
    now = int(time.time())
    visited: set[str] = {token_row.jti}
    current_parent_jti = token_row.parent_jti
    hops = 0
    while current_parent_jti:
        if current_parent_jti in visited or hops >= 5:
            return False, "Invalid or cyclic delegation chain."
        visited.add(current_parent_jti)
        parent = db.get(IssuedToken, current_parent_jti)
        if parent is None:
            return False, "Parent token record missing."
        if parent.revoked_at is not None:
            return False, f"Ancestor token '{parent.jti}' has been revoked."
        if parent.expires_at_epoch <= now:
            return False, f"Ancestor token '{parent.jti}' has expired."
        parent_agent = db.get(Agent, parent.agent_id)
        if parent_agent is None or parent_agent.status != "active":
            return False, f"Ancestor agent '{parent.agent_id}' is suspended or missing."
        current_parent_jti = parent.parent_jti
        hops += 1
    return True, None


def delegate_capability_token(
    db: Session,
    parent_claims: dict[str, Any],
    req: TokenDelegateRequest,
    key_registry: KeyRegistry,
    settings: Settings,
    active_policy: Policy,
) -> tuple[str, IssuedToken]:
    """
    Delegate a strictly attenuated child Ed25519 capability token from an active parent token.
    """
    parent_jti = str(parent_claims["jti"])
    parent_row = db.get(IssuedToken, parent_jti)
    if parent_row is None:
        raise TokenValidationError("TOKEN_UNKNOWN", "Parent token JTI not found.", status_code=401)

    parent_agent = db.get(Agent, parent_row.agent_id)
    if parent_agent is None or parent_agent.status != "active":
        raise TokenValidationError(
            "AGENT_SUSPENDED", "Parent agent is missing or suspended.", status_code=403
        )

    now = int(time.time())
    if parent_row.revoked_at is not None:
        raise TokenValidationError("TOKEN_REVOKED", "Parent token has been revoked.", status_code=401)
    if parent_row.expires_at_epoch <= now:
        raise TokenValidationError("TOKEN_EXPIRED", "Parent token has expired.", status_code=401)
    if parent_row.policy_version != active_policy.version:
        raise TokenValidationError(
            "POLICY_VERSION_STALE",
            f"Parent token policy version '{parent_row.policy_version}' is no longer active.",
            status_code=403,
        )

    ancestors_ok, ancestor_err = check_ancestor_chain_active(db, parent_row)
    if not ancestors_ok:
        raise TokenValidationError("ANCESTOR_REVOKED", ancestor_err or "Ancestor invalid.", status_code=403)

    if parent_row.uses_count >= parent_row.max_calls:
        raise TokenValidationError(
            "CALL_LIMIT_EXCEEDED", "Parent token has exhausted its call budget.", status_code=403
        )

    if parent_row.delegation_depth >= parent_row.max_delegation_depth:
        raise TokenValidationError(
            "DELEGATION_DEPTH_EXCEEDED",
            "Parent token is not permitted to delegate further.",
            status_code=403,
        )

    child_agent = db.get(Agent, req.child_agent_id)
    if child_agent is None:
        raise TokenValidationError(
            "AGENT_UNKNOWN", f"Child agent '{req.child_agent_id}' not found.", status_code=404
        )
    if child_agent.status != "active":
        raise TokenValidationError(
            "AGENT_SUSPENDED", f"Child agent '{req.child_agent_id}' is suspended.", status_code=403
        )

    requested_scope = list(dict.fromkeys(req.scope))
    parent_scope = set(parent_row.scope or [])
    if not set(requested_scope).issubset(parent_scope):
        raise TokenValidationError(
            "DELEGATION_ESCALATION",
            f"Child scope {sorted(set(requested_scope) - parent_scope)} exceeds parent scope.",
            status_code=403,
        )

    child_ceiling = set(child_agent.allowed_tools_ceiling or [])
    if not set(requested_scope).issubset(child_ceiling):
        raise TokenValidationError(
            "CEILING_EXCEEDED",
            f"Child scope {sorted(set(requested_scope) - child_ceiling)} exceeds child agent ceiling.",
            status_code=403,
        )

    # Attenuate constraints, TTL, call limit, and delegation depth
    merged_base = _merge_constraints(parent_row.constraints or {}, child_agent.default_constraints or {})
    child_constraints = _merge_constraints(merged_base, req.constraints)

    child_exp = min(now + req.ttl_seconds, parent_row.expires_at_epoch)
    remaining_parent_calls = max(1, parent_row.max_calls - parent_row.uses_count)
    child_max_calls = min(req.max_calls, remaining_parent_calls)
    child_depth = parent_row.delegation_depth + 1
    child_max_depth = min(max(req.max_delegation_depth, child_depth), parent_row.max_delegation_depth)
    child_intent = req.task_intent or parent_row.task_intent

    child_jti = str(uuid4())
    kid = key_registry.active_kid

    payload: dict[str, Any] = {
        "iss": settings.aegisthra_issuer,
        "sub": child_agent.id,
        "aud": settings.aegisthra_audience,
        "jti": child_jti,
        "iat": now,
        "nbf": now,
        "exp": child_exp,
        "task_id": parent_row.task_id,
        "task_intent": child_intent,
        "scope": requested_scope,
        "constraints": child_constraints,
        "policy_version": active_policy.version,
        "delegation_depth": child_depth,
        "max_delegation_depth": child_max_depth,
        "parent_jti": parent_row.jti,
    }

    encoded_jwt = jwt.encode(
        payload,
        key_registry.private_key,
        algorithm="EdDSA",
        headers={"kid": kid, "typ": "JWT"},
    )

    child_row = IssuedToken(
        jti=child_jti,
        agent_id=child_agent.id,
        parent_jti=parent_row.jti,
        task_id=parent_row.task_id,
        task_intent=child_intent,
        scope=requested_scope,
        constraints=child_constraints,
        policy_version=active_policy.version,
        kid=kid,
        max_calls=child_max_calls,
        uses_count=0,
        delegation_depth=child_depth,
        max_delegation_depth=child_max_depth,
        accumulated_provenance=list(parent_row.accumulated_provenance or []),
        issued_at_epoch=now,
        nbf_epoch=now,
        expires_at_epoch=child_exp,
    )
    db.add(child_row)
    db.commit()
    db.refresh(child_row)
    return encoded_jwt, child_row


def verify_capability_jwt(
    raw_token: str,
    key_registry: KeyRegistry,
    settings: Settings,
) -> dict[str, Any]:
    """
    Strictly verify an Ed25519 (EdDSA) capability JWT without accepting HMAC/none.
    """
    if not raw_token or len(raw_token) > 8192:
        raise TokenValidationError("TOKEN_MISSING", "Missing or oversized capability token.")

    try:
        header = jwt.get_unverified_header(raw_token)
    except InvalidTokenError as exc:
        raise TokenValidationError("MALFORMED_TOKEN", f"Malformed JWT header: {exc}") from exc

    alg = header.get("alg")
    if alg != "EdDSA":
        raise TokenValidationError(
            "INVALID_ALGORITHM",
            f"Unsupported JWT algorithm '{alg}'; only EdDSA is permitted.",
        )

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise TokenValidationError("MISSING_KID", "Token header missing key ID (kid).")

    public_key = key_registry.get_public_key(kid)
    if public_key is None:
        raise TokenValidationError("UNKNOWN_KID", f"Unknown signing key ID '{kid}'.")

    required_claims = [
        "iss",
        "sub",
        "aud",
        "jti",
        "iat",
        "nbf",
        "exp",
        "task_id",
        "task_intent",
        "scope",
        "constraints",
        "policy_version",
    ]
    try:
        claims = jwt.decode(
            raw_token,
            public_key,
            algorithms=["EdDSA"],
            audience=settings.aegisthra_audience,
            issuer=settings.aegisthra_issuer,
            options={"require": required_claims},
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenValidationError("TOKEN_EXPIRED", "Capability token has expired.") from exc
    except jwt.ImmatureSignatureError as exc:
        raise TokenValidationError(
            "TOKEN_NOT_YET_VALID", "Capability token is not valid yet (nbf/iat)."
        ) from exc
    except jwt.InvalidAudienceError as exc:
        raise TokenValidationError("INVALID_AUDIENCE", "Token audience mismatch.") from exc
    except jwt.InvalidIssuerError as exc:
        raise TokenValidationError("INVALID_ISSUER", "Token issuer mismatch.") from exc
    except InvalidTokenError as exc:
        raise TokenValidationError("INVALID_SIGNATURE", f"Token verification failed: {exc}") from exc

    now = int(time.time())
    if int(claims["iat"]) > now + 5:
        raise TokenValidationError("FUTURE_IAT", "Token issued-at timestamp is in the future.")

    depth = claims.get("delegation_depth", 0)
    max_depth = claims.get("max_delegation_depth", 0)
    if not isinstance(depth, int) or not isinstance(max_depth, int) or depth < 0 or depth > max_depth:
        raise TokenValidationError(
            "DELEGATION_DEPTH_EXCEEDED",
            "Token delegation depth is invalid or exceeds max_delegation_depth.",
            status_code=403,
        )
    if depth > 0 and not claims.get("parent_jti"):
        raise TokenValidationError(
            "INVALID_DELEGATION",
            "Delegated token is missing parent_jti claim.",
            status_code=403,
        )

    return claims


def revoke_token(db: Session, jti: str, reason: str) -> IssuedToken | None:
    token_row = db.get(IssuedToken, jti)
    if token_row is None:
        return None
    if token_row.revoked_at is None:
        token_row.revoked_at = datetime.now(timezone.utc)
        token_row.revoked_reason = reason
        db.commit()
        db.refresh(token_row)
    return token_row
