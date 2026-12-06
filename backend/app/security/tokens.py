import time
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import jwt
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.config import Settings
from app.db_models import Agent, IssuedToken
from app.schemas import TokenMintRequest
from app.security.keys import KeyRegistry


class TokenValidationError(Exception):
    """Raised when a capability token fails cryptographic or claim validation."""

    def __init__(self, reason_code: str, detail: str, status_code: int = 401):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail
        self.status_code = status_code


def _merge_constraints(
    agent_defaults: dict[str, Any], requested: dict[str, Any]
) -> dict[str, Any]:
    """Merge agent default constraints with task-specific constraints without loosening caps."""
    merged: dict[str, Any] = {
        k: dict(v) if isinstance(v, dict) else v for k, v in (agent_defaults or {}).items()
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

    now = int(time.time())
    ttl = min(req.ttl_seconds, settings.aegisthra_max_token_ttl_seconds)
    exp = now + ttl
    max_calls = min(req.max_calls, settings.aegisthra_max_calls_cap)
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
        "policy_version": settings.aegisthra_policy_version,
        "delegation_depth": 0,
        "max_delegation_depth": 0,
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
        task_id=req.task_id,
        task_intent=req.task_intent,
        scope=requested_scope,
        constraints=constraints,
        policy_version=settings.aegisthra_policy_version,
        kid=kid,
        max_calls=max_calls,
        uses_count=0,
        delegation_depth=0,
        max_delegation_depth=0,
        issued_at_epoch=now,
        nbf_epoch=now,
        expires_at_epoch=exp,
    )
    db.add(token_row)
    db.commit()
    db.refresh(token_row)
    return encoded_jwt, token_row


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

    if claims.get("delegation_depth", 0) != 0 or claims.get("max_delegation_depth", 0) != 0:
        raise TokenValidationError(
            "DELEGATION_NOT_ENABLED",
            "Delegated tokens are not permitted in Slice 1.",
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
