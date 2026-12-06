import hmac

from fastapi import Depends, Header, HTTPException, status

from app.config import Settings, get_settings


def require_operator(
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> str:
    """
    Development-only operator authentication guard.

    Requires `Authorization: Bearer <AEGISTHRA_OPERATOR_KEY>` and compares using
    constant-time `hmac.compare_digest`. An AI agent ID alone never grants
    control-plane access. Production deployments must replace this with OIDC/mTLS.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Operator authentication required (Bearer token missing).",
        )

    presented = authorization[len("Bearer ") :].strip()
    if not presented or not hmac.compare_digest(
        presented.encode("utf-8"),
        settings.aegisthra_operator_key.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid operator credentials.",
        )

    return "local-dev-operator"
