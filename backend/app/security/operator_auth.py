import base64
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import hmac
import json
import threading
import time
from typing import Literal
from uuid import uuid4

from fastapi import Cookie, Depends, Header, HTTPException, status

from app.config import Settings, get_settings

SESSION_COOKIE_NAME = "aegisthra_session"
OPERATOR_SESSION_TTL_SECONDS = 86_400  # 24 hours
DEMO_SESSION_TTL_SECONDS = 7_200       # 2 hours


@dataclass(frozen=True)
class SessionActor:
    """Authenticated control-plane caller resolved from Bearer key or HttpOnly cookie."""

    role: Literal["operator", "demo"]
    subject: str
    session_id: str


class DemoRateLimiter:
    """Thread-safe sliding window limiter for unprivileged demo sandbox LLM calls."""

    def __init__(self, max_requests: int, window_seconds: int = 600) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_consume(self, bucket_key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets[bucket_key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=(
                        f"Demo Sandbox LLM rate limit reached ({self.max_requests} runs per 10 minutes). "
                        "Sign in as Security Operator for unlimited runs."
                    ),
                )
            q.append(now)


def _derive_cookie_secret(settings: Settings) -> bytes:
    return hmac.new(
        settings.aegisthra_operator_key.encode("utf-8"),
        b"aegisthra-http-only-session-v1",
        hashlib.sha256,
    ).digest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding)


def create_session_token(
    role: Literal["operator", "demo"],
    settings: Settings,
    *,
    ttl_seconds: int | None = None,
) -> tuple[str, int]:
    """Create an HMAC-SHA256 signed session cookie value for operator or demo role."""
    ttl = ttl_seconds or (
        OPERATOR_SESSION_TTL_SECONDS if role == "operator" else DEMO_SESSION_TTL_SECONDS
    )
    now = int(time.time())
    payload = {
        "role": role,
        "sid": uuid4().hex[:16],
        "iat": now,
        "exp": now + ttl,
    }
    encoded = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(
        hmac.new(_derive_cookie_secret(settings), encoded.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{encoded}.{sig}", ttl


def verify_session_token(raw_cookie: str | None, settings: Settings) -> SessionActor | None:
    """Verify and decode an HttpOnly signed session cookie, returning None when invalid/expired."""
    if not isinstance(raw_cookie, str) or not raw_cookie or "." not in raw_cookie or len(raw_cookie) > 2048:
        return None
    try:
        encoded, presented_sig = raw_cookie.split(".", 1)
        expected_sig = _b64url_encode(
            hmac.new(
                _derive_cookie_secret(settings),
                encoded.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(presented_sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        role = payload.get("role")
        sid = str(payload.get("sid") or "")
        exp = int(payload.get("exp") or 0)
        if role not in ("operator", "demo") or not sid or exp <= int(time.time()):
            return None
        if role == "demo" and not settings.aegisthra_demo_mode_enabled:
            return None
        return SessionActor(
            role=role,
            subject="local-dev-operator" if role == "operator" else f"demo-visitor:{sid}",
            session_id=sid,
        )
    except Exception:
        return None


def resolve_actor(
    *,
    authorization: str | None = None,
    session_cookie: str | None = None,
    settings: Settings,
) -> SessionActor:
    """
    Resolve caller from either `Authorization: Bearer <key>` or valid `HttpOnly` cookie.
    """
    if isinstance(authorization, str):
        if not authorization.startswith("Bearer "):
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
        return SessionActor(role="operator", subject="local-dev-operator", session_id="bearer")

    actor = verify_session_token(session_cookie, settings)
    if actor is not None:
        return actor

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (sign in or start Demo Sandbox).",
    )


def require_operator(
    authorization: str | None = Header(default=None),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    settings: Settings = Depends(get_settings),
) -> str:
    """Backward-compatible operator dependency accepting Bearer token or operator cookie."""
    actor = resolve_actor(
        authorization=authorization,
        session_cookie=session_cookie,
        settings=settings,
    )
    if actor.role != "operator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operator sign-in required for this action; Demo Sandbox is restricted.",
        )
    return actor.subject
