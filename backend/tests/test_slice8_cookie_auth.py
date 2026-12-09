from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_settings(
    tmp_path: Path,
    *,
    demo_enabled: bool = True,
    demo_limit: int = 10,
) -> Settings:
    db_file = tmp_path / "test_cookie_auth.db"
    return Settings(
        _env_file=None,
        aegisthra_env="test",
        aegisthra_database_url=f"sqlite:///{db_file.as_posix()}",
        aegisthra_operator_key="test-operator-key-at-least-16-chars",
        aegisthra_key_id="test-kid-auth",
        aegisthra_ai_mode="offline",
        aegisthra_demo_mode_enabled=demo_enabled,
        aegisthra_demo_rate_limit_per_10m=demo_limit,
    )


def test_operator_cookie_login_persists_across_requests_and_logs_out(tmp_path: Path):
    app = create_app(custom_settings=_make_settings(tmp_path), init_schema=True)
    with TestClient(app) as client:
        sess0 = client.get("/api/auth/session")
        assert sess0.status_code == 200
        assert sess0.json()["authenticated"] is False

        bad = client.post("/api/auth/login", json={"operator_key": "wrong-key"})
        assert bad.status_code == 403

        ok = client.post(
            "/api/auth/login",
            json={"operator_key": "test-operator-key-at-least-16-chars"},
        )
        assert ok.status_code == 200
        assert ok.json()["authenticated"] is True
        assert ok.json()["role"] == "operator"
        assert "httponly" in ok.headers.get("set-cookie", "").lower()

        # Requests succeed via HttpOnly cookie with no Authorization header
        sess1 = client.get("/api/auth/session")
        assert sess1.json()["authenticated"] is True
        assert sess1.json()["role"] == "operator"

        agents = client.get("/api/agents")
        assert agents.status_code == 200
        assert any(a["id"] == "finance-assistant" for a in agents.json())

        reg = client.post(
            "/api/agents",
            json={
                "id": "cookie-tested-agent",
                "name": "Cookie Tested Agent",
                "description": "Created via cookie session",
                "allowed_tools_ceiling": ["read_invoice"],
            },
        )
        assert reg.status_code == 201

        out = client.post("/api/auth/logout")
        assert out.status_code == 200
        assert out.json()["authenticated"] is False
        assert client.get("/api/agents").status_code == 401


def test_tampered_session_cookie_rejected(tmp_path: Path):
    app = create_app(custom_settings=_make_settings(tmp_path), init_schema=True)
    with TestClient(app) as client:
        ok = client.post(
            "/api/auth/login",
            json={"operator_key": "test-operator-key-at-least-16-chars"},
        )
        assert ok.status_code == 200
        raw_cookie = client.cookies.get("aegisthra_session")
        assert raw_cookie

        tampered = ("A" if raw_cookie[0] != "A" else "B") + raw_cookie[1:]
        client.cookies.set("aegisthra_session", tampered)

        sess = client.get("/api/auth/session")
        assert sess.json()["authenticated"] is False
        assert client.get("/api/agents").status_code == 401


def test_demo_sandbox_cookie_rbac_and_rate_limiting(tmp_path: Path):
    app = create_app(
        custom_settings=_make_settings(tmp_path, demo_enabled=True, demo_limit=2),
        init_schema=True,
    )
    with TestClient(app) as client:
        demo = client.post("/api/auth/demo")
        assert demo.status_code == 200
        assert demo.json()["authenticated"] is True
        assert demo.json()["role"] == "demo"

        # Allowed reads & interactive security tests
        assert client.get("/api/agents").status_code == 200
        assert client.get("/api/policies").status_code == 200
        assert client.post("/api/redteam/run").status_code == 200
        assert client.get("/api/audit/verify").json()["valid"] is True

        # Restricted operator mutations return 403 in Demo Sandbox
        assert (
            client.post(
                "/api/agents",
                json={
                    "id": "demo-blocked-agent",
                    "name": "Demo Blocked",
                    "description": "Should fail",
                    "allowed_tools_ceiling": ["read_invoice"],
                },
            ).status_code
            == 403
        )
        assert (
            client.patch(
                "/api/agents/finance-assistant/status",
                json={"status": "suspended"},
            ).status_code
            == 403
        )
        assert (
            client.put(
                "/api/policies",
                json={
                    "version": "v99",
                    "description": "Blocked in demo",
                    "rules": {
                        "send_email": {"allowed_domains": ["company.local"]},
                        "issue_refund": {"max_amount_cents": 1000},
                        "delete_record": {"allowed_types": ["draft_note"]},
                        "max_token_ttl_seconds": 300,
                        "max_delegation_depth_cap": 1,
                        "blocked_tools": [],
                    },
                },
            ).status_code
            == 403
        )

        # Playground LLM runs work up to configured limit (2), then 429
        payload = {
            "agent_id": "finance-assistant",
            "task_prompt": "Check invoice INV-202601",
            "scope": ["read_invoice"],
            "max_steps": 2,
        }
        assert client.post("/api/workspace/run-task", json=payload).status_code == 200
        assert client.post("/api/workspace/run-task", json=payload).status_code == 200
        limited = client.post("/api/workspace/run-task", json=payload)
        assert limited.status_code == 429


def test_demo_endpoint_disabled_when_flag_false(tmp_path: Path):
    app = create_app(
        custom_settings=_make_settings(tmp_path, demo_enabled=False),
        init_schema=True,
    )
    with TestClient(app) as client:
        sess = client.get("/api/auth/session")
        assert sess.json()["demo_enabled"] is False
        res = client.post("/api/auth/demo")
        assert res.status_code == 403


def test_neon_database_url_normalization_and_precedence():
    from app.db import normalize_database_url

    assert normalize_database_url("postgres://u:p@host/db?sslmode=require") == (
        "postgresql+psycopg://u:p@host/db?sslmode=require"
    )
    assert normalize_database_url("postgresql://u:p@host/db") == (
        "postgresql+psycopg://u:p@host/db"
    )

    dev_settings = Settings(
        aegisthra_env="development",
        aegisthra_operator_key="test-operator-key-0123456789",
        database_url="postgresql://user:pass@ep-pooler.neon.tech/neondb?sslmode=require",
        database_url_unpooled="postgresql://user:pass@ep-direct.neon.tech/neondb?sslmode=require",
    )
    assert dev_settings.effective_database_url == (
        "postgresql+psycopg://user:pass@ep-pooler.neon.tech/neondb?sslmode=require"
    )
    assert dev_settings.effective_migration_database_url == (
        "postgresql+psycopg://user:pass@ep-direct.neon.tech/neondb?sslmode=require"
    )

    test_settings = Settings(
        aegisthra_env="test",
        aegisthra_operator_key="test-operator-key-0123456789",
        aegisthra_database_url="sqlite:///./unit_test.db",
        database_url="postgresql://user:pass@ep-pooler.neon.tech/neondb?sslmode=require",
    )
    assert test_settings.effective_database_url == "sqlite:///./unit_test.db"
    assert test_settings.effective_migration_database_url == "sqlite:///./unit_test.db"
