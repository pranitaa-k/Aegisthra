from contextlib import asynccontextmanager
import os

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import Base, build_engine, build_session_factory, get_db_dependency
from app.db_models import Agent, AuditEvent, IssuedToken
from app.gateway import execute_gateway_request
from app.schemas import (
    ALLOWED_TOOLS,
    AgentCreateRequest,
    AgentResponse,
    AgentStatusUpdateRequest,
    AuditEventResponse,
    GatewayExecuteRequest,
    GatewayExecuteResponse,
    TokenMintRequest,
    TokenMintResponse,
    TokenRevokeRequest,
    TokenSummaryResponse,
)
from app.seed import seed_demo_data
from app.security.keys import build_key_registry
from app.security.operator_auth import require_operator
from app.security.tokens import TokenValidationError, mint_capability_token, revoke_token


def create_app(custom_settings: Settings | None = None, *, init_schema: bool = False) -> FastAPI:
    """Construct the Aegisthra FastAPI application."""
    settings = custom_settings or get_settings()
    engine = build_engine(settings.aegisthra_database_url)
    session_factory = build_session_factory(engine)
    key_registry = build_key_registry(settings)
    get_db = get_db_dependency(session_factory)

    def _operator_dep(authorization: str | None = Header(default=None)) -> str:
        return require_operator(authorization=authorization, settings=settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if init_schema or settings.aegisthra_env in ("development", "test"):
            Base.metadata.create_all(bind=engine)
        db = session_factory()
        try:
            seed_demo_data(db)
        finally:
            db.close()
        yield
        engine.dispose()

    app = FastAPI(
        title="Aegisthra Zero-Trust AI Agent Gateway",
        version="0.1.0-slice1",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Capability-Token"],
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.key_registry = key_registry

    @app.get("/health")
    def health(db: Session = Depends(get_db)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "db": "connected",
            "policy_version": settings.aegisthra_policy_version,
            "alg": "EdDSA",
            "kid": key_registry.active_kid,
        }

    @app.get("/api/tools")
    def list_tools(_op: str = Depends(_operator_dep)) -> dict[str, list[str]]:
        return {"tools": list(ALLOWED_TOOLS)}

    @app.get("/api/agents", response_model=list[AgentResponse])
    def list_agents(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[Agent]:
        return list(db.execute(select(Agent).order_by(Agent.created_at)).scalars().all())

    @app.post("/api/agents", response_model=AgentResponse, status_code=status.HTTP_201_CREATED)
    def register_agent(
        req: AgentCreateRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> Agent:
        if db.get(Agent, req.id) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent '{req.id}' already exists.",
            )
        agent = Agent(
            id=req.id,
            name=req.name,
            description=req.description,
            status="active",
            allowed_tools_ceiling=list(dict.fromkeys(req.allowed_tools_ceiling)),
            default_constraints=req.default_constraints,
        )
        db.add(agent)
        db.commit()
        db.refresh(agent)
        return agent

    @app.patch("/api/agents/{agent_id}/status", response_model=AgentResponse)
    def update_agent_status(
        agent_id: str,
        req: AgentStatusUpdateRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> Agent:
        agent = db.get(Agent, agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
        agent.status = req.status
        db.commit()
        db.refresh(agent)
        return agent

    @app.post("/api/tokens/mint", response_model=TokenMintResponse, status_code=status.HTTP_201_CREATED)
    def mint_token(
        req: TokenMintRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> TokenMintResponse:
        agent = db.get(Agent, req.agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail=f"Agent '{req.agent_id}' not found.")
        try:
            encoded_jwt, token_row = mint_capability_token(
                db=db,
                agent=agent,
                req=req,
                key_registry=key_registry,
                settings=settings,
            )
        except TokenValidationError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

        return TokenMintResponse(
            token=encoded_jwt,
            jti=token_row.jti,
            kid=token_row.kid,
            agent_id=token_row.agent_id,
            task_id=token_row.task_id,
            scope=token_row.scope,
            constraints=token_row.constraints,
            policy_version=token_row.policy_version,
            max_calls=token_row.max_calls,
            expires_at_epoch=token_row.expires_at_epoch,
        )

    @app.get("/api/tokens", response_model=list[TokenSummaryResponse])
    def list_tokens(
        limit: int = Query(default=25, ge=1, le=100),
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[IssuedToken]:
        stmt = select(IssuedToken).order_by(desc(IssuedToken.issued_at_epoch)).limit(limit)
        return list(db.execute(stmt).scalars().all())

    @app.post("/api/tokens/{jti}/revoke", response_model=TokenSummaryResponse)
    def revoke_token_endpoint(
        jti: str,
        req: TokenRevokeRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> IssuedToken:
        row = revoke_token(db, jti=jti, reason=req.reason)
        if row is None:
            raise HTTPException(status_code=404, detail=f"Token '{jti}' not found.")
        return row

    @app.post("/api/gateway/execute", response_model=GatewayExecuteResponse)
    def gateway_execute(
        req: GatewayExecuteRequest,
        x_capability_token: str | None = Header(default=None, alias="X-Capability-Token"),
    ):
        return execute_gateway_request(
            req=req,
            raw_token=x_capability_token,
            session_factory=session_factory,
            key_registry=key_registry,
            settings=settings,
        )

    @app.get("/api/audit", response_model=list[AuditEventResponse])
    def list_audit_events(
        limit: int = Query(default=50, ge=1, le=200),
        decision: str | None = Query(default=None),
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[AuditEvent]:
        stmt = select(AuditEvent).order_by(desc(AuditEvent.seq))
        if decision in ("ALLOW", "DENY"):
            stmt = stmt.where(AuditEvent.decision == decision)
        stmt = stmt.limit(limit)
        return list(db.execute(stmt).scalars().all())

    return app


if os.getenv("AEGISTHRA_SKIP_APP_INIT") != "1":
    app = create_app()
