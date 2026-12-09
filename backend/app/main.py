from contextlib import asynccontextmanager
import os

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc, select, text
from sqlalchemy.orm import Session

from app.agent_runner import run_agent_workspace_task
from app.audit import create_signed_checkpoint, verify_audit_integrity
from app.config import Settings, get_settings
from app.db import Base, build_engine, build_session_factory, get_db_dependency
from app.db_models import (
    Agent,
    AgentRun,
    AuditCheckpoint,
    AuditEvent,
    DemoCustomer,
    DemoInvoice,
    IssuedToken,
    Policy,
)
from app.gateway import execute_gateway_request
from app.redteam import run_redteam_suite
from app.schemas import (
    ALLOWED_TOOLS,
    AgentCreateRequest,
    AgentResponse,
    AgentRunSummaryResponse,
    AgentStatusUpdateRequest,
    AuditCheckpointResponse,
    AuditEventResponse,
    AuditVerifyResponse,
    CustomerCreateRequest,
    CustomerResponse,
    GatewayExecuteRequest,
    GatewayExecuteResponse,
    InvoiceCreateRequest,
    InvoiceResponse,
    PolicyResponse,
    PolicyUpsertRequest,
    RedTeamRunResponse,
    TokenDelegateRequest,
    TokenMintRequest,
    TokenMintResponse,
    TokenRevokeRequest,
    TokenSummaryResponse,
    WorkspaceTaskRequest,
    WorkspaceTaskResponse,
)
from app.security.keys import build_key_registry
from app.security.operator_auth import require_operator
from app.security.policy import get_active_policy, upsert_and_activate_policy
from app.security.tokens import (
    TokenValidationError,
    delegate_capability_token,
    mint_capability_token,
    revoke_token,
    verify_capability_jwt,
)
from app.seed import seed_demo_data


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
        version="0.2.0-slice2",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Capability-Token"],
    )

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.key_registry = key_registry

    @app.get("/health")
    def health(db: Session = Depends(get_db)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        active = get_active_policy(db, settings.aegisthra_policy_version)
        ai_mode = settings.effective_ai_mode
        ai_model = settings.active_llm_model
        return {
            "status": "ok",
            "db": "connected",
            "policy_version": active.version,
            "alg": "EdDSA",
            "kid": key_registry.active_kid,
            "ai_mode": ai_mode,
            "ai_model": ai_model,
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

    @app.get("/api/policies", response_model=list[PolicyResponse])
    def list_policies(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[Policy]:
        return list(db.execute(select(Policy).order_by(desc(Policy.created_at))).scalars().all())

    @app.put("/api/policies", response_model=PolicyResponse)
    def upsert_policy(
        req: PolicyUpsertRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> Policy:
        return upsert_and_activate_policy(db, req)

    @app.post("/api/tokens/mint", response_model=TokenMintResponse, status_code=status.HTTP_201_CREATED)
    def mint_token(
        req: TokenMintRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> TokenMintResponse:
        agent = db.get(Agent, req.agent_id)
        if agent is None:
            raise HTTPException(status_code=404, detail=f"Agent '{req.agent_id}' not found.")
        active_policy = get_active_policy(db, settings.aegisthra_policy_version)
        try:
            encoded_jwt, token_row = mint_capability_token(
                db=db,
                agent=agent,
                req=req,
                key_registry=key_registry,
                settings=settings,
                active_policy=active_policy,
            )
        except TokenValidationError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

        return TokenMintResponse(
            token=encoded_jwt,
            jti=token_row.jti,
            kid=token_row.kid,
            agent_id=token_row.agent_id,
            parent_jti=token_row.parent_jti,
            task_id=token_row.task_id,
            scope=token_row.scope,
            constraints=token_row.constraints,
            policy_version=token_row.policy_version,
            max_calls=token_row.max_calls,
            delegation_depth=token_row.delegation_depth,
            max_delegation_depth=token_row.max_delegation_depth,
            expires_at_epoch=token_row.expires_at_epoch,
        )

    @app.post("/api/tokens/delegate", response_model=TokenMintResponse, status_code=status.HTTP_201_CREATED)
    def delegate_token(
        req: TokenDelegateRequest,
        x_capability_token: str | None = Header(default=None, alias="X-Capability-Token"),
        db: Session = Depends(get_db),
    ) -> TokenMintResponse:
        if not x_capability_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="X-Capability-Token header is required for delegation.",
            )
        active_policy = get_active_policy(db, settings.aegisthra_policy_version)
        try:
            parent_claims = verify_capability_jwt(x_capability_token, key_registry, settings)
            encoded_jwt, child_row = delegate_capability_token(
                db=db,
                parent_claims=parent_claims,
                req=req,
                key_registry=key_registry,
                settings=settings,
                active_policy=active_policy,
            )
        except TokenValidationError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

        return TokenMintResponse(
            token=encoded_jwt,
            jti=child_row.jti,
            kid=child_row.kid,
            agent_id=child_row.agent_id,
            parent_jti=child_row.parent_jti,
            task_id=child_row.task_id,
            scope=child_row.scope,
            constraints=child_row.constraints,
            policy_version=child_row.policy_version,
            max_calls=child_row.max_calls,
            delegation_depth=child_row.delegation_depth,
            max_delegation_depth=child_row.max_delegation_depth,
            expires_at_epoch=child_row.expires_at_epoch,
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

    @app.post("/api/audit/checkpoint", response_model=AuditCheckpointResponse, status_code=status.HTTP_201_CREATED)
    def sign_audit_checkpoint(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> AuditCheckpoint:
        cp = create_signed_checkpoint(db, key_registry)
        if cp is None:
            raise HTTPException(status_code=400, detail="No audit events available to checkpoint.")
        return cp

    @app.get("/api/audit/checkpoints", response_model=list[AuditCheckpointResponse])
    def list_checkpoints(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[AuditCheckpoint]:
        return list(db.execute(select(AuditCheckpoint).order_by(desc(AuditCheckpoint.id))).scalars().all())

    @app.get("/api/audit/verify", response_model=AuditVerifyResponse)
    def verify_audit(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> dict:
        return verify_audit_integrity(db, key_registry)

    @app.post("/api/redteam/run", response_model=RedTeamRunResponse)
    def run_redteam_arena(
        _op: str = Depends(_operator_dep),
    ) -> RedTeamRunResponse:
        return run_redteam_suite(
            session_factory=session_factory,
            key_registry=key_registry,
            settings=settings,
        )

    @app.post("/api/workspace/run-task", response_model=WorkspaceTaskResponse)
    def workspace_run_task(
        req: WorkspaceTaskRequest,
        _op: str = Depends(_operator_dep),
    ) -> WorkspaceTaskResponse:
        try:
            return run_agent_workspace_task(
                req=req,
                session_factory=session_factory,
                key_registry=key_registry,
                settings=settings,
            )
        except TokenValidationError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/workspace/runs", response_model=list[AgentRunSummaryResponse])
    def list_workspace_runs(
        limit: int = Query(default=20, ge=1, le=50),
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[AgentRun]:
        stmt = select(AgentRun).order_by(desc(AgentRun.created_at)).limit(limit)
        return list(db.execute(stmt).scalars().all())

    @app.get("/api/data/customers", response_model=list[CustomerResponse])
    def list_workspace_customers(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[DemoCustomer]:
        return list(db.execute(select(DemoCustomer).order_by(DemoCustomer.customer_id)).scalars().all())

    @app.post("/api/data/customers", response_model=CustomerResponse, status_code=status.HTTP_201_CREATED)
    def create_workspace_customer(
        req: CustomerCreateRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> DemoCustomer:
        if db.get(DemoCustomer, req.customer_id) is not None:
            raise HTTPException(status_code=409, detail=f"Customer '{req.customer_id}' already exists.")
        row = DemoCustomer(
            customer_id=req.customer_id,
            name=req.name,
            email=req.email.lower(),
            tier=req.tier,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row

    @app.get("/api/data/invoices", response_model=list[InvoiceResponse])
    def list_workspace_invoices(
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> list[DemoInvoice]:
        return list(db.execute(select(DemoInvoice).order_by(DemoInvoice.invoice_id)).scalars().all())

    @app.post("/api/data/invoices", response_model=InvoiceResponse, status_code=status.HTTP_201_CREATED)
    def create_workspace_invoice(
        req: InvoiceCreateRequest,
        _op: str = Depends(_operator_dep),
        db: Session = Depends(get_db),
    ) -> DemoInvoice:
        if db.get(DemoInvoice, req.invoice_id) is not None:
            raise HTTPException(status_code=409, detail=f"Invoice '{req.invoice_id}' already exists.")
        if db.get(DemoCustomer, req.customer_id) is None:
            raise HTTPException(status_code=404, detail=f"Customer '{req.customer_id}' not found.")
        row = DemoInvoice(
            invoice_id=req.invoice_id,
            customer_id=req.customer_id,
            amount_cents=req.amount_cents,
            status=req.status,
            summary=req.summary,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row

    return app


if os.getenv("AEGISTHRA_SKIP_APP_INIT") != "1":
    app = create_app()
