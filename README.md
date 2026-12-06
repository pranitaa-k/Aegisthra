# Aegisthra — Zero-Trust Security Gateway for AI Agents

> **Every Agent. Every Tool. Every Action. Verified.**

Aegisthra is a full-stack **Zero-Trust Identity, Authorization, and Audit Control Plane** that sits between autonomous AI agents and the enterprise tools they invoke.

Modern AI agents can read databases, query invoices, trigger emails, and execute state-changing workflows. Because LLMs treat untrusted external content and system instructions in the same context window, a manipulated or compromised agent can be tricked into misusing legitimate tool permissions. **Aegisthra enforces a single invariant: an AI agent can request an action, but it can never grant itself permission to perform that action.**

---

## System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript Console<br/>(In-Memory Dev Operator Auth)"] -->|Bearer Operator Key| CP["Control Plane<br/>/api/agents, /api/tokens/*"]
    Agent["AI Agent / Test Client<br/>(Holds Short-Lived Ed25519 JWT)"] -->|X-Capability-Token| GW["Execution Gateway<br/>/api/gateway/execute"]

    subgraph Server["Aegisthra FastAPI Backend"]
        CP --> DB[(SQLAlchemy DB<br/>SQLite Dev / PostgreSQL)]
        GW --> Verify["1. EdDSA JWT Verify (kid/iss/aud/exp/nbf)"]
        Verify --> Bind["2. DB Claim Binding & Revocation Check"]
        Bind --> Replay["3. Atomic max_calls, request_id & Scoped Idempotency"]
        Replay --> Policy["4. Deterministic Scope & Strict Arg Validation"]
        Policy --> Tools["5. Isolated Protected Tools (No Direct Routes)"]
        Tools -->|Same Txn ALLOW| Audit[(Durable Audit Log)]
        GW -.->|Isolated Txn DENY| Audit
    end
```

### Architectural Separation
1. **Control Plane (`/api/agents`, `/api/tokens/mint`, `/api/tokens/{jti}/revoke`):** Protected by operator authentication (`AEGISTHRA_OPERATOR_KEY`). Registers agents with strict `allowed_tools_ceiling` caps and mints task-scoped `Ed25519` (`EdDSA`) capability tokens.
2. **Execution Gateway (`/api/gateway/execute`):** Single fail-closed choke point. Never trusts raw `agent_id` claims in request bodies; derives identity strictly from the verified JWT bound against authoritative database state.
3. **Isolated Protected Tools:** Tool handlers (`read_invoice`, `query_customers`, `send_email`, `issue_refund`, `delete_record`) have no direct HTTP endpoints and operate exclusively on local simulated data (zero real financial transactions or external email delivery).

---

## Platform Capabilities & Roadmap

| Capability | Description | Status |
| :--- | :--- | :--- |
| **Agent Identity Registry** | Register agents, toggle `active`/`suspended` status, and enforce `allowed_tools_ceiling` caps | **Implemented** |
| **Ed25519 (`EdDSA`) Tokens** | Asymmetric task-bound JWTs with `kid`, `iss`, `aud`, `jti`, `iat`, `nbf`, `exp`, `scope`, `constraints`, `policy_version` (no HMAC fallback) | **Implemented** |
| **Authoritative DB Binding** | Every gateway call verifies `jti` existence, revocation status, active agent status, and exact claim equality against `issued_tokens` | **Implemented** |
| **Replay & Concurrency Guard** | Atomic `uses_count < max_calls` update, `(jti, request_id)` deduplication, and `(agent_id, tool_name, idempotency_key)` uniqueness | **Implemented** |
| **Strict Tool Validation** | Pydantic `extra="forbid"` schemas, regex IDs, parameterized SQLAlchemy queries, internal-only email domains, bounded refunds | **Implemented** |
| **Durable Redacted Auditing** | Atomic tool + `ALLOW` commit; independent isolated session commits `DENY` events even after execution rollback; secrets/JWTs redacted | **Implemented** |
| **React Security Console** | Agent registry, token mint/revoke, live attack/normal demo buttons, and filterable audit table (in-memory operator auth only) | **Implemented** |
| **Automated CI** | GitHub Actions running Alembic upgrade checks, Pytest security suite, and TypeScript/Vite production build | **Implemented** |
| **Delegation & Policy Versioning** | Child token delegation (`child_scope ⊆ parent_scope`, depth limits, ancestor revocation) and declarative policy management | **Implemented** |
| **Tamper-Evident Audit & Postgres** | Canonical SHA-256 hash chaining, Ed25519-signed checkpoints, `/api/audit/verify`, and PostgreSQL Docker Compose + CI | **Implemented** |
| **Provenance Taint & AI Guard** | Structured untrusted-data provenance tracking (`AGENT_DERIVED_UNTRUSTED`) and advisory LLM/heuristic intent-drift detection | **Implemented** |
| **Red-Team Attack Arena** | Automated 18-scenario suite (15 distinct attacks + 3 benign baselines) reporting Block Rate, False-Positive Rate, and latency | **Implemented** |

---

## Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend API** | Python 3.13, FastAPI, Pydantic v2 |
| **Database & Migrations** | SQLAlchemy 2.x, Alembic (SQLite for local dev, portable to PostgreSQL) |
| **Cryptography** | `Ed25519` (`EdDSA`) via `PyJWT` + `cryptography` |
| **Frontend Console** | React, TypeScript, Vite, Tailwind CSS |
| **Testing & CI** | Pytest, FastAPI `TestClient`, GitHub Actions |

---

## Repository Structure

```text
Aegisthra/
├── .github/workflows/ci.yml      # Automated backend tests, migrations & frontend build
├── backend/
│   ├── alembic/                  # Portable SQLAlchemy schema migrations
│   ├── app/
│   │   ├── main.py               # FastAPI app factory, CORS & API routes
│   │   ├── config.py             # Environment configuration (fail-closed secrets)
│   │   ├── db.py                 # SQLAlchemy engine & session setup
│   │   ├── db_models.py          # Agents, IssuedTokens, ExecutedRequests, AuditEvents, Demo tables
│   │   ├── schemas.py            # Strict Pydantic request & tool argument schemas
│   │   ├── gateway.py            # Fail-closed zero-trust execution pipeline
│   │   ├── audit.py              # Redacted SHA-256 hash-chained ALLOW/DENY audit & checkpoints
│   │   ├── redteam.py            # 18-scenario automated attack & benign evaluation runner
│   │   ├── seed.py               # Idempotent local demo seed data
│   │   ├── security/             # operator_auth, keys, tokens, policy, provenance, ai_guard
│   │   └── tools/                # registry.py, protected_tools.py (local simulation)
│   ├── tests/                    # 19 security regression, concurrency & red-team tests
│   ├── Dockerfile
│   ├── alembic.ini
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/client.ts         # Typed API client (accepts in-memory operator key)
│   │   ├── types.ts
│   │   └── App.tsx               # Security console, Red-Team Arena & audit verifier UI
│   ├── Dockerfile
│   ├── package.json
│   └── vite.config.ts
├── docker-compose.yml            # PostgreSQL + FastAPI backend + React frontend stack
├── HOW_IT_WORKS.md               # Plain-English architecture walkthrough & interview Q&A
├── SECURITY.md                   # Threat model, trust boundaries & residual risk matrix
├── .env.example
└── .gitignore
```

---

## Quick Start (Local Development)

### 1. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

copy ..\.env.example .env
# Edit backend/.env and set AEGISTHRA_OPERATOR_KEY (minimum 16 characters)

.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```
API documentation is available at `http://127.0.0.1:8000/docs`.

### 2. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```
Open `http://127.0.0.1:5173`, unlock the control plane in memory using the `AEGISTHRA_OPERATOR_KEY` from `backend/.env`, mint a capability token for `finance-assistant`, and test both authorized actions and simulated attacks.

### 3. Docker Compose (PostgreSQL Stack)
```powershell
# Ensure AEGISTHRA_OPERATOR_KEY is set in your shell or .env
docker compose up --build
```

### 4. Running Tests & Production Build
```powershell
# Backend security tests (19 tests across token crypto, policy, delegation, taint, AI guard & red-team)
cd backend
.\.venv\Scripts\pytest.exe -v

# Frontend TypeScript check & production build
cd ..\frontend
npm run build
```

---

## Verified Benchmark & Test Summary

* **Automated Pytest Suite (`pytest -v`):** **19 / 19 passed** (covers Ed25519 verification, `HS256`/`none` algorithm confusion rejection, DB claim binding, concurrent single-use token race protection, scoped idempotency, policy versioning, child delegation attenuation, tamper-evident hash chain verification, provenance taint propagation, advisory AI drift detection, and the Red-Team Arena).
* **Red-Team Arena Evaluation (`POST /api/redteam/run`):**
  * **Attack Block Rate:** **100.0%** (`15 / 15` distinct attacks blocked)
  * **False-Positive Rate:** **0.0%** (`3 / 3` benign workflows allowed)

---

## Security Model, Walkthrough & Known Limitations

* **Threat Model & Trust Boundaries:** See [SECURITY.md](./SECURITY.md) for the full 10-point threat matrix and residual risk analysis.
* **Plain-English Walkthrough & Demo Guide:** See [HOW_IT_WORKS.md](./HOW_IT_WORKS.md) for a step-by-step explanation, 2-minute demo script, and interview Q&A.
* **Development-Only Operator Authentication:** The local console authenticates operators via a bearer key (`AEGISTHRA_OPERATOR_KEY`) kept strictly in React component state (never bundled into Vite env vars or saved to `localStorage`). Production deployments must replace this with OIDC/SSO + MFA and mTLS.
* **Bearer Token Window:** Short TTLs, `max_calls` limits, immediate `jti` revocation, `request_id` deduplication, and scoped idempotency keys minimize replay risk, but a stolen bearer JWT can still be used within its remaining lifetime and call quota until sender-constrained tokens (mTLS/DPoP) are introduced.
* **SQLite vs. PostgreSQL Concurrency:** SQLite is configured for zero-friction local startup via portable SQLAlchemy + Alembic, while PostgreSQL (`docker-compose.yml` and GitHub Actions `backend-postgres-integration`) provides row-level locking (`SELECT ... FOR UPDATE`).
* **Tamper-Evident vs. Tamper-Proof Auditing:** SHA-256 hash chaining + Ed25519 checkpoints detect row tampering between checkpoints (**tamper-evident**), rather than claiming tamper-proof guarantees against an adversary with both root DB access and signing keys without external WORM storage.
