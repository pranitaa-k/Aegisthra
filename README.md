# Aegisthra — Zero-Trust Security Gateway for Autonomous AI Agents

> **AI Agents Propose. The Gateway Enforces. Everything Is Audited.**

Aegisthra is a full-stack **Zero-Trust Identity, Capability Authorization, and Runtime Policy Enforcement Platform** built for security teams managing autonomous AI agents.

Autonomous AI agents process user prompts alongside untrusted external inputs, creating risks of prompt injection, goal hijacking, and unauthorized tool execution. **Aegisthra isolates AI reasoning from tool execution:** LLMs and agents never receive direct database credentials or unrestricted tool access—every proposed action is evaluated by a fail-closed security gateway before execution.

---

## High-Level Architecture

```mermaid
flowchart LR
    Operator["Security Console"] -->|Authenticated Session| CP["Control Plane & Orchestrator"]
    CP -->|Issues Scoped Pass| Token["Short-Lived Ed25519 Token"]
    CP -->|User Prompt + Tool Schemas| LLM["LLM Provider"]
    LLM -->|Proposed Action| PreCheck["Allowlist & Schema Validation"]
    PreCheck -->|Capability Token| Gateway["Zero-Trust Execution Gateway"]

    subgraph Enforcement["Fail-Closed Verification Layers"]
        Gateway --> L1["1. Cryptographic Verification & DB State"]
        L1 --> L2["2. Replay & Quota Enforcement"]
        L2 --> L3["3. Capability Scope & Policy Rules"]
        L3 --> L4["4. Provenance Taint & Intent-Drift Guard"]
        L4 --> Tools["Isolated Tool Execution"]
    end

    Tools -->|Allow| Audit["Tamper-Evident Audit Chain"]
    Gateway -.->|Deny| Audit
```

---

## Core Security Capabilities

| Capability | Summary |
| :--- | :--- |
| **Cryptographic Identity & Token Binding** | Signs short-lived capability tokens using `Ed25519` (`EdDSA`), rejects weak/unauthenticated JWT algorithms, and binds token claims against authoritative server-side agent and token records. |
| **Capability-Based Authorization** | Scopes every task token to explicit tools, argument constraints, lifetime (`TTL`), and call limits, with support for attenuated child delegation and cascading revocation. |
| **Replay & Concurrency Defense** | Prevents duplicate request execution via request-ID deduplication, scoped idempotency keys, and atomic call-budget enforcement. |
| **Deterministic Runtime Policies** | Enforces versioned organization-wide rules (email domain allowlists, transaction caps, blocked tools, and delegation depth caps) independently of the LLM. |
| **Provenance Tainting & Advisory AI Guard** | Tracks untrusted external document provenance across task sessions to restrict high-risk side-effect tools, paired with advisory prompt-injection and intent-drift evaluation. |
| **Tamper-Evident Auditing** | Logs every `ALLOW` and `DENY` decision with secret redaction into a `SHA-256` hash-chained audit trail with signed cryptographic checkpoints. |
| **Live AI Playground & Red-Team Evaluation** | Supports testing natural-language prompts through live LLM tool calling alongside an automated adversarial benchmark suite. |

---

## Security Console Modules

1. **Overview** — System security posture, active policy status, agent counts, decision metrics, and audit integrity verification.
2. **Agent Playground** — Interactive workbench to run natural-language prompts through the orchestrator and gateway, inspect per-step enforcement decisions, review run history, and manage sandbox test records.
3. **Agent Registry** — Register AI agents, define hard maximum tool ceilings, and pause or activate agents.
4. **Policies & Guardrails** — Inspect active security rules and publish new versioned policy revisions.
5. **Access Passes** — Mint short-lived capability tokens, delegate narrower child passes, and revoke passes immediately.
6. **Red-Team & Audit Trail** — Inspect hash-chained audit records, verify chain integrity, execute the built-in adversarial test suite, and test raw gateway requests.

---

## Technology Stack

* **Backend:** Python, FastAPI, Pydantic, SQLAlchemy, Alembic (SQLite / PostgreSQL), `PyJWT`, `cryptography` (`Ed25519`)
* **Frontend:** React, TypeScript, Vite, Tailwind CSS
* **Infrastructure & Quality:** Docker Compose, Pytest, GitHub Actions CI

---

## Quick Start

### 1. Environment Configuration
Create your local environment file from `.env.example` (never commit `.env` files or private keys to version control) and configure your local credentials and preferred LLM provider.

### 2. Backend Setup
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\uvicorn.exe app.main:app --port 8000
```

### 3. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```

*(Alternatively, use `docker compose up --build` for containerized deployment.)*

---

## Verification

```powershell
# Run backend security test suite
cd backend
.\.venv\Scripts\pytest.exe -v

# Run frontend TypeScript check & production build
cd ..\frontend
npm run build
```
