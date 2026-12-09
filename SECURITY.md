# Aegisthra Security Model & Threat Analysis

This document defines Aegisthra's **trust boundaries**, **security guarantees**, **mitigated threats**, and **known limitations**.

---

## 1. Core Security Invariant & Trust Boundaries

> **Core Invariant:** An AI agent can *request* an action, but it can **never grant itself permission**, bypass policy, or invoke protected tools directly.

### Trust Boundaries
1. **Untrusted / Semi-Trusted Caller Zone (Agents, Prompts, Browser UI):**
   - Agents only ever hold a short-lived `Ed25519` capability JWT (`X-Capability-Token`).
   - The React console authenticates via `HttpOnly`, `SameSite`, `Secure`-capable signed session cookies (`/api/auth/login` or optional rate-limited `/api/auth/demo`); no operator secret is compiled into the Vite bundle or stored in `localStorage`, `sessionStorage`, or persistent frontend state.
2. **Control Plane (`/api/agents`, `/api/policies`, `/api/tokens/mint`, `/api/tokens/{jti}/revoke`):**
   - Requires constant-time operator or signed-cookie session authentication (`resolve_actor` and `verify_session_token` in `backend/app/security/operator_auth.py`), with RBAC separating full `operator` mutations (registering agents, suspending agents, updating policies) from read-only `demo` sandbox access and `DemoRateLimiter` quotas.
   - Enforces agent `allowed_tools_ceiling` caps and active declarative policy rules before minting any token.
3. **Execution Gateway (`/api/gateway/execute`):**
   - Single fail-closed choke point (`backend/app/gateway.py`).
   - Never trusts `agent_id` claims inside JSON request bodies; derives `sub` exclusively from the verified `EdDSA` JWT bound against authoritative `issued_tokens`, `agents`, and `policies` database records.
4. **Isolated Protected Tools (`backend/app/tools/protected_tools.py`):**
   - Protected tools (`read_invoice`, `query_customers`, `send_email`, `issue_refund`, `delete_record`) have **no standalone HTTP endpoints** and execute only on local simulated tables via parameterized SQLAlchemy queries.

---

## 2. Threat Matrix

| Threat Area | Attack Vector | Aegisthra Mitigation | Residual Risk / Limitation |
| :--- | :--- | :--- | :--- |
| **1. Control-Plane Impersonation** | Agent or external caller tries to register agents, change policy, or mint tokens | Constant-time `hmac.compare_digest` login + HMAC-SHA256 signed `HttpOnly` session cookies (`resolve_actor`) with `operator` vs read-only `demo` RBAC; agent ID alone never authenticates | Single-tenant deployments use static `AEGISTHRA_OPERATOR_KEY`; multi-tenant enterprise production requires OIDC/SSO + MFA + mTLS |
| **2. Privilege Escalation & Self-Minting** | Agent requests tools outside its role ceiling or delegates broader child scopes | `allowed_tools_ceiling` enforced at mint; `delegate_capability_token` enforces `child_scope ⊆ parent_scope`, depth limits, and constraint tightening | Compromised operator credentials can still mint up to an agent's ceiling |
| **3. Token Forgery & Algorithm Confusion** | Attacker sends `alg: none` or `HS256` token signed with Ed25519 public key PEM | Strict `EdDSA`-only verification (`verify_capability_jwt`), explicit `kid` lookup, `iss`/`aud`/`iat`/`nbf`/`exp` checks | Compromised `Ed25519` private key invalidates trust in tokens signed by that `kid` until rotated |
| **4. Bearer Token Theft** | Stolen valid JWT used before expiry | Short TTL caps (`<= 900s`), narrow task `scope`, `max_calls` cap, instant `jti` revocation + ancestor revocation checks | Within remaining TTL and `max_calls`, a stolen bearer JWT can invoke permitted tools until sender-constrained tokens (mTLS/DPoP) are added |
| **5. Replay & Concurrency Races** | Reusing `request_id` or racing threads on a single-use refund token | `UNIQUE(jti, request_id)` + scoped `UNIQUE(agent_id, tool_name, idempotency_key)` + atomic `UPDATE ... WHERE uses_count < max_calls` | SQLite uses file-level locking; PostgreSQL row-level locking (`SELECT ... FOR UPDATE`) should be used for production concurrency |
| **6. Direct Tool Bypass** | Agent connects directly to DB/SMTP instead of going through gateway | Protected tools exist only inside `protected_tools.py` with no public routes; simulated local data only | Real enterprise deployments require network/VPC isolation and mTLS so agents cannot reach downstream services directly |
| **7. Prompt Injection & Taint** | Malicious external doc tricks agent into emailing secrets or issuing refunds | `ProvenanceLabel` propagation marks session `AGENT_DERIVED_UNTRUSTED`; `TAINT` deterministically blocks sensitive tools unless policy explicitly declassifies | Policy declassification rules must be audited carefully; external LLM outputs remain untrusted data |
| **8. Semantic Intent Drift** | Read-only task agent hijacked to call `issue_refund` | Advisory `ai_guard` evaluates `(task_intent, tool_name, arguments, context_excerpt)` and blocks high-risk drift (`AI_INTENT_DRIFT`) | Offline heuristics / LLMs can miss subtle phrasing; AI never overrides deterministic denials or clears taint |
| **9. Argument Smuggling** | SQL injection, `../../` path traversal, header injection, external email exfil | Pydantic `extra="forbid"`, regex IDs (`^INV-\d{4,8}$`), parameterized SQLAlchemy queries, internal-only email domains, refund amount caps | New tools added later must each define strict Pydantic schemas |
| **10. Audit Manipulation & Loss** | Rolling back failed txns drops `DENY` logs; editing or deleting rows hides attacks | `DENY` logs commit via independent isolated session (`record_deny_audit_isolated`); `ALLOW` logs commit atomically with tool mutation; SHA-256 hash chain + Ed25519 checkpoints (`verify_audit_integrity`); raw JWTs/secrets redacted | **Tamper-evident**, not tamper-proof against an adversary who controls both DB and signing key unless checkpoints are exported to external immutable storage |

---

## 3. Database Portability & Concurrency Note

- All database models (`backend/app/db_models.py`) and migrations (`backend/alembic/versions/`) use portable **SQLAlchemy 2.x** and **Alembic**.
- **SQLite** is used for zero-dependency local startup (`WAL` mode + `busy_timeout=5000`), while **PostgreSQL** (`docker-compose.yml` and CI `backend-postgres-integration`) provides `SELECT ... FOR UPDATE` row locking and `pg_advisory_xact_lock` for production-grade multi-process concurrency.
