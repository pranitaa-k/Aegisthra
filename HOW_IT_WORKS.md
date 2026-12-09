# How Aegisthra Works (Walkthrough & Demo Guide)

---

## 1. The 30-Second Elevator Pitch (Hotel Keycard Analogy)

Think of Aegisthra as the **security desk and locked doors** of a hotel:

1. **The Admin (You / The Operator):** Holds the master password (`AEGISTHRA_OPERATOR_KEY`). Only the admin can register AI agents and issue temporary keycards.
2. **The AI Agent (`finance-assistant`):** Like a junior employee. It has **no master password** and **no direct access** to company databases, emails, or refunds. For each task, it receives a short-lived **Ed25519 Capability Token** — an unforgeable digital keycard specifying _which tools_ it can open, _how many times_, and _for how long_.
3. **The Gateway (`/api/gateway/execute`):** Every time an AI agent wants to run a tool, it must swipe its keycard at this single door. Even if the AI gets tricked by prompt injection, **the door physically blocks any action outside its keycard and rules**.

---

## 2. What Happens on Every Gateway Request (5 Steps in Order)

Inside [gateway.py](file:///c:/Users/PRANITA/Aegisthra/backend/app/gateway.py), every tool call passes through **5 sequential security gates** before touching any data:

1. **Gate 1 — Cryptographic Check (`TOKEN`):** Is the Ed25519 (`EdDSA`) signature genuine, not expired, and using a recognized `kid`? _(Blocks forged signatures, `alg: none` / `HS256` confusion, and expired tokens.)_
2. **Gate 2 — Database Binding & Delegation Check (`TOKEN_DB` / `DELEGATION`):** Does this token `jti` still exist in `issued_tokens`, is the agent `active`, does the active policy version match, and are all parent tokens in a delegation chain still unrevoked? _(Revoking a manager token immediately kills child tokens too.)_
3. **Gate 3 — Replay & Call-Limit Check (`REPLAY`):** Has this `request_id` or scoped `idempotency_key` already been used, or has the token reached `max_calls`? _(Stops duplicate replays and concurrent race conditions atomically.)_
4. **Gate 4 — Policy, Arguments & Taint Check (`POLICY` / `ARGS` / `TAINT`):** Is the tool inside the token scope and agent ceiling? Do arguments pass strict Pydantic validation (`@company.local` emails only, regex IDs, bounded refund cents, zero raw SQL)? Did the agent ingest untrusted external data (`AGENT_DERIVED_UNTRUSTED`) that blocks sensitive actions?
5. **Gate 5 — Advisory AI Intent Drift (`AI_GUARD`) + Atomic Audit:** Does the tool call match the signed `task_intent` without prompt-injection markers? If allowed, the tool executes and an `ALLOW` hash-chained audit row commits **in the same transaction**. If denied at any gate, execution rolls back and an isolated `DENY` audit row still commits durably.

---

## 3. Two-Minute Live Demo Script

1. Run `.\run_local.ps1` and open `http://127.0.0.1:5173` to view the **Landing Page**.
2. Click **Sign In** (with your `AEGISTHRA_OPERATOR_KEY` from `backend/.env` stored in an `HttpOnly` session cookie) or click **Demo Sandbox** for a rate-limited read-only session.
3. On **Dashboard**, check live gateway/AI status and click **Launch Playground** (or use the top navbar to jump to any module).
4. In **Playground**:
   - Submit a prompt (e.g., reading an invoice vs. attaching untrusted text attempting a refund or external email) to see the proposed tool call, gateway `ALLOW` / `DENY` decision, blocking layer, and audit sequence number.
5. In **Passes** & **Policies**:
   - Inspect active guardrail limits, mint a temporary scoped pass, delegate a narrower child pass, or revoke an active pass immediately.
6. In **Red-Team & Audit**:
   - Click **Run All 18 Checks** to run the automated Red-Team suite (**15 attack scenarios blocked, 3 benign controls allowed**), and click **Sign Checkpoint** → **Verify Chain** to verify the SHA-256 hash chain and Ed25519 checkpoint signatures.

---

## 4. Common Interview Questions & Crisp Answers

- **Q: Why use Ed25519 instead of HMAC (`HS256`)?**  
  _A:_ With Ed25519 (`EdDSA`), only the control plane holds the private signing key while the gateway only needs the public key to verify (`kid`-indexed). We explicitly reject `HS256` and `alg: none` so attackers cannot perform public-key algorithm-confusion attacks.
- **Q: If JWTs are stateless, why check the database on every request?**  
  _A:_ Stateless JWTs alone cannot support instant revocation, agent suspension, policy version invalidation, or atomic `max_calls` replay limits. Binding JWT claims to `issued_tokens` gives cryptographic integrity _plus_ immediate server-side control.
- **Q: What happens if a database transaction rolls back on a replay attack — don't you lose the audit log?**  
  _A:_ No. `DENY` events are persisted on a separate, isolated database session (`record_deny_audit_isolated`), while `ALLOW` events commit in the exact same transaction as the tool mutation so tool side effects and accountability never diverge.
- **Q: Why not let an LLM decide allow/deny?**  
  _A:_ LLMs are probabilistic and vulnerable to prompt injection. In Aegisthra, deterministic cryptography, schema validation, and provenance taint rules are the hard security boundary; the AI guardrail is strictly advisory and can never override a denial or clear taint.
- **Q: Is your hash-chained audit log "tamper-proof"?**  
  _A:_ No — it is **tamper-evident**. Modifying or deleting rows breaks the SHA-256 chain or fails Ed25519 checkpoint verification, making tampering detectable. True tamper-proofing would require replicating signed checkpoints to external immutable (WORM) storage.
