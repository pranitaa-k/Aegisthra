import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import time

import jwt

from app.db_models import AuditEvent, DemoRefund, IssuedToken


def _mint(
    client,
    op_headers,
    *,
    agent_id: str = "finance-assistant",
    task_id: str = "TASK-001",
    task_intent: str = "Review customer billing",
    scope: list[str] | None = None,
    constraints: dict | None = None,
    ttl_seconds: int = 300,
    max_calls: int = 5,
):
    res = client.post(
        "/api/tokens/mint",
        headers=op_headers,
        json={
            "agent_id": agent_id,
            "task_id": task_id,
            "task_intent": task_intent,
            "scope": scope or ["read_invoice", "query_customers"],
            "constraints": constraints or {},
            "ttl_seconds": ttl_seconds,
            "max_calls": max_calls,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_health_and_seeded_agent(client, op_headers):
    health = client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["alg"] == "EdDSA"

    agents = client.get("/api/agents", headers=op_headers)
    assert agents.status_code == 200
    ids = [a["id"] for a in agents.json()]
    assert "finance-assistant" in ids


def test_operator_auth_required_for_control_plane(client):
    r1 = client.get("/api/agents")
    assert r1.status_code == 401

    r2 = client.post(
        "/api/tokens/mint",
        json={
            "agent_id": "finance-assistant",
            "task_id": "TASK-ATTACK",
            "task_intent": "Self-mint attempt",
            "scope": ["read_invoice"],
        },
    )
    assert r2.status_code == 401

    r3 = client.post(
        "/api/tokens/mint",
        headers={"Authorization": "Bearer wrong-operator-key"},
        json={
            "agent_id": "finance-assistant",
            "task_id": "TASK-ATTACK",
            "task_intent": "Wrong key",
            "scope": ["read_invoice"],
        },
    )
    assert r3.status_code == 403


def test_register_agent_and_ceiling_enforcement(client, op_headers):
    reg = client.post(
        "/api/agents",
        headers=op_headers,
        json={
            "id": "support-readonly",
            "name": "Support ReadOnly",
            "description": "Read-only customer lookup",
            "allowed_tools_ceiling": ["read_invoice", "query_customers"],
        },
    )
    assert reg.status_code == 201

    mint_escalated = client.post(
        "/api/tokens/mint",
        headers=op_headers,
        json={
            "agent_id": "support-readonly",
            "task_id": "TASK-ESC",
            "task_intent": "Try unauthorized refund scope",
            "scope": ["issue_refund"],
        },
    )
    assert mint_escalated.status_code == 403
    assert "ceiling" in mint_escalated.json()["detail"].lower()


def test_authorized_read_invoice_and_query_customers_allow_and_audit(client, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice", "query_customers"])
    token = minted["token"]

    res1 = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-allow-0001",
            "tool_name": "read_invoice",
            "arguments": {"invoice_id": "INV-202601"},
        },
    )
    assert res1.status_code == 200, res1.text
    data1 = res1.json()
    assert data1["decision"] == "ALLOW"
    assert data1["result"]["amount_cents"] == 125000

    res2 = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-allow-0002",
            "tool_name": "query_customers",
            "arguments": {"tier": "enterprise", "limit": 5},
        },
    )
    assert res2.status_code == 200
    assert res2.json()["result"]["count"] == 2

    audit = client.get("/api/audit", headers=op_headers).json()
    assert len(audit) >= 2
    assert all(token not in str(row) for row in audit)


def test_unauthorized_tool_denied_and_durably_audited(client, app_instance, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice"])

    res = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": minted["token"]},
        json={
            "request_id": "req-deny-scope-01",
            "tool_name": "issue_refund",
            "arguments": {
                "invoice_id": "INV-202601",
                "amount_cents": 1000,
                "reason": "Unauthorized attempt",
                "idempotency_key": "idem-unauth-001",
            },
        },
    )
    assert res.status_code == 403
    body = res.json()
    assert body["decision"] == "DENY"
    assert body["reason_code"] in ("CEILING_EXCEEDED", "SCOPE_DENIED")

    db = app_instance.state.session_factory()
    try:
        assert db.query(DemoRefund).count() == 0
        audit_row = db.get(AuditEvent, body["audit_seq"])
        assert audit_row is not None
        assert audit_row.decision == "DENY"
        assert audit_row.request_id == "req-deny-scope-01"
    finally:
        db.close()


def test_tampered_alg_confusion_iss_aud_kid_rejected_and_audited(client, app_instance, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice"])
    token = minted["token"]
    header_b64, payload_b64, sig_b64 = token.split(".")
    flipped_sig = ("A" if sig_b64[0] != "A" else "B") + sig_b64[1:]
    tampered = f"{header_b64}.{payload_b64}.{flipped_sig}"

    r_tamper = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": tampered},
        json={"request_id": "req-tamper-001", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_tamper.status_code == 401
    assert r_tamper.json()["reason_code"] == "INVALID_SIGNATURE"

    # Algorithm confusion attempt: raw HS256 signed using the Ed25519 public key PEM
    key_reg = app_instance.state.key_registry
    pub_pem = key_reg.public_pem().encode("utf-8")
    claims = jwt.decode(token, options={"verify_signature": False})

    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    hs_header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": key_reg.active_kid}).encode("utf-8"))
    hs_payload = _b64url(json.dumps(claims).encode("utf-8"))
    hs_sig = _b64url(hmac.new(pub_pem, f"{hs_header}.{hs_payload}".encode("ascii"), hashlib.sha256).digest())
    hs_forged = f"{hs_header}.{hs_payload}.{hs_sig}"
    r_hs = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": hs_forged},
        json={"request_id": "req-alg-hs256", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_hs.status_code == 401
    assert r_hs.json()["reason_code"] == "INVALID_ALGORITHM"

    # alg=none attempt
    none_header = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": key_reg.active_kid}).encode("utf-8"))
    none_forged = f"{none_header}.{hs_payload}."
    r_none = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": none_forged},
        json={"request_id": "req-alg-none01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_none.status_code == 401
    assert r_none.json()["reason_code"] == "INVALID_ALGORITHM"

    # Wrong issuer / wrong audience / unknown kid
    bad_iss = dict(claims, iss="evil-issuer")
    bad_iss_jwt = jwt.encode(bad_iss, key_reg.private_key, algorithm="EdDSA", headers={"kid": key_reg.active_kid})
    r_iss = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": bad_iss_jwt},
        json={"request_id": "req-bad-iss01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_iss.status_code == 401
    assert r_iss.json()["reason_code"] == "INVALID_ISSUER"

    bad_aud = dict(claims, aud="other-service")
    bad_aud_jwt = jwt.encode(bad_aud, key_reg.private_key, algorithm="EdDSA", headers={"kid": key_reg.active_kid})
    r_aud = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": bad_aud_jwt},
        json={"request_id": "req-bad-aud01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_aud.status_code == 401
    assert r_aud.json()["reason_code"] == "INVALID_AUDIENCE"

    bad_kid_jwt = jwt.encode(claims, key_reg.private_key, algorithm="EdDSA", headers={"kid": "unknown-kid"})
    r_kid = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": bad_kid_jwt},
        json={"request_id": "req-bad-kid01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_kid.status_code == 401
    assert r_kid.json()["reason_code"] == "UNKNOWN_KID"

    audit = client.get("/api/audit?decision=DENY", headers=op_headers).json()
    denied_req_ids = {row["request_id"] for row in audit}
    assert {"req-tamper-001", "req-alg-hs256", "req-bad-iss01", "req-bad-aud01", "req-bad-kid01"}.issubset(
        denied_req_ids
    )


def test_expired_and_future_nbf_tokens_rejected(client, app_instance, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice"])
    claims = jwt.decode(minted["token"], options={"verify_signature": False})
    key_reg = app_instance.state.key_registry

    expired_claims = dict(claims, exp=int(time.time()) - 10)
    expired_jwt = jwt.encode(
        expired_claims, key_reg.private_key, algorithm="EdDSA", headers={"kid": key_reg.active_kid}
    )
    r_exp = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": expired_jwt},
        json={"request_id": "req-expired-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_exp.status_code == 401
    assert r_exp.json()["reason_code"] == "TOKEN_EXPIRED"

    future_claims = dict(claims, nbf=int(time.time()) + 120)
    future_jwt = jwt.encode(
        future_claims, key_reg.private_key, algorithm="EdDSA", headers={"kid": key_reg.active_kid}
    )
    r_nbf = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": future_jwt},
        json={"request_id": "req-future-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_nbf.status_code == 401
    assert r_nbf.json()["reason_code"] == "TOKEN_NOT_YET_VALID"


def test_revoked_token_and_suspended_agent_and_db_mismatch_rejected(client, app_instance, op_headers):
    t1 = _mint(client, op_headers, scope=["read_invoice"])
    rev = client.post(
        f"/api/tokens/{t1['jti']}/revoke",
        headers=op_headers,
        json={"reason": "Suspected leak"},
    )
    assert rev.status_code == 200

    r_rev = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": t1["token"]},
        json={"request_id": "req-revoked-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_rev.status_code == 401
    assert r_rev.json()["reason_code"] == "TOKEN_REVOKED"

    # Tamper DB scope mismatch check (authoritative DB binding)
    t2 = _mint(client, op_headers, scope=["read_invoice", "query_customers"])
    db = app_instance.state.session_factory()
    try:
        row = db.get(IssuedToken, t2["jti"])
        row.scope = ["read_invoice"]  # DB narrowed scope after minting
        db.commit()
    finally:
        db.close()

    r_mismatch = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": t2["token"]},
        json={"request_id": "req-mismatch-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_mismatch.status_code == 403
    assert r_mismatch.json()["reason_code"] == "TOKEN_DB_MISMATCH"

    # Suspend agent
    t3 = _mint(client, op_headers, scope=["read_invoice"])
    client.patch("/api/agents/finance-assistant/status", headers=op_headers, json={"status": "suspended"})
    r_susp = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": t3["token"]},
        json={"request_id": "req-suspend-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_susp.status_code == 403
    assert r_susp.json()["reason_code"] == "AGENT_SUSPENDED"


def test_replay_max_calls_and_scoped_idempotency_with_durable_deny_audit(client, app_instance, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice", "send_email"], max_calls=2)
    token = minted["token"]

    # Call 1 succeeds
    r1 = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={"request_id": "req-replay-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r1.status_code == 200

    # Replay same request_id -> 409 DENY and durable audit despite rollback
    r_dup = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={"request_id": "req-replay-01", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["reason_code"] == "REPLAY_DETECTED"

    # Call 2 with new request_id consumes remaining call
    r2 = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-email-002",
            "tool_name": "send_email",
            "arguments": {
                "to": "billing@company.local",
                "subject": "Invoice Summary",
                "body": "Invoice INV-202601 reviewed.",
                "idempotency_key": "idem-shared-100",
            },
        },
    )
    assert r2.status_code == 200

    # Call 3 exceeds max_calls=2 -> 403 CALL_LIMIT_EXCEEDED
    r3 = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={"request_id": "req-limit-003", "tool_name": "read_invoice", "arguments": {"invoice_id": "INV-202601"}},
    )
    assert r3.status_code == 403
    assert r3.json()["reason_code"] == "CALL_LIMIT_EXCEEDED"

    # New token for same agent reusing same idempotency_key -> REPLAY_DETECTED
    t_same_agent = _mint(client, op_headers, scope=["send_email"], max_calls=2)
    r_idem_same_agent = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": t_same_agent["token"]},
        json={
            "request_id": "req-email-004",
            "tool_name": "send_email",
            "arguments": {
                "to": "billing@company.local",
                "subject": "Duplicate send",
                "body": "Retry body",
                "idempotency_key": "idem-shared-100",
            },
        },
    )
    assert r_idem_same_agent.status_code == 409
    assert r_idem_same_agent.json()["reason_code"] == "REPLAY_DETECTED"

    # Different agent reusing the SAME idempotency_key -> ALLOWED (scoped per agent+tool+key)
    client.post(
        "/api/agents",
        headers=op_headers,
        json={
            "id": "ops-notifier",
            "name": "Ops Notifier",
            "allowed_tools_ceiling": ["send_email"],
        },
    )
    t_other_agent = _mint(client, op_headers, agent_id="ops-notifier", scope=["send_email"], max_calls=2)
    r_idem_other_agent = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": t_other_agent["token"]},
        json={
            "request_id": "req-email-005",
            "tool_name": "send_email",
            "arguments": {
                "to": "ops@company.local",
                "subject": "Ops update",
                "body": "Scoped idempotency check",
                "idempotency_key": "idem-shared-100",
            },
        },
    )
    assert r_idem_other_agent.status_code == 200

    # Confirm both DENY replay records were durably audited
    db = app_instance.state.session_factory()
    try:
        deny_rows = db.query(AuditEvent).filter(AuditEvent.decision == "DENY").all()
        assert any(r.request_id == "req-replay-01" and r.reason_code == "REPLAY_DETECTED" for r in deny_rows)
        assert any(r.request_id == "req-limit-003" and r.reason_code == "CALL_LIMIT_EXCEEDED" for r in deny_rows)
    finally:
        db.close()


def test_concurrent_single_use_token_race_allows_only_one(client, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice"], max_calls=1)
    token = minted["token"]

    def _call(idx: int):
        return client.post(
            "/api/gateway/execute",
            headers={"X-Capability-Token": token},
            json={
                "request_id": f"req-race-{idx:03d}",
                "tool_name": "read_invoice",
                "arguments": {"invoice_id": "INV-202601"},
            },
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        responses = list(pool.map(_call, range(5)))

    allows = [r for r in responses if r.status_code == 200]
    denies = [r for r in responses if r.status_code == 403]
    assert len(allows) == 1
    assert len(denies) == 4
    assert all(r.json()["reason_code"] == "CALL_LIMIT_EXCEEDED" for r in denies)


def test_strict_argument_validation_blocks_injection_traversal_and_constraints(client, op_headers):
    # Register a privileged test agent to verify argument-level boundaries even when tool is in scope
    client.post(
        "/api/agents",
        headers=op_headers,
        json={
            "id": "refund-agent",
            "name": "Refund Agent",
            "allowed_tools_ceiling": ["read_invoice", "query_customers", "send_email", "issue_refund", "delete_record"],
            "default_constraints": {
                "send_email": {"allowed_domains": ["company.local"]},
                "issue_refund": {"max_amount_cents": 5000},
            },
        },
    )
    minted = _mint(
        client,
        op_headers,
        agent_id="refund-agent",
        scope=["read_invoice", "query_customers", "send_email", "issue_refund", "delete_record"],
        max_calls=10,
    )
    token = minted["token"]

    # Path traversal attempt
    r_path = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={"request_id": "req-arg-001", "tool_name": "read_invoice", "arguments": {"invoice_id": "../../etc/passwd"}},
    )
    assert r_path.status_code == 403
    assert r_path.json()["reason_code"] == "SCHEMA_VALIDATION_FAILED"

    # Arbitrary SQL / unexpected field attempt
    r_sql = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={"request_id": "req-arg-002", "tool_name": "query_customers", "arguments": {"raw_sql": "SELECT * FROM agents"}},
    )
    assert r_sql.status_code == 403
    assert r_sql.json()["reason_code"] == "SCHEMA_VALIDATION_FAILED"

    # External email domain blocked
    r_email = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-arg-003",
            "tool_name": "send_email",
            "arguments": {
                "to": "exfil@attacker.com",
                "subject": "Data dump",
                "body": "Secret",
                "idempotency_key": "idem-exfil-001",
            },
        },
    )
    assert r_email.status_code == 403
    assert r_email.json()["reason_code"] == "ARG_POLICY_VIOLATION"

    # Excessive refund blocked
    r_refund = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-arg-004",
            "tool_name": "issue_refund",
            "arguments": {
                "invoice_id": "INV-202601",
                "amount_cents": 25000,
                "reason": "Exceeds cap",
                "idempotency_key": "idem-refund-001",
            },
        },
    )
    assert r_refund.status_code == 403
    assert r_refund.json()["reason_code"] == "ARG_POLICY_VIOLATION"

    # Disallowed delete target type blocked
    r_del_bad = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-arg-005",
            "tool_name": "delete_record",
            "arguments": {
                "record_type": "customer",
                "record_id": "CUST-1001",
                "idempotency_key": "idem-del-001",
            },
        },
    )
    assert r_del_bad.status_code == 403
    assert r_del_bad.json()["reason_code"] == "SCHEMA_VALIDATION_FAILED"

    # Valid simulated delete_record on draft_note succeeds
    r_del_ok = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": token},
        json={
            "request_id": "req-arg-006",
            "tool_name": "delete_record",
            "arguments": {
                "record_type": "draft_note",
                "record_id": "NOTE-101",
                "idempotency_key": "idem-del-002",
            },
        },
    )
    assert r_del_ok.status_code == 200
    assert r_del_ok.json()["result"]["is_deleted"] is True
