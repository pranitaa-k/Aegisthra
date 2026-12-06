from app.db_models import AuditCheckpoint, AuditEvent


def _mint(client, op_headers, **overrides):
    payload = {
        "agent_id": "finance-assistant",
        "task_id": "TASK-S2-001",
        "task_intent": "Slice 2 delegation and policy test",
        "scope": ["read_invoice", "query_customers", "send_email"],
        "constraints": {},
        "ttl_seconds": 300,
        "max_calls": 5,
        "max_delegation_depth": 1,
    }
    payload.update(overrides)
    res = client.post("/api/tokens/mint", headers=op_headers, json=payload)
    assert res.status_code == 201, res.text
    return res.json()


def test_declarative_policy_versioning_and_stale_token_invalidation(client, op_headers):
    policies = client.get("/api/policies", headers=op_headers)
    assert policies.status_code == 200
    assert any(p["version"] == "v1" and p["is_active"] for p in policies.json())

    # Register agent with full ceiling to verify policy overrides
    client.post(
        "/api/agents",
        headers=op_headers,
        json={
            "id": "policy-test-agent",
            "name": "Policy Test Agent",
            "allowed_tools_ceiling": ["read_invoice", "send_email", "issue_refund", "delete_record"],
            "default_constraints": {
                "send_email": {"allowed_domains": ["company.local", "test.local"]},
                "issue_refund": {"max_amount_cents": 50000},
            },
        },
    )

    v1_token = _mint(
        client,
        op_headers,
        agent_id="policy-test-agent",
        scope=["read_invoice", "send_email", "issue_refund", "delete_record"],
    )

    # Activate tightened v2 policy
    put_res = client.put(
        "/api/policies",
        headers=op_headers,
        json={
            "version": "v2",
            "description": "Tightened domain, refund cap, and blocked delete_record",
            "rules": {
                "send_email": {"allowed_domains": ["company.local"]},
                "issue_refund": {"max_amount_cents": 2000},
                "delete_record": {"allowed_types": ["draft_note"]},
                "max_token_ttl_seconds": 600,
                "max_delegation_depth_cap": 2,
                "blocked_tools": ["delete_record"],
            },
        },
    )
    assert put_res.status_code == 200
    assert put_res.json()["is_active"] is True

    # Old v1 token is immediately rejected under active v2 policy
    stale_res = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": v1_token["token"]},
        json={
            "request_id": "req-stale-v1-01",
            "tool_name": "read_invoice",
            "arguments": {"invoice_id": "INV-202601"},
        },
    )
    assert stale_res.status_code == 403
    assert stale_res.json()["reason_code"] == "TOKEN_DB_MISMATCH"

    # Mint under v2: delete_record blocked at mint time
    blocked_mint = client.post(
        "/api/tokens/mint",
        headers=op_headers,
        json={
            "agent_id": "policy-test-agent",
            "task_id": "TASK-V2-BLK",
            "task_intent": "Try blocked tool",
            "scope": ["delete_record"],
        },
    )
    assert blocked_mint.status_code == 403

    v2_token = _mint(
        client,
        op_headers,
        agent_id="policy-test-agent",
        scope=["send_email", "issue_refund"],
        max_calls=5,
    )

    # test.local dropped by v2 policy
    r_email = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": v2_token["token"]},
        json={
            "request_id": "req-v2-email-01",
            "tool_name": "send_email",
            "arguments": {
                "to": "qa@test.local",
                "subject": "Blocked domain under v2",
                "body": "Test",
                "idempotency_key": "idem-v2-email-01",
            },
        },
    )
    assert r_email.status_code == 403
    assert r_email.json()["reason_code"] == "ARG_POLICY_VIOLATION"

    # 2500 cents exceeds v2 2000-cent cap even though agent default was 50000
    r_refund = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": v2_token["token"]},
        json={
            "request_id": "req-v2-refund-01",
            "tool_name": "issue_refund",
            "arguments": {
                "invoice_id": "INV-202601",
                "amount_cents": 2500,
                "reason": "Exceeds v2 cap",
                "idempotency_key": "idem-v2-refund-01",
            },
        },
    )
    assert r_refund.status_code == 403
    assert r_refund.json()["reason_code"] == "ARG_POLICY_VIOLATION"


def test_child_token_delegation_attenuation_and_ancestor_revocation(client, op_headers):
    client.post(
        "/api/agents",
        headers=op_headers,
        json={
            "id": "invoice-reader-bot",
            "name": "Invoice Reader Bot",
            "allowed_tools_ceiling": ["read_invoice", "query_customers"],
        },
    )

    parent = _mint(
        client,
        op_headers,
        agent_id="finance-assistant",
        scope=["read_invoice", "send_email"],
        max_calls=4,
        max_delegation_depth=1,
    )

    # Escalation beyond parent scope ("query_customers" not in parent scope) -> 403
    esc_res = client.post(
        "/api/tokens/delegate",
        headers={"X-Capability-Token": parent["token"]},
        json={
            "child_agent_id": "invoice-reader-bot",
            "scope": ["read_invoice", "query_customers"],
        },
    )
    assert esc_res.status_code == 403

    # Escalation beyond child ceiling ("send_email" not in invoice-reader-bot ceiling) -> 403
    ceil_res = client.post(
        "/api/tokens/delegate",
        headers={"X-Capability-Token": parent["token"]},
        json={
            "child_agent_id": "invoice-reader-bot",
            "scope": ["send_email"],
        },
    )
    assert ceil_res.status_code == 403

    # Valid attenuated delegation
    del_res = client.post(
        "/api/tokens/delegate",
        headers={"X-Capability-Token": parent["token"]},
        json={
            "child_agent_id": "invoice-reader-bot",
            "scope": ["read_invoice"],
            "ttl_seconds": 120,
            "max_calls": 2,
            "max_delegation_depth": 1,
        },
    )
    assert del_res.status_code == 201, del_res.text
    child = del_res.json()
    assert child["parent_jti"] == parent["jti"]
    assert child["delegation_depth"] == 1
    assert child["scope"] == ["read_invoice"]

    # Grandchild delegation blocked when depth == max_delegation_depth (1)
    grandchild_res = client.post(
        "/api/tokens/delegate",
        headers={"X-Capability-Token": child["token"]},
        json={
            "child_agent_id": "invoice-reader-bot",
            "scope": ["read_invoice"],
        },
    )
    assert grandchild_res.status_code == 403

    # Child executes permitted tool
    ok_res = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": child["token"]},
        json={
            "request_id": "req-child-allow-01",
            "tool_name": "read_invoice",
            "arguments": {"invoice_id": "INV-202601"},
        },
    )
    assert ok_res.status_code == 200

    # Revoking parent token immediately invalidates active child token
    rev = client.post(
        f"/api/tokens/{parent['jti']}/revoke",
        headers=op_headers,
        json={"reason": "Parent compromised"},
    )
    assert rev.status_code == 200

    after_rev = client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": child["token"]},
        json={
            "request_id": "req-child-after-rev",
            "tool_name": "read_invoice",
            "arguments": {"invoice_id": "INV-202601"},
        },
    )
    assert after_rev.status_code == 403
    assert after_rev.json()["reason_code"] == "ANCESTOR_REVOKED"


def test_tamper_evident_audit_hash_chain_and_ed25519_checkpoints(client, app_instance, op_headers):
    minted = _mint(client, op_headers, scope=["read_invoice"], max_calls=5)

    client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": minted["token"]},
        json={
            "request_id": "req-chain-001",
            "tool_name": "read_invoice",
            "arguments": {"invoice_id": "INV-202601"},
        },
    )
    client.post(
        "/api/gateway/execute",
        headers={"X-Capability-Token": minted["token"]},
        json={
            "request_id": "req-chain-002",
            "tool_name": "issue_refund",
            "arguments": {
                "invoice_id": "INV-202601",
                "amount_cents": 1000,
                "reason": "Blocked test",
                "idempotency_key": "idem-chain-002",
            },
        },
    )

    cp = client.post("/api/audit/checkpoint", headers=op_headers)
    assert cp.status_code == 201, cp.text
    assert cp.json()["up_to_seq"] == 2

    verify_ok = client.get("/api/audit/verify", headers=op_headers)
    assert verify_ok.status_code == 200
    vbody = verify_ok.json()
    assert vbody["valid"] is True
    assert vbody["total_events"] == 2
    assert vbody["verified_checkpoints"] == 1
    assert vbody["errors"] == []

    # Simulate DB tampering on event #1
    db = app_instance.state.session_factory()
    try:
        ev1 = db.get(AuditEvent, 1)
        ev1.decision = "DENY"
        db.commit()
    finally:
        db.close()

    verify_tampered = client.get("/api/audit/verify", headers=op_headers).json()
    assert verify_tampered["valid"] is False
    assert any("seq 1" in e for e in verify_tampered["errors"])

    # Restore event #1 and instead tamper with checkpoint Ed25519 signature
    db = app_instance.state.session_factory()
    try:
        ev1 = db.get(AuditEvent, 1)
        ev1.decision = "ALLOW"
        cp_row = db.get(AuditCheckpoint, cp.json()["id"])
        cp_row.ed25519_signature = "AAAA" + cp_row.ed25519_signature[4:]
        db.commit()
    finally:
        db.close()

    verify_bad_sig = client.get("/api/audit/verify", headers=op_headers).json()
    assert verify_bad_sig["valid"] is False
    assert any("signature" in e.lower() for e in verify_bad_sig["errors"])
