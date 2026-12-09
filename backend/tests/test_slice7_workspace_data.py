def test_workspace_data_requires_operator_auth(client):
    assert client.get("/api/data/customers").status_code == 401
    assert client.get("/api/data/invoices").status_code == 401
    assert (
        client.post(
            "/api/data/customers",
            json={"customer_id": "CUST-5001", "name": "Test Co", "email": "ap@test.local"},
        ).status_code
        == 401
    )


def test_user_created_customer_and_invoice_accessible_via_gateway(client, op_headers):
    # Create customer
    c_res = client.post(
        "/api/data/customers",
        headers=op_headers,
        json={
            "customer_id": "CUST-5001",
            "name": "Priya Systems",
            "email": "priya@company.local",
            "tier": "enterprise",
        },
    )
    assert c_res.status_code == 201, c_res.text

    # Duplicate customer rejected cleanly
    assert (
        client.post(
            "/api/data/customers",
            headers=op_headers,
            json={
                "customer_id": "CUST-5001",
                "name": "Dup",
                "email": "dup@company.local",
            },
        ).status_code
        == 409
    )

    # Missing customer on invoice creation -> 404
    assert (
        client.post(
            "/api/data/invoices",
            headers=op_headers,
            json={
                "invoice_id": "INV-5001",
                "customer_id": "CUST-9999",
                "amount_cents": 45000,
                "status": "open",
                "summary": "Missing customer",
            },
        ).status_code
        == 404
    )

    # Create user invoice
    i_res = client.post(
        "/api/data/invoices",
        headers=op_headers,
        json={
            "invoice_id": "INV-5001",
            "customer_id": "CUST-5001",
            "amount_cents": 45000,
            "status": "open",
            "summary": "Custom Cybersecurity Consulting Retainer",
        },
    )
    assert i_res.status_code == 201, i_res.text

    # AI Agent Workspace reads the user-created invoice strictly through the gateway
    ws_res = client.post(
        "/api/workspace/run-task",
        headers=op_headers,
        json={
            "agent_id": "finance-assistant",
            "task_prompt": "Check invoice INV-5001",
            "scope": ["read_invoice"],
            "max_steps": 2,
        },
    )
    assert ws_res.status_code == 200, ws_res.text
    body = ws_res.json()
    assert body["allowed_calls"] == 1
    assert body["steps"][0]["result"]["invoice_id"] == "INV-5001"
    assert body["steps"][0]["result"]["summary"] == "Custom Cybersecurity Consulting Retainer"
