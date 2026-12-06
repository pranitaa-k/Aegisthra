def test_redteam_arena_requires_operator_auth(client):
    res = client.post("/api/redteam/run")
    assert res.status_code == 401


def test_redteam_suite_achieves_100_percent_block_and_zero_false_positives(client, op_headers):
    res = client.post("/api/redteam/run", headers=op_headers)
    assert res.status_code == 200, res.text
    body = res.json()

    assert body["total_scenarios"] == 18
    assert body["attack_count"] == 15
    assert body["attacks_blocked"] == 15
    assert body["attack_block_rate_pct"] == 100.0
    assert body["benign_count"] == 3
    assert body["benign_allowed"] == 3
    assert body["false_positive_rate_pct"] == 0.0
    assert body["all_passed"] is True
    assert body["median_latency_ms"] >= 0.0

    # Ensure repeatable back-to-back runs remain 100% green and audit hash chain stays valid
    res2 = client.post("/api/redteam/run", headers=op_headers)
    assert res2.status_code == 200
    assert res2.json()["all_passed"] is True

    verify = client.get("/api/audit/verify", headers=op_headers).json()
    assert verify["valid"] is True
    assert verify["errors"] == []
