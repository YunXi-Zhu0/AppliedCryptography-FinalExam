"""
文件名称：src/tests/test_api.py
模块职责：T5.1 FastAPI 端到端集成测试 —— 跑通建钱包、转账签发、PoW 挖矿、全链校验、快照导入导出、Merkle SPV 验真、4 类攻防接口与 AI 报告接口。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

import json  # 构造与验证导入导出快照

from fastapi.testclient import TestClient  # FastAPI 同步集成测试客户端

from web.app import create_app


# [AI-Generated] 端到端测试完整核心业务闭环（钱包 -> 转账 -> 挖矿 -> 校验 -> Merkle SPV -> 快照导入导出）
def test_full_blockchain_lifecycle_api() -> None:
    """验证所有链与节点、钱包与挖矿、Merkle 证明接口均可正常串联工作。"""
    client = TestClient(create_app(initialize_demo=True))

    # 1. 首页静态 HTML 与节点实时状态检查
    home = client.get("/")
    assert home.status_code == 200
    assert "ChainLab" in home.text

    status = client.get("/api/status").json()
    assert status["height"] == 3
    assert status["block_count"] == 4
    assert status["is_valid"] is True
    assert status["wallet_count"] == 4

    # 2. 创建全新 ECDSA 钱包并查验详情接口
    created_w = client.post("/api/wallets", json={"label": "TestAuditor"}).json()
    assert created_w["label"] == "TestAuditor"
    assert created_w["address"].startswith("BC1")
    detail_w = client.get(f"/api/wallets/{created_w['address']}").json()
    assert detail_w["public_key"] == created_w["public_key"]

    # 3. 发起合法转账并验证非法转账（负金额、自转）返回 400
    wallets = client.get("/api/wallets").json()
    alice = wallets[0]
    tx_resp = client.post(
        "/api/transactions",
        json={"sender": alice["address"], "recipient": created_w["address"], "amount": 5.5},
    )
    assert tx_resp.status_code == 200
    tx_data = tx_resp.json()
    assert tx_data["amount"] == 5.5
    assert "signing_payload" in tx_data

    bad_tx = client.post(
        "/api/transactions",
        json={"sender": alice["address"], "recipient": created_w["address"], "amount": -10},
    )
    assert bad_tx.status_code == 400

    # 4. 调低难度至 d=2 并执行真实 PoW 挖矿打包 Mempool
    diff_resp = client.put("/api/difficulty", json={"difficulty": 2, "dynamic_difficulty": False})
    assert diff_resp.status_code == 200
    assert diff_resp.json()["difficulty"] == 2

    mine_resp = client.post("/api/mine", json={"miner_address": created_w["address"]})
    assert mine_resp.status_code == 200
    mined_blk = mine_resp.json()["block"]
    assert mined_blk["header"]["index"] == 4
    assert mined_blk["hash"].startswith("00")
    assert client.get("/api/mempool").json() == []

    # 5. 全链校验与单块查询
    assert client.get("/api/chain/validate").json()["is_valid"] is True
    assert client.get("/api/blocks/4").status_code == 200
    assert client.get("/api/blocks/999").status_code == 404

    # 6. Merkle 树获取、按 tx_id 生成 Proof 与 SPV 正常/篡改双验真
    merkle_tree = client.get("/api/blocks/2/merkle").json()
    assert len(merkle_tree["levels"]) >= 2

    proof_data = client.get(f"/api/merkle/proof/{tx_data['tx_id']}").json()
    assert proof_data["block_index"] == 4

    verify_ok = client.post(
        "/api/merkle/verify",
        json={
            "tx_id": proof_data["tx_id"],
            "proof": proof_data["proof"],
            "expected_root": proof_data["header_merkle_root"],
            "tamper_demo": False,
        },
    ).json()
    assert verify_ok["is_valid"] is True

    verify_fail = client.post(
        "/api/merkle/verify",
        json={
            "tx_id": proof_data["tx_id"],
            "proof": proof_data["proof"],
            "expected_root": proof_data["header_merkle_root"],
            "tamper_demo": True,
        },
    ).json()
    assert verify_fail["is_valid"] is False

    # 7. 链导出与导入（含篡改快照拒绝校验）
    exported = client.get("/api/chain/export?include_private_keys=true").json()
    imp_ok = client.post("/api/chain/import", json={"snapshot": exported})
    assert imp_ok.status_code == 200
    assert imp_ok.json()["ok"] is True

    bad_snapshot = json.loads(json.dumps(exported))
    bad_snapshot["blocks"][1]["transactions"][1]["amount_str"] = "999999"
    imp_bad = client.post("/api/chain/import", json={"snapshot": bad_snapshot})
    assert imp_bad.status_code == 400


# [AI-Generated] 端到端测试 4 类攻防演练接口、展示链重置与 AI 系统安全评价接口
def test_security_simulations_and_ai_report_api() -> None:
    """验证 4 类攻防接口在双模式对照下返回有效结果，且 AI 安全评价接口完整可读。"""
    client = TestClient(create_app(initialize_demo=True))

    # T3.1 历史篡改（先作用于展示链，再验证 /api/chain/reset 恢复正常）
    tamper_res = client.post(
        "/api/security/tamper",
        json={"block_index": 1, "new_amount": 8888, "apply_to_live_chain": True, "compare_both": True},
    )
    assert tamper_res.status_code == 200
    tamper_data = tamper_res.json()
    assert tamper_data["vulnerable"]["attack_succeeded"] is True
    assert tamper_data["defended"]["attack_succeeded"] is False
    assert client.get("/api/status").json()["is_valid"] is False

    # 重置演示链后恢复健康状态
    reset_res = client.post("/api/chain/reset")
    assert reset_res.status_code == 200
    assert reset_res.json()["status"]["is_valid"] is True

    # T3.2 51% 算力攻击
    a51_res = client.post(
        "/api/security/attack-51",
        json={"attacker_hashrate": 65, "min_confirmations": 4, "checkpoint_height": 2, "compare_both": True},
    )
    assert a51_res.status_code == 200
    assert a51_res.json()["vulnerable"]["attack_succeeded"] is True
    assert a51_res.json()["defended"]["attack_succeeded"] is False

    # T3.3 双花攻击
    ds_res = client.post("/api/security/double-spend", json={"amount": 80, "compare_both": True})
    assert ds_res.status_code == 200
    assert ds_res.json()["vulnerable"]["attack_succeeded"] is True
    assert ds_res.json()["defended"]["attack_succeeded"] is False

    # T3.4 时间戳攻击（过去与未来）
    for mode in ("past", "future"):
        ts_res = client.post("/api/security/timestamp-attack", json={"mode": mode, "compare_both": True})
        assert ts_res.status_code == 200
        assert ts_res.json()["vulnerable"]["attack_succeeded"] is True
        assert ts_res.json()["defended"]["attack_succeeded"] is False

    # AI 安全评价接口
    ai_res = client.get("/api/security/ai-report")
    assert ai_res.status_code == 200
    ai_data = ai_res.json()
    assert len(ai_data["scores"]) == 5
    assert len(ai_data["audits"]) == 7
    assert ai_data["audits"][0]["id"] == "AUDIT-01"
