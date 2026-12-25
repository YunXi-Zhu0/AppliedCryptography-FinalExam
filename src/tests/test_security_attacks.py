"""
文件名称：src/tests/test_security_attacks.py
模块职责：T5.1 四类攻防模拟全面测试 —— 严格断言 defense_enabled=False 时攻击成功、defense_enabled=True 时防御精准拦截。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

from decimal import Decimal  # 精确金额参数

import pytest  # 自动化测试框架

from core.blockchain import Blockchain
from security.attack_51 import compare_attack_51, simulate_attack_51
from security.double_spend import compare_double_spend, simulate_double_spend
from security.tamper_attack import compare_tamper_attack, simulate_tamper_attack
from security.timestamp_attack import compare_timestamp_attack, simulate_timestamp_attack


# [AI-Generated] T3.1 历史区块篡改：沙箱双模式对照与实时展示链同步篡改
def test_tamper_attack_vulnerable_vs_defended() -> None:
    """验证防御关闭时篡改静默生效，防御开启时校验器精准定位受损区块且雪崩率符合 SHA-256 特征。"""
    bc = Blockchain(initialize_demo=True)

    vuln = simulate_tamper_attack(bc, block_index=1, new_amount=Decimal("9999"), defense_enabled=False)
    assert vuln.attack_succeeded is True
    assert len(vuln.logs) >= 3
    # 默认沙箱模式不能污染线上主链
    assert bc.validate_chain()["is_valid"] is True

    defn = simulate_tamper_attack(bc, block_index=1, new_amount=Decimal("9999"), defense_enabled=True)
    assert defn.attack_succeeded is False
    assert defn.snapshot["validation"]["broken_index"] == 1
    assert defn.snapshot["avalanche"]["diff_bits"] > 60

    # 双模式对照启用 apply_to_live_chain=True 时同步作用于主链
    comp = compare_tamper_attack(bc, block_index=2, new_amount=Decimal("7777"), apply_to_live_chain=True)
    assert comp["applied_live"] is True
    assert comp["vulnerable"]["attack_succeeded"] is True
    assert comp["defended"]["attack_succeeded"] is False
    assert bc.validate_chain()["is_valid"] is False
    assert bc.validate_chain()["broken_index"] == 2


# [AI-Generated] T3.2 51% 算力攻击：纯最长链重组成功 vs 确认数/检查点防线拦截
def test_attack_51_vulnerable_vs_defended() -> None:
    """验证真实私有分叉链在无防御时触发 Reorg 抹除交易，在启用确认数与检查点后被拒绝。"""
    bc = Blockchain(initialize_demo=False)

    vuln = simulate_attack_51(bc, attacker_hashrate=65, min_confirmations=4, checkpoint_height=2, defense_enabled=False)
    assert vuln.attack_succeeded is True
    assert vuln.snapshot["reorg_triggered"] is True
    assert vuln.snapshot["victim_survived"] is False

    defn = simulate_attack_51(bc, attacker_hashrate=65, min_confirmations=4, checkpoint_height=2, defense_enabled=True)
    assert defn.attack_succeeded is False
    assert defn.snapshot["reorg_triggered"] is False
    assert defn.snapshot["victim_survived"] is True

    comp = compare_attack_51(bc, attacker_hashrate=70, min_confirmations=4, checkpoint_height=2)
    assert comp["vulnerable"]["attack_succeeded"] is True
    assert comp["defended"]["attack_succeeded"] is False
    assert comp["attacker_work"] > comp["honest_work"]


# [AI-Generated] T3.3 双花攻击：无锁放行透支 vs Nonce/Pending 锁定即时阻断
def test_double_spend_vulnerable_vs_defended() -> None:
    """验证同 Nonce 两笔冲突交易在关闭防御时双双入池，开启防御时 Tx2 在入池入口被立即拒绝。"""
    bc = Blockchain(initialize_demo=False)

    vuln = simulate_double_spend(bc, amount=Decimal("80"), defense_enabled=False)
    assert vuln.attack_succeeded is True
    assert vuln.snapshot["mempool_size"] == 2

    defn = simulate_double_spend(bc, amount=Decimal("80"), defense_enabled=True)
    assert defn.attack_succeeded is False
    assert defn.snapshot["mempool_size"] == 1
    assert defn.snapshot["tx2_rejected"] is True
    assert defn.snapshot["available_balance"] == 20.0

    comp = compare_double_spend(bc, amount=Decimal("75"))
    assert comp["vulnerable"]["attack_succeeded"] is True
    assert comp["defended"]["attack_succeeded"] is False


# [AI-Generated] T3.4 时间戳篡改攻击：覆盖过去时间与未来时间两种模式的正反路径
@pytest.mark.parametrize("mode", ["past", "future"])
def test_timestamp_attack_vulnerable_vs_defended(mode: str) -> None:
    """验证过去与未来异常时间戳在关闭校验时成功上链，开启 MTP + +2h 漂移保护后被精准拦截。"""
    bc = Blockchain(initialize_demo=True)

    vuln = simulate_timestamp_attack(bc, mode=mode, defense_enabled=False)
    assert vuln.attack_succeeded is True
    assert len(vuln.logs) >= 3

    defn = simulate_timestamp_attack(bc, mode=mode, defense_enabled=True)
    assert defn.attack_succeeded is False
    assert defn.snapshot["rejected"] is True

    comp = compare_timestamp_attack(bc, mode=mode)
    assert comp["mode"] == mode
    assert comp["vulnerable"]["attack_succeeded"] is True
    assert comp["defended"]["attack_succeeded"] is False
