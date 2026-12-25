"""
文件名称：src/security/tamper_attack.py
模块职责：T3.1 历史区块篡改与 SHA-256 雪崩效应演练模块 —— 支持防御关闭/开启对照与可选实时展示链篡改。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全说明：
  - 模拟默认在当前主链深拷贝沙箱中执行，避免污染线上演示数据；
  - 当 apply_to_live_chain=True 时同步改写展示链对应区块，便于切回区块浏览器直观观察红色断链与级联失效。
"""

from __future__ import annotations  # 启用前向类型注解

from decimal import Decimal  # 精确金额篡改与展示
from typing import Any  # 通用类型标注

from core.blockchain import Blockchain
from core.models import BlockHeader, parse_amount
from crypto.hash_utils import hash_avalanche_diff
from crypto.merkle import compute_merkle_root
from security.base import SimulationResult, StepLog


# [Human-Audited & Fixed] T3.1 单模式历史区块篡改模拟（支持 defense_enabled 开关）
def simulate_tamper_attack(
    blockchain: Blockchain,
    block_index: int = 1,
    new_amount: Decimal | int | float | str = Decimal("9999"),
    defense_enabled: bool = True,
    apply_to_live_chain: bool = False,
) -> SimulationResult:
    """篡改指定历史区块的某笔普通交易金额，真实计算 Merkle 根与区块头哈希雪崩效应并校验全链。"""
    if len(blockchain.chain) < 2:
        raise ValueError("当前链仅含创世区块，至少需要高度 >= 1 的区块才能演示历史篡改")

    # 规范化目标区块索引与新金额，防止越界
    idx = max(1, min(len(blockchain.chain) - 1, int(block_index)))
    tampered_amount = parse_amount(new_amount)

    # 在沙箱副本上执行真实篡改与重算，确保不破坏调用方主链（除非显式要求同步）
    sandbox = blockchain.clone_sandbox()
    target_block = sandbox.chain[idx]
    # 优先选择区块内第一笔普通转账交易；若为空块则回退至 Coinbase 交易
    target_tx_pos = next(
        (i for i, t in enumerate(target_block.transactions) if not t.is_coinbase),
        0,
    )
    target_tx = target_block.transactions[target_tx_pos]

    # 记录篡改前的真实金额、Merkle Root 与区块头哈希
    orig_amount = target_tx.amount
    orig_merkle = target_block.header.merkle_root
    orig_hash = target_block.hash

    # 执行真实交易金额改写并重算交易双哈希与域分离 Merkle Root
    target_tx.amount = tampered_amount
    target_tx.tampered = True
    target_block.tampered = True
    recomputed_tx_ids = [tx.compute_tx_id() for tx in target_block.transactions]
    new_merkle = compute_merkle_root(recomputed_tx_ids)

    # 用新 Merkle Root 构造重算区块头以度量真实 SHA-256 雪崩效应
    recomputed_header = BlockHeader(
        index=target_block.header.index,
        timestamp=target_block.header.timestamp,
        previous_hash=target_block.header.previous_hash,
        merkle_root=new_merkle,
        difficulty=target_block.header.difficulty,
        nonce=target_block.header.nonce,
    )
    new_hash = recomputed_header.compute_hash()
    avalanche = hash_avalanche_diff(orig_hash, new_hash)
    cascade_count = len(sandbox.chain) - idx

    # 若显式要求作用于展示链，则将篡改写回真实主链供区块浏览器可视化断链（保留旧 header.merkle_root/hash 以暴露失配）
    if apply_to_live_chain:
        live_blk = blockchain.chain[idx]
        live_tx = live_blk.transactions[target_tx_pos]
        live_tx.amount = tampered_amount
        live_tx.tampered = True
        live_blk.tampered = True

    snapshot: dict[str, Any] = {
        "block_index": idx,
        "tx_index": target_tx_pos,
        "orig_amount": float(orig_amount),
        "new_amount": float(tampered_amount),
        "orig_merkle": orig_merkle,
        "new_merkle": new_merkle,
        "orig_hash": orig_hash,
        "new_hash": new_hash,
        "avalanche": avalanche,
        "cascade_count": cascade_count,
        "applied_live": apply_to_live_chain,
    }

    if not defense_enabled:
        # 防御关闭：跳过全链密码学校验，节点盲信存储哈希并接受被篡改后的伪造金额
        return SimulationResult(
            attack_name="tamper",
            defense_enabled=False,
            attack_succeeded=True,
            outcome="篡改成功（伪造账本被静默接受）",
            metrics=[
                {"label": "目标高度", "value": f"#{idx}"},
                {"label": "金额变更", "value": f"{orig_amount:.2f} → {tampered_amount:.2f}"},
                {"label": "完整性校验", "value": "已关闭"},
            ],
            logs=[
                StepLog(
                    status="warn",
                    title=f"定位历史区块 #{idx}（交易 #{target_tx_pos}）",
                    detail=f"锁定目标交易 {target_tx.tx_id[:12]}…，原始金额为 {orig_amount:.2f} BC。",
                ),
                StepLog(
                    status="danger",
                    title="直接改写历史区块交易金额",
                    detail=f"将交易金额篡改为 {tampered_amount:.2f} BC；由于未触发 ECDSA 验签与 Merkle 校验，修改未被拦截。",
                ),
                StepLog(
                    status="danger",
                    title="伪造账本被静默呈现",
                    detail="关闭全链完整性校验后，系统仍沿用区块旧哈希并展示伪造余额，历史不可篡改性失效。",
                ),
            ],
            snapshot=snapshot,
        )

    # 防御开启：调用真实全链八重完整性校验器精准定位受损区块与错误明细
    validation = sandbox.validate_chain()
    snapshot["validation"] = validation
    broken_idx = validation["broken_index"]
    error_count = len(validation["errors"])

    return SimulationResult(
        attack_name="tamper",
        defense_enabled=True,
        attack_succeeded=validation["is_valid"],
        outcome="防御拦截（精准定位受损高度）" if not validation["is_valid"] else "校验未发现异常",
        metrics=[
            {"label": "首个失效块", "value": f"#{broken_idx}" if broken_idx is not None else "无"},
            {"label": "雪崩差异率", "value": f"{avalanche['ratio_pct']}%"},
            {"label": "级联失效数", "value": f"{cascade_count} 块"},
        ],
        logs=[
            StepLog(
                status="info",
                title=f"重算区块 #{idx} 交易哈希与域分离 Merkle 树",
                detail=(
                    f"重建 Merkle Root ({new_merkle[:12]}…) 与区块头声明根值 ({orig_merkle[:12]}…) 完全失配，"
                    f"同时触发交易签名与 tx_id 校验异常（共捕获 {error_count} 项密码学错误）。"
                ),
            ),
            StepLog(
                status="valid",
                title="触发 SHA-256 雪崩效应告警",
                detail=(
                    f"重算区块头双哈希共 {avalanche['diff_bits']}/{avalanche['total_bits']} 比特发生翻转"
                    f"（差异率 {avalanche['ratio_pct']}%），原 PoW 前导零目标瞬间失效。"
                ),
            ),
            StepLog(
                status="valid",
                title="精准定位受损高度并阻断级联断链",
                detail=f"全链校验器锁定首个受损高度 #{broken_idx}，自 #{idx} 至链尾共 {cascade_count} 个区块被标红拒绝。",
            ),
        ],
        snapshot=snapshot,
    )


# [AI-Generated] T3.1 双模式对照运行入口，返回前端安全控制台直接渲染的完整载荷
def compare_tamper_attack(
    blockchain: Blockchain,
    block_index: int = 1,
    new_amount: Decimal | int | float | str = Decimal("9999"),
    apply_to_live_chain: bool = False,
) -> dict[str, Any]:
    """并行执行防御关闭与防御开启两组历史篡改演练，输出对称比较结果。"""
    # 先在沙箱中运行防御关闭组，再在防御开启组中按需应用到展示链，避免两次重复改写
    vulnerable = simulate_tamper_attack(
        blockchain=blockchain,
        block_index=block_index,
        new_amount=new_amount,
        defense_enabled=False,
        apply_to_live_chain=False,
    )
    defended = simulate_tamper_attack(
        blockchain=blockchain,
        block_index=block_index,
        new_amount=new_amount,
        defense_enabled=True,
        apply_to_live_chain=apply_to_live_chain,
    )
    snap = defended.snapshot
    return {
        "attack_type": "tamper",
        "block_index": snap["block_index"],
        "orig_amount": snap["orig_amount"],
        "new_amount": snap["new_amount"],
        "orig_merkle": snap["orig_merkle"],
        "new_merkle": snap["new_merkle"],
        "orig_hash": snap["orig_hash"],
        "new_hash": snap["new_hash"],
        "avalanche": snap["avalanche"],
        "cascade_count": snap["cascade_count"],
        "applied_live": snap["applied_live"],
        "vulnerable": vulnerable.to_side_dict(),
        "defended": defended.to_side_dict(),
    }
