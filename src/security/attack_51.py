"""
文件名称：src/security/attack_51.py
模块职责：T3.2 51% 算力攻击与防御模拟 —— 真实构建诚实分支与攻击者私有分叉链，对比纯最长链重组 vs 确认数与检查点防御。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
"""

from __future__ import annotations  # 启用前向类型注解

from decimal import Decimal  # 精确转账金额
from typing import Any  # 通用类型标注

from core.blockchain import Blockchain
from crypto.wallet import Wallet
from security.base import SimulationResult, StepLog


# [Human-Audited & Fixed] T3.2 沙箱构建真实诚实链与占算力优势的私有分叉链
def _build_51_fork_scenario(
    attacker_hashrate: int,
    min_confirmations: int,
    checkpoint_height: int,
) -> dict[str, Any]:
    """在独立沙箱中真实执行 SECP256k1 交易签名与 PoW 挖矿，生成诚实分支与更长攻击私有链。"""
    # 规范参数边界，确保场景可快速完成真实 PoW 挖矿
    hr = max(51, min(95, int(attacker_hashrate)))
    conf = max(2, min(12, int(min_confirmations)))
    fork_height = 1
    # 确保检查点位于分叉点之后且处于诚实链已确认范围内
    cp = max(fork_height + 1, min(fork_height + conf, int(checkpoint_height)))

    # 创建独立的攻击者、商户与诚实矿工 SECP256k1 钱包
    attacker = Wallet.from_seed("attack51-attacker", "Attacker（恶意矿工）")
    merchant = Wallet.from_seed("attack51-merchant", "Merchant（受害商户）")
    honest_miner = Wallet.from_seed("attack51-honest", "HonestMiner（诚实矿工）")

    # 初始化难度 d=2 的沙箱主链（每个块约 256 次双哈希，真实 PoW 仅需数毫秒）
    base_chain = Blockchain(
        difficulty=2,
        initialize_demo=False,
        genesis_allocations={attacker.address: Decimal("200")},
    )
    for w in (attacker, merchant, honest_miner):
        base_chain.register_wallet(w)

    # 先挖出分叉基准区块 #1
    base_ts = base_chain.chain[0].header.timestamp + 30
    base_chain.mine_block(honest_miner.address, timestamp=base_ts, difficulty_override=2)

    # 从分叉点 #1 深拷贝出两条并行演化分支：诚实主链 vs 攻击者私有分叉链
    honest_chain = base_chain.clone_sandbox()
    attacker_chain = base_chain.clone_sandbox()

    # 1. 在诚实链上，攻击者签发一笔真实支付给商户的 120 BC 交易并随诚实矿工挖出确认块
    victim_tx = honest_chain.create_and_submit_transaction(
        attacker.address,
        merchant.address,
        Decimal("120"),
        timestamp=base_ts + 10,
    )
    honest_ts = base_ts + 20
    # 诚实链挖出 conf 个确认块（含受害交易所在块），商户据此认为已确认
    for step in range(conf):
        honest_chain.mine_block(
            honest_miner.address,
            timestamp=honest_ts + step * 15,
            difficulty_override=2,
        )

    # 2. 与此同时，掌握 >50% 算力的攻击者在私有链从 #1 秘密分叉，不包含受害商户交易，
    #    并凭借更高算力比例额外领先 2 个真实 PoW 区块（可根据算力占比反映领先优势）
    lead_blocks = 2 if hr < 75 else 3
    attacker_mined = conf + lead_blocks
    evil_ts = base_ts + 18
    for step in range(attacker_mined):
        attacker_chain.mine_block(
            attacker.address,
            timestamp=evil_ts + step * 12,
            difficulty_override=2,
        )

    honest_tip = honest_chain.chain[-1].header.index
    attacker_tip = attacker_chain.chain[-1].header.index
    honest_work = Blockchain.calculate_cumulative_work(honest_chain.chain)
    attacker_work = Blockchain.calculate_cumulative_work(attacker_chain.chain)
    reorg_depth = honest_tip - fork_height

    # 核实两条链各自密码学均完整有效
    honest_valid = honest_chain.validate_chain()["is_valid"]
    attacker_valid = attacker_chain.validate_chain()["is_valid"]

    return {
        "attacker_hashrate": hr,
        "min_confirmations": conf,
        "checkpoint_height": cp,
        "fork_height": fork_height,
        "honest_tip": honest_tip,
        "attacker_tip": attacker_tip,
        "honest_work": honest_work,
        "attacker_work": attacker_work,
        "reorg_depth": reorg_depth,
        "victim_tx_id": victim_tx.tx_id,
        "honest_valid": honest_valid,
        "attacker_valid": attacker_valid,
        "honest_chain_blocks": len(honest_chain.chain),
        "attacker_chain_blocks": len(attacker_chain.chain),
        "victim_in_honest": honest_chain.find_transaction(victim_tx.tx_id) is not None,
        "victim_in_attacker": attacker_chain.find_transaction(victim_tx.tx_id) is not None,
    }


# [Human-Audited & Fixed] T3.2 单模式 51% 算力攻击与防御模拟
def simulate_attack_51(
    blockchain: Blockchain,  # 保留统一函数签名以便与其他攻防模块一致
    attacker_hashrate: int = 65,
    min_confirmations: int = 6,
    checkpoint_height: int = 2,
    defense_enabled: bool = True,
    _scenario: dict[str, Any] | None = None,
) -> SimulationResult:
    """对比纯最长链重组（脆弱）与最小确认深度+不可逆检查点防御（安全）的链选择结果。"""
    del blockchain  # 51% 模拟在独立多分支沙箱中运行，避免干扰线上演示主链
    sc = _scenario or _build_51_fork_scenario(attacker_hashrate, min_confirmations, checkpoint_height)

    hr = sc["attacker_hashrate"]
    conf = sc["min_confirmations"]
    cp = sc["checkpoint_height"]
    fork_h = sc["fork_height"]
    honest_tip = sc["honest_tip"]
    attacker_tip = sc["attacker_tip"]
    reorg_depth = sc["reorg_depth"]

    if not defense_enabled:
        # 防御关闭：仅按累计工作量 / 最长链原则无条件触发 Reorg，私有链覆盖诚实分支
        reorg_triggered = sc["attacker_valid"] and sc["attacker_work"] > sc["honest_work"]
        victim_survived = not reorg_triggered
        return SimulationResult(
            attack_name="attack51",
            defense_enabled=False,
            attack_succeeded=reorg_triggered,
            outcome="51% 重组成功（原交易被回滚抹除）" if reorg_triggered else "重组未触发",
            metrics=[
                {"label": "攻击者算力", "value": f"{hr}%"},
                {"label": "私有链长度", "value": f"{attacker_tip + 1} 块"},
                {"label": "受害交易状态", "value": "已回滚作废" if not victim_survived else "仍存在"},
            ],
            logs=[
                StepLog(
                    status="info",
                    title=f"在分叉点 #{fork_h} 后签发商户交易 {sc['victim_tx_id'][:10]}…",
                    detail=f"诚实链将该交易打包并推进至高度 #{honest_tip}（累计工作量 {sc['honest_work']}）。",
                ),
                StepLog(
                    status="warn",
                    title=f"攻击者以 {hr}% 算力秘密挖出更长私有链",
                    detail=(
                        f"从高度 #{fork_h} 分叉构建不含商户支付交易的真实 PoW 私有链，"
                        f"高度达 #{attacker_tip}（累计工作量 {sc['attacker_work']} > 诚实链）。"
                    ),
                ),
                StepLog(
                    status="danger",
                    title="广播私有链触发深度重组（Reorg）",
                    detail=(
                        f"节点遵循纯最长链规则回滚 {reorg_depth} 个诚实区块并切换至攻击分支，"
                        "原商户交易彻底抹除，攻击者实现 51% 双花。"
                    ),
                ),
            ],
            snapshot={**sc, "reorg_triggered": reorg_triggered, "victim_survived": victim_survived},
        )

    # 防御开启：启用「关键高度检查点 (Checkpoint) + 最小确认深度不可逆阈值」双防线
    violates_checkpoint = fork_h < cp <= honest_tip
    exceeds_reorg_limit = reorg_depth >= conf
    rejected = violates_checkpoint or exceeds_reorg_limit
    reorg_triggered = not rejected
    victim_survived = not reorg_triggered

    return SimulationResult(
        attack_name="attack51",
        defense_enabled=True,
        attack_succeeded=reorg_triggered,
        outcome="防御拦截（拒绝深度链重组）" if rejected else "防御未拦截",
        metrics=[
            {"label": "最小确认阈值", "value": f"{conf} 确认"},
            {"label": "关键检查点", "value": f"高度 #{cp}"},
            {"label": "受害交易状态", "value": "安全留存" if victim_survived else "被回滚"},
        ],
        logs=[
            StepLog(
                status="info",
                title="收到外部更长私有分叉链广播",
                detail=(
                    f"候选分叉链高度 #{attacker_tip}（工作量 {sc['attacker_work']}），"
                    f"共同祖先位于 #{fork_h}，企图回滚深度达 {reorg_depth} 个区块。"
                ),
            ),
            StepLog(
                status="valid",
                title="触发不可逆检查点与确认深度红线",
                detail=(
                    f"检测到分叉回滚路径跨越已锁定检查点 #{cp}，"
                    f"且回滚深度 ({reorg_depth}) 达到最小确认保护阈值 ({conf})。"
                ),
            ),
            StepLog(
                status="valid",
                title="拒绝切换主链并隔离恶意分支",
                detail=(
                    f"节点拒绝执行 Reorg，诚实主链保持高度 #{honest_tip}，"
                    f"受害商户交易 {sc['victim_tx_id'][:10]}… 最终性得到保全。"
                ),
            ),
        ],
        snapshot={
            **sc,
            "violates_checkpoint": violates_checkpoint,
            "exceeds_reorg_limit": exceeds_reorg_limit,
            "reorg_triggered": reorg_triggered,
            "victim_survived": victim_survived,
        },
    )


# [AI-Generated] T3.2 双模式对称比较入口（复用同一真实 PoW 沙箱场景提升对比公平性与响应速度）
def compare_attack_51(
    blockchain: Blockchain,
    attacker_hashrate: int = 65,
    min_confirmations: int = 6,
    checkpoint_height: int = 2,
) -> dict[str, Any]:
    """在同一真实分叉沙箱上对比无防御重组与检查点+确认数防御结果。"""
    scenario = _build_51_fork_scenario(attacker_hashrate, min_confirmations, checkpoint_height)
    vulnerable = simulate_attack_51(
        blockchain=blockchain,
        attacker_hashrate=attacker_hashrate,
        min_confirmations=min_confirmations,
        checkpoint_height=checkpoint_height,
        defense_enabled=False,
        _scenario=scenario,
    )
    defended = simulate_attack_51(
        blockchain=blockchain,
        attacker_hashrate=attacker_hashrate,
        min_confirmations=min_confirmations,
        checkpoint_height=checkpoint_height,
        defense_enabled=True,
        _scenario=scenario,
    )
    return {
        "attack_type": "attack51",
        "fork_height": scenario["fork_height"],
        "honest_tip": scenario["honest_tip"],
        "attacker_tip": scenario["attacker_tip"],
        "checkpoint_height": scenario["checkpoint_height"],
        "min_confirmations": scenario["min_confirmations"],
        "attacker_hashrate": scenario["attacker_hashrate"],
        "honest_work": scenario["honest_work"],
        "attacker_work": scenario["attacker_work"],
        "vulnerable": vulnerable.to_side_dict(),
        "defended": defended.to_side_dict(),
    }
