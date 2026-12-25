"""
文件名称：src/security/double_spend.py
模块职责：T3.3 双花攻击与防御模拟 —— 构造两笔真实签名同 Nonce 冲突转账，对比无锁放行 vs Nonce/Pending 锁定即时拦截。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
"""

from __future__ import annotations  # 启用前向类型注解

import time  # 生成真实交易时间戳
from decimal import Decimal  # 精确计算账户余额与锁定金额
from typing import Any  # 通用类型标注

from core.blockchain import Blockchain
from core.models import Transaction, parse_amount
from crypto.wallet import Wallet
from security.base import SimulationResult, StepLog

# 双花沙箱标准测试账户初始余额（100.00 BC，便于直观看出 2 * amount > 100 透支效应）
SANDBOX_INITIAL_BALANCE: Decimal = Decimal("100")


# [Human-Audited & Fixed] 构建包含真实 SECP256k1 签名冲突交易 Tx1 / Tx2 的独立沙箱
def _prepare_double_spend_sandbox(amount: Decimal) -> tuple[Blockchain, Transaction, Transaction, Wallet]:
    """初始化 100 BC 沙箱账户并签发两笔同 Nonce 的冲突交易 Tx1 (给商户 Bob) 与 Tx2 (给同伙 Charlie)。"""
    alice = Wallet.from_seed("ds-alice", "Alice（发起方）")
    bob = Wallet.from_seed("ds-bob", "Bob（商户）")
    charlie = Wallet.from_seed("ds-charlie", "Charlie（同伙）")

    sandbox = Blockchain(
        difficulty=1,
        initialize_demo=False,
        genesis_allocations={alice.address: SANDBOX_INITIAL_BALANCE},
    )
    for w in (alice, bob, charlie):
        sandbox.register_wallet(w)

    # 设定两笔冲突交易共享同一个预期 Nonce（制造经典同 Nonce 抢跑 / 双花冲突）
    conflict_nonce = sandbox.get_pending_nonce(alice.address) + 1
    now_ts = int(time.time())

    # Tx1：支付给诚实商户 Bob，采用真实 SECP256k1 RFC6979 签名
    tx1 = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=amount,
        timestamp=now_ts,
        nonce=conflict_nonce,
        sender_label=alice.label,
        recipient_label=bob.label,
    ).sign_with(alice)

    # Tx2：同一时刻将同一笔资金（相同 Nonce）重复转给攻击同伙 Charlie
    tx2 = Transaction(
        sender=alice.address,
        recipient=charlie.address,
        amount=amount,
        timestamp=now_ts + 1,
        nonce=conflict_nonce,
        sender_label=alice.label,
        recipient_label=charlie.label,
    ).sign_with(alice)

    return sandbox, tx1, tx2, alice


# [Human-Audited & Fixed] T3.3 单模式双花攻击模拟
def simulate_double_spend(
    blockchain: Blockchain,  # 保留统一函数签名
    amount: Decimal | int | float | str = Decimal("80"),
    defense_enabled: bool = True,
) -> SimulationResult:
    """在独立沙箱中依次提交两笔冲突交易 Tx1 与 Tx2，对比关闭/开启 Nonce 与 Pending 锁定的结果。"""
    del blockchain  # 双花模拟在 100 BC 独立沙箱中运行，不污染线上主链
    spend_amount = parse_amount(amount)
    if spend_amount > SANDBOX_INITIAL_BALANCE:
        raise ValueError(f"单笔双花测试金额不能超过沙箱账户初始余额 {SANDBOX_INITIAL_BALANCE} BC")

    sandbox, tx1, tx2, alice = _prepare_double_spend_sandbox(spend_amount)
    balance = SANDBOX_INITIAL_BALANCE

    base_snapshot: dict[str, Any] = {
        "balance": float(balance),
        "amount": float(spend_amount),
        "tx1": {
            "id": tx1.tx_id,
            "to": tx1.recipient_label,
            "amount": float(tx1.amount),
            "nonce": tx1.nonce,
        },
        "tx2": {
            "id": tx2.tx_id,
            "to": tx2.recipient_label,
            "amount": float(tx2.amount),
            "nonce": tx2.nonce,
        },
    }

    if not defense_enabled:
        # 防御关闭：跳过 Nonce 冲突校验与 Pending 余额锁定，两笔交易均可进入 Mempool
        sandbox.add_transaction(tx1, enforce_nonce=False, enforce_pending_lock=False)
        sandbox.add_transaction(tx2, enforce_nonce=False, enforce_pending_lock=False)
        both_accepted = len(sandbox.mempool) == 2
        total_spent = spend_amount * Decimal("2")
        return SimulationResult(
            attack_name="double_spend",
            defense_enabled=False,
            attack_succeeded=both_accepted,
            outcome="双花成功（同一资金重复支出）" if both_accepted else "未能复现双花",
            metrics=[
                {"label": "账户初始余额", "value": f"{balance:.2f}"},
                {"label": "两笔总支出", "value": f"{total_spent:.2f}"},
                {"label": "池内状态", "value": "双双放行"},
            ],
            logs=[
                StepLog(
                    status="info",
                    title=f"签发 Tx1 支付商户 Bob（{spend_amount:.2f} BC）",
                    detail=f"Alice 使用余额 {balance:.2f} BC 签发合法交易 Tx1（Nonce={tx1.nonce}，ECDSA 签名有效）。",
                ),
                StepLog(
                    status="danger",
                    title="关闭 Nonce 冲突校验与 Pending 余额锁定",
                    detail=(
                        f"同秒广播冲突交易 Tx2 向 Charlie 再转 {spend_amount:.2f} BC（同为 Nonce={tx2.nonce}）；"
                        "因未校验待确认支出锁定与同 Nonce 冲突，两笔交易同时放行入池。"
                    ),
                ),
                StepLog(
                    status="danger",
                    title="账户超额透支、零确认商户蒙受损失",
                    detail=(
                        f"池内累计支出 {total_spent:.2f} BC 远超账户实际余额 {balance:.2f} BC，"
                        "若零确认商户提前发货将直接遭受双花欺诈。"
                    ),
                ),
            ],
            snapshot={**base_snapshot, "mempool_size": len(sandbox.mempool), "tx2_rejected": False},
        )

    # 防御开启：启用完整的 Mempool 六重校验（严格 Nonce 递增 + 同 Nonce 拦截 + Pending 余额锁定）
    sandbox.add_transaction(tx1, enforce_nonce=True, enforce_pending_lock=True)
    locked_after_tx1 = sandbox.get_pending_locked_amount(alice.address)
    avail_after_tx1 = sandbox.get_available_balance(alice.address)

    tx2_rejected = False
    reject_reason = ""
    try:
        sandbox.add_transaction(tx2, enforce_nonce=True, enforce_pending_lock=True)
    except ValueError as exc:
        tx2_rejected = True
        reject_reason = str(exc)

    return SimulationResult(
        attack_name="double_spend",
        defense_enabled=True,
        attack_succeeded=not tx2_rejected,
        outcome="防御拦截（入池阶段即时阻断）" if tx2_rejected else "防御未生效",
        metrics=[
            {"label": "已锁定 Pending", "value": f"{locked_after_tx1:.2f}"},
            {"label": "剩余可用余额", "value": f"{avail_after_tx1:.2f}"},
            {"label": "Tx2 处理结果", "value": "入池拒绝" if tx2_rejected else "异常放行"},
        ],
        logs=[
            StepLog(
                status="valid",
                title=f"Tx1 通过六重入池校验并锁定 {locked_after_tx1:.2f} BC",
                detail=(
                    f"校验 ECDSA 签名、公钥-地址绑定与 Nonce={tx1.nonce} 通过；"
                    f"系统实时锁定 Pending 余额 {locked_after_tx1:.2f} BC，剩余可用 {avail_after_tx1:.2f} BC。"
                ),
            ),
            StepLog(
                status="valid",
                title="Mempool 即时拦截冲突交易 Tx2",
                detail=f"拦截依据：{reject_reason}",
            ),
            StepLog(
                status="valid",
                title="双花企图在入口阶段被彻底阻断",
                detail="交易池内仅保留合法交易 Tx1（1 笔），结合出块多确认机制可完全消除双花风险。",
            ),
        ],
        snapshot={
            **base_snapshot,
            "mempool_size": len(sandbox.mempool),
            "locked_balance": float(locked_after_tx1),
            "available_balance": float(avail_after_tx1),
            "tx2_rejected": tx2_rejected,
            "reject_reason": reject_reason,
        },
    )


# [AI-Generated] T3.3 双模式对照运行入口
def compare_double_spend(
    blockchain: Blockchain,
    amount: Decimal | int | float | str = Decimal("80"),
) -> dict[str, Any]:
    """并行执行无防御放行与有防御拦截两组双花演练，返回前端渲染结构。"""
    vulnerable = simulate_double_spend(blockchain=blockchain, amount=amount, defense_enabled=False)
    defended = simulate_double_spend(blockchain=blockchain, amount=amount, defense_enabled=True)
    snap = defended.snapshot
    return {
        "attack_type": "double_spend",
        "balance": snap["balance"],
        "amount": snap["amount"],
        "tx1": snap["tx1"],
        "tx2": snap["tx2"],
        "vulnerable": vulnerable.to_side_dict(),
        "defended": defended.to_side_dict(),
    }
