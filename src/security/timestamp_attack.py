"""
文件名称：src/security/timestamp_attack.py
模块职责：T3.4 时间戳篡改攻击与防御模拟 —— 构造极端过去/未来时间戳区块并对比无约束上链 vs MTP 与未来漂移双边界拦截。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-07 [Human-Audited & Fixed]: 验证中位时间过去值 (MTP) 下限与 +2 小时最大未来漂移上限对异常区块的精准阻断
"""

from __future__ import annotations  # 启用前向类型注解

import time  # 获取当前参考时间与格式化时间展示
from datetime import datetime  # 友好时间字符串格式化
from typing import Any  # 通用类型标注

from core.blockchain import MAX_FUTURE_DRIFT, Blockchain
from crypto.wallet import Wallet
from security.base import SimulationResult, StepLog


# [AI-Generated] 将 Unix 秒级时间戳格式化为可读本地时间字符串
def _fmt_ts(ts: int) -> str:
    """格式化时间戳为 YYYY-MM-DD HH:MM:SS 字符串用于过程日志展示。"""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


# [Human-Audited & Fixed] T3.4 单模式时间戳篡改攻击与 MTP/漂移防御模拟
def simulate_timestamp_attack(
    blockchain: Blockchain,
    mode: str = "past",
    defense_enabled: bool = True,
) -> SimulationResult:
    """构造极端过去时间（企图压低难度）或极端未来时间区块，对比关闭/开启 MTP 与未来漂移校验的判定结果。"""
    norm_mode = mode.lower().strip()
    if norm_mode not in ("past", "future"):
        raise ValueError("时间戳攻击模式仅支持 'past'（极端过去）或 'future'（极端未来）")

    is_past = norm_mode == "past"
    sandbox = blockchain.clone_sandbox()
    # 使用轻量难度 d=2 保障演练毫秒级完成真实 PoW
    sandbox.set_difficulty(difficulty=2, dynamic_difficulty=True)

    # 选取一个合法矿工地址用于构造恶意区块
    if sandbox.wallets:
        miner_address = next(iter(sandbox.wallets.values())).address
    else:
        tmp_miner = Wallet.from_seed("ts-evil-miner", "EvilMiner")
        sandbox.register_wallet(tmp_miner)
        miner_address = tmp_miner.address

    # 计算当前沙箱链的真实中位时间过去值 (MTP) 与未来时间漂移上限
    mtp = sandbox.get_median_time_past()
    now_ts = max(int(time.time()), sandbox.chain[-1].header.timestamp + 60)
    max_future = now_ts + MAX_FUTURE_DRIFT

    # 按模式构造恶意时间戳：过去模式早于 MTP 一小时；未来模式超出 +2h 上限 90 分钟
    evil_ts = (mtp - 3600) if is_past else (max_future + 5400)
    # 水平时间刻度轴上的视觉标记百分比位置（过去异常区落于左侧 14%，未来异常区落于右侧 88%）
    marker_pct = 14 if is_past else 88

    # 记录挖矿前的原始难度以便度量时间戳操纵对动态难度调节的偏移影响
    orig_difficulty = sandbox.difficulty
    base_snapshot: dict[str, Any] = {
        "mode": norm_mode,
        "mtp": mtp,
        "now": now_ts,
        "max_future": max_future,
        "evil_ts": evil_ts,
        "marker_pct": marker_pct,
        "orig_difficulty": orig_difficulty,
    }

    if not defense_enabled:
        # 防御关闭：跳过 MTP 与未来漂移检查，恶意时间戳区块成功完成真实 PoW 并追加上链
        evil_block = sandbox.mine_block(
            miner_address=miner_address,
            timestamp=evil_ts,
            enforce_timestamp=False,
            difficulty_override=2,
        )
        # 检查关闭时间戳校验后的动态难度偏移情况
        new_difficulty = sandbox.difficulty
        diff_delta = new_difficulty - orig_difficulty
        diff_effect = (
            f"异常变动 ({diff_delta:+d})"
            if diff_delta != 0
            else ("时间倒流扭曲窗口" if is_past else "时间轴未来漂移")
        )
        return SimulationResult(
            attack_name="timestamp",
            defense_enabled=False,
            attack_succeeded=True,
            outcome="过去时间篡改上链（干扰难度窗口）" if is_past else "未来时间篡改上链（破坏出块节奏）",
            metrics=[
                {"label": "恶意时间戳偏移", "value": "-60 分钟 (低于MTP)" if is_past else "+210 分钟 (超未来限)"},
                {"label": "MTP / 漂移校验", "value": "已关闭"},
                {"label": "难度调节影响", "value": diff_effect},
            ],
            logs=[
                StepLog(
                    status="warn",
                    title="构造极端过去时间戳区块" if is_past else "构造极端未来时间戳区块",
                    detail=(
                        f"恶意矿工将候选区块 #{evil_block.header.index} 的 timestamp 设为 {_fmt_ts(evil_ts)} "
                        f"并真实求得 PoW 有效哈希 {evil_block.hash[:12]}…（尝试 {evil_block.hash_attempts} 次）。"
                    ),
                ),
                StepLog(
                    status="danger",
                    title="节点未启用时间窗协议校验",
                    detail="接收区块时未检查 MTP 下限与 +2 小时未来漂移上限，非法时间戳区块被直接写入主链。",
                ),
                StepLog(
                    status="danger",
                    title="主链时间单调性与难度调节遭破坏",
                    detail=(
                        f"异常时间戳污染最近出块间隔统计（MTP={_fmt_ts(mtp)}），"
                        "恶意矿工可借此人为操纵后续动态难度或抢占时间锁合约。"
                    ),
                ),
            ],
            snapshot={
                **base_snapshot,
                "accepted_block_index": evil_block.header.index,
                "accepted_block_hash": evil_block.hash,
                "new_difficulty": new_difficulty,
            },
        )

    # 防御开启：调用真实 MTP 下限 + 最大未来漂移上限校验并验证 mine_block 拒绝接收
    ts_ok, ts_reason = sandbox.validate_block_timestamp(evil_ts, current_time=now_ts)
    rejected = not ts_ok
    if not rejected:
        # 理论兜底：若校验未拦截则抛出异常以暴露逻辑缺陷
        raise RuntimeError("时间戳防御未能拦截预期非法时间戳")

    # 进一步确认带防御的 mine_block 同样抛出 ValueError 阻止上链
    mine_rejected = False
    try:
        sandbox.mine_block(
            miner_address=miner_address,
            timestamp=evil_ts,
            enforce_timestamp=True,
            difficulty_override=2,
        )
    except ValueError:
        mine_rejected = True

    return SimulationResult(
        attack_name="timestamp",
        defense_enabled=True,
        attack_succeeded=not (rejected and mine_rejected),
        outcome="防御拦截（超出合法时间窗）",
        metrics=[
            {"label": "MTP 下限", "value": _fmt_ts(mtp)[11:]},
            {"label": "未来漂移上限", "value": "+120 分钟"},
            {"label": "区块判定", "value": "协议拒绝"},
        ],
        logs=[
            StepLog(
                status="info",
                title="计算前序区块中位时间（MTP）与未来上限",
                detail=f"当前链 MTP 下限为 {_fmt_ts(mtp)}，允许的最大未来时间为 {_fmt_ts(max_future)}。",
            ),
            StepLog(
                status="valid",
                title="命中 MTP 下限违例" if is_past else "命中最大未来漂移违例",
                detail=ts_reason,
            ),
            StepLog(
                status="valid",
                title="拒绝恶意区块上链，保护共识节奏",
                detail="共识层拒绝接收异常时间戳区块，主链时间单调性与动态难度调节窗口保持稳健。",
            ),
        ],
        snapshot={
            **base_snapshot,
            "rejected": rejected and mine_rejected,
            "reject_reason": ts_reason,
        },
    )


# [AI-Generated] T3.4 双模式对称比较入口
def compare_timestamp_attack(
    blockchain: Blockchain,
    mode: str = "past",
) -> dict[str, Any]:
    """并行执行无校验上链与 MTP+未来漂移拦截对照演练，返回前端渲染结构。"""
    vulnerable = simulate_timestamp_attack(blockchain=blockchain, mode=mode, defense_enabled=False)
    defended = simulate_timestamp_attack(blockchain=blockchain, mode=mode, defense_enabled=True)
    snap = defended.snapshot
    return {
        "attack_type": "timestamp",
        "mode": snap["mode"],
        "mtp": snap["mtp"],
        "now": snap["now"],
        "max_future": snap["max_future"],
        "evil_ts": snap["evil_ts"],
        "marker_pct": snap["marker_pct"],
        "vulnerable": vulnerable.to_side_dict(),
        "defended": defended.to_side_dict(),
    }
