"""
文件名称：src/core/__init__.py
模块职责：区块链核心引擎包导出入口，暴露交易/区块数据模型与核心状态机类。
来源总览：[AI-Generated]
"""

# 导出区块链核心状态机与协议常量
from .blockchain import (
    BLOCK_REWARD,
    DEFAULT_DIFFICULTY,
    GENESIS_PREVIOUS_HASH,
    MAX_DIFFICULTY,
    MAX_FUTURE_DRIFT,
    MIN_DIFFICULTY,
    MTP_WINDOW,
    Blockchain,
)

# 导出交易、区块头与区块数据模型
from .models import (
    COINBASE_SENDER,
    COINBASE_SIGNATURE,
    Block,
    BlockHeader,
    Transaction,
    format_amount,
    parse_amount,
)

__all__ = [
    "BLOCK_REWARD",
    "COINBASE_SENDER",
    "COINBASE_SIGNATURE",
    "DEFAULT_DIFFICULTY",
    "GENESIS_PREVIOUS_HASH",
    "MAX_DIFFICULTY",
    "MAX_FUTURE_DRIFT",
    "MIN_DIFFICULTY",
    "MTP_WINDOW",
    "Block",
    "BlockHeader",
    "Blockchain",
    "Transaction",
    "format_amount",
    "parse_amount",
]
