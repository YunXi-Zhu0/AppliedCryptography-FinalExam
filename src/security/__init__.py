"""
文件名称：src/security/__init__.py
模块职责：安全攻防模拟包导出入口，暴露统一结果模型及四类核心攻防模拟函数。
来源总览：[AI-Generated]
"""

from .attack_51 import compare_attack_51, simulate_attack_51
from .base import SimulationResult, StepLog
from .double_spend import compare_double_spend, simulate_double_spend
from .tamper_attack import compare_tamper_attack, simulate_tamper_attack
from .timestamp_attack import compare_timestamp_attack, simulate_timestamp_attack

__all__ = [
    "SimulationResult",
    "StepLog",
    "compare_attack_51",
    "compare_double_spend",
    "compare_tamper_attack",
    "compare_timestamp_attack",
    "simulate_attack_51",
    "simulate_double_spend",
    "simulate_tamper_attack",
    "simulate_timestamp_attack",
]
