"""
文件名称：src/security/base.py
模块职责：定义攻防演练模块统一输出模型 StepLog 与 SimulationResult，确保 4 类攻防接口结构一致。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

from dataclasses import dataclass, field  # 声明结构化攻防日志与结果模型
from typing import Any  # 通用类型标注


# [AI-Generated] 单步攻防执行日志项，用于前端时间线渲染与测试断言
@dataclass
class StepLog:
    """描述攻防模拟过程中的单个关键步骤及其安全状态语义。"""

    # 状态级别：info（中性过程）| warn（风险警示）| danger（攻击得手）| valid（防御拦截）
    status: str
    # 步骤标题（简短概括该步动作）
    title: str
    # 步骤详细说明（包含关键密码学数值、拦截原因或账本状态变化）
    detail: str

    # [AI-Generated] 导出为 JSON 序列化字典
    def to_dict(self) -> dict[str, str]:
        """将日志项导出为前端时间线直接消费的字典。"""
        return {
            "status": self.status,
            "title": self.title,
            "detail": self.detail,
        }


# [AI-Generated] 统一攻防模拟结果模型，封装单模式运行指标、日志与可视化快照
@dataclass
class SimulationResult:
    """统一封装某类攻击在指定防御开关下的完整执行结果与关键指标。"""

    # 攻击类型标识：tamper | attack51 | double_spend | timestamp
    attack_name: str
    # 是否启用对应安全防御机制
    defense_enabled: bool
    # 攻击是否得手（防御关闭预期 True，防御开启预期 False）
    attack_succeeded: bool
    # 一句话结论摘要，用于界面顶部状态徽章展示
    outcome: str
    # 三格核心展示指标列表 [{"label": ..., "value": ...}]
    metrics: list[dict[str, str]] = field(default_factory=list)
    # 按执行顺序排列的分步过程日志
    logs: list[StepLog] = field(default_factory=list)
    # 供专项可视化组件或自动化测试核验的详细快照字典
    snapshot: dict[str, Any] = field(default_factory=dict)

    # [AI-Generated] 导出为单侧对照栏所需字典结构
    def to_side_dict(self) -> dict[str, Any]:
        """导出适配前端双模式对照单栏渲染的字典结构。"""
        return {
            "defense_enabled": self.defense_enabled,
            "attack_succeeded": self.attack_succeeded,
            "outcome": self.outcome,
            "metrics": self.metrics,
            "logs": [step.to_dict() for step in self.logs],
            "snapshot": self.snapshot,
        }

    # [AI-Generated] 导出为完整结果字典（包含攻击标识与所有细节）
    def to_dict(self) -> dict[str, Any]:
        """导出完整模拟结果字典，供单模式 API 与单元测试使用。"""
        data = self.to_side_dict()
        data["attack_name"] = self.attack_name
        return data
