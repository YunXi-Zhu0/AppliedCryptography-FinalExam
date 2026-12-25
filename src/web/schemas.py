"""
文件名称：src/web/schemas.py
模块职责：定义 FastAPI REST 接口的 Pydantic v2 请求与响应数据校验模型，自动生成 OpenAPI 文档。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

from typing import Any, Literal, Optional  # 类型标注

from pydantic import BaseModel, Field  # Pydantic v2 请求校验基类


# [AI-Generated] 创建钱包请求体
class CreateWalletRequest(BaseModel):
    """创建新 SECP256k1 钱包的请求参数模型。"""

    # 可选自定义账户名称，留空时由后端自动分配 NodeUser-N
    label: Optional[str] = Field(default=None, max_length=64, description="钱包显示标签")


# [AI-Generated] 创建并提交交易请求体（同时支持托管钱包自动签名与外部预签名 raw 交易）
class SubmitTransactionRequest(BaseModel):
    """提交交易至 Mempool 的请求参数模型。"""

    # 发送方钱包地址
    sender: str = Field(..., min_length=1, description="发送方钱包地址")
    # 接收方钱包地址
    recipient: str = Field(..., min_length=1, description="接收方钱包地址")
    # 转账金额（支持数字或精确字符串，后端统一转 Decimal 并校验正值）
    amount: float | int | str = Field(..., description="转账金额（必须严格大于 0）")
    # 以下字段仅在提交外部预签名原始交易时提供
    nonce: Optional[int] = Field(default=None, description="可选：外部预签名交易 Nonce")
    timestamp: Optional[int] = Field(default=None, description="可选：外部预签名交易时间戳")
    public_key: Optional[str] = Field(default=None, description="可选：外部预签名交易公钥 hex")
    signature: Optional[str] = Field(default=None, description="可选：外部预签名交易 ECDSA 签名 hex")
    tx_id: Optional[str] = Field(default=None, description="可选：外部预签名交易双哈希 tx_id")


# [AI-Generated] PoW 挖矿请求体
class MineBlockRequest(BaseModel):
    """触发 PoW 工作量证明挖矿的请求参数模型。"""

    # 接收 50 BC Coinbase 奖励的矿工钱包地址（留空则默认使用当前最后一个矿工钱包）
    miner_address: Optional[str] = Field(default=None, description="出块矿工钱包地址")


# [AI-Generated] 调节 PoW 难度与动态难度模式请求体
class SetDifficultyRequest(BaseModel):
    """调节挖矿难度与动态难度调节开关的请求参数模型。"""

    # 静态目标前导零位数（1~5）
    difficulty: Optional[int] = Field(default=None, ge=1, le=5, description="PoW 前导零难度 (1-5)")
    # 是否启用基于最近出块耗时的动态难度调节
    dynamic_difficulty: Optional[bool] = Field(default=None, description="是否启用动态难度调节")


# [AI-Generated] 导入链快照请求体
class ImportChainRequest(BaseModel):
    """校验并导入链 JSON 快照的请求参数模型。"""

    # 可以传入原始 JSON 字符串或已解析的快照对象字典
    snapshot: str | dict[str, Any] = Field(..., description="链 JSON 快照字符串或字典对象")


# [AI-Generated] Merkle Proof 单步路径项
class MerkleProofStepSchema(BaseModel):
    """SPV 证明路径中的单个兄弟节点描述。"""

    level: Optional[int] = Field(default=None, description="节点所在 Merkle 树层级")
    index: Optional[int] = Field(default=None, description="节点在该层的下标索引")
    position: Literal["left", "right"] = Field(..., description="兄弟节点位于左或右侧")
    hash: str = Field(..., min_length=1, description="兄弟节点 64 位十六进制哈希")


# [AI-Generated] 独立 SPV Merkle Proof 验真请求体
class VerifyMerkleProofRequest(BaseModel):
    """独立轻节点 Merkle 存在性证明验真请求参数模型。"""

    tx_id: str = Field(..., min_length=1, description="待验证目标交易的 tx_id")
    proof: list[MerkleProofStepSchema] = Field(default_factory=list, description="兄弟节点路径数组")
    expected_root: str = Field(..., min_length=1, description="区块头声明的预期 Merkle Root")
    # 设为 True 时故意翻转第一步证明哈希首字符，直观演示 SPV 验真失败
    tamper_demo: bool = Field(default=False, description="是否演示篡改证明哈希导致验真失败")


# [AI-Generated] T3.1 历史区块篡改演练请求体
class TamperAttackRequest(BaseModel):
    """触发历史区块篡改模拟的参数模型。"""

    block_index: int = Field(default=1, ge=1, description="目标历史区块高度 (>=1)")
    new_amount: float | int | str = Field(default=9999, description="篡改后的恶意交易金额")
    apply_to_live_chain: bool = Field(default=False, description="是否同步作用于当前展示链")
    compare_both: bool = Field(default=True, description="是否返回防御关闭/开启双模式对照")
    defense_enabled: bool = Field(default=True, description="单模式运行时的防御开关")


# [AI-Generated] T3.2 51% 算力攻击演练请求体
class Attack51Request(BaseModel):
    """触发 51% 算力攻击与确认数/检查点防御模拟的参数模型。"""

    attacker_hashrate: int = Field(default=65, ge=51, le=95, description="攻击者算力占比 (%)")
    min_confirmations: int = Field(default=6, ge=2, le=12, description="最小确认数阈值")
    checkpoint_height: int = Field(default=2, ge=1, le=12, description="不可逆检查点区块高度")
    compare_both: bool = Field(default=True, description="是否返回双模式对照")
    defense_enabled: bool = Field(default=True, description="单模式运行时的防御开关")


# [AI-Generated] T3.3 双花攻击演练请求体
class DoubleSpendRequest(BaseModel):
    """触发双花攻击与 Nonce/Pending 锁定防御模拟的参数模型。"""

    amount: float | int | str = Field(default=80, description="单笔双花转账金额（沙箱余额 100 BC）")
    compare_both: bool = Field(default=True, description="是否返回双模式对照")
    defense_enabled: bool = Field(default=True, description="单模式运行时的防御开关")


# [AI-Generated] T3.4 时间戳篡改攻击演练请求体
class TimestampAttackRequest(BaseModel):
    """触发极端过去/未来时间戳攻击与 MTP/未来漂移防御模拟的参数模型。"""

    mode: Literal["past", "future"] = Field(default="past", description="时间戳篡改方向：past 或 future")
    compare_both: bool = Field(default=True, description="是否返回双模式对照")
    defense_enabled: bool = Field(default=True, description="单模式运行时的防御开关")
