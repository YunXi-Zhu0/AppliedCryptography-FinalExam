"""
文件名称：src/core/models.py
模块职责：定义区块链核心数据结构 Transaction、BlockHeader 与 Block，落实精确金额运算与全字段签名载荷规范。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-01 [Human-Audited & Fixed]: 原 signing_payload() 遗漏 nonce、timestamp 与 public_key 字段，存在重放与公钥替换漏洞
    -> 强制覆盖除 signature 与 tx_id 外的全部交易核心字段并通过 canonical_json 确定性序列化
  - AUDIT-03 [Human-Audited & Fixed]: 原交易金额采用 float 类型，存在二进制浮点精度误差及负值/NaN 边界绕过风险
    -> 统一改用 Decimal 精确表示并严格校验有限正数约束
"""

from __future__ import annotations  # 启用前向类型注解

from dataclasses import dataclass, field  # 声明结构化数据模型
from decimal import Decimal, InvalidOperation  # 精确十进制运算，彻底消除浮点精度漏洞
from typing import Any  # 通用类型标注

from crypto.hash_utils import canonical_json, double_sha256_hex
from crypto.wallet import Wallet, verify_signature

# 系统出块奖励交易（Coinbase）的固定发送方标识与占位签名
COINBASE_SENDER: str = "COINBASE"
COINBASE_SIGNATURE: str = "SYSTEM_COINBASE_NO_SIG"


# [Human-Audited & Fixed] AUDIT-03: 严格解析并校验交易金额，拒绝 bool、NaN、Infinity 与非正数
def parse_amount(value: Any, allow_zero: bool = False) -> Decimal:
    """将任意外部金额输入安全解析为高精度 Decimal，并执行有限性与正值边界校验。"""
    # Python 中 bool 是 int 的子类，必须显式拦截 True/False 伪装成金额
    if isinstance(value, bool):
        raise ValueError("交易金额不能为布尔值")
    try:
        # 统一先转为字符串再构造 Decimal，规避 float 二进制尾数直接带入误差
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, AttributeError, ValueError) as exc:
        raise ValueError(f"无效的金额格式：{value!r}") from exc
    # 严禁 NaN、+Infinity、-Infinity 绕过比较运算
    if not dec.is_finite():
        raise ValueError("交易金额必须为有限数值（禁止 NaN / Infinity）")
    # 校验正数约束（普通交易严格要求 > 0，余额初始化等场景可选允许 == 0）
    if allow_zero:
        if dec < Decimal("0"):
            raise ValueError("金额不能为负数")
    else:
        if dec <= Decimal("0"):
            raise ValueError("交易金额必须严格大于 0")
    # 返回规整化后的精确十进制值
    return dec


# [AI-Generated] 将 Decimal 金额格式化为无科学计数法的标准字符串
def format_amount(amount: Decimal) -> str:
    """把 Decimal 规范格式化为稳定十进制字符串，供签名载荷与序列化使用。"""
    # 去除多余尾零后以定点格式输出，确保 12.50 与 12.5 哈希一致
    normalized = amount.normalize()
    text = format(normalized, "f")
    # 若规范化结果呈现 "-0"，规整为 "0"
    return "0" if text == "-0" else text


# [Human-Audited & Fixed] AUDIT-01 + AUDIT-03: 区块链交易实体模型
@dataclass
class Transaction:
    """封装单笔链上或待打包交易，包含全字段确定性签名载荷与双 SHA-256 交易标识。"""

    # 发送方钱包地址（系统出块奖励固定为 "COINBASE"）
    sender: str
    # 接收方钱包地址
    recipient: str
    # 交易金额（内部强制以 Decimal 精确存储）
    amount: Decimal
    # 交易创建 Unix 秒级时间戳
    timestamp: int
    # 发送方递增防重放序号（Coinbase 交易固定为 0）
    nonce: int
    # 发送方 SECP256k1 公钥（128 位十六进制，Coinbase 为空）
    public_key: str = ""
    # 发送方对 signing_payload() 生成的 ECDSA 签名（128 位十六进制）
    signature: str = ""
    # 交易双 SHA-256 唯一哈希标识
    tx_id: str = ""
    # 以下三个字段仅用于 Web 控制台展示，不参与任何密码学哈希或签名运算
    sender_label: str = ""
    recipient_label: str = ""
    tampered: bool = False

    # [Human-Audited & Fixed] AUDIT-03: 初始化后自动转换并规整金额与整型字段
    def __post_init__(self) -> None:
        """在对象构建后自动将金额转为 Decimal 并补算缺失的 tx_id。"""
        # 仅在未处于人工篡改演示或显式正值检查时转为 Decimal（保留负数以便测试篡改/校验拦截）
        if not isinstance(self.amount, Decimal):
            try:
                self.amount = Decimal(str(self.amount))
            except InvalidOperation as exc:
                raise ValueError(f"交易金额无法解析为 Decimal：{self.amount!r}") from exc
        # 确保时间戳与 Nonce 为标准整数
        self.timestamp = int(self.timestamp)
        self.nonce = int(self.nonce)
        # 若未提供展示标签，则默认回退为地址本身
        if not self.sender_label:
            self.sender_label = self.sender
        if not self.recipient_label:
            self.recipient_label = self.recipient
        # 若调用方未预设 tx_id，则在构建完成后立即计算规范双哈希
        if not self.tx_id:
            self.tx_id = self.compute_tx_id()

    # [AI-Generated] 判断当前交易是否为系统 Coinbase 出块奖励交易
    @property
    def is_coinbase(self) -> bool:
        """返回 True 表示该交易为系统出块奖励（COINBASE）。"""
        return self.sender == COINBASE_SENDER

    # [Human-Audited & Fixed] AUDIT-01: 构造覆盖全部交易核心字段的确定性签名载荷
    def signing_payload(self) -> bytes:
        """生成供 ECDSA 签名与验签使用的规范化 JSON 字节载荷，杜绝未签名字段被篡改。"""
        # 必须覆盖除 signature 与 tx_id 外的全部交易语义字段
        payload_obj = {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": format_amount(self.amount),
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "public_key": self.public_key,
        }
        # 使用 sort_keys=True 确定性序列化为 UTF-8 字节串
        return canonical_json(payload_obj).encode("utf-8")

    # [Human-Audited & Fixed] AUDIT-02: 计算覆盖签名在内的规范化交易双 SHA-256 哈希
    def compute_tx_id(self) -> str:
        """计算整笔交易（含签名）的规范化双 SHA-256 摘要作为唯一 tx_id。"""
        tx_obj = {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": format_amount(self.amount),
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "public_key": self.public_key,
            "signature": self.signature,
        }
        return double_sha256_hex(canonical_json(tx_obj))

    # [AI-Generated] 使用指定钱包对本笔交易执行确定性 ECDSA 签名
    def sign_with(self, wallet: Wallet) -> "Transaction":
        """绑定钱包公钥、执行 RFC6979 Low-S 签名并刷新 tx_id。"""
        # 校验签名钱包地址与交易发送方一致
        if wallet.address != self.sender:
            raise ValueError("签名钱包地址与交易 sender 不一致")
        # 写入公钥后再计算 signing_payload，确保公钥本身受签名保护
        self.public_key = wallet.public_key
        # 使用钱包私钥对规范载荷生成确定性签名
        self.signature = wallet.sign(self.signing_payload())
        # 签名完成后重算包含签名的交易唯一哈希
        self.tx_id = self.compute_tx_id()
        return self

    # [Human-Audited & Fixed] 验证交易的数字签名与公钥-地址绑定关系
    def verify_signature(self) -> bool:
        """核验普通交易的 ECDSA 签名、Low-S 规范及公钥派生地址匹配；Coinbase 校验占位格式。"""
        if self.is_coinbase:
            # 系统奖励交易无发送方私钥，公钥须为空且签名须为系统标记
            return self.public_key == "" and self.signature in ("", COINBASE_SIGNATURE)
        # 普通交易调用密码学层无状态验签函数，同步检查地址强绑定
        return verify_signature(
            public_key_hex=self.public_key,
            payload_bytes=self.signing_payload(),
            signature_hex=self.signature,
            expected_sender=self.sender,
        )

    # [AI-Generated] 导出为兼容前端与 JSON 持久化的字典表示
    def to_dict(self) -> dict[str, Any]:
        """将交易对象序列化为字典，兼顾数值展示与 Decimal 精确恢复。"""
        return {
            "tx_id": self.tx_id,
            "sender": self.sender,
            "sender_label": self.sender_label,
            "recipient": self.recipient,
            "recipient_label": self.recipient_label,
            "amount": float(self.amount),
            "amount_str": format_amount(self.amount),
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "public_key": self.public_key,
            "signature": self.signature,
            "tampered": self.tampered,
        }

    # [AI-Generated] 从字典反序列化重构 Transaction 实例
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Transaction":
        """从序列化字典恢复交易对象，优先读取精确字符串 amount_str。"""
        # 优先使用 amount_str 保留原始 Decimal 精度，回退读取 amount
        raw_amount = data.get("amount_str", data["amount"])
        return cls(
            sender=str(data["sender"]),
            recipient=str(data["recipient"]),
            amount=Decimal(str(raw_amount)),
            timestamp=int(data["timestamp"]),
            nonce=int(data["nonce"]),
            public_key=str(data.get("public_key", "")),
            signature=str(data.get("signature", "")),
            tx_id=str(data.get("tx_id", "")),
            sender_label=str(data.get("sender_label", data["sender"])),
            recipient_label=str(data.get("recipient_label", data["recipient"])),
            tampered=bool(data.get("tampered", False)),
        )


# [AI-Generated] 区块头模型（与交易体分离，仅区块头参与 PoW 双 SHA-256 哈希）
@dataclass
class BlockHeader:
    """封装区块头六个核心密码学字段，对齐比特币轻节点 SPV 头体分离架构。"""

    # 区块高度索引（创世块为 0，后续严格递增）
    index: int
    # 出块 Unix 秒级时间戳
    timestamp: int
    # 前一区块的双 SHA-256 哈希（创世块为 64 个 '0'）
    previous_hash: str
    # 本区块交易体构建的域分离 Merkle 树根哈希
    merkle_root: str
    # 本区块挖矿时的 PoW 前导零难度目标
    difficulty: int
    # 工作量证明求解得到的随机数
    nonce: int = 0

    # [AI-Generated] 导出区块头标准字段字典
    def to_dict(self) -> dict[str, Any]:
        """将区块头六字段导出为字典，供确定性哈希与 API 序列化复用。"""
        return {
            "index": int(self.index),
            "timestamp": int(self.timestamp),
            "previous_hash": str(self.previous_hash),
            "merkle_root": str(self.merkle_root),
            "difficulty": int(self.difficulty),
            "nonce": int(self.nonce),
        }

    # [Human-Audited & Fixed] AUDIT-02: 使用确定性 JSON 序列化计算区块头双 SHA-256 哈希
    def compute_hash(self) -> str:
        """仅对规范化序列化后的区块头执行双 SHA-256 哈希。"""
        return double_sha256_hex(canonical_json(self.to_dict()))

    # [AI-Generated] 从字典反序列化重构区块头
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BlockHeader":
        """从字典恢复 BlockHeader 对象。"""
        return cls(
            index=int(data["index"]),
            timestamp=int(data["timestamp"]),
            previous_hash=str(data["previous_hash"]),
            merkle_root=str(data["merkle_root"]),
            difficulty=int(data["difficulty"]),
            nonce=int(data["nonce"]),
        )


# [AI-Generated] 完整区块模型，封装区块头、交易体、区块哈希及非共识挖矿统计元信息
@dataclass
class Block:
    """完整区块对象，包含区块头、交易列表、区块哈希与便于演示展示的挖矿统计元数据。"""

    # 分离的区块头结构
    header: BlockHeader
    # 区块内包含的有序交易列表（非创世块首位为唯一 COINBASE 奖励交易）
    transactions: list[Transaction] = field(default_factory=list)
    # 仅由 header.compute_hash() 得到的 64 位双 SHA-256 区块哈希
    hash: str = ""
    # 以下统计字段不参与区块头哈希，仅用于控制台可视化展示与实验分析
    miner: str = ""
    mining_time_ms: float = 0.0
    hash_attempts: int = 0
    tampered: bool = False

    # [AI-Generated] 初始化后若未提供区块哈希则自动计算
    def __post_init__(self) -> None:
        """自动补全未传入的区块哈希值。"""
        if not self.hash:
            self.hash = self.header.compute_hash()

    # [AI-Generated] 重算并返回当前区块头实际对应的双 SHA-256 哈希
    def recompute_hash(self) -> str:
        """重新计算当前 header 的双 SHA-256 哈希，用于完整性校验与篡改检测。"""
        return self.header.compute_hash()

    # [AI-Generated] 序列化完整区块为字典
    def to_dict(self) -> dict[str, Any]:
        """将区块头、交易体与非哈希元信息统一导出为字典。"""
        return {
            "header": self.header.to_dict(),
            "transactions": [tx.to_dict() for tx in self.transactions],
            "hash": self.hash,
            "miner": self.miner,
            "mining_time_ms": round(float(self.mining_time_ms), 2),
            "hash_attempts": int(self.hash_attempts),
            "tampered": bool(self.tampered),
        }

    # [AI-Generated] 从字典反序列化重构完整区块
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Block":
        """从字典恢复 Block 实例及其全部交易对象。"""
        header = BlockHeader.from_dict(data["header"])
        transactions = [Transaction.from_dict(item) for item in data.get("transactions", [])]
        return cls(
            header=header,
            transactions=transactions,
            hash=str(data.get("hash", "")),
            miner=str(data.get("miner", "")),
            mining_time_ms=float(data.get("mining_time_ms", 0.0)),
            hash_attempts=int(data.get("hash_attempts", 0)),
            tampered=bool(data.get("tampered", False)),
        )
