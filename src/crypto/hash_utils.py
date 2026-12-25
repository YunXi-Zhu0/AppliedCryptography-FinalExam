"""
文件名称：src/crypto/hash_utils.py
模块职责：提供确定性 JSON 序列化、SHA-256 单/双哈希、PoW 难度目标强校验及 SHA-256 雪崩效应度量。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-02 [Human-Audited & Fixed]: 原未排序 json.dumps 易因键插入顺序或空白差异产生哈希漂移
    -> 强制使用 sort_keys=True 与紧凑分隔符 (',', ':') 实现跨环境确定性序列化
  - AUDIT-04 [Human-Audited & Fixed]: 原 PoW 校验仅判断 startswith("0" * difficulty) 易被非法字符串绕过
    -> 增加 64 位长度与小写十六进制字符集双重校验
"""

from __future__ import annotations  # 支持前向类型注解

import hashlib  # Python 标准库安全哈希模块（提供 NIST FIPS 180-4 SHA-256 实现）
import json  # 标准库 JSON 序列化工具
from decimal import Decimal  # 精确十进制类型，防止浮点精度污染哈希输入
from typing import Any  # 通用类型标注

# 合法小写十六进制字符集合，用于校验 SHA-256 摘要格式
HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")

# SHA-256 输出长度为 256 比特，对应 64 个十六进制字符
SHA256_HEX_LENGTH: int = 64


# [Human-Audited & Fixed] AUDIT-02: 递归规整 Decimal 等特殊对象，保证序列化结果严格确定
def _normalize_for_json(value: Any) -> Any:
    """将嵌套数据结构中的 Decimal 规范化为标准字符串，避免浮点转换丢失精度。"""
    # 若为 Decimal 类型，则规整去除多余尾零后转为字符串
    if isinstance(value, Decimal):
        # 禁止 NaN 或无穷大进入哈希计算流程
        if not value.is_finite():
            raise ValueError("待序列化数值包含非法的 NaN 或 Infinity")
        # 采用定点格式字符串保证如 10.0 与 10.00 的一致性
        normalized = value.normalize()
        # 防止科学计数法（如 1E+2）导致同一数值产生不同字符串表示
        return format(normalized, "f")
    # 若为字典，则递归处理所有键值
    if isinstance(value, dict):
        return {str(k): _normalize_for_json(v) for k, v in value.items()}
    # 若为列表或元组，则按原始顺序递归处理元素
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    # 基础 JSON 原生类型（str/int/bool/None 等）直接返回
    return value


# [Human-Audited & Fixed] AUDIT-02: 确定性 JSON 序列化，消除键顺序与空白字符导致的哈希漂移
def canonical_json(data: Any) -> str:
    """将任意可序列化对象编码为按键排序、无多余空白的规范化 JSON 字符串。"""
    # 先执行精度安全预处理，消除 Decimal 序列化差异
    prepared = _normalize_for_json(data)
    # 强制 sort_keys=True 固定键序，separators 消除空格差异，ensure_ascii=False 保留中文可读性
    return json.dumps(
        prepared,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


# [AI-Generated] 计算字节串的单次 SHA-256 原始摘要（32 字节）
def sha256_bytes(data: bytes | str) -> bytes:
    """计算输入字节串或 UTF-8 字符串的 32 字节 SHA-256 原始摘要。"""
    # 若传入字符串，则统一以 UTF-8 编码转为字节序列
    raw = data.encode("utf-8") if isinstance(data, str) else data
    # 调用标准库 SHA-256 计算并返回 32 字节 digest
    return hashlib.sha256(raw).digest()


# [AI-Generated] 计算字节串或字符串的单次 SHA-256 十六进制摘要（64 字符）
def sha256_hex(data: bytes | str) -> str:
    """计算输入字节串或 UTF-8 字符串的 64 位小写十六进制 SHA-256 哈希。"""
    # 将 32 字节原始摘要转换为小写十六进制字符串
    return sha256_bytes(data).hex()


# [Human-Audited & Fixed] AUDIT-02: 双重 SHA-256 原始摘要，对齐比特币抗长度扩展攻击设计
def double_sha256_bytes(data: bytes | str) -> bytes:
    """计算 SHA256(SHA256(data)) 的 32 字节摘要，防范 Merkle-Damgard 长度扩展攻击。"""
    # 第一轮 SHA-256 压缩输入消息
    first_round = sha256_bytes(data)
    # 第二轮对第一轮原始 32 字节摘要再次哈希
    return hashlib.sha256(first_round).digest()


# [Human-Audited & Fixed] AUDIT-02: 双重 SHA-256 十六进制输出
def double_sha256_hex(data: bytes | str) -> str:
    """计算 SHA256(SHA256(data)) 的 64 位小写十六进制摘要。"""
    # 转为 64 位小写十六进制表示
    return double_sha256_bytes(data).hex()


# [Human-Audited & Fixed] AUDIT-04: 严格检验字符串是否为合法 64 位小写十六进制哈希
def is_valid_sha256_hex(value: Any) -> bool:
    """检查给定值是否为严格 64 位小写十六进制 SHA-256 字符串。"""
    # 非字符串类型直接判定非法
    if not isinstance(value, str):
        return False
    # 长度必须严格等于 64 字符（对应 256 比特）
    if len(value) != SHA256_HEX_LENGTH:
        return False
    # 全部字符必须属于小写十六进制字符集 0-9a-f
    return set(value).issubset(HEX_CHARS)


# [Human-Audited & Fixed] AUDIT-04: PoW 难度目标双重强校验（格式校验 + 前导零校验）
def meets_difficulty(block_hash: str, difficulty: int) -> bool:
    """验证区块哈希是否合法且满足 PoW 前导零难度目标。"""
    # 难度值必须为合法整数且在合理范围内（0 <= difficulty <= 64）
    if not isinstance(difficulty, int) or isinstance(difficulty, bool):
        return False
    if difficulty < 0 or difficulty > SHA256_HEX_LENGTH:
        return False
    # 必须先通过 64 位小写十六进制格式校验，防止如 "0000XYZ" 绕过检测
    if not is_valid_sha256_hex(block_hash):
        return False
    # 校验前导零个数是否不少于目标难度值
    return block_hash.startswith("0" * difficulty)


# [AI-Generated] 计算两个 256-bit 哈希值的汉明距离与雪崩翻转百分比
def hash_avalanche_diff(hash_a: str, hash_b: str) -> dict[str, int | float]:
    """度量两段 SHA-256 十六进制哈希的比特级汉明距离，用于直观展示雪崩效应。"""
    # 校验两段输入均满足 64 位合法 SHA-256 十六进制格式
    if not is_valid_sha256_hex(hash_a) or not is_valid_sha256_hex(hash_b):
        raise ValueError("雪崩度量要求输入两段合法的 64 位小写十六进制 SHA-256 哈希")
    # 将两段十六进制字符串转为 256 位无符号整数后做按位异或
    xor_val = int(hash_a, 16) ^ int(hash_b, 16)
    # 统计异或结果中比特位为 1 的总数（即汉明距离）
    diff_bits = xor_val.bit_count()
    # SHA-256 总比特长度固定为 256
    total_bits = 256
    # 计算不同比特占比（理论理想雪崩效应接近 50.0%）
    ratio_pct = round((diff_bits / total_bits) * 100.0, 2)
    return {
        "diff_bits": diff_bits,
        "total_bits": total_bits,
        "ratio_pct": ratio_pct,
    }
