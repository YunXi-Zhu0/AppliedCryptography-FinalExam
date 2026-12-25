"""
文件名称：src/crypto/wallet.py
模块职责：实现基于 SECP256k1 椭圆曲线的 ECDSA 密钥管理、钱包地址派生、RFC6979 确定性签名与无状态验签。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-06 [Human-Audited & Fixed]: 原使用随机 k 的普通 sign() 且未做 Low-S 规范化，存在私钥泄露与签名延展性风险
    -> 切换为 RFC6979 确定性签名 (sign_deterministic) 并采用 sigencode_string_canonize 强制 Low-S 规范
  - 公钥-地址强绑定 [Human-Audited & Fixed]: 验签函数强制校验 derive_address(public_key) == expected_sender，杜绝地址冒充
"""

from __future__ import annotations  # 启用延迟类型注解

import hashlib  # 为 ECDSA 签名/验签与地址派生提供 SHA-256 哈希原语
import secrets  # 使用密码学安全伪随机数生成器 (CSPRNG) 产生私钥熵
from dataclasses import dataclass  # 使用轻量数据类封装钱包对象
from typing import Optional  # 可选类型标注

import ecdsa  # 第三方椭圆曲线数字签名库，提供比特币同款 SECP256k1 曲线
from ecdsa import BadSignatureError, SECP256k1, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string_canonize

from .hash_utils import HEX_CHARS, double_sha256_hex, sha256_hex

# 钱包地址统一前缀，便于肉眼辨识与格式校验
ADDRESS_PREFIX: str = "BC1"

# SECP256k1 曲线阶数 N 与半阶 N // 2（用于验签侧强制检查 Low-S，防范交易延展性）
SECP256K1_ORDER: int = SECP256k1.order
SECP256K1_HALF_ORDER: int = SECP256K1_ORDER // 2

# 未压缩 SECP256k1 公钥裸坐标长度：64 字节 = 128 个十六进制字符（X 32B + Y 32B）
PUBLIC_KEY_HEX_LEN: int = 128

# SECP256k1 私钥长度：32 字节 = 64 个十六进制字符
PRIVATE_KEY_HEX_LEN: int = 64

# 原始 (r, s) ECDSA 签名长度：64 字节 = 128 个十六进制字符
SIGNATURE_HEX_LEN: int = 128


# [AI-Generated] 校验给定字符串是否为固定长度的小写十六进制串
def _is_hex_of_length(value: str, expected_len: int) -> bool:
    """判断输入是否为指定长度的合法小写十六进制字符串。"""
    # 检查类型、长度与字符集三重条件
    return (
        isinstance(value, str)
        and len(value) == expected_len
        and set(value).issubset(HEX_CHARS)
    )


# [Human-Audited & Fixed] 公钥派生钱包地址，附加 4 位双哈希校验码实现强绑定
def derive_address(public_key_hex: str) -> str:
    """由 128 位十六进制 SECP256k1 公钥确定性派生带校验后缀的钱包地址。"""
    # 统一转为小写并严格校验公钥长度与十六进制格式
    pub_norm = public_key_hex.lower().strip() if isinstance(public_key_hex, str) else ""
    if not _is_hex_of_length(pub_norm, PUBLIC_KEY_HEX_LEN):
        raise ValueError("无效的 SECP256k1 公钥：须为 128 位十六进制字符串")
    # 将公钥十六进制还原为 64 字节原始坐标
    pub_bytes = bytes.fromhex(pub_norm)
    # 使用 SHA-256 对公钥求摘要并截取前 22 位作为地址主体载荷
    payload = sha256_hex(pub_bytes)[:22]
    # 对前缀与主体再次执行双 SHA-256，取前 4 位作为防输错校验码
    checksum = double_sha256_hex(f"{ADDRESS_PREFIX}{payload}")[:4]
    # 拼接形成总长 29 字符的确定性钱包地址（如 BC1 + 22位载荷 + 4位校验码）
    return f"{ADDRESS_PREFIX}{payload}{checksum}"


# [AI-Generated] 校验钱包地址前缀、长度与内置双哈希校验码是否合法
def is_valid_address(address: str) -> bool:
    """检验钱包地址是否满足格式规范且内置 4 位校验码匹配。"""
    # 检查类型与固定长度（3 位前缀 + 22 位主体 + 4 位校验码 = 29）
    if not isinstance(address, str) or len(address) != len(ADDRESS_PREFIX) + 26:
        return False
    # 检查地址前缀
    if not address.startswith(ADDRESS_PREFIX):
        return False
    # 拆分主体与校验后缀，检验十六进制字符集
    body = address[len(ADDRESS_PREFIX) : -4]
    checksum = address[-4:]
    if not set(body).issubset(HEX_CHARS) or not set(checksum).issubset(HEX_CHARS):
        return False
    # 重算校验码并与地址末尾比对，拦截手误或伪造地址
    expected_checksum = double_sha256_hex(f"{ADDRESS_PREFIX}{body}")[:4]
    return checksum == expected_checksum


# [Human-Audited & Fixed] AUDIT-06 + 公钥地址绑定：无状态 ECDSA 验签函数
def verify_signature(
    public_key_hex: str,
    payload_bytes: bytes,
    signature_hex: str,
    expected_sender: Optional[str] = None,
) -> bool:
    """独立校验 ECDSA 签名合法性、Low-S 规范性以及公钥与发送方地址的绑定关系。"""
    try:
        # 规范化输入字符串格式，拒绝非字符串或长度非法参数
        if not isinstance(payload_bytes, (bytes, bytearray)):
            return False
        pub_norm = public_key_hex.lower().strip() if isinstance(public_key_hex, str) else ""
        sig_norm = signature_hex.lower().strip() if isinstance(signature_hex, str) else ""
        if not _is_hex_of_length(pub_norm, PUBLIC_KEY_HEX_LEN):
            return False
        if not _is_hex_of_length(sig_norm, SIGNATURE_HEX_LEN):
            return False

        # [Human-Audited & Fixed] 若提供了期望发送方地址，强制校验公钥派生地址一致
        if expected_sender is not None:
            derived = derive_address(pub_norm)
            if derived != expected_sender:
                return False

        # 解码 64 字节原始签名 (r || s)，并在验签端强制校验 Low-S 防签名延展性
        sig_bytes = bytes.fromhex(sig_norm)
        r_val = int.from_bytes(sig_bytes[:32], "big")
        s_val = int.from_bytes(sig_bytes[32:], "big")
        # 合法 r、s 须满足 1 <= r < N 且 1 <= s <= N // 2
        if not (1 <= r_val < SECP256K1_ORDER):
            return False
        if not (1 <= s_val <= SECP256K1_HALF_ORDER):
            return False

        # 从裸 64 字节坐标重构 SECP256k1 验签公钥对象
        vk = VerifyingKey.from_string(bytes.fromhex(pub_norm), curve=SECP256k1)
        # 使用 SHA-256 对规范化交易载荷执行椭圆曲线数学验签
        return bool(
            vk.verify(
                sig_bytes,
                bytes(payload_bytes),
                hashfunc=hashlib.sha256,
                sigdecode=sigdecode_string,
            )
        )
    except (BadSignatureError, ValueError, ecdsa.keys.MalformedPointError):
        # 捕获签名不匹配、无效曲线点或解码异常，统一返回 False 避免信息泄露
        return False


# [AI-Generated] ECDSA 钱包实体，封装 SECP256k1 密钥对、地址与确定性签名能力
@dataclass
class Wallet:
    """基于 SECP256k1 曲线的区块链账户钱包，提供密钥生成、恢复与交易签名功能。"""

    # 便于界面展示的人类可读账户标签（如 "Alice（测试账户）"）
    label: str
    # 64 位十六进制私钥（教学演示环境保留在内存中以便展示脱敏切换）
    private_key: str
    # 128 位十六进制未压缩公钥坐标 (X || Y)
    public_key: str
    # 由公钥经 SHA-256 派生的带校验码地址
    address: str

    # [AI-Generated] 使用密码学安全随机数生成全新 SECP256k1 钱包
    @classmethod
    def generate(cls, label: str = "NewWallet") -> "Wallet":
        """通过 secrets 密码学安全随机熵生成新的 SECP256k1 密钥对与钱包地址。"""
        # 生成处于 [1, N-1] 范围内的随机私密钥标量，避免退化密钥
        secret_int = secrets.randbelow(SECP256K1_ORDER - 1) + 1
        # 将整数标量转为 32 字节大端序十六进制私钥
        private_key_hex = secret_int.to_bytes(32, "big").hex()
        # 复用导入构造逻辑派生公钥与地址
        return cls.from_private_key(private_key_hex, label=label)

    # [AI-Generated] 从已有 64 位十六进制私钥恢复钱包对象
    @classmethod
    def from_private_key(cls, private_key_hex: str, label: str = "ImportedWallet") -> "Wallet":
        """根据已知 32 字节私钥严格恢复 SECP256k1 公钥与钱包地址。"""
        # 清洗并校验私钥格式为 64 位小写十六进制
        priv_norm = private_key_hex.lower().strip()
        if not _is_hex_of_length(priv_norm, PRIVATE_KEY_HEX_LEN):
            raise ValueError("无效私钥：须为 64 位十六进制字符串")
        # 校验私钥标量范围必须处于 [1, N-1]
        priv_int = int(priv_norm, 16)
        if not (1 <= priv_int < SECP256K1_ORDER):
            raise ValueError("私钥标量超出 SECP256k1 合法阶数范围")
        # 构造 ecdsa SigningKey 对象并推导对应的 VerifyingKey
        sk = SigningKey.from_string(bytes.fromhex(priv_norm), curve=SECP256k1)
        vk = sk.get_verifying_key()
        # 导出 64 字节未压缩公钥并编码为 128 位小写十六进制
        public_key_hex = vk.to_string().hex()
        # 依据公钥确定性派生钱包地址
        address = derive_address(public_key_hex)
        return cls(
            label=label,
            private_key=priv_norm,
            public_key=public_key_hex,
            address=address,
        )

    # [AI-Generated] 从固定种子派生确定性教学演示钱包（便于重置后账户与链状态可复现）
    @classmethod
    def from_seed(cls, seed_text: str, label: str) -> "Wallet":
        """基于双 SHA-256 种子映射派生确定性测试私钥，仅用于教学演示环境。"""
        # 对种子文本执行双 SHA-256 得到 256 比特伪随机标量
        digest_int = int(double_sha256_hex(f"CHAINLAB_DEMO_SEED:{seed_text}"), 16)
        # 映射到合法私钥区间 [1, N-1]
        secret_int = (digest_int % (SECP256K1_ORDER - 1)) + 1
        # 转为 64 位十六进制私钥并构建钱包
        return cls.from_private_key(secret_int.to_bytes(32, "big").hex(), label=label)

    # [Human-Audited & Fixed] AUDIT-06: 使用 RFC6979 确定性签名与 Low-S 规范化
    def sign(self, payload_bytes: bytes) -> str:
        """使用本钱包私钥对规范化交易载荷执行 RFC6979 确定性 Low-S ECDSA 签名。"""
        # 拒绝非字节载荷输入
        if not isinstance(payload_bytes, (bytes, bytearray)):
            raise TypeError("签名载荷必须为 bytes 类型")
        # 恢复底层 SigningKey 实例
        sk = SigningKey.from_string(bytes.fromhex(self.private_key), curve=SECP256k1)
        # 采用 RFC6979 消除随机数 k 复用风险，并通过 sigencode_string_canonize 强制 Low-S
        sig_bytes = sk.sign_deterministic(
            bytes(payload_bytes),
            hashfunc=hashlib.sha256,
            sigencode=sigencode_string_canonize,
        )
        # 返回 128 位小写十六进制签名串
        return sig_bytes.hex()

    # [AI-Generated] 序列化钱包元数据（支持控制是否暴露私钥）
    def to_dict(self, include_private_key: bool = True) -> dict[str, str]:
        """将钱包字段导出为字典结构，供 API 响应或状态快照使用。"""
        data = {
            "label": self.label,
            "address": self.address,
            "public_key": self.public_key,
        }
        # 仅在显式允许时附带私钥（演示控制台用于脱敏切换展示）
        if include_private_key:
            data["private_key"] = self.private_key
        return data
