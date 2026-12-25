"""
文件名称：src/crypto/__init__.py
模块职责：密码学基础层包导出入口，统一对外暴露哈希、ECDSA 钱包签验与 Merkle 树核心接口。
来源总览：[AI-Generated]
"""

# 导出哈希、确定性序列化、PoW 目标判定与雪崩度量工具
from .hash_utils import (
    HEX_CHARS,
    canonical_json,
    double_sha256_bytes,
    double_sha256_hex,
    hash_avalanche_diff,
    is_valid_sha256_hex,
    meets_difficulty,
    sha256_bytes,
    sha256_hex,
)

# 导出域分离 Merkle 树构建、根哈希计算与 SPV 存在性证明接口
from .merkle import (
    MerkleTree,
    build_merkle_tree,
    compute_merkle_root,
    get_merkle_proof,
    hash_internal,
    hash_leaf,
    verify_merkle_proof,
    verify_merkle_proof_detailed,
)

# 导出 SECP256k1 ECDSA 钱包类、地址派生与无状态验签接口
from .wallet import (
    ADDRESS_PREFIX,
    Wallet,
    derive_address,
    is_valid_address,
    verify_signature,
)

# 显式声明对外公开符号，避免通配符导入污染命名空间
__all__ = [
    "ADDRESS_PREFIX",
    "HEX_CHARS",
    "MerkleTree",
    "Wallet",
    "build_merkle_tree",
    "canonical_json",
    "compute_merkle_root",
    "derive_address",
    "double_sha256_bytes",
    "double_sha256_hex",
    "get_merkle_proof",
    "hash_avalanche_diff",
    "hash_internal",
    "hash_leaf",
    "is_valid_address",
    "is_valid_sha256_hex",
    "meets_difficulty",
    "sha256_bytes",
    "sha256_hex",
    "verify_merkle_proof",
    "verify_merkle_proof_detailed",
    "verify_signature",
]
