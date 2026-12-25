"""
文件名称：src/tests/test_crypto.py
模块职责：T5.1 密码学基础层单元测试 —— 覆盖哈希规范化、PoW 格式强检、ECDSA 签验与 Low-S、域分离 Merkle 树与 SPV 证明。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

from decimal import Decimal  # 验证 Decimal 规范化序列化一致性

import pytest  # 自动化测试框架

from crypto.hash_utils import (
    canonical_json,
    double_sha256_hex,
    hash_avalanche_diff,
    meets_difficulty,
    sha256_hex,
)
from crypto.merkle import (
    EMPTY_MERKLE_ROOT,
    build_merkle_tree,
    compute_merkle_root,
    get_merkle_proof,
    hash_internal,
    hash_leaf,
    verify_merkle_proof,
)
from crypto.wallet import SECP256K1_ORDER, Wallet, derive_address, is_valid_address, verify_signature


# [AI-Generated] 测试规范化 JSON 消除字典键序差异与 Decimal 精度一致性（AUDIT-02）
def test_canonical_json_and_double_sha256() -> None:
    """验证不同键插入顺序与不同尾零 Decimal 经 canonical_json 后产生完全一致的双 SHA-256。"""
    obj_a = {"b": 2, "a": Decimal("12.50"), "c": {"y": 1, "x": 0}}
    obj_b = {"c": {"x": 0, "y": 1}, "a": Decimal("12.5"), "b": 2}
    assert canonical_json(obj_a) == canonical_json(obj_b)
    # 校验双哈希严格等于 SHA256(SHA256(raw))
    raw = canonical_json(obj_a)
    expected = sha256_hex(bytes.fromhex(sha256_hex(raw)))
    assert double_sha256_hex(raw) == expected
    assert len(expected) == 64


# [AI-Generated] 测试 PoW 难度目标严格拦截伪造字符串与非法十六进制（AUDIT-04）
def test_meets_difficulty_strict_validation() -> None:
    """验证合法 64 位前导零哈希通过，而超短串、大写字符、非十六进制与布尔难度均被拦截。"""
    valid_hash = "000" + "a" * 61
    assert meets_difficulty(valid_hash, 3) is True
    assert meets_difficulty(valid_hash, 4) is False
    # 拦截非 64 位与非法字符（AUDIT-04 核心修复点）
    assert meets_difficulty("0000XYZ", 3) is False
    assert meets_difficulty("000" + "A" * 61, 3) is False
    assert meets_difficulty("", 0) is False
    assert meets_difficulty(valid_hash, True) is False  # type: ignore[arg-type]


# [AI-Generated] 测试 SHA-256 雪崩效应度量
def test_hash_avalanche_diff() -> None:
    """单比特输入变化应导致约 50% 左右的 SHA-256 输出比特翻转。"""
    h1 = double_sha256_hex("block-payload-1")
    h2 = double_sha256_hex("block-payload-2")
    diff = hash_avalanche_diff(h1, h2)
    assert diff["total_bits"] == 256
    assert 80 <= diff["diff_bits"] <= 180
    assert 30.0 <= diff["ratio_pct"] <= 70.0


# [AI-Generated] 测试 ECDSA SECP256k1 密钥恢复、RFC6979 确定性签名、Low-S 与公钥地址绑定（AUDIT-06）
def test_ecdsa_wallet_sign_verify_and_low_s() -> None:
    """验证相同载荷产生确定性签名、篡改载荷或错配地址验签失败、High-S 延展签名被拒绝。"""
    alice = Wallet.generate(label="Alice")
    bob = Wallet.generate(label="Bob")

    # 校验私钥恢复一致性与地址校验码合法性
    restored = Wallet.from_private_key(alice.private_key, label="AliceRestored")
    assert restored.public_key == alice.public_key
    assert restored.address == alice.address
    assert derive_address(alice.public_key) == alice.address
    assert is_valid_address(alice.address) is True
    assert is_valid_address(alice.address[:-1] + ("0" if alice.address[-1] != "0" else "1")) is False

    payload = b"chainlab-canonical-tx-payload"
    sig1 = alice.sign(payload)
    sig2 = alice.sign(payload)
    # RFC6979 确定性签名：相同私钥与消息输出恒定一致
    assert sig1 == sig2
    # 合法签名与正确发送方地址通过验签
    assert verify_signature(alice.public_key, payload, sig1, expected_sender=alice.address) is True
    # 篡改任意字节载荷验签失败
    assert verify_signature(alice.public_key, payload + b"!", sig1, expected_sender=alice.address) is False
    # 公钥与期望发送方地址不匹配时强制拒绝（防地址冒充）
    assert verify_signature(alice.public_key, payload, sig1, expected_sender=bob.address) is False

    # 构造数学上等价但属于 High-S 的延展签名 (r, N - s)，验证验签端拒绝延展签名
    sig_bytes = bytes.fromhex(sig1)
    r_bytes = sig_bytes[:32]
    s_int = int.from_bytes(sig_bytes[32:], "big")
    high_s_int = SECP256K1_ORDER - s_int
    malleated_sig = (r_bytes + high_s_int.to_bytes(32, "big")).hex()
    assert verify_signature(alice.public_key, payload, malleated_sig, expected_sender=alice.address) is False


# [AI-Generated] 测试域分离 Merkle 树空/单/偶/奇数节点构建与 Proof 篡改拦截（AUDIT-05）
@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 7])
def test_merkle_tree_and_proof_all_sizes(count: int) -> None:
    """覆盖单节点、偶数节点与奇数节点复制配对场景，确认所有交易的 SPV Proof 均可通过验真且篡改必败。"""
    tx_ids = [double_sha256_hex(f"tx-{i}") for i in range(count)]
    tree = build_merkle_tree(tx_ids)
    assert tree.merkle_root == compute_merkle_root(tx_ids)
    assert tree.levels[-1] == [tree.merkle_root]

    for idx, tx_id in enumerate(tx_ids):
        proof = get_merkle_proof(tx_ids, idx)
        assert verify_merkle_proof(tx_id, proof, tree.merkle_root) is True
        # 篡改目标交易 ID 后 SPV 验真必败
        bad_tx_id = ("0" if tx_id.startswith("f") else "f") + tx_id[1:]
        assert verify_merkle_proof(bad_tx_id, proof, tree.merkle_root) is False
        # 篡改证明路径中任一兄弟哈希后 SPV 验真必败
        if proof:
            tampered_proof = [dict(step) for step in proof]
            h0 = tampered_proof[0]["hash"]
            tampered_proof[0]["hash"] = ("0" if h0.startswith("f") else "f") + h0[1:]
            assert verify_merkle_proof(tx_id, tampered_proof, tree.merkle_root) is False


# [AI-Generated] 测试空交易列表与叶子/内部节点域分离防第二原像攻击（AUDIT-05）
def test_merkle_empty_and_domain_separation() -> None:
    """验证空交易列表返回标准化空根，且叶子前缀 0x00 与内部前缀 0x01 产生完全不同哈希域。"""
    empty_tree = build_merkle_tree([])
    assert empty_tree.merkle_root == EMPTY_MERKLE_ROOT
    # 若直接把 left + right 当作单个叶子输入，其叶子哈希必不等于两者的内部节点哈希
    a = double_sha256_hex("leaf-a")
    b = double_sha256_hex("leaf-b")
    assert hash_leaf(a + b) != hash_internal(a, b)
