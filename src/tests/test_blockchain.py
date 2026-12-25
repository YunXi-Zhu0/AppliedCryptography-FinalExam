"""
文件名称：src/tests/test_blockchain.py
模块职责：T5.1 区块链核心引擎单元测试 —— 覆盖创世块、Mempool 六重校验、PoW 挖矿、全链篡改精准定位与 JSON 持久化校验。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

import json  # 构造被篡改的非法 JSON 快照进行拒绝测试
import time  # 生成测试时间戳
from decimal import Decimal  # 精确余额断言

import pytest  # 自动化测试框架

from core.blockchain import BLOCK_REWARD, Blockchain
from core.models import COINBASE_SENDER, Transaction
from crypto.wallet import Wallet


# [AI-Generated] 构造干净的最小测试链及 Alice/Bob/Miner 三个真实 SECP256k1 钱包
def _make_clean_chain() -> tuple[Blockchain, Wallet, Wallet, Wallet]:
    """创建初始余额 Alice=100 BC、难度 d=1 的极速测试区块链。"""
    alice = Wallet.from_seed("test-alice", "Alice")
    bob = Wallet.from_seed("test-bob", "Bob")
    miner = Wallet.from_seed("test-miner", "Miner")
    bc = Blockchain(
        difficulty=1,
        initialize_demo=False,
        genesis_allocations={alice.address: Decimal("100")},
    )
    for w in (alice, bob, miner):
        bc.register_wallet(w)
    return bc, alice, bob, miner


# [AI-Generated] 测试演示链初始化完整有效且账户状态精确一致
def test_demo_blockchain_initial_validity() -> None:
    """验证默认 4 区块演示链出厂即通过全链八重校验，且包含 2 笔待打包合法交易。"""
    bc = Blockchain(initialize_demo=True)
    assert len(bc.chain) == 4
    assert len(bc.wallets) == 4
    assert len(bc.mempool) == 2
    report = bc.validate_chain(check_timestamps=True)
    assert report["is_valid"] is True
    assert report["broken_index"] is None
    assert report["errors"] == []


# [AI-Generated] 测试 Mempool 六类非法交易全部被精准拦截
def test_mempool_six_validations_reject_invalid_txs() -> None:
    """逐项测试负金额、伪造 Coinbase、假签名、公钥地址错配、旧 Nonce 重放、余额不足与同池双花拦截。"""
    bc, alice, bob, _miner = _make_clean_chain()
    now_ts = int(time.time())

    # 1. 伪造外部 COINBASE 交易被拦截
    fake_cb = Transaction(
        sender=COINBASE_SENDER,
        recipient=bob.address,
        amount=Decimal("50"),
        timestamp=now_ts,
        nonce=0,
    )
    with pytest.raises(ValueError, match="COINBASE"):
        bc.add_transaction(fake_cb)

    # 2. 负金额与零金额交易被拦截（AUDIT-03）
    neg_tx = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=Decimal("-10"),
        timestamp=now_ts,
        nonce=1,
    ).sign_with(alice)
    with pytest.raises(ValueError, match="大于 0"):
        bc.add_transaction(neg_tx)

    # 3. 假签名（篡改签名串）被拦截
    bad_sig_tx = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=Decimal("10"),
        timestamp=now_ts,
        nonce=1,
    ).sign_with(alice)
    bad_sig_tx.signature = ("0" if bad_sig_tx.signature.startswith("f") else "f") + bad_sig_tx.signature[1:]
    bad_sig_tx.tx_id = bad_sig_tx.compute_tx_id()
    with pytest.raises(ValueError, match="签名"):
        bc.add_transaction(bad_sig_tx)

    # 4. 公钥与 sender 地址不匹配被拦截（冒充他人地址）
    spoof_tx = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=Decimal("10"),
        timestamp=now_ts,
        nonce=1,
        public_key=bob.public_key,
    )
    spoof_tx.signature = bob.sign(spoof_tx.signing_payload())
    spoof_tx.tx_id = spoof_tx.compute_tx_id()
    with pytest.raises(ValueError, match="公钥派生地址"):
        bc.add_transaction(spoof_tx)

    # 5. 非连续 Nonce（跳过或重放旧 Nonce）被拦截
    wrong_nonce_tx = Transaction(
        sender=alice.address,
        recipient=bob.address,
        amount=Decimal("10"),
        timestamp=now_ts,
        nonce=5,
    ).sign_with(alice)
    with pytest.raises(ValueError, match="Nonce"):
        bc.add_transaction(wrong_nonce_tx)

    # 6. 余额不足与同池 Pending 锁定防双花被拦截
    valid_tx1 = bc.create_and_submit_transaction(alice.address, bob.address, Decimal("70"))
    assert valid_tx1.nonce == 1
    # 此时 Alice 余额 100，已锁定 70，剩余可用仅 30；再转 40 必须被拦截
    with pytest.raises(ValueError, match="可用余额不足"):
        bc.create_and_submit_transaction(alice.address, bob.address, Decimal("40"))


# [AI-Generated] 测试 PoW 挖矿状态原子更新与历史区块篡改精准定位
def test_pow_mining_and_tamper_detection() -> None:
    """验证挖矿后矿工获得 50 BC 奖励、双方余额与 Nonce 更新准确，且篡改历史块能被定位到精确高度。"""
    bc, alice, bob, miner = _make_clean_chain()
    bc.create_and_submit_transaction(alice.address, bob.address, Decimal("25.50"))
    blk1 = bc.mine_block(miner.address)
    bc.create_and_submit_transaction(alice.address, bob.address, Decimal("14.50"))
    blk2 = bc.mine_block(miner.address)

    assert blk1.header.index == 1
    assert blk2.header.index == 2
    assert bc.get_balance(alice.address) == Decimal("60.00")
    assert bc.get_balance(bob.address) == Decimal("40.00")
    assert bc.get_balance(miner.address) == BLOCK_REWARD * 2
    assert bc.get_confirmed_nonce(alice.address) == 2
    assert bc.validate_chain()["is_valid"] is True

    # 恶意篡改区块 #1 中 Alice 转账金额，校验器必须精准定位 broken_index == 1
    bc.chain[1].transactions[1].amount = Decimal("9999")
    report = bc.validate_chain()
    assert report["is_valid"] is False
    assert report["broken_index"] == 1
    assert any("Merkle Root" in err for err in report["errors"])


# [AI-Generated] 测试链状态 JSON 导出/恢复一致性以及篡改快照拒绝机制
def test_json_export_import_and_reject_tampered_snapshot() -> None:
    """验证合法快照可完整恢复全部区块与余额，而修改快照任意交易字段将在导入阶段被拒绝。"""
    bc, alice, bob, miner = _make_clean_chain()
    bc.create_and_submit_transaction(alice.address, bob.address, Decimal("30"))
    bc.mine_block(miner.address)

    exported = bc.export_json(include_private_keys=True)
    # 恢复到全新空区块链实例
    restored = Blockchain(difficulty=1, initialize_demo=False)
    validation = restored.load_json(exported)
    assert validation["is_valid"] is True
    assert len(restored.chain) == len(bc.chain)
    assert restored.get_balance(bob.address) == Decimal("30")
    assert restored.get_balance(miner.address) == BLOCK_REWARD

    # 篡改快照内区块 #1 的转账金额后尝试导入，必须抛出 ValueError 拒绝恢复
    tampered_obj = json.loads(exported)
    tampered_obj["blocks"][1]["transactions"][1]["amount"] = 8888
    tampered_obj["blocks"][1]["transactions"][1]["amount_str"] = "8888"
    with pytest.raises(ValueError, match="拒绝导入"):
        restored.load_json(json.dumps(tampered_obj))
