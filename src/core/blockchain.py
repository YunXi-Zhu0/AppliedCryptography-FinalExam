"""
文件名称：src/core/blockchain.py
模块职责：实现区块链核心引擎 —— 创世块与账户状态机、Mempool 六重入池校验、PoW 挖矿与动态难度、全链完整性校验及 JSON 持久化。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-03 [Human-Audited & Fixed]: 全部账户余额与 Pending 锁定计算改用 Decimal 精确运算，杜绝浮点误差与负值增发
  - AUDIT-07 [Human-Audited & Fixed]: 区块接收与链校验引入中位时间过去值 (MTP) 下限与最大未来时间漂移 (+2h) 上限双重校验
  - Mempool 防双花 [Human-Audited & Fixed]: 实行发送方 Nonce 严格递增校验与 Mempool Pending 余额实时锁定，阻断同池双花与重放
"""

from __future__ import annotations  # 启用前向类型注解

import copy  # 支持深拷贝沙箱副本以安全执行攻防模拟
import json  # 链状态快照 JSON 导出与恢复
import statistics  # 计算前序区块中位时间过去值 (MTP)
import time  # 精确计时 (perf_counter) 与当前 Unix 时间戳获取
from decimal import Decimal  # 精确账户余额与转账扣减运算
from typing import Any, Optional  # 类型标注

from core.models import (
    COINBASE_SENDER,
    COINBASE_SIGNATURE,
    Block,
    BlockHeader,
    Transaction,
    parse_amount,
)
from crypto.hash_utils import is_valid_sha256_hex, meets_difficulty
from crypto.merkle import compute_merkle_root
from crypto.wallet import Wallet, derive_address, is_valid_address

# 协议级核心常量定义
BLOCK_REWARD: Decimal = Decimal("50")  # 每个非创世区块固定出块奖励（50 BC）
GENESIS_PREVIOUS_HASH: str = "0" * 64  # 创世块前序哈希固定为 64 个 '0'
DEFAULT_DIFFICULTY: int = 3  # 默认 PoW 前导零难度（兼顾真实工作量与秒级交互演示）
MIN_DIFFICULTY: int = 1  # 允许设置的最低难度
MAX_DIFFICULTY: int = 5  # 允许设置的最高教学演示难度
MTP_WINDOW: int = 11  # 中位时间过去值 (Median Time Past) 统计窗口长度（对齐比特币 BIP-113）
MAX_FUTURE_DRIFT: int = 7200  # 允许的新块最大未来时间漂移（2 小时 = 7200 秒）
DYNAMIC_DIFF_WINDOW: int = 3  # 动态难度调节统计的最近出块间隔数
TARGET_BLOCK_TIME_SEC: float = 5.0  # 动态难度目标平均出块耗时（秒）


# [Human-Audited & Fixed] 区块链核心状态机与共识引擎
class Blockchain:
    """管理区块链主链、账户状态机、Mempool 交易池、PoW 挖矿、全链校验与持久化。"""

    # [AI-Generated] 初始化区块链实例，可选加载含真实签验与 PoW 的 4 块演示链
    def __init__(
        self,
        difficulty: int = DEFAULT_DIFFICULTY,
        dynamic_difficulty: bool = False,
        initialize_demo: bool = True,
        genesis_allocations: Optional[dict[str, Decimal]] = None,
    ) -> None:
        """构建区块链状态机；当 initialize_demo=True 时自动初始化 4 账户与 4 个真实区块。"""
        # 校验并初始化 PoW 难度参数
        self.difficulty: int = self._clamp_difficulty(difficulty)
        self.dynamic_difficulty: bool = bool(dynamic_difficulty)
        # 主链区块列表与待打包交易池
        self.chain: list[Block] = []
        self.mempool: list[Transaction] = []
        # 本地演示钱包注册表（address -> Wallet）与自动编号计数器
        self.wallets: dict[str, Wallet] = {}
        self._wallet_seq: int = 1
        # 账户已确认余额与已确认 Nonce 状态映射
        self.balances: dict[str, Decimal] = {}
        self.nonces: dict[str, int] = {}
        # 记录最近一次 PoW 挖矿统计指标，供前端仪表盘展示
        self.last_mine_stats: dict[str, Any] = {}

        if initialize_demo:
            # 构建包含 4 个真实 SECP256k1 账户、4 个真实 PoW 区块与 2 笔待打包交易的演示链
            self._bootstrap_demo_chain()
        else:
            # 仅初始化干净的创世区块（适用于精准单元测试场景）
            self._init_clean_genesis(genesis_allocations or {})

    # [AI-Generated] 将难度限制在协议合法区间 [MIN_DIFFICULTY, MAX_DIFFICULTY]
    @staticmethod
    def _clamp_difficulty(value: int) -> int:
        """校验并规范 PoW 难度整数范围。"""
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("难度值必须为整数")
        if value < MIN_DIFFICULTY or value > MAX_DIFFICULTY:
            raise ValueError(f"PoW 难度须处于 {MIN_DIFFICULTY} ~ {MAX_DIFFICULTY} 之间")
        return value

    # [AI-Generated] 注册新钱包或已有钱包至本地演示账户表
    def register_wallet(self, wallet: Wallet, initial_balance: Decimal = Decimal("0")) -> Wallet:
        """登记钱包对象到节点管理字典，并确保余额/Nonce 映射存在条目。"""
        self.wallets[wallet.address] = wallet
        # 仅在账户尚无状态记录时写入初始余额与初始 Nonce
        self.balances.setdefault(wallet.address, parse_amount(initial_balance, allow_zero=True))
        self.nonces.setdefault(wallet.address, 0)
        return wallet

    # [AI-Generated] 创建全新随机 SECP256k1 钱包并可选通过测试水龙头给予初始演示余额
    def create_wallet(
        self,
        label: Optional[str] = None,
        faucet_amount: Decimal = Decimal("0"),
    ) -> Wallet:
        """生成新的 SECP256k1 钱包并登记；若指定 faucet_amount > 0 则由系统测试水龙头记录余额。"""
        # 自动分配递增账户名称
        seq = self._wallet_seq
        self._wallet_seq += 1
        wallet_label = label.strip() if label and label.strip() else f"NodeUser-{seq}"
        wallet = Wallet.generate(label=wallet_label)
        self.register_wallet(wallet, initial_balance=Decimal("0"))
        # 若调用方希望为新账户直接分配初始演示资金（不破坏历史链的前提下通过矿工或系统转账）
        if faucet_amount > Decimal("0"):
            self.balances[wallet.address] = self.balances.get(wallet.address, Decimal("0")) + parse_amount(faucet_amount)
        return wallet

    # [AI-Generated] 根据地址解析可读账户标签
    def resolve_label(self, address: str) -> str:
        """将地址映射为友好展示名称；未知地址直接返回原地址字符串。"""
        if address == COINBASE_SENDER:
            return COINBASE_SENDER
        w = self.wallets.get(address)
        return w.label if w else address

    # [AI-Generated] 初始化仅含创世区块的极简链（供自动化单元测试调用）
    def _init_clean_genesis(self, allocations: dict[str, Decimal]) -> None:
        """按给定地址余额映射构造并挖出创世区块 #0。"""
        # 创世时间戳定在当前时间前 600 秒，避免紧随其后的首个新块触发 MTP 边界冲突
        genesis_ts = int(time.time()) - 600
        txs: list[Transaction] = []
        for addr, amt in allocations.items():
            dec_amt = parse_amount(amt)
            txs.append(
                Transaction(
                    sender=COINBASE_SENDER,
                    recipient=addr,
                    amount=dec_amt,
                    timestamp=genesis_ts,
                    nonce=0,
                    public_key="",
                    signature=COINBASE_SIGNATURE,
                    sender_label=COINBASE_SENDER,
                    recipient_label=self.resolve_label(addr),
                )
            )
        # 创世块固定使用轻量难度 1 以便测试极速初始化
        genesis_block = self._solve_pow_block(
            index=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            transactions=txs,
            difficulty=1,
            timestamp=genesis_ts,
            miner="Genesis",
        )
        self.chain = [genesis_block]
        # 从创世块重建确定性账户余额与 Nonce 状态
        self.rebuild_state_from_chain()
        self.last_mine_stats = {
            "mining_time_ms": genesis_block.mining_time_ms,
            "hash_attempts": genesis_block.hash_attempts,
            "nonce": genesis_block.header.nonce,
            "hash": genesis_block.hash,
        }

    # [AI-Generated] 构建包含真实 SECP256k1 签名与真实 PoW 的 4 区块默认演示链
    def _bootstrap_demo_chain(self) -> None:
        """初始化 4 个确定性测试账户、4 个已挖出的真实合法区块及 2 笔 Mempool 待打包交易。"""
        # 基于确定性种子派生 4 个真实 SECP256k1 密钥对，保证重置后地址与界面展示一致
        alice = Wallet.from_seed("alice-01", "Alice（测试账户）")
        bob = Wallet.from_seed("bob-02", "Bob（商户账户）")
        charlie = Wallet.from_seed("charlie-03", "Charlie（用户账户）")
        miner = Wallet.from_seed("miner-04", "Miner-01（矿工节点）")
        for w in (alice, bob, charlie, miner):
            self.register_wallet(w)
        self._wallet_seq = 5

        # 以当前时间向前推 600 秒作为创世基准时间，保证全部演示区块均满足真实 MTP 与未来漂移规则
        base_ts = int(time.time()) - 600

        # Block #0 创世块：为 Alice(150)、Bob(60)、Charlie(50) 分配初始测试资产
        b0_txs = [
            Transaction(
                sender=COINBASE_SENDER,
                recipient=alice.address,
                amount=Decimal("150"),
                timestamp=base_ts,
                nonce=0,
                signature=COINBASE_SIGNATURE,
                sender_label=COINBASE_SENDER,
                recipient_label=alice.label,
            ),
            Transaction(
                sender=COINBASE_SENDER,
                recipient=bob.address,
                amount=Decimal("60"),
                timestamp=base_ts,
                nonce=0,
                signature=COINBASE_SIGNATURE,
                sender_label=COINBASE_SENDER,
                recipient_label=bob.label,
            ),
            Transaction(
                sender=COINBASE_SENDER,
                recipient=charlie.address,
                amount=Decimal("50"),
                timestamp=base_ts,
                nonce=0,
                signature=COINBASE_SIGNATURE,
                sender_label=COINBASE_SENDER,
                recipient_label=charlie.label,
            ),
        ]
        b0 = self._solve_pow_block(
            index=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            transactions=b0_txs,
            difficulty=2,
            timestamp=base_ts,
            miner="Genesis",
        )
        self.chain = [b0]
        self.rebuild_state_from_chain()

        # Block #1：Alice -> Bob (25.0), Bob -> Charlie (10.0)
        self.create_and_submit_transaction(alice.address, bob.address, Decimal("25.0"), timestamp=base_ts + 75)
        self.create_and_submit_transaction(bob.address, charlie.address, Decimal("10.0"), timestamp=base_ts + 82)
        self.mine_block(miner.address, timestamp=base_ts + 90)

        # Block #2：含 4 笔交易（1 Coinbase + 3 转账），使前端 SVG Merkle 二叉树呈现完整 3 层结构
        self.create_and_submit_transaction(alice.address, charlie.address, Decimal("12.5"), timestamp=base_ts + 160)
        self.create_and_submit_transaction(bob.address, alice.address, Decimal("16.0"), timestamp=base_ts + 170)
        self.create_and_submit_transaction(charlie.address, bob.address, Decimal("15.0"), timestamp=base_ts + 178)
        self.mine_block(miner.address, timestamp=base_ts + 185)

        # Block #3：Bob -> Charlie (7.5)
        self.create_and_submit_transaction(bob.address, charlie.address, Decimal("7.5"), timestamp=base_ts + 260)
        self.mine_block(miner.address, timestamp=base_ts + 280)

        # 预置 2 笔真实签名的待打包交易进入 Mempool，方便用户一进入钱包页即可体验挖矿打包
        self.create_and_submit_transaction(alice.address, bob.address, Decimal("8.5"), timestamp=base_ts + 320)
        self.create_and_submit_transaction(charlie.address, alice.address, Decimal("4.0"), timestamp=base_ts + 335)

    # [AI-Generated] 账户已确认余额查询
    def get_balance(self, address: str) -> Decimal:
        """返回指定地址在当前主链上的已确认余额（Decimal）。"""
        return self.balances.get(address, Decimal("0"))

    # [AI-Generated] 账户已确认 Nonce 查询
    def get_confirmed_nonce(self, address: str) -> int:
        """返回指定地址在当前主链上已确认的最大交易 Nonce。"""
        return self.nonces.get(address, 0)

    # [Human-Audited & Fixed] 计算账户在 Mempool 中已占用的最高待定 Nonce
    def get_pending_nonce(self, address: str) -> int:
        """返回账户已确认 Nonce 加上 Mempool 中待打包交易计数，确保连续无间隙防重放。"""
        confirmed = self.get_confirmed_nonce(address)
        pending_count = sum(1 for tx in self.mempool if tx.sender == address)
        return confirmed + pending_count

    # [Human-Audited & Fixed] 计算账户在 Mempool 中已锁定的待支出金额，防范同池双花
    def get_pending_locked_amount(self, address: str) -> Decimal:
        """累加指定发送方当前处于 Mempool 待打包队列中的所有转账支出。"""
        total = Decimal("0")
        for tx in self.mempool:
            if tx.sender == address:
                total += tx.amount
        return total

    # [Human-Audited & Fixed] 计算扣除 Pending 锁定后的账户实时可用余额
    def get_available_balance(self, address: str) -> Decimal:
        """返回账户当前可用于新签发交易的可用余额（已确认余额 - Pending 锁定余额）。"""
        return self.get_balance(address) - self.get_pending_locked_amount(address)

    # [AI-Generated] 从创世区块完整重放主链，重建全局账户余额与 Nonce 状态
    def rebuild_state_from_chain(self, blocks: Optional[list[Block]] = None) -> tuple[dict[str, Decimal], dict[str, int]]:
        """遍历指定链条重放全部交易，生成确定性的账户余额与 Nonce 状态映射。"""
        target_blocks = self.chain if blocks is None else blocks
        balances: dict[str, Decimal] = {}
        nonces: dict[str, int] = {}

        # 为已注册的本地钱包保留零值默认项，避免空账户在状态表中消失
        for addr in self.wallets:
            balances[addr] = Decimal("0")
            nonces[addr] = 0

        # 按区块高度顺序依次执行每笔交易的状态转移
        for blk in target_blocks:
            for tx in blk.transactions:
                if tx.is_coinbase:
                    # 系统奖励只增发给接收方，不扣减发送方余额也不递增 Nonce
                    balances[tx.recipient] = balances.get(tx.recipient, Decimal("0")) + tx.amount
                else:
                    # 普通转账原子扣减发送方余额、增加接收方余额并推进发送方 Nonce
                    balances[tx.sender] = balances.get(tx.sender, Decimal("0")) - tx.amount
                    balances[tx.recipient] = balances.get(tx.recipient, Decimal("0")) + tx.amount
                    nonces[tx.sender] = tx.nonce

        # 若操作对象为当前主链，则同步写回实例状态
        if blocks is None:
            self.balances = balances
            self.nonces = nonces
        return balances, nonces

    # [Human-Audited & Fixed] Mempool 六重入池安全校验
    def validate_transaction_for_mempool(
        self,
        tx: Transaction,
        enforce_nonce: bool = True,
        enforce_pending_lock: bool = True,
    ) -> None:
        """对提交入池的交易执行六重密码学与状态机校验，不通过则抛出明确 ValueError。"""
        # 校验 1：禁止外部伪造 COINBASE 交易，且金额必须为严格正数（AUDIT-03）
        if tx.is_coinbase:
            raise ValueError("安全拦截：禁止外部直接向 Mempool 提交 COINBASE 系统奖励交易")
        amount = parse_amount(tx.amount)

        # 校验 2：发送方与接收方地址必须非空、格式合法且不可自转
        if not is_valid_address(tx.sender):
            raise ValueError(f"安全拦截：发送方钱包地址格式非法（{tx.sender}）")
        if not is_valid_address(tx.recipient):
            raise ValueError(f"安全拦截：接收方钱包地址格式非法（{tx.recipient}）")
        if tx.sender == tx.recipient:
            raise ValueError("安全拦截：发送方与接收方不能为同一钱包地址")

        # 校验 3：公钥派生地址必须严格等于 sender，杜绝冒充他人地址发起交易
        try:
            derived_addr = derive_address(tx.public_key)
        except ValueError as exc:
            raise ValueError(f"安全拦截：交易公钥格式非法（{exc}）") from exc
        if derived_addr != tx.sender:
            raise ValueError("安全拦截：公钥派生地址与 sender 不匹配，拒绝地址冒充")

        # 校验 4：验证 tx_id 完整性与 ECDSA SECP256k1 规范载荷签名（AUDIT-01 & AUDIT-06）
        if tx.tx_id != tx.compute_tx_id():
            raise ValueError("安全拦截：交易 tx_id 与规范化交易体双哈希不一致")
        if not tx.verify_signature():
            raise ValueError("安全拦截：ECDSA 数字签名验证失败或不符合 Low-S 规范")
        if any(existing.tx_id == tx.tx_id for existing in self.mempool):
            raise ValueError("安全拦截：交易池中已存在相同 tx_id 的重复交易")

        # 校验 5：严格校验发送方 Nonce 连续递增与同 Nonce 冲突拦截（防范重放与双花）
        if enforce_nonce:
            # 首先显式拦截与池内已有交易相同的 Nonce 冲突
            if any(existing.sender == tx.sender and existing.nonce == tx.nonce for existing in self.mempool):
                raise ValueError(f"安全拦截：Mempool 中已存在发送方 Nonce={tx.nonce} 的冲突交易（双花拦截）")
            expected_nonce = self.get_pending_nonce(tx.sender) + 1
            if tx.nonce != expected_nonce:
                raise ValueError(
                    f"安全拦截：交易 Nonce 非法（提交={tx.nonce}，预期={expected_nonce}），拒绝重放或乱序交易"
                )

        # 校验 6：结合 Mempool Pending 锁定余额校验可用资金充足（防范同池双花）
        confirmed_balance = self.get_balance(tx.sender)
        locked_amount = self.get_pending_locked_amount(tx.sender) if enforce_pending_lock else Decimal("0")
        available = confirmed_balance - locked_amount
        if available < amount:
            raise ValueError(
                f"安全拦截：可用余额不足（总余额 {confirmed_balance:.2f}，Pending 已锁定 {locked_amount:.2f}，"
                f"可用 {available:.2f} < 转账 {amount:.2f}）"
            )

    # [AI-Generated] 将外部已签名交易经校验后加入 Mempool
    def add_transaction(
        self,
        tx: Transaction,
        enforce_nonce: bool = True,
        enforce_pending_lock: bool = True,
    ) -> Transaction:
        """校验并接收一笔已签名的 Transaction 进入交易池。"""
        # 补全友好展示标签
        tx.sender_label = self.resolve_label(tx.sender)
        tx.recipient_label = self.resolve_label(tx.recipient)
        # 执行六重入池安全校验
        self.validate_transaction_for_mempool(
            tx,
            enforce_nonce=enforce_nonce,
            enforce_pending_lock=enforce_pending_lock,
        )
        # 通过全部校验后追加至交易池末尾
        self.mempool.append(tx)
        return tx

    # [AI-Generated] 由托管测试钱包自动签发交易并提交至 Mempool
    def create_and_submit_transaction(
        self,
        sender_address: str,
        recipient_address: str,
        amount: Decimal | str | int | float,
        timestamp: Optional[int] = None,
    ) -> Transaction:
        """定位发送方钱包、分配预期 Nonce、执行 ECDSA 签名并提交入池。"""
        sender_wallet = self.wallets.get(sender_address)
        if sender_wallet is None:
            raise ValueError("未找到指定发送方钱包，无法完成本地签名")
        if not is_valid_address(recipient_address):
            raise ValueError("接收方钱包地址格式非法")

        # 解析并校验正数金额
        dec_amount = parse_amount(amount)
        # 计算发送方下一个预期严格递增 Nonce
        next_nonce = self.get_pending_nonce(sender_address) + 1
        tx_ts = int(time.time()) if timestamp is None else int(timestamp)

        # 构造待签名交易对象并使用发送方钱包执行 RFC6979 签名
        tx = Transaction(
            sender=sender_wallet.address,
            recipient=recipient_address,
            amount=dec_amount,
            timestamp=tx_ts,
            nonce=next_nonce,
            sender_label=sender_wallet.label,
            recipient_label=self.resolve_label(recipient_address),
        )
        tx.sign_with(sender_wallet)
        # 提交至 Mempool 并触发完整六重入池校验
        return self.add_transaction(tx)

    # [Human-Audited & Fixed] AUDIT-07: 计算前序最多 11 个区块的中位时间过去值 (MTP)
    def get_median_time_past(self, blocks: Optional[list[Block]] = None) -> int:
        """计算最近至多 11 个区块时间戳的中位数，作为新区块时间戳不可倒拨的下限。"""
        target_blocks = self.chain if blocks is None else blocks
        if not target_blocks:
            return 0
        # 截取窗口内最近 MTP_WINDOW 个区块的时间戳
        window = target_blocks[-MTP_WINDOW:]
        timestamps = sorted(blk.header.timestamp for blk in window)
        # 使用中位数下界（对齐比特币实现：偶数长度取中位均值或下中位，这里取整型中位数）
        return int(statistics.median_low(timestamps))

    # [Human-Audited & Fixed] AUDIT-07: 校验候选区块时间戳是否落在 (MTP, now + MAX_FUTURE_DRIFT] 合法区间
    def validate_block_timestamp(
        self,
        block_timestamp: int,
        prev_blocks: Optional[list[Block]] = None,
        current_time: Optional[int] = None,
    ) -> tuple[bool, str]:
        """检验区块时间戳是否严格大于 MTP 下限且未超过本地节点时间 + 2 小时未来漂移上限。"""
        ref_blocks = self.chain if prev_blocks is None else prev_blocks
        now_ts = int(time.time()) if current_time is None else int(current_time)
        mtp = self.get_median_time_past(ref_blocks)
        max_future = now_ts + MAX_FUTURE_DRIFT

        # 检查是否早于或等于中位时间过去值（拦截过去时间戳操纵与难度压低攻击）
        if block_timestamp <= mtp:
            return (
                False,
                f"区块时间戳 ({block_timestamp}) 不大于前序中位时间 MTP ({mtp})，判定为过去时间篡改攻击",
            )
        # 检查是否超过最大允许未来漂移（拦截未来时间戳伪造）
        if block_timestamp > max_future:
            return (
                False,
                f"区块时间戳 ({block_timestamp}) 超出最大允许未来漂移上限 ({max_future})，判定为未来时间伪造攻击",
            )
        return True, "区块时间戳符合 MTP 下限与未来漂移上限双边界要求"

    # [AI-Generated] 动态难度调节策略：根据最近若干区块平均出块间隔微调目标难度
    def compute_dynamic_difficulty(self, blocks: Optional[list[Block]] = None) -> int:
        """基于最近 DYNAMIC_DIFF_WINDOW 个出块间隔的平均耗时动态升降 PoW 难度。"""
        target_blocks = self.chain if blocks is None else blocks
        if not self.dynamic_difficulty or len(target_blocks) <= DYNAMIC_DIFF_WINDOW:
            return self.difficulty
        recent = target_blocks[-(DYNAMIC_DIFF_WINDOW + 1) :]
        elapsed = recent[-1].header.timestamp - recent[0].header.timestamp
        avg_interval = elapsed / DYNAMIC_DIFF_WINDOW
        # 平均出块过快（小于目标间隔的一半）则升难；过慢（大于目标间隔两倍）则降难
        if avg_interval < TARGET_BLOCK_TIME_SEC * 0.5:
            return min(MAX_DIFFICULTY, self.difficulty + 1)
        if avg_interval > TARGET_BLOCK_TIME_SEC * 2.0:
            return max(MIN_DIFFICULTY, self.difficulty - 1)
        return self.difficulty

    # [AI-Generated] PoW 工作量证明核心求解器（逐个枚举 Nonce 直至满足难度目标）
    @staticmethod
    def _solve_pow_block(
        index: int,
        previous_hash: str,
        transactions: list[Transaction],
        difficulty: int,
        timestamp: int,
        miner: str,
    ) -> Block:
        """构建区块头并执行真实双 SHA-256 工作量证明求解，精确统计尝试次数与毫秒耗时。"""
        # 基于交易列表构建域分离 Merkle 树并提取 Merkle Root 封装进区块头
        merkle_root = compute_merkle_root([tx.tx_id for tx in transactions])
        header = BlockHeader(
            index=index,
            timestamp=timestamp,
            previous_hash=previous_hash,
            merkle_root=merkle_root,
            difficulty=difficulty,
            nonce=0,
        )
        # 使用单调高精度时钟精确记录求解耗时
        start_time = time.perf_counter()
        attempts = 0
        while True:
            attempts += 1
            candidate_hash = header.compute_hash()
            # 命中前导零难度目标即刻结束求解
            if meets_difficulty(candidate_hash, difficulty):
                elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                return Block(
                    header=header,
                    transactions=transactions,
                    hash=candidate_hash,
                    miner=miner,
                    mining_time_ms=round(elapsed_ms, 2),
                    hash_attempts=attempts,
                )
            # 未命中则递增 Nonce 继续下一轮哈希尝试
            header.nonce += 1

    # [Human-Audited & Fixed] 执行 PoW 挖矿打包 Mempool，原子更新主链与账户状态
    def mine_block(
        self,
        miner_address: str,
        timestamp: Optional[int] = None,
        enforce_timestamp: bool = True,
        difficulty_override: Optional[int] = None,
    ) -> Block:
        """打包当前 Mempool 交易并插入唯一 COINBASE 奖励，求解 PoW 后追加上链。"""
        if not is_valid_address(miner_address):
            raise ValueError(f"矿工接收地址格式非法：{miner_address}")

        # 确定新块时间戳：若未显式指定，则确保严格大于当前 MTP 下限（避免同秒连续出块触发 MTP 冲突）
        now_ts = int(time.time())
        mtp = self.get_median_time_past()
        block_ts = max(now_ts, mtp + 1) if timestamp is None else int(timestamp)

        # [Human-Audited & Fixed] AUDIT-07: 若开启时间戳保护，在挖矿入链前校验时间窗合法性
        if enforce_timestamp:
            ts_ok, ts_reason = self.validate_block_timestamp(block_ts, current_time=max(now_ts, block_ts if timestamp is None else now_ts))
            if not ts_ok:
                raise ValueError(ts_reason)

        # 构造唯一位于首位的系统 COINBASE 出块奖励交易
        miner_label = self.resolve_label(miner_address)
        coinbase_tx = Transaction(
            sender=COINBASE_SENDER,
            recipient=miner_address,
            amount=BLOCK_REWARD,
            timestamp=block_ts,
            nonce=0,
            public_key="",
            signature=COINBASE_SIGNATURE,
            sender_label=COINBASE_SENDER,
            recipient_label=miner_label,
        )

        # 将 Coinbase 与当前交易池待打包队列合并为新区块交易体
        packaged_txs = [coinbase_tx, *self.mempool]
        prev_block = self.chain[-1]
        active_difficulty = (
            self._clamp_difficulty(difficulty_override)
            if difficulty_override is not None
            else self.compute_dynamic_difficulty()
        )

        # 执行真实双 SHA-256 PoW 求解
        new_block = self._solve_pow_block(
            index=prev_block.header.index + 1,
            previous_hash=prev_block.hash,
            transactions=packaged_txs,
            difficulty=active_difficulty,
            timestamp=block_ts,
            miner=miner_label,
        )

        # 原子上链、清空已打包交易池、刷新账户余额与 Nonce 状态
        self.chain.append(new_block)
        self.mempool = []
        self.rebuild_state_from_chain()

        # 若启用动态难度，则根据出块节奏同步更新当前目标难度
        if self.dynamic_difficulty:
            self.difficulty = self.compute_dynamic_difficulty()

        # 更新最近一次挖矿统计快照
        self.last_mine_stats = {
            "mining_time_ms": new_block.mining_time_ms,
            "hash_attempts": new_block.hash_attempts,
            "nonce": new_block.header.nonce,
            "hash": new_block.hash,
        }
        return new_block

    # [AI-Generated] 设置 PoW 静态难度或开关动态难度调节模式
    def set_difficulty(
        self,
        difficulty: Optional[int] = None,
        dynamic_difficulty: Optional[bool] = None,
    ) -> dict[str, Any]:
        """更新当前节点 PoW 难度及动态难度开关。"""
        if difficulty is not None:
            self.difficulty = self._clamp_difficulty(difficulty)
        if dynamic_difficulty is not None:
            self.dynamic_difficulty = bool(dynamic_difficulty)
        return {
            "difficulty": self.difficulty,
            "dynamic_difficulty": self.dynamic_difficulty,
        }

    # [Human-Audited & Fixed] 全链完整性八重密码学与状态机校验
    def validate_chain(
        self,
        blocks: Optional[list[Block]] = None,
        check_timestamps: bool = False,
        current_time: Optional[int] = None,
    ) -> dict[str, Any]:
        """从创世块起逐块验证链接、哈希、PoW、Merkle 根、交易签名、余额/Nonce 状态与可选时间戳。"""
        target_blocks = self.chain if blocks is None else blocks
        errors: list[str] = []
        block_errors: dict[int, list[str]] = {}
        broken_index: Optional[int] = None

        # [AI-Generated] 内部辅助函数：记录错误并追踪首个失效区块高度
        def record_error(blk_idx: int, msg: str) -> None:
            nonlocal broken_index
            if broken_index is None or blk_idx < broken_index:
                broken_index = blk_idx
            errors.append(msg)
            block_errors.setdefault(blk_idx, []).append(msg)

        if not target_blocks:
            record_error(0, "区块链为空，缺少创世区块")
            return {"is_valid": False, "broken_index": 0, "errors": errors, "block_errors": block_errors}

        # 重放过程中维护的独立账本余额与 Nonce 状态
        replay_balances: dict[str, Decimal] = {}
        replay_nonces: dict[str, int] = {}
        ref_now = int(time.time()) if current_time is None else int(current_time)

        for idx, blk in enumerate(target_blocks):
            hdr = blk.header

            # 1. 校验区块高度连续递增及创世块前序哈希规范
            if hdr.index != idx:
                record_error(idx, f"区块 #{idx} 高度索引异常（声明为 #{hdr.index}）")
            if idx == 0:
                if hdr.previous_hash != GENESIS_PREVIOUS_HASH:
                    record_error(0, "创世区块 #0 的 previous_hash 必须为 64 个 '0'")
            else:
                prev = target_blocks[idx - 1]
                # 2. 校验前序哈希与前一区块实际计算哈希及存储哈希一致
                if hdr.previous_hash != prev.hash:
                    record_error(idx, f"区块 #{idx} 前序哈希与区块 #{idx - 1} 存储哈希断链失配")
                elif hdr.previous_hash != prev.recompute_hash():
                    record_error(idx, f"区块 #{idx} 因前序区块 #{idx - 1} 头部哈希失效产生级联断链")

            # 3. 校验区块头重算双 SHA-256 哈希与存储哈希一致
            recomputed_hash = blk.recompute_hash()
            if not is_valid_sha256_hex(blk.hash) or recomputed_hash != blk.hash:
                record_error(idx, f"区块 #{idx} 存储哈希与重算区块头哈希不一致（头部字段被篡改）")

            # 4. 校验区块哈希严格满足其声明的 PoW 难度目标（AUDIT-04）
            if not meets_difficulty(recomputed_hash, hdr.difficulty):
                record_error(idx, f"区块 #{idx} 重算哈希未满足 PoW 难度目标 d={hdr.difficulty}")

            # 5. 逐笔校验交易体完整性，重建域分离 Merkle 树并核对 Merkle Root（AUDIT-05）
            recomputed_tx_ids: list[str] = []
            for tx_pos, tx in enumerate(blk.transactions):
                real_tx_id = tx.compute_tx_id()
                if tx.tx_id != real_tx_id:
                    record_error(
                        idx,
                        f"区块 #{idx} 第 {tx_pos} 笔交易内容被篡改，tx_id 与重算双哈希不符",
                    )
                recomputed_tx_ids.append(real_tx_id)

            recomputed_merkle = compute_merkle_root(recomputed_tx_ids)
            if recomputed_merkle != hdr.merkle_root:
                record_error(
                    idx,
                    f"区块 #{idx} 重建 Merkle Root 与区块头声明根值不匹配，交易体已遭篡改",
                )

            # 6 & 7. 核验 Coinbase 唯一性与上限、普通交易 ECDSA 签验以及重放余额/Nonce 状态
            for tx_pos, tx in enumerate(blk.transactions):
                # 金额必须严格为有限正数
                try:
                    parse_amount(tx.amount)
                except ValueError as exc:
                    record_error(idx, f"区块 #{idx} 第 {tx_pos} 笔交易金额非法：{exc}")
                    continue

                if idx == 0:
                    # 创世块仅允许系统初始化分配（COINBASE）
                    if not tx.is_coinbase:
                        record_error(0, f"创世块第 {tx_pos} 笔交易必须为 COINBASE 初始分配")
                        continue
                    replay_balances[tx.recipient] = replay_balances.get(tx.recipient, Decimal("0")) + tx.amount
                else:
                    if tx_pos == 0:
                        # 非创世块第 0 笔交易必须为唯一合法 COINBASE 奖励且不超协议上限
                        if not tx.is_coinbase:
                            record_error(idx, f"区块 #{idx} 首位交易缺失合法的 COINBASE 出块奖励")
                            continue
                        if tx.amount > BLOCK_REWARD:
                            record_error(idx, f"区块 #{idx} COINBASE 奖励金额 {tx.amount} 超出协议上限 {BLOCK_REWARD}")
                        replay_balances[tx.recipient] = replay_balances.get(tx.recipient, Decimal("0")) + tx.amount
                    else:
                        # 禁止非首位夹带额外 COINBASE 增发交易
                        if tx.is_coinbase:
                            record_error(idx, f"区块 #{idx} 第 {tx_pos} 笔交易违规包含多余 COINBASE 增发")
                            continue
                        # 验证公钥-地址绑定与 ECDSA Low-S 签名
                        if not tx.verify_signature():
                            record_error(idx, f"区块 #{idx} 第 {tx_pos} 笔交易 ECDSA 数字签名或公钥绑定验证失败")
                        # 校验发送方 Nonce 严格递增连续
                        expected_nonce = replay_nonces.get(tx.sender, 0) + 1
                        if tx.nonce != expected_nonce:
                            record_error(
                                idx,
                                f"区块 #{idx} 第 {tx_pos} 笔交易 Nonce 异常（实为 {tx.nonce}，预期 {expected_nonce}）",
                            )
                        # 重放扣减发送方余额并检测是否透支
                        new_sender_bal = replay_balances.get(tx.sender, Decimal("0")) - tx.amount
                        if new_sender_bal < Decimal("0"):
                            record_error(idx, f"区块 #{idx} 第 {tx_pos} 笔交易导致账户 {tx.sender} 余额透支")
                        replay_balances[tx.sender] = new_sender_bal
                        replay_balances[tx.recipient] = replay_balances.get(tx.recipient, Decimal("0")) + tx.amount
                        replay_nonces[tx.sender] = tx.nonce

            # 8. 可选联动时间戳合法性校验（MTP 下限与最大未来漂移上限，AUDIT-07）
            if check_timestamps and idx > 0:
                ts_ok, ts_reason = self.validate_block_timestamp(
                    hdr.timestamp,
                    prev_blocks=target_blocks[:idx],
                    current_time=ref_now,
                )
                if not ts_ok:
                    record_error(idx, f"区块 #{idx} 时间戳校验失败：{ts_reason}")

        return {
            "is_valid": len(errors) == 0,
            "broken_index": broken_index,
            "errors": errors,
            "block_errors": block_errors,
        }

    # [AI-Generated] 在主链上按 tx_id 定位所属区块索引与交易序号
    def find_transaction(self, tx_id: str) -> Optional[tuple[int, int, Transaction]]:
        """遍历主链全部区块检索指定 tx_id，命中时返回 (block_index, tx_index, Transaction)。"""
        for blk in self.chain:
            for tx_idx, tx in enumerate(blk.transactions):
                if tx.tx_id == tx_id:
                    return blk.header.index, tx_idx, tx
        return None

    # [AI-Generated] 生成当前区块链的深拷贝沙箱副本，供攻防模拟安全独立运行
    def clone_sandbox(self) -> "Blockchain":
        """返回当前区块链完整状态的深拷贝，避免攻击演示污染线上主链数据。"""
        return copy.deepcopy(self)

    # [AI-Generated] 导出完整链状态为确定性格式化 JSON 字符串
    def export_json(self, include_private_keys: bool = False) -> str:
        """将当前主链区块、难度配置、钱包元数据与交易池导出为可读 JSON 快照。"""
        snapshot = {
            "schema_version": "1.0",
            "exported_at": int(time.time()),
            "difficulty": self.difficulty,
            "dynamic_difficulty": self.dynamic_difficulty,
            "blocks": [blk.to_dict() for blk in self.chain],
            "mempool": [tx.to_dict() for tx in self.mempool],
            "wallets": [w.to_dict(include_private_key=include_private_keys) for w in self.wallets.values()],
        }
        return json.dumps(snapshot, ensure_ascii=False, indent=2)

    # [Human-Audited & Fixed] 从 JSON 快照恢复链状态，加载前强制执行全链完整性校验
    def load_json(self, json_str: str) -> dict[str, Any]:
        """解析 JSON 快照并运行全链密码学校验，拒绝任何被篡改或格式损坏的非法快照文件。"""
        try:
            payload = json.loads(json_str)
        except json.JSONDecodeError as exc:
            raise ValueError(f"快照 JSON 解析失败：{exc}") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("blocks"), list):
            raise ValueError("无效的链快照结构：缺少 blocks 列表")

        # 构造候选区块列表并在正式替换主链前运行完整校验
        try:
            candidate_blocks = [Block.from_dict(item) for item in payload["blocks"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"链快照区块字段解析失败：{exc}") from exc

        validation = self.validate_chain(candidate_blocks)
        if not validation["is_valid"]:
            raise ValueError(
                f"拒绝导入被篡改或非法的链快照（自区块 #{validation['broken_index']} 起失效）："
                f"{validation['errors'][0]}"
            )

        # 校验通过后再恢复难度、主链、钱包与账户状态，确保状态转换原子性
        self.difficulty = self._clamp_difficulty(int(payload.get("difficulty", DEFAULT_DIFFICULTY)))
        self.dynamic_difficulty = bool(payload.get("dynamic_difficulty", False))
        self.chain = candidate_blocks

        # 若快照包含私钥则一并恢复对应演示钱包
        for w_item in payload.get("wallets", []):
            priv = w_item.get("private_key")
            if priv:
                restored_wallet = Wallet.from_private_key(priv, label=w_item.get("label", "Imported"))
                self.wallets[restored_wallet.address] = restored_wallet

        # 重建已确认余额与 Nonce，并尝试过滤恢复合法的 Mempool 待打包交易
        self.mempool = []
        self.rebuild_state_from_chain()
        for raw_tx in payload.get("mempool", []):
            try:
                tx = Transaction.from_dict(raw_tx)
                self.add_transaction(tx)
            except ValueError:
                # 忽略快照中已过期或与新主链状态冲突的待打包交易
                continue

        # 刷新最近一次出块统计
        tip = self.chain[-1]
        self.last_mine_stats = {
            "mining_time_ms": tip.mining_time_ms,
            "hash_attempts": tip.hash_attempts,
            "nonce": tip.header.nonce,
            "hash": tip.hash,
        }
        return validation

    # [AI-Generated] 计算当前链的累计工作量（每个区块按 16^difficulty 估算期望哈希工作量）
    @staticmethod
    def calculate_cumulative_work(blocks: list[Block]) -> int:
        """按各区块难度估算整条链的累计工作量，用于 51% 算力攻击重组判定。"""
        return sum(16 ** blk.header.difficulty for blk in blocks)
