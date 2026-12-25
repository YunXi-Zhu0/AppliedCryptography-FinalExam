"""
文件名称：src/web/app.py
模块职责：FastAPI 后端应用主入口 —— 提供链浏览器、钱包与挖矿、Merkle SPV 验真、四类攻防模拟及 AI 安全评价全量 REST 接口，并托管前端控制台静态页面。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
"""

from __future__ import annotations  # 启用前向类型注解

import json  # 读取 AI 安全评价报告与序列化导入快照
import threading  # 保护单进程内存区块链实例在并发请求下的数据一致性
from pathlib import Path  # 定位静态资源与 AI 安全评价数据文件
from typing import Any  # 通用类型标注

from fastapi import FastAPI, HTTPException  # FastAPI 核心框架与标准 HTTP 异常
from fastapi.responses import FileResponse  # 首页 HTML 响应
from fastapi.staticfiles import StaticFiles  # 托管原生 CSS/JS 静态资源

from core.blockchain import Blockchain
from core.models import Transaction, parse_amount
from crypto.merkle import build_merkle_tree, get_merkle_proof, verify_merkle_proof_detailed
from security.attack_51 import compare_attack_51, simulate_attack_51
from security.double_spend import compare_double_spend, simulate_double_spend
from security.tamper_attack import compare_tamper_attack, simulate_tamper_attack
from security.timestamp_attack import compare_timestamp_attack, simulate_timestamp_attack
from web.schemas import (
    Attack51Request,
    CreateWalletRequest,
    DoubleSpendRequest,
    ImportChainRequest,
    MineBlockRequest,
    SetDifficultyRequest,
    SubmitTransactionRequest,
    TamperAttackRequest,
    TimestampAttackRequest,
    VerifyMerkleProofRequest,
)

# 静态前端目录与结构化 AI 安全评价 JSON 路径
WEB_DIR = Path(__file__).resolve().parent
STATIC_DIR = WEB_DIR / "static"
AI_REPORT_PATH = WEB_DIR.parent / "security" / "ai_security_report.json"


# [AI-Generated] 组装单个钱包的前端展示字典（含已确认余额、锁定余额与双重 Nonce）
def _serialize_wallet(chain: Blockchain, address: str) -> dict[str, Any]:
    """将指定地址的钱包密钥元数据与实时链上/Mempool 状态合并导出。"""
    w = chain.wallets[address]
    balance = chain.get_balance(address)
    locked = chain.get_pending_locked_amount(address)
    available = chain.get_available_balance(address)
    return {
        "label": w.label,
        "address": w.address,
        "public_key": w.public_key,
        "private_key": w.private_key,
        "balance": float(balance),
        "locked_balance": float(locked),
        "available_balance": float(available),
        "confirmed_nonce": chain.get_confirmed_nonce(address),
        "pending_nonce": chain.get_pending_nonce(address),
    }


# [AI-Generated] 组装节点顶部 KPI 实时状态摘要
def _build_status_payload(chain: Blockchain) -> dict[str, Any]:
    """计算全链完整性与核心统计指标，服务 /api/status 实时状态条。"""
    validation = chain.validate_chain()
    tip = chain.chain[-1]
    return {
        "height": tip.header.index,
        "block_count": len(chain.chain),
        "difficulty": chain.difficulty,
        "dynamic_difficulty": chain.dynamic_difficulty,
        "mempool_count": len(chain.mempool),
        "wallet_count": len(chain.wallets),
        "tip_hash": tip.hash,
        "is_valid": validation["is_valid"],
        "broken_index": validation["broken_index"],
        "last_mine_stats": chain.last_mine_stats,
    }


# [Human-Audited & Fixed] FastAPI 应用工厂函数（支持测试环境隔离实例化）
def create_app(initialize_demo: bool = True) -> FastAPI:
    """创建并挂载全部 REST API 路由与前端静态页面的 FastAPI 实例。"""
    application = FastAPI(
        title="ChainLab 区块链密码学与安全演练控制台 API",
        description="选题28：AI辅助的区块链简易实现与安全分析 —— FastAPI 后端服务",
        version="1.0.0",
    )

    # 在应用状态对象上挂载独立区块链引擎与可重入线程锁，保障并发安全与测试隔离
    application.state.blockchain = Blockchain(initialize_demo=initialize_demo)
    application.state.lock = threading.RLock()

    # [AI-Generated] 获取当前应用绑定的区块链实例
    def get_chain_instance() -> Blockchain:
        """读取当前应用绑定的区块链状态机实例。"""
        return application.state.blockchain

    # ==================== 一、链与节点管理路由 ====================

    # [AI-Generated] 获取节点实时状态指标与完整性摘要
    @application.get("/api/status", tags=["链与节点"])
    def api_get_status() -> dict[str, Any]:
        """返回链高度、难度、Mempool 数量、钱包数、最新哈希及全链校验状态。"""
        with application.state.lock:
            return _build_status_payload(get_chain_instance())

    # [AI-Generated] 获取完整主链区块列表与校验诊断报告
    @application.get("/api/chain", tags=["链与节点"])
    def api_get_chain() -> dict[str, Any]:
        """返回全链区块对象数组与实时完整性校验报告。"""
        with application.state.lock:
            bc = get_chain_instance()
            return {
                "blocks": [blk.to_dict() for blk in bc.chain],
                "validation": bc.validate_chain(),
            }

    # [AI-Generated] 按区块高度查询单个区块详情
    @application.get("/api/blocks/{index}", tags=["链与节点"])
    def api_get_block(index: int) -> dict[str, Any]:
        """返回指定高度索引的完整区块头、交易列表与哈希元数据。"""
        with application.state.lock:
            bc = get_chain_instance()
            if index < 0 or index >= len(bc.chain):
                raise HTTPException(status_code=404, detail=f"区块 #{index} 不存在")
            return bc.chain[index].to_dict()

    # [AI-Generated] 显式触发全链八重完整性校验
    @application.get("/api/chain/validate", tags=["链与节点"])
    def api_validate_chain(check_timestamps: bool = False) -> dict[str, Any]:
        """运行全链完整性校验器并返回首个受损高度与逐块错误详情。"""
        with application.state.lock:
            return get_chain_instance().validate_chain(check_timestamps=check_timestamps)

    # [AI-Generated] 重置为干净的初始 4 区块演示链
    @application.post("/api/chain/reset", tags=["链与节点"])
    def api_reset_chain() -> dict[str, Any]:
        """重新初始化干净的默认测试账户、4 个合法 PoW 区块与 2 笔待打包交易。"""
        with application.state.lock:
            application.state.blockchain = Blockchain(initialize_demo=True)
            return {
                "ok": True,
                "status": _build_status_payload(application.state.blockchain),
            }

    # [AI-Generated] 导出当前主链确定性 JSON 快照
    @application.get("/api/chain/export", tags=["链与节点"])
    def api_export_chain(include_private_keys: bool = False) -> dict[str, Any]:
        """导出包含主链区块、难度配置、钱包元数据与 Mempool 的完整快照对象。"""
        with application.state.lock:
            raw_json = get_chain_instance().export_json(include_private_keys=include_private_keys)
            return json.loads(raw_json)

    # [Human-Audited & Fixed] 校验并导入链 JSON 快照，拒绝任何被篡改文件
    @application.post("/api/chain/import", tags=["链与节点"])
    def api_import_chain(req: ImportChainRequest) -> dict[str, Any]:
        """解析并执行全链完整性校验，仅在快照完全合法时原子恢复链状态。"""
        with application.state.lock:
            bc = get_chain_instance()
            raw_str = req.snapshot if isinstance(req.snapshot, str) else json.dumps(req.snapshot, ensure_ascii=False)
            try:
                validation = bc.load_json(raw_str)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return {
                "ok": True,
                "validation": validation,
                "status": _build_status_payload(bc),
            }

    # ==================== 二、钱包、交易与 PoW 挖矿路由 ====================

    # [AI-Generated] 创建新的 SECP256k1 椭圆曲线钱包
    @application.post("/api/wallets", tags=["钱包与挖矿"])
    def api_create_wallet(req: CreateWalletRequest | None = None) -> dict[str, Any]:
        """生成全新 SECP256k1 密钥对与校验地址，返回账户完整元数据。"""
        with application.state.lock:
            bc = get_chain_instance()
            label = req.label if req else None
            wallet = bc.create_wallet(label=label)
            return _serialize_wallet(bc, wallet.address)

    # [AI-Generated] 查询全部钱包账户列表及实时余额/Nonce
    @application.get("/api/wallets", tags=["钱包与挖矿"])
    def api_list_wallets() -> list[dict[str, Any]]:
        """返回当前节点管理的全部钱包列表及实时确认/待定 Nonce。"""
        with application.state.lock:
            bc = get_chain_instance()
            return [_serialize_wallet(bc, addr) for addr in bc.wallets]

    # [AI-Generated] 查询单个钱包账户详情
    @application.get("/api/wallets/{address}", tags=["钱包与挖矿"])
    def api_get_wallet(address: str) -> dict[str, Any]:
        """按地址返回单个账户的公钥、余额、Pending 锁定资金及 Nonce。"""
        with application.state.lock:
            bc = get_chain_instance()
            if address not in bc.wallets:
                raise HTTPException(status_code=404, detail=f"未找到地址为 {address} 的钱包")
            return _serialize_wallet(bc, address)

    # [Human-Audited & Fixed] 创建并签名交易或接收外部预签名交易进入 Mempool
    @application.post("/api/transactions", tags=["钱包与挖矿"])
    def api_submit_transaction(req: SubmitTransactionRequest) -> dict[str, Any]:
        """自动使用托管钱包签发交易（或校验外部预签名交易），经六重入池校验后加入 Mempool。"""
        with application.state.lock:
            bc = get_chain_instance()
            try:
                # 若调用方显式提供了 signature 与 public_key，则按外部预签名原始交易路径严格验签
                if req.signature is not None and req.public_key is not None:
                    dec_amount = parse_amount(req.amount)
                    raw_tx = Transaction(
                        sender=req.sender,
                        recipient=req.recipient,
                        amount=dec_amount,
                        timestamp=int(req.timestamp or 0),
                        nonce=int(req.nonce or 0),
                        public_key=req.public_key,
                        signature=req.signature,
                        tx_id=req.tx_id or "",
                    )
                    accepted = bc.add_transaction(raw_tx)
                else:
                    # 否则由节点内置测试钱包自动签发 RFC6979 Low-S 签名交易
                    accepted = bc.create_and_submit_transaction(
                        sender_address=req.sender,
                        recipient_address=req.recipient,
                        amount=req.amount,
                        timestamp=req.timestamp,
                    )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            result = accepted.to_dict()
            # 附带规范化 UTF-8 签名载荷摘要，方便前端与 Swagger 展示签名对象明细
            result["signing_payload"] = accepted.signing_payload().decode("utf-8")
            return result

    # [AI-Generated] 查看当前 Mempool 待打包交易队列
    @application.get("/api/mempool", tags=["钱包与挖矿"])
    def api_get_mempool() -> list[dict[str, Any]]:
        """返回交易池中所有已通过六重校验、等待矿工打包的交易列表。"""
        with application.state.lock:
            return [tx.to_dict() for tx in get_chain_instance().mempool]

    # [AI-Generated] 执行真实 PoW 工作量证明挖矿并出块
    @application.post("/api/mine", tags=["钱包与挖矿"])
    def api_mine_block(req: MineBlockRequest | None = None) -> dict[str, Any]:
        """打包当前 Mempool 并为指定矿工发放 50 BC 奖励，执行双 SHA-256 PoW 求解上链。"""
        with application.state.lock:
            bc = get_chain_instance()
            miner_addr = req.miner_address if (req and req.miner_address) else None
            # 若未显式传入矿工地址，默认选用节点账户列表中的最后一个矿工钱包
            if not miner_addr:
                if not bc.wallets:
                    raise HTTPException(status_code=400, detail="当前无可用矿工钱包，请先创建钱包")
                miner_addr = list(bc.wallets.keys())[-1]
            try:
                new_block = bc.mine_block(miner_address=miner_addr)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return {
                "block": new_block.to_dict(),
                "stats": bc.last_mine_stats,
            }

    # [AI-Generated] 调整 PoW 静态难度或开关动态难度调节模式
    @application.put("/api/difficulty", tags=["钱包与挖矿"])
    def api_set_difficulty(req: SetDifficultyRequest) -> dict[str, Any]:
        """设置 PoW 前导零目标位数 (1-5) 或切换动态难度策略。"""
        with application.state.lock:
            try:
                return get_chain_instance().set_difficulty(
                    difficulty=req.difficulty,
                    dynamic_difficulty=req.dynamic_difficulty,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ==================== 三、Merkle 树与 SPV 证明路由 ====================

    # [AI-Generated] 获取指定区块完整分层域分离 Merkle 树供前端 SVG 渲染
    @application.get("/api/blocks/{index}/merkle", tags=["Merkle 证明"])
    def api_get_block_merkle(index: int) -> dict[str, Any]:
        """实时由区块交易体计算域分离 Merkle 树各层节点，同时返回区块头声明的根哈希以暴露篡改。"""
        with application.state.lock:
            bc = get_chain_instance()
            if index < 0 or index >= len(bc.chain):
                raise HTTPException(status_code=404, detail=f"区块 #{index} 不存在")
            blk = bc.chain[index]
            # 使用当前交易体重算后的真实 tx_id 构建树，以便历史篡改后与区块头声明根产生明显失配
            live_tx_ids = [tx.compute_tx_id() for tx in blk.transactions]
            tree = build_merkle_tree(live_tx_ids)
            return {
                "block_index": index,
                "merkle_root": tree.merkle_root,
                "header_merkle_root": blk.header.merkle_root,
                "levels": tree.levels,
            }

    # [AI-Generated] 按交易 tx_id 生成单笔交易的 Merkle 存在性证明路径
    @application.get("/api/merkle/proof/{tx_id}", tags=["Merkle 证明"])
    def api_get_merkle_proof_by_tx_id(tx_id: str) -> dict[str, Any]:
        """在主链检索目标交易并生成从叶子到 Merkle Root 的兄弟节点证明路径。"""
        with application.state.lock:
            bc = get_chain_instance()
            found = bc.find_transaction(tx_id)
            if found is None:
                raise HTTPException(status_code=404, detail=f"未在主链上找到 tx_id={tx_id} 的交易")
            blk_idx, tx_idx, tx = found
            blk = bc.chain[blk_idx]
            live_tx_ids = [item.compute_tx_id() for item in blk.transactions]
            tree = build_merkle_tree(live_tx_ids)
            proof = get_merkle_proof(live_tx_ids, tx_idx)
            return {
                "block_index": blk_idx,
                "tx_index": tx_idx,
                "tx_id": tx.compute_tx_id(),
                "stored_tx_id": tx.tx_id,
                "merkle_root": tree.merkle_root,
                "header_merkle_root": blk.header.merkle_root,
                "proof": proof,
            }

    # [AI-Generated] 按区块高度与交易下标获取 Merkle 存在性证明（前端区块详情点击便捷接口）
    @application.get("/api/blocks/{index}/merkle/proof/{tx_index}", tags=["Merkle 证明"])
    def api_get_merkle_proof_by_position(index: int, tx_index: int) -> dict[str, Any]:
        """按区块高度与交易位置生成单笔交易的 SPV Merkle Proof。"""
        with application.state.lock:
            bc = get_chain_instance()
            if index < 0 or index >= len(bc.chain):
                raise HTTPException(status_code=404, detail=f"区块 #{index} 不存在")
            blk = bc.chain[index]
            if tx_index < 0 or tx_index >= len(blk.transactions):
                raise HTTPException(status_code=404, detail=f"区块 #{index} 不存在下标为 {tx_index} 的交易")
            live_tx_ids = [item.compute_tx_id() for item in blk.transactions]
            tree = build_merkle_tree(live_tx_ids)
            proof = get_merkle_proof(live_tx_ids, tx_index)
            return {
                "block_index": index,
                "tx_index": tx_index,
                "tx_id": live_tx_ids[tx_index],
                "stored_tx_id": blk.transactions[tx_index].tx_id,
                "merkle_root": tree.merkle_root,
                "header_merkle_root": blk.header.merkle_root,
                "proof": proof,
            }

    # [Human-Audited & Fixed] 独立无状态 SPV Merkle Proof 验真接口（支持篡改演示）
    @application.post("/api/merkle/verify", tags=["Merkle 证明"])
    def api_verify_merkle_proof(req: VerifyMerkleProofRequest) -> dict[str, Any]:
        """不访问区块内其他交易，仅凭 tx_id、兄弟路径与区块头 Merkle Root 执行独立轻节点验真。"""
        proof_list = [step.model_dump() for step in req.proof]
        # 若前端点击「篡改证明哈希测试」，则故意翻转首步兄弟节点哈希（或空路径时翻转 tx_id）展示雪崩验真失败
        tx_id_to_verify = req.tx_id
        if req.tamper_demo:
            if proof_list:
                orig_h = proof_list[0]["hash"]
                flipped_first = "0" if orig_h.startswith("f") else "f"
                proof_list[0]["hash"] = flipped_first + orig_h[1:]
            else:
                flipped_first = "0" if tx_id_to_verify.startswith("f") else "f"
                tx_id_to_verify = flipped_first + tx_id_to_verify[1:]

        result = verify_merkle_proof_detailed(
            tx_hash=tx_id_to_verify,
            proof=proof_list,
            expected_root=req.expected_root,
        )
        result["tamper_demo"] = req.tamper_demo
        return result

    # ==================== 四、攻防演练模拟路由 ====================

    # [AI-Generated] T3.1 历史区块篡改与雪崩效应演示接口
    @application.post("/api/security/tamper", tags=["攻防演练"])
    def api_security_tamper(req: TamperAttackRequest) -> dict[str, Any]:
        """触发历史区块篡改模拟，默认输出防御关闭/开启双模式对照，支持同步作用于展示链。"""
        with application.state.lock:
            bc = get_chain_instance()
            try:
                if req.compare_both:
                    return compare_tamper_attack(
                        blockchain=bc,
                        block_index=req.block_index,
                        new_amount=req.new_amount,
                        apply_to_live_chain=req.apply_to_live_chain,
                    )
                return simulate_tamper_attack(
                    blockchain=bc,
                    block_index=req.block_index,
                    new_amount=req.new_amount,
                    defense_enabled=req.defense_enabled,
                    apply_to_live_chain=req.apply_to_live_chain,
                ).to_dict()
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    # [AI-Generated] T3.2 51% 算力攻击与确认数/检查点防御模拟接口
    @application.post("/api/security/attack-51", tags=["攻防演练"])
    def api_security_attack_51(req: Attack51Request) -> dict[str, Any]:
        """触发真实多分支 PoW 沙箱的 51% 算力攻击与防御对照模拟。"""
        with application.state.lock:
            bc = get_chain_instance()
            if req.compare_both:
                return compare_attack_51(
                    blockchain=bc,
                    attacker_hashrate=req.attacker_hashrate,
                    min_confirmations=req.min_confirmations,
                    checkpoint_height=req.checkpoint_height,
                )
            return simulate_attack_51(
                blockchain=bc,
                attacker_hashrate=req.attacker_hashrate,
                min_confirmations=req.min_confirmations,
                checkpoint_height=req.checkpoint_height,
                defense_enabled=req.defense_enabled,
            ).to_dict()

    # [AI-Generated] T3.3 双花攻击与 Nonce/Pending 锁定防御模拟接口
    @application.post("/api/security/double-spend", tags=["攻防演练"])
    def api_security_double_spend(req: DoubleSpendRequest) -> dict[str, Any]:
        """触发真实签名同 Nonce 冲突双花演练，对比无锁放行与六重入池拦截效果。"""
        with application.state.lock:
            bc = get_chain_instance()
            try:
                if req.compare_both:
                    return compare_double_spend(blockchain=bc, amount=req.amount)
                return simulate_double_spend(
                    blockchain=bc,
                    amount=req.amount,
                    defense_enabled=req.defense_enabled,
                ).to_dict()
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    # [AI-Generated] T3.4 时间戳篡改攻击与 MTP/未来漂移防御模拟接口
    @application.post("/api/security/timestamp-attack", tags=["攻防演练"])
    def api_security_timestamp_attack(req: TimestampAttackRequest) -> dict[str, Any]:
        """触发极端过去/未来时间戳攻击模拟，对比无约束上链与 MTP/未来漂移双重阻断。"""
        with application.state.lock:
            bc = get_chain_instance()
            try:
                if req.compare_both:
                    return compare_timestamp_attack(blockchain=bc, mode=req.mode)
                return simulate_timestamp_attack(
                    blockchain=bc,
                    mode=req.mode,
                    defense_enabled=req.defense_enabled,
                ).to_dict()
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ==================== 五、AI 系统安全评价数据路由 ====================

    # [AI-Generated] 读取基于最终系统生成的结构化 AI 安全评价 JSON 报告
    @application.get("/api/security/ai-report", tags=["AI 安全评价"])
    def api_get_ai_report() -> dict[str, Any]:
        """返回系统安全维度评级、攻击面防御矩阵、AUDIT-01~07 修复代码对比及局限性评估。"""
        if not AI_REPORT_PATH.exists():
            raise HTTPException(status_code=404, detail="AI 安全评价数据文件尚未生成")
        return json.loads(AI_REPORT_PATH.read_text(encoding="utf-8"))

    # ==================== 六、静态单页可视化控制台托管 ====================

    # [AI-Generated] 根路径返回单页可视化控制台主页面
    @application.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        """返回原生 HTML5 可视化控制台入口页面。"""
        return FileResponse(STATIC_DIR / "index.html")

    # 将 css/ 与 js/ 静态资源挂载至对应前缀，避免与 /api 与 /docs 路由冲突
    if (STATIC_DIR / "css").exists():
        application.mount("/css", StaticFiles(directory=STATIC_DIR / "css"), name="static-css")
    if (STATIC_DIR / "js").exists():
        application.mount("/js", StaticFiles(directory=STATIC_DIR / "js"), name="static-js")

    return application


# 全局默认 ASGI 应用实例，供 Uvicorn 与外部入口直接引用
app: FastAPI = create_app(initialize_demo=True)
