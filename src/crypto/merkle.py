"""
文件名称：src/crypto/merkle.py
模块职责：实现具备域分离防护的 Merkle 二叉树构建、Merkle Root 计算、Proof 路径生成与独立 SPV 验真。
来源总览：[AI-Generated] + [Human-Audited & Fixed]
安全修订记录：
  - AUDIT-05 [Human-Audited & Fixed]: 原叶子与内部节点共用同一哈希域，存在 Merkle 树第二原像攻击隐患
    -> 参照 RFC 6962 为叶子节点增加 0x00 前缀、内部节点增加 0x01 前缀实现严格域分离
"""

from __future__ import annotations  # 启用前向类型注解

from dataclasses import dataclass  # 封装结构化 Merkle 树构建结果
from typing import Any  # 通用类型标注

from .hash_utils import double_sha256_hex, is_valid_sha256_hex

# 域分离前缀常量：0x00 专用于叶子节点，0x01 专用于内部拼接节点（防范第二原像攻击）
LEAF_DOMAIN_PREFIX: bytes = b"\x00"
INTERNAL_DOMAIN_PREFIX: bytes = b"\x01"

# 空交易列表的标准化空 Merkle 根哈希
EMPTY_MERKLE_ROOT: str = double_sha256_hex(b"CHAINLAB_EMPTY_MERKLE_ROOT")


# [Human-Audited & Fixed] AUDIT-05: 叶子节点哈希（增加 0x00 域分离前缀）
def hash_leaf(tx_hash: str) -> str:
    """对单笔交易哈希添加 0x00 域分离前缀后执行双 SHA-256 哈希。"""
    # 校验输入交易标识非空
    if not isinstance(tx_hash, str) or not tx_hash:
        raise ValueError("叶子节点输入 tx_hash 必须为非空字符串")
    # 在交易标识字节前拼接 0x00 前缀再做双 SHA-256
    return double_sha256_hex(LEAF_DOMAIN_PREFIX + tx_hash.encode("utf-8"))


# [Human-Audited & Fixed] AUDIT-05: 内部节点哈希（增加 0x01 域分离前缀）
def hash_internal(left_hash: str, right_hash: str) -> str:
    """对左右子节点哈希添加 0x01 域分离前缀后拼接执行双 SHA-256 哈希。"""
    # 校验左右节点输入均为合法非空哈希串
    if not isinstance(left_hash, str) or not isinstance(right_hash, str):
        raise ValueError("内部节点左右子节点哈希必须为字符串")
    # 按 0x01 || left || right 顺序拼接并计算双 SHA-256
    return double_sha256_hex(
        INTERNAL_DOMAIN_PREFIX + left_hash.encode("utf-8") + right_hash.encode("utf-8")
    )


# [AI-Generated] Merkle 树构建结果模型，保留完整分层节点便于前端 SVG 渲染
@dataclass
class MerkleTree:
    """封装完整分层 Merkle 二叉树，levels[0] 为叶子层，levels[-1] 为唯一根层。"""

    # 顶层 64 位十六进制 Merkle Root
    merkle_root: str
    # 从底（叶子层 0）到顶（根层 depth-1）的各层哈希列表
    levels: list[list[str]]

    # [AI-Generated] 将 Merkle 树导出为 JSON 友好字典
    def to_dict(self) -> dict[str, Any]:
        """返回包含 merkle_root 与分层 levels 的字典。"""
        return {
            "merkle_root": self.merkle_root,
            "levels": self.levels,
        }


# [Human-Audited & Fixed] AUDIT-05: 构建完整域分离 Merkle 树，处理空列表与奇数节点复制配对
def build_merkle_tree(tx_hashes: list[str]) -> MerkleTree:
    """根据有序交易哈希列表构建分层 Merkle 树。"""
    # 空交易列表直接返回标准化空根哈希，防止索引越界崩溃
    if not tx_hashes:
        return MerkleTree(merkle_root=EMPTY_MERKLE_ROOT, levels=[[EMPTY_MERKLE_ROOT]])

    # 第一层（level 0）：对每笔交易哈希施加 0x00 叶子域分离哈希
    current_level: list[str] = [hash_leaf(tx_h) for tx_h in tx_hashes]
    # 记录各层节点，供前端 SVG 绘制完整二叉树拓扑
    levels: list[list[str]] = [current_level]

    # 自底向上逐层两两归约，直至收敛为唯一的根节点
    while len(current_level) > 1:
        next_level: list[str] = []
        # 步长为 2 遍历当前层节点进行配对
        for idx in range(0, len(current_level), 2):
            left_node = current_level[idx]
            # 若当前层节点数为奇数且到达末尾，则复制最后一个节点与其自身配对
            right_node = current_level[idx + 1] if idx + 1 < len(current_level) else left_node
            # 使用 0x01 内部域分离前缀计算父节点哈希
            next_level.append(hash_internal(left_node, right_node))
        # 追加新生成的父层并推进迭代
        levels.append(next_level)
        current_level = next_level

    # 顶层唯一元素即为整棵树的 Merkle Root
    return MerkleTree(merkle_root=current_level[0], levels=levels)


# [AI-Generated] 快捷计算交易列表的 Merkle Root
def compute_merkle_root(tx_hashes: list[str]) -> str:
    """直接计算给定交易哈希列表对应的 64 位 Merkle Root。"""
    return build_merkle_tree(tx_hashes).merkle_root


# [AI-Generated] 生成指定索引交易的 Merkle 存在性证明路径（SPV Proof）
def get_merkle_proof(tx_hashes: list[str], target_index: int) -> list[dict[str, Any]]:
    """为指定位置的交易生成从叶子到根节点所需的兄弟节点路径数组。"""
    # 校验交易列表非空且索引合法
    if not tx_hashes:
        raise ValueError("交易列表为空，无法生成 Merkle Proof")
    if target_index < 0 or target_index >= len(tx_hashes):
        raise IndexError(f"目标交易索引越界：{target_index}（有效范围 0..{len(tx_hashes) - 1}）")

    # 先构建完整分层 Merkle 树
    tree = build_merkle_tree(tx_hashes)
    proof: list[dict[str, Any]] = []
    # 从目标叶子索引开始逐层上行定位兄弟节点
    idx = target_index
    for lvl in range(len(tree.levels) - 1):
        nodes = tree.levels[lvl]
        # 奇数索引为右子节点，其兄弟在左侧；偶数索引为左子节点，其兄弟在右侧
        is_right_child = (idx % 2) == 1
        if is_right_child:
            sibling_idx = idx - 1
            position = "left"
        else:
            # 若为末尾孤立节点，则兄弟为自身复制节点
            sibling_idx = idx + 1 if idx + 1 < len(nodes) else idx
            position = "right"
        # 记录兄弟节点的层级、位置索引、拼接方向与哈希值（同时服务验真与前端 SVG 高亮）
        proof.append(
            {
                "level": lvl,
                "index": sibling_idx,
                "position": position,
                "hash": nodes[sibling_idx],
            }
        )
        # 整除 2 得到父节点在上一层的索引
        idx //= 2

    return proof


# [Human-Audited & Fixed] AUDIT-05: 独立无状态 SPV 轻节点验真（带每步推导过程）
def verify_merkle_proof_detailed(
    tx_hash: str,
    proof: list[dict[str, Any]],
    expected_root: str,
) -> dict[str, Any]:
    """仅凭目标交易哈希、兄弟节点路径与区块头 Merkle Root 独立验证交易存在性并返回推导明细。"""
    # 校验期望根哈希格式与交易哈希非空
    if not isinstance(tx_hash, str) or not tx_hash or not is_valid_sha256_hex(expected_root):
        return {
            "is_valid": False,
            "computed_root": "",
            "expected_root": expected_root,
            "steps": [],
            "message": "SPV 验真失败：输入交易哈希或期望 Merkle Root 格式非法。",
        }

    # 先对目标交易哈希施加 0x00 叶子域分离前缀得到当前推导值
    current_hash = hash_leaf(tx_hash)
    steps: list[dict[str, Any]] = []

    # 按路径数组顺序逐层向上合并兄弟节点
    for step in proof:
        position = step.get("position")
        sibling_hash = step.get("hash", "")
        # 校验兄弟节点方向与 64 位十六进制格式，拒绝畸形 Proof 注入
        if position not in ("left", "right") or not is_valid_sha256_hex(sibling_hash):
            return {
                "is_valid": False,
                "computed_root": "",
                "expected_root": expected_root,
                "steps": steps,
                "message": "SPV 验真失败：Merkle Proof 包含非法方向标记或非 64 位十六进制哈希。",
            }
        # 根据兄弟所在方位决定左右拼接顺序，并使用 0x01 内部域分离前缀哈希
        if position == "left":
            current_hash = hash_internal(sibling_hash, current_hash)
        else:
            current_hash = hash_internal(current_hash, sibling_hash)
        # 记录当前层推导快照供界面或审计日志展示
        steps.append(
            {
                "level": step.get("level"),
                "index": step.get("index"),
                "position": position,
                "hash": sibling_hash,
                "combined": current_hash,
            }
        )

    # 比对最终推导根哈希与区块头声明的 expected_root
    is_valid = current_hash == expected_root
    return {
        "is_valid": is_valid,
        "computed_root": current_hash,
        "expected_root": expected_root,
        "steps": steps,
        "message": (
            "SPV 验真通过：由目标交易与 Proof 路径逐层推导得到的根哈希与区块头 Merkle Root 完全一致。"
            if is_valid
            else "SPV 验真失败：证明路径被篡改或交易内容异常，推导根哈希与区块头 Merkle Root 发生雪崩偏离！"
        ),
    }


# [AI-Generated] 布尔值简化版独立 Merkle Proof 验证函数
def verify_merkle_proof(
    tx_hash: str,
    proof: list[dict[str, Any]],
    expected_root: str,
) -> bool:
    """独立轻节点验真布尔快捷接口，返回 True 表示目标交易确属该区块且未被篡改。"""
    return bool(verify_merkle_proof_detailed(tx_hash, proof, expected_root)["is_valid"])
