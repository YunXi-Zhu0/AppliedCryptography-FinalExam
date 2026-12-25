"""
文件名称：src/scripts/benchmark_pow.py
模块职责：T5.2 PoW 难度性能基准实验脚本 —— 采集难度 d=1..5 下的真实双 SHA-256 挖矿耗时与尝试次数，导出 CSV/JSON 并绘制 300 DPI 高清论文图表。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

import csv  # 导出结构化 CSV 实验数据供论文制表
import json  # 导出 JSON 基准报告
import statistics  # 计算均值与中位数耗时
import sys  # 将 src/ 目录注入模块搜索路径
import time  # 单调高精度计时器
from pathlib import Path  # 跨平台路径管理
from typing import Any  # 类型标注

# 注入 src/ 搜索路径以导入核心模块
SCRIPT_DIR = Path(__file__).resolve().parent
SRC_DIR = SCRIPT_DIR.parent
PROJECT_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.models import BlockHeader  # noqa: E402
from crypto.hash_utils import double_sha256_hex, meets_difficulty  # noqa: E402

# 实验结果输出目录：docs/benchmark/
OUT_DIR = PROJECT_ROOT / "docs" / "benchmark"


# [AI-Generated] 对单个 PoW 难度执行多轮独立挖矿采样
def benchmark_difficulty(difficulty: int, rounds: int) -> dict[str, Any]:
    """针对指定前导零难度执行 rounds 轮真实双 SHA-256 求解，返回统计指标与理论偏差。"""
    times_ms: list[float] = []
    attempts_list: list[int] = []

    for r_idx in range(rounds):
        # 每轮使用不同的确定性种子区块头，保证各轮采样相互独立且可复现
        header = BlockHeader(
            index=r_idx + 1,
            timestamp=1766670000 + difficulty * 1000 + r_idx,
            previous_hash=double_sha256_hex(f"BENCH_PREV:{difficulty}:{r_idx}"),
            merkle_root=double_sha256_hex(f"BENCH_MERKLE:{difficulty}:{r_idx}"),
            difficulty=difficulty,
            nonce=0,
        )
        t0 = time.perf_counter()
        attempts = 0
        while True:
            attempts += 1
            h = header.compute_hash()
            if meets_difficulty(h, difficulty):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                times_ms.append(elapsed_ms)
                attempts_list.append(attempts)
                break
            header.nonce += 1

    avg_ms = statistics.mean(times_ms)
    median_ms = statistics.median(times_ms)
    min_ms = min(times_ms)
    max_ms = max(times_ms)
    avg_attempts = statistics.mean(attempts_list)
    total_sec = sum(times_ms) / 1000.0
    hashrate_hps = sum(attempts_list) / total_sec if total_sec > 0 else 0.0
    theoretical_attempts = 16 ** difficulty
    deviation_pct = ((avg_attempts - theoretical_attempts) / theoretical_attempts) * 100.0

    return {
        "difficulty": difficulty,
        "rounds": rounds,
        "avg_time_ms": round(avg_ms, 3),
        "median_time_ms": round(median_ms, 3),
        "min_time_ms": round(min_ms, 3),
        "max_time_ms": round(max_ms, 3),
        "avg_attempts": round(avg_attempts, 2),
        "theoretical_attempts": theoretical_attempts,
        "deviation_pct": round(deviation_pct, 2),
        "hashrate_hps": round(hashrate_hps, 1),
    }


# [AI-Generated] 绘制 300 DPI 高清论文配图（难度 vs 耗时对数折线图、实测 vs 理论 16^d 对比图）
def render_charts(results: list[dict[str, Any]]) -> list[Path]:
    """调用 matplotlib 绘制两张 300 DPI 清晰白底论文图表并保存至 docs/benchmark/。"""
    import matplotlib

    # 强制使用无头后端，兼容纯命令行 / Linux 服务器环境
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # 尝试启用常见中文字体，避免图例乱码；无中文字体时回退英文兼容标签
    plt.rcParams["axes.unicode_minus"] = False
    for font_name in ("Noto Sans CJK SC", "WenQuanYi Zen Hei", "SimHei", "PingFang SC", "DejaVu Sans"):
        plt.rcParams["font.sans-serif"] = [font_name, "DejaVu Sans"]
        break

    diffs = [r["difficulty"] for r in results]
    avg_times = [r["avg_time_ms"] for r in results]
    med_times = [r["median_time_ms"] for r in results]
    avg_att = [r["avg_attempts"] for r in results]
    theo_att = [r["theoretical_attempts"] for r in results]

    saved_paths: list[Path] = []

    # 图 1：PoW 难度 vs 挖矿耗时（对数纵轴，清晰呈现指数增长规律）
    fig, ax = plt.subplots(figsize=(7.2, 4.4), dpi=300)
    ax.plot(diffs, avg_times, marker="o", linewidth=2.2, color="#2563EB", label="Mean Mining Time (ms)")
    ax.plot(diffs, med_times, marker="s", linewidth=1.8, linestyle="--", color="#059669", label="Median Mining Time (ms)")
    ax.set_yscale("log")
    ax.set_xticks(diffs)
    ax.set_xlabel("PoW Difficulty d (Leading Hex Zeros)")
    ax.set_ylabel("Mining Time (ms, Log Scale)")
    ax.set_title("PoW Mining Latency vs. Difficulty (Double SHA-256)")
    ax.grid(True, which="both", linestyle=":", alpha=0.55)
    for x, y in zip(diffs, avg_times):
        ax.annotate(f"{y:.2f} ms", (x, y), textcoords="offset points", xytext=(0, 8), ha="center", fontsize=8.5)
    ax.legend(frameon=True)
    fig.tight_layout()
    p1 = OUT_DIR / "pow_difficulty_vs_time.png"
    fig.savefig(p1, dpi=300)
    plt.close(fig)
    saved_paths.append(p1)

    # 图 2：实测平均哈希尝试次数 vs 理论期望 16^d 对比柱状图（对数坐标）
    fig, ax = plt.subplots(figsize=(7.2, 4.4), dpi=300)
    width = 0.34
    x_left = [d - width / 2 for d in diffs]
    x_right = [d + width / 2 for d in diffs]
    ax.bar(x_left, avg_att, width=width, color="#2563EB", alpha=0.88, label="Measured Avg Attempts")
    ax.bar(x_right, theo_att, width=width, color="#7C3AED", alpha=0.72, label="Theoretical 16^d")
    ax.set_yscale("log")
    ax.set_xticks(diffs)
    ax.set_xlabel("PoW Difficulty d (Leading Hex Zeros)")
    ax.set_ylabel("Hash Attempts (Log Scale)")
    ax.set_title("Measured PoW Hash Attempts vs. Theoretical Expectation (16^d)")
    ax.grid(True, axis="y", which="both", linestyle=":", alpha=0.55)
    ax.legend(frameon=True)
    fig.tight_layout()
    p2 = OUT_DIR / "pow_attempts_vs_theory.png"
    fig.savefig(p2, dpi=300)
    plt.close(fig)
    saved_paths.append(p2)

    return saved_paths


# [AI-Generated] 基准测试主执行入口
def main() -> None:
    """运行 d=1..5 基准测试，导出 CSV/JSON 数据并生成高清论文图表。"""
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # 规划配置：d=1..4 各测 20 轮，d=5 测 5 轮以兼顾统计代表性与总耗时
    schedule = [(1, 20), (2, 20), (3, 20), (4, 20), (5, 5)]
    results: list[dict[str, Any]] = []

    print("开始执行 PoW 难度性能基准测试（Double SHA-256）...")
    for diff, rounds in schedule:
        row = benchmark_difficulty(diff, rounds)
        results.append(row)
        print(
            f"  d={diff} ({rounds:2d} 轮) | 平均耗时={row['avg_time_ms']:8.2f} ms | "
            f"平均尝试={row['avg_attempts']:10.1f} (理论 {row['theoretical_attempts']:7d}, "
            f"偏差 {row['deviation_pct']:+6.2f}%) | 算力={row['hashrate_hps']:,.1f} H/s"
        )

    # 导出 CSV 文件
    csv_path = OUT_DIR / "pow_benchmark.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    # 导出 JSON 文件
    json_path = OUT_DIR / "pow_benchmark.json"
    json_path.write_text(
        json.dumps(
            {
                "generated_at": int(time.time()),
                "algorithm": "Double SHA-256 (BlockHeader canonical JSON)",
                "results": results,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # 生成 300 DPI 高清论文图表
    charts = render_charts(results)
    print(f"\n基准数据已写入：{csv_path} 与 {json_path}")
    for p in charts:
        print(f"高清图表已生成：{p}")


if __name__ == "__main__":
    main()
