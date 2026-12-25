"""
文件名称：src/scripts/audit_comments.py
模块职责：T5.3 源码注释与来源标注自动化审计脚本 —— 扫描 src/ 下所有 .py 文件，统计文件头规范、函数来源标签与中文注释覆盖率。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用前向类型注解

import ast  # 精确解析 Python 模块文档字符串与函数/方法定义
import json  # 输出结构化审计统计摘要
import re  # 识别中文字符与来源标注标签
from pathlib import Path  # 遍历源码文件
from typing import Any  # 类型标注

# 定位源码根目录
SRC_DIR = Path(__file__).resolve().parent.parent

# 合法来源标注标签正则
SOURCE_TAG_RE = re.compile(r"\[(AI-Generated|Human-Audited & Fixed|Human-Written)\]")
# 中文汉字匹配正则
CHINESE_RE = re.compile(r"[\u4e00-\u9fff]")


# [AI-Generated] 审计单个 Python 源码文件的注释与来源标注合规情况
def audit_file(file_path: Path) -> dict[str, Any]:
    """解析单个 .py 文件，检查文件头元数据、函数级来源标签及中文注释密度。"""
    text = file_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    tree = ast.parse(text, filename=str(file_path))

    # 1. 检查文件头文档字符串是否包含模块职责与来源总览标签
    module_doc = ast.get_docstring(tree) or ""
    has_header_doc = bool(module_doc and ("模块职责" in module_doc) and SOURCE_TAG_RE.search(module_doc))

    # 2. 统计全部函数与方法定义中，紧邻上方 3 行内或文档字符串带来源标签的比例
    func_nodes = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    tagged_funcs = 0
    untagged_names: list[str] = []
    for fn in func_nodes:
        start_line = max(1, fn.lineno - 4)
        context_block = "\n".join(lines[start_line - 1 : fn.lineno + 1])
        fn_doc = ast.get_docstring(fn) or ""
        if SOURCE_TAG_RE.search(context_block) or SOURCE_TAG_RE.search(fn_doc):
            tagged_funcs += 1
        else:
            untagged_names.append(f"{fn.name}@L{fn.lineno}")

    # 3. 统计代码行、中文注释/文档行数及来源标签总数
    total_lines = len(lines)
    non_empty_lines = sum(1 for ln in lines if ln.strip())
    comment_lines = sum(1 for ln in lines if "#" in ln and CHINESE_RE.search(ln.split("#", 1)[1]))
    doc_chinese_lines = sum(1 for ln in lines if CHINESE_RE.search(ln))
    tag_hits = SOURCE_TAG_RE.findall(text)

    return {
        "file": str(file_path.relative_to(SRC_DIR)),
        "total_lines": total_lines,
        "non_empty_lines": non_empty_lines,
        "chinese_comment_lines": comment_lines,
        "chinese_content_lines": doc_chinese_lines,
        "has_header_doc": has_header_doc,
        "func_count": len(func_nodes),
        "tagged_func_count": tagged_funcs,
        "untagged_funcs": untagged_names,
        "ai_tags": tag_hits.count("AI-Generated"),
        "fixed_tags": tag_hits.count("Human-Audited & Fixed"),
        "human_tags": tag_hits.count("Human-Written"),
    }


# [AI-Generated] 扫描整个 src/ 目录并打印汇总审计报告
def main() -> None:
    """递归扫描 src/ 下全部 Python 源码并输出表格化注释与来源标注审计结果。"""
    py_files = sorted(p for p in SRC_DIR.rglob("*.py") if "__pycache__" not in p.parts)
    reports = [audit_file(p) for p in py_files]

    header_ok = sum(1 for r in reports if r["has_header_doc"])
    total_funcs = sum(r["func_count"] for r in reports)
    total_tagged = sum(r["tagged_func_count"] for r in reports)
    total_lines = sum(r["total_lines"] for r in reports)
    total_zh_comments = sum(r["chinese_comment_lines"] for r in reports)
    total_ai = sum(r["ai_tags"] for r in reports)
    total_fixed = sum(r["fixed_tags"] for r in reports)

    print("=" * 86)
    print("  ChainLab 源代码逐行中文注释与来源标注审计报告 (T5.3)")
    print("=" * 86)
    print(f"{'文件路径':<34} {'行数':>5} {'中文注释':>8} {'文件头':>6} {'函数标注':>10} {'修复标':>6}")
    print("-" * 86)
    for r in reports:
        hdr_flag = "OK" if r["has_header_doc"] else "MISS"
        fn_ratio = f"{r['tagged_func_count']}/{r['func_count']}"
        print(
            f"{r['file']:<34} {r['total_lines']:>5} {r['chinese_comment_lines']:>8} "
            f"{hdr_flag:>6} {fn_ratio:>10} {r['fixed_tags']:>6}"
        )
        if r["untagged_funcs"]:
            print(f"   ! 未标注函数：{', '.join(r['untagged_funcs'])}")
    print("-" * 86)
    print(
        f"总计：{len(reports)} 个文件 | {total_lines} 行源码 | {total_zh_comments} 行中文行内注释 | "
        f"文件头合规 {header_ok}/{len(reports)} | 函数来源标注 {total_tagged}/{total_funcs} | "
        f"[AI-Generated]={total_ai}, [Human-Audited & Fixed]={total_fixed}"
    )

    # 同步导出审计报告 JSON 至 docs/benchmark/comment_audit_report.json 供论文附录参考
    out_path = SRC_DIR.parent / "docs" / "benchmark" / "comment_audit_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "summary": {
                    "file_count": len(reports),
                    "total_lines": total_lines,
                    "chinese_comment_lines": total_zh_comments,
                    "header_compliance": f"{header_ok}/{len(reports)}",
                    "function_tag_coverage": f"{total_tagged}/{total_funcs}",
                    "ai_generated_tags": total_ai,
                    "human_audited_fixed_tags": total_fixed,
                },
                "files": reports,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"审计明细 JSON 已导出：{out_path}")


if __name__ == "__main__":
    main()
