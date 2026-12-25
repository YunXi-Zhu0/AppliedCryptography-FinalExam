"""
文件名称：src/run.py
模块职责：一键启动脚本 —— 初始化路径、打印控制台与 OpenAPI 地址并拉起 Uvicorn ASGI 服务。
来源总览：[AI-Generated]
"""

from __future__ import annotations  # 启用延迟类型注解解析，兼容 Python 3.10+

import argparse  # 解析命令行监听地址、端口与热重载参数
import sys  # 操作模块搜索路径以支持直接从项目根目录或 src/ 目录运行
from pathlib import Path  # 跨平台路径处理

import uvicorn  # ASGI 服务器，用于托管 FastAPI 后端与静态控制台页面

# 将 src/ 目录加入 Python 模块搜索路径，避免相对导入失败
SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


# [AI-Generated] 解析命令行启动参数
def parse_args() -> argparse.Namespace:
    """解析主机地址、端口号与是否启用开发热重载的参数。"""
    # 创建命令行参数解析器并附带中文说明
    parser = argparse.ArgumentParser(description="启动 ChainLab 区块链安全演练台服务")
    # 监听地址默认仅绑定本机回环，防止演示服务意外暴露到公网
    parser.add_argument("--host", default="127.0.0.1", help="监听主机地址（默认 127.0.0.1）")
    # 默认监听 8000 端口，与技术规划文档保持一致
    parser.add_argument("--port", type=int, default=8000, help="监听端口号（默认 8000）")
    # 可选开启热重载以便本地调试
    parser.add_argument("--reload", action="store_true", help="是否开启代码修改自动重载")
    return parser.parse_args()


# [AI-Generated] 一键启动主入口函数
def main() -> None:
    """打印系统访问入口信息并启动 Uvicorn 服务。"""
    # 读取命令行参数
    args = parse_args()
    # 拼接本地访问 URL 便于终端一键点击打开
    base_url = f"http://{args.host}:{args.port}"
    # 友好输出控制台首页与 Swagger OpenAPI 文档入口
    print("=" * 64)
    print("  ChainLab 区块链密码学与安全演练控制台 (选题28)")
    print(f"  Web 可视化控制台 : {base_url}/")
    print(f"  OpenAPI 接口文档 : {base_url}/docs")
    print("=" * 64)
    # 启动 Uvicorn 托管 web.app:app 实例
    uvicorn.run(
        "web.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        app_dir=str(SRC_DIR),
    )


if __name__ == "__main__":
    # 仅在直接执行脚本时拉起服务器
    main()
