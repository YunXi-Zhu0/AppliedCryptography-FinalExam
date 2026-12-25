"""
文件名称：src/web/__init__.py
模块职责：Web 后端包导出入口，暴露 FastAPI 应用实例。
来源总览：[AI-Generated]
"""

from .app import app, create_app

__all__ = ["app", "create_app"]
