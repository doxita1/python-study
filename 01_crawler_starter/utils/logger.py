"""Loguru 统一日志配置（控制台彩色 + 文件按大小自动轮转）"""

import sys
from loguru import logger
import config


def setup_logger(task_name: str = "spider", level: str = "INFO"):
    """初始化日志器：同时输出到终端与 logs/<task_name>.log"""
    logger.remove()

    # 控制台输出
    logger.add(
        sys.stderr,
        level=level,
        format=(
            "<green>{time:HH:mm:ss}</green> | "
            "<level>{level: <7}</level> | "
            "<cyan>{name}</cyan>:<cyan>{line}</cyan> - "
            "<level>{message}</level>"
        ),
    )

    # 文件轮转输出（便于跑长任务排障）
    log_file = config.LOG_DIR / f"{task_name}_{{time:YYYY-MM-DD}}.log"
    logger.add(
        str(log_file),
        level="DEBUG",
        rotation="10 MB",
        retention="14 days",
        encoding="utf-8",
        enqueue=True,
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <7} | {name}:{line} - {message}",
    )
    return logger
