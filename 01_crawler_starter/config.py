"""全局配置加载模块（统一从 .env 读取，杜绝密钥硬编码）"""

import os
from pathlib import Path
from dotenv import load_dotenv

# 项目根目录
PROJECT_ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = PROJECT_ROOT / "output"
LOG_DIR = PROJECT_ROOT / "logs"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# 加载 .env 环境变量
load_dotenv(PROJECT_ROOT / ".env")

# 请求与限速配置
REQUEST_TIMEOUT: float = float(os.getenv("REQUEST_TIMEOUT", "15"))
DELAY_MIN: float = float(os.getenv("DELAY_MIN", "0.5"))
DELAY_MAX: float = float(os.getenv("DELAY_MAX", "1.5"))
MAX_RETRIES: int = int(os.getenv("MAX_RETRIES", "3"))
CONCURRENCY: int = int(os.getenv("CONCURRENCY", "5"))

# 代理与登录态
PROXY_URL: str = os.getenv("PROXY_URL", "").strip()
PROXY_API_URL: str = os.getenv("PROXY_API_URL", "").strip()
PROXY_USER: str = os.getenv("PROXY_USER", "").strip()
PROXY_PASS: str = os.getenv("PROXY_PASS", "").strip()
TARGET_COOKIE: str = os.getenv("TARGET_COOKIE", "").strip()

# 浏览器持久化登录目录（统一隔离在 output/ 之外，后续所有浏览器爬虫默认持久化）
_raw_profile_root = os.getenv("BROWSER_PROFILE_ROOT", "").strip()
BROWSER_PROFILE_ROOT: Path = (
    Path(_raw_profile_root) if _raw_profile_root else Path.home() / ".crawler_profiles"
)


def get_browser_profile_dir(profile_name: str) -> Path:
    """获取指定站点/任务的持久化 Chrome 用户目录（如 tb_profile / dy_profile）"""
    path = BROWSER_PROFILE_ROOT / profile_name
    path.mkdir(parents=True, exist_ok=True)
    return path

# 数据库配置
MYSQL_CONFIG = {
    "host": os.getenv("MYSQL_HOST", "127.0.0.1"),
    "port": int(os.getenv("MYSQL_PORT", "3306")),
    "user": os.getenv("MYSQL_USER", "root"),
    "password": os.getenv("MYSQL_PASSWORD", "root_dev_password"),
    "database": os.getenv("MYSQL_DB", "crawler_db"),
    "charset": "utf8mb4",
}

MONGO_URI: str = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017/")
MONGO_DB: str = os.getenv("MONGO_DB", "crawler_db")
REDIS_URL: str = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
