"""PyCharm 环境一键体检脚本：右键运行此文件即可验证所有爬虫依赖是否就绪"""

import importlib
import shutil
import sys
from pathlib import Path

REQUIRED_MODULES = [
    ("curl_cffi", "TLS 指纹伪装请求（绕 403 利器）"),
    ("requests", "基础同步 HTTP 请求"),
    ("httpx", "现代同步/异步 HTTP2 请求"),
    ("aiohttp", "高并发异步爬虫请求"),
    ("aiofiles", "异步文件批量写盘"),
    ("DrissionPage", "浏览器自动化 + 接口监听"),
    ("lxml", "XPath 高速解析"),
    ("parsel", "Scrapy 同款 XPath/CSS 解析器"),
    ("bs4", "BeautifulSoup4 HTML 解析"),
    ("jmespath", "JSON 路径精准提取"),
    ("loguru", "专业日志系统"),
    ("tenacity", "指数退避自动重试"),
    ("tqdm", "进度条显示"),
    ("dotenv", ".env 环境变量隔离"),
    ("Crypto", "pycryptodome 加解密库"),
    ("pandas", "数据清洗与去重"),
    ("openpyxl", "Excel 美化导出"),
    ("pymysql", "MySQL 数据库驱动"),
    ("pymongo", "MongoDB 数据库驱动"),
    ("redis", "Redis 去重/队列驱动"),
    ("scrapy", "Scrapy 工业级爬虫框架"),
]


def main() -> None:
    print("=" * 68)
    print(f"Python 解释器: {sys.executable}")
    print(f"Python 版本  : {sys.version.split()[0]}")
    print("=" * 68)

    ok_count = 0
    failed = []
    for mod_name, desc in REQUIRED_MODULES:
        try:
            mod = importlib.import_module(mod_name)
            ver = getattr(mod, "__version__", "OK")
            print(f"  [OK] {mod_name:<15} {str(ver):<10} | {desc}")
            ok_count += 1
        except Exception as exc:
            print(f"  [!!] {mod_name:<15} MISSING    | {desc} ({exc})")
            failed.append(mod_name)

    print("-" * 68)
    chrome_candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ]
    chrome_found = next((str(p) for p in chrome_candidates if p.exists()), None)
    print(f"Chrome 浏览器 : {chrome_found or '未在默认路径找到（DrissionPage 可手动指定路径）'}")
    print(f"Node.js 运行时: {shutil.which('node') or '未检测到'}")
    print(f"Docker 引擎   : {shutil.which('docker') or '未检测到'}")
    print("=" * 68)

    if failed:
        print(f"检测未通过，缺失 {len(failed)} 个模块: {', '.join(failed)}")
        sys.exit(1)
    print(f"全部 {ok_count}/{len(REQUIRED_MODULES)} 个核心爬虫库检测通过，可以开工接单！")


if __name__ == "__main__":
    main()
