"""
L1 实战案例（spa2.scrape.center）：纯 Python 还原 SHA1 + Base64 动态 Token 并实时抓取

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L1_spa2_sha1_token/demo.py

学习目标：
    1. 脱离浏览器，纯协议生成带时效性的 SHA1 + Base64 动态 token；
    2. 与 Node.js 版 sign.js 在同一时间戳下逐字验算，确认 100% 一致；
    3. 携带 token 实时请求 https://spa2.scrape.center/api/movie/，输出简洁摘要。
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import time
from pathlib import Path
from typing import Any

from curl_cffi import requests as cffi_requests

CASE_DIR = Path(__file__).resolve().parent
SIGN_JS = CASE_DIR / "sign.js"
API_URL = "https://spa2.scrape.center/api/movie/"
DETAIL_KEY_SALT = "ef34#teuq0btua#(-57w1q5o5--j@98xygimlyfxs*-!i-0-mb"


def generate_token(
    api_path: str = "/api/movie",
    offset: int | str | None = 0,
    timestamp: int | str | None = None,
) -> tuple[str, str]:
    """纯 Python 还原 spa2 模块 7d92：SHA1(path, offset, ts) + Base64(sha1, ts)"""
    ts = str(timestamp if timestamp is not None else round(time.time()))
    parts = [api_path]
    if offset is not None:
        parts.append(str(offset))
    parts.append(ts)

    raw = ",".join(parts)
    sha1_hex = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    token = base64.b64encode(f"{sha1_hex},{ts}".encode("utf-8")).decode("utf-8")
    return token, ts


def encode_detail_key(movie_id: int | str) -> str:
    """纯 Python 还原 spa2 模块 3e22：详情页路由参数 key"""
    return base64.b64encode(f"{DETAIL_KEY_SALT}{movie_id}".encode("utf-8")).decode("utf-8")


def verify_with_node(api_path: str, offset: int, ts: str) -> dict[str, Any]:
    """调用同目录 sign.js，验证 Node 与 Python 算法输出逐字一致"""
    proc = subprocess.run(
        ["node", str(SIGN_JS), api_path, str(offset), ts, "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout)


def fetch_movies(limit: int = 10, offset: int = 0) -> dict[str, Any]:
    """携带动态 token 实时拉取 spa2 第 1 页电影列表（无需打开浏览器）"""
    token, ts = generate_token("/api/movie", offset=offset)
    node_res = verify_with_node("/api/movie", offset, ts)
    if node_res["token"] != token:
        raise AssertionError(
            f"Python 与 Node 签名不一致: py={token[:16]}... vs node={node_res['token'][:16]}..."
        )

    resp = cffi_requests.get(
        API_URL,
        params={"limit": limit, "offset": offset, "token": token},
        impersonate="chrome",
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    return {
        "status_code": resp.status_code,
        "token_preview": f"{token[:24]}... (len={len(token)})",
        "node_matched": True,
        "total": data.get("count", 0),
        "results": data.get("results", []),
    }


def main() -> None:
    res = fetch_movies(limit=10, offset=0)
    movies = res["results"]

    print("[L1 spa2 | Python] 纯协议 SHA1 + Base64 动态 Token 实时抓取成功")
    print(f"  HTTP 状态   : {res['status_code']} | Python == Node 验算: {'PASS' if res['node_matched'] else 'FAIL'}")
    print(f"  动态 Token  : {res['token_preview']}")
    print(f"  本页/总条数 : {len(movies)} 条 / 总计 {res['total']} 部电影")
    print("  前 3 条样本 :")
    for idx, m in enumerate(movies[:3], start=1):
        detail_key = encode_detail_key(m.get("id", idx))
        print(
            f"    {idx}. {m.get('name')} | 评分 {m.get('score')} | "
            f"上映 {m.get('published_at')} | 详情key={detail_key[:16]}..."
        )


if __name__ == "__main__":
    main()
