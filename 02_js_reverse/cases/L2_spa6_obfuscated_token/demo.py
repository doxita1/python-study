"""
L2 实战案例（spa6.scrape.center）：混淆 JS 逆向与调用参数差异实测

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L2_spa6_obfuscated_token/demo.py

学习目标：
    1. 看懂变量混淆 (_0x...) + 十六进制字面量 (0x3e8) + 中括号属性访问 (Math['round']) 的还原套路；
    2. 亲眼验证“不看调用栈盲抄 L1 会报 HTTP 401”的真实踩坑；
    3. 用还原后的 spa6 算法（不拼 offset）与 Node 交叉验算，实时抓取电影列表！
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
API_URL = "https://spa6.scrape.center/api/movie/"


def generate_spa6_token(
    api_path: str = "/api/movie",
    timestamp: int | str | None = None,
) -> tuple[str, str]:
    """去混淆还原后的 spa6 签名算法：仅拼接 (api_path, ts)，不含 offset"""
    ts = str(timestamp if timestamp is not None else round(time.time()))
    raw = f"{api_path},{ts}"
    sha1_hex = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    token = base64.b64encode(f"{sha1_hex},{ts}".encode("utf-8")).decode("utf-8")
    return token, ts


def generate_wrong_l1_token(api_path: str, offset: int, ts: str) -> str:
    """对照实验：如果小白盲抄 L1 把 offset 也拼进去，spa6 服务端会拒收 (401)"""
    raw = f"{api_path},{offset},{ts}"
    sha1_hex = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    return base64.b64encode(f"{sha1_hex},{ts}".encode("utf-8")).decode("utf-8")


def verify_with_node(api_path: str, ts: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["node", str(SIGN_JS), api_path, ts, "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout)


def main() -> None:
    offset = 0
    token, ts = generate_spa6_token("/api/movie")
    node_res = verify_with_node("/api/movie", ts)
    if node_res["token"] != token:
        raise AssertionError("Python 与 Node 生成的 spa6 token 不一致")

    # 对照实验 1：用 L1 的旧公式（带 offset）请求 spa6，验证为何会 401
    wrong_tok = generate_wrong_l1_token("/api/movie", offset, ts)
    r_wrong = cffi_requests.get(
        API_URL,
        params={"limit": 10, "offset": offset, "token": wrong_tok},
        impersonate="chrome",
        timeout=15,
    )

    # 正确请求：使用还原后的 spa6 公式（不带 offset）
    r_ok = cffi_requests.get(
        API_URL,
        params={"limit": 10, "offset": offset, "token": token},
        impersonate="chrome",
        timeout=15,
    )
    r_ok.raise_for_status()
    data = r_ok.json()
    movies = data.get("results", [])

    print("[L2 spa6 | Python] 混淆 JS 逆向 + 调用参数差异对照实测成功")
    print(f"  对照实验(盲抄L1带offset): HTTP {r_wrong.status_code} (服务端拒收，证明必须查调用栈！)")
    print(f"  还原算法(spa6不带offset): HTTP {r_ok.status_code} | Python == Node 验算: PASS")
    print(f"  本页/总条数             : {len(movies)} 条 / 总计 {data.get('count', 0)} 部电影")
    print("  前 3 条样本             :")
    for idx, m in enumerate(movies[:3], start=1):
        print(f"    {idx}. {m.get('name')} | 评分 {m.get('score')} | 上映 {m.get('published_at')}")


if __name__ == "__main__":
    main()
