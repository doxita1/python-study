"""
L5 实战案例（spa14.scrape.center）：WebAssembly (.wasm) 签名计算 + 零浏览器实时采集

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L5_spa14_wasm_encrypt/demo.py

学习目标：
    1. 下载目标站公开的 Wasm.wasm（仅 232 字节）到系统临时目录（不污染代码仓库）；
    2. 通过 Node.js 原生 WebAssembly.instantiate() 直接调用 encrypt(offset, ts) 算出实时 sign；
    3. 全程不开浏览器，毫秒级抓取 https://spa14.scrape.center/api/movie/ 第 1~2 页共 20 部电影！
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from curl_cffi import requests as cffi_requests

CASE_DIR = Path(__file__).resolve().parent
WASM_CALLER_JS = CASE_DIR / "wasm_caller.js"
WASM_URL = "https://spa14.scrape.center/js/Wasm.wasm"
API_URL = "https://spa14.scrape.center/api/movie/"
WASM_CACHE_FILE = Path(tempfile.gettempdir()) / "spa14_scrape_center_Wasm.wasm"


def ensure_wasm_cached() -> Path:
    """下载并验证 spa14 的公开 Wasm.wasm（检查 \\x00asm 魔数），缓存于系统临时目录"""
    if WASM_CACHE_FILE.exists():
        data = WASM_CACHE_FILE.read_bytes()
        if data.startswith(b"\x00asm"):
            return WASM_CACHE_FILE

    resp = cffi_requests.get(WASM_URL, impersonate="chrome", timeout=15)
    resp.raise_for_status()
    if not resp.content.startswith(b"\x00asm"):
        raise ValueError("下载的文件不是合法 WebAssembly 二进制（缺少 \\x00asm 魔数）")
    WASM_CACHE_FILE.write_bytes(resp.content)
    return WASM_CACHE_FILE


def get_wasm_sign(offset: int, timestamp: int | None = None, wasm_path: Path | None = None) -> dict[str, Any]:
    """调用同目录 wasm_caller.js 执行真正的 WASM encrypt(offset, ts)"""
    ts = int(timestamp if timestamp is not None else round(time.time()))
    cmd = [
        "node",
        str(WASM_CALLER_JS),
        "--offset",
        str(offset),
        "--ts",
        str(ts),
        "--json",
    ]
    if wasm_path is not None:
        cmd.extend(["--wasm", str(wasm_path)])

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=True,
    )
    return json.loads(proc.stdout)


def fetch_page(offset: int, limit: int, wasm_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """计算当前页 WASM sign 并直连 /api/movie/"""
    sign_info = get_wasm_sign(offset=offset, wasm_path=wasm_path)
    resp = cffi_requests.get(
        API_URL,
        params={"limit": limit, "offset": offset, "sign": sign_info["sign"]},
        impersonate="chrome",
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    return sign_info, data.get("results", []), int(data.get("count", 0))


def main() -> None:
    wasm_path = ensure_wasm_cached()
    info_p1, movies_p1, total = fetch_page(offset=0, limit=10, wasm_path=wasm_path)
    info_p2, movies_p2, _ = fetch_page(offset=10, limit=10, wasm_path=wasm_path)

    all_movies = movies_p1 + movies_p2
    print("[L5 spa14 WASM | Python -> Node WebAssembly] 零浏览器实时采集成功")
    print(f"  WASM 信息   : {info_p1['wasm_size']} bytes | 导出函数: {', '.join(info_p1['exports'][:4])}...")
    print(f"  第 1 页签名 : offset=0  -> sign={info_p1['sign']} -> 抓回 {len(movies_p1)} 条 (HTTP 200)")
    print(f"  第 2 页签名 : offset=10 -> sign={info_p2['sign']} -> 抓回 {len(movies_p2)} 条 (HTTP 200)")
    print(f"  累计采得    : {len(all_movies)} 条 / 站点总计 {total} 部电影，代表样本:")
    for idx, m in enumerate([movies_p1[0], movies_p1[1], movies_p2[0], movies_p2[1]], start=1):
        print(f"    {idx}. {m.get('name')} | 评分 {m.get('score')} | 上映 {m.get('published_at')}")


if __name__ == "__main__":
    main()
