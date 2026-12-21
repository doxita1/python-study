"""
L18 实战案例：高并发工程化对比（单次子进程 NodeRunner vs 常驻本地 Node HTTP 签名微服务 + asyncio）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/mock_server_and_client.py

本脚本自动完成 4 步实测（100% 本地闭环，零残留子进程，trust_env=False 绕过系统代理）：
    1. 启动本地 aiohttp 加密靶场 API（严格验签 X-Sign，未签名直接拒收 HTTP 403）；
    2. 基准 A：用单次子进程 NodeRunner 顺序签名 5 页，实测单次冷启动耗时；
    3. 基准 B：拉起 1 个常驻 Node HTTP 签名微服务 + asyncio.Semaphore(5) 并发采集 20 页（100 条记录）；
    4. 对比单次平均耗时与提速倍率，并在 finally 中优雅关闭所有服务与子进程！
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
SIGN_LOGIC_JS = CASE_DIR / "sign_logic.js"
SIGN_HTTP_SERVICE_JS = CASE_DIR / "sign_http_service.js"

POOL_SECRET = b"POOL_SECRET_2026"
POOL_SALT = "POOL_V18_SALT"


def verify_sign_py(page: int, ts: str, nonce: str, recv_sign: str) -> bool:
    canonical = f"page={page}&ts={ts}&nonce={nonce}".encode("utf-8")
    h1 = hmac.new(POOL_SECRET, canonical, hashlib.sha256).hexdigest()
    h2 = hashlib.sha1(f"{h1}|{page}|{POOL_SALT}".encode("utf-8")).hexdigest()
    return recv_sign == f"{h1[:32]}.{h2}"


async def _items_api_handler(request: web.Request) -> web.Response:
    try:
        page = int(request.query.get("page", "1"))
    except ValueError:
        return web.json_response({"code": 400, "msg": "bad page"}, status=400)

    ts = request.headers.get("X-Timestamp", "")
    nonce = request.headers.get("X-Nonce", "")
    sign = request.headers.get("X-Sign", "")

    if not ts or not nonce or not verify_sign_py(page, ts, nonce, sign):
        return web.json_response({"code": 403, "msg": "invalid or missing X-Sign"}, status=403)

    items = [
        {
            "item_id": f"SKU-{(page - 1) * 5 + i:04d}",
            "name": f"高并发采集样本商品 P{page}-{i}",
            "price": round(49.9 + page * 3.5 + i, 2),
        }
        for i in range(1, 6)
    ]
    return web.json_response({"code": 0, "page": page, "items": items})


def _start_node_sign_service() -> tuple[subprocess.Popen[str], int]:
    proc = subprocess.Popen(
        ["node", str(SIGN_HTTP_SERVICE_JS), "--serve", "--port", "0"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    if not ready_line.startswith("READY:"):
        stderr_out = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Node 签名服务启动失败: line={ready_line!r}, stderr={stderr_out[:200]}")
    return proc, int(ready_line.split(":", 1)[1])


async def run_benchmark() -> None:
    # 1) 启动本地加密目标 API 服务
    app = web.Application()
    app.router.add_get("/api/items", _items_api_handler)
    api_runner = web.AppRunner(app)
    await api_runner.setup()
    site = web.TCPSite(api_runner, "127.0.0.1", 0)
    await site.start()
    assert site._server is not None and site._server.sockets
    api_port = site._server.sockets[0].getsockname()[1]
    api_url = f"http://127.0.0.1:{api_port}/api/items"

    node_proc: subprocess.Popen[str] | None = None
    try:
        # 2) 基准 A：单次子进程 NodeRunner（顺序签 5 页）
        nr = NodeRunner(SIGN_LOGIC_JS)
        t_a0 = time.perf_counter()
        bench_a_pages = 5
        for p in range(1, bench_a_pages + 1):
            res = nr.call("signRequest", p)
            assert verify_sign_py(res["page"], res["ts"], res["nonce"], res["sign"])
        elapsed_a_ms = (time.perf_counter() - t_a0) * 1000.0
        avg_a_ms = elapsed_a_ms / bench_a_pages

        # 3) 启动常驻 Node HTTP 签名微服务
        node_proc, sign_port = _start_node_sign_service()
        sign_url = f"http://127.0.0.1:{sign_port}/sign"
        shutdown_url = f"http://127.0.0.1:{sign_port}/shutdown"

        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            # 负向验证：不带签名的请求必被拦截 HTTP 403
            async with session.get(api_url, params={"page": 1}) as resp_bad:
                bad_status = resp_bad.status
            assert bad_status == 403, f"预期无签名返回 403，实际返回 {bad_status}"

            # 基准 B：asyncio.Semaphore(5) 并发向常驻 Node 服务取签名 + 抓取 20 页目标 API！
            sem = asyncio.Semaphore(5)
            total_pages = 20

            async def fetch_one_page(page: int) -> list[dict[str, Any]]:
                async with sem:
                    async with session.post(sign_url, json={"page": page}) as s_resp:
                        s_resp.raise_for_status()
                        signed = await s_resp.json()
                    headers = {
                        "X-Timestamp": signed["ts"],
                        "X-Nonce": signed["nonce"],
                        "X-Sign": signed["sign"],
                    }
                    async with session.get(api_url, params={"page": page}, headers=headers) as a_resp:
                        assert a_resp.status == 200, f"第 {page} 页返回 HTTP {a_resp.status}"
                        data = await a_resp.json()
                        return data["items"]

            t_b0 = time.perf_counter()
            pages_data = await asyncio.gather(*(fetch_one_page(p) for p in range(1, total_pages + 1)))
            elapsed_b_ms = (time.perf_counter() - t_b0) * 1000.0
            avg_b_ms = elapsed_b_ms / total_pages

            all_items = [row for page_rows in pages_data for row in page_rows]
            assert len(all_items) == total_pages * 5

            # 优雅关闭常驻 Node 微服务
            try:
                async with session.post(shutdown_url):
                    pass
            except Exception:
                pass

        speedup = avg_a_ms / max(avg_b_ms, 0.01)
        print("[L18 高并发本地 Node 签名微服务 + asyncio 实战] 性能对比与采集 PASS")
        print(f"  靶场校验   : 无签名拦截 -> HTTP {bad_status} | 并发 20 页全部 HTTP 200 (共 {len(all_items)} 条商品)")
        print(f"  基准A(子进程): NodeRunner 5 页总耗时 {elapsed_a_ms:.1f}ms -> 均摊 {avg_a_ms:.1f}ms/页")
        print(f"  基准B(微服务): Node HTTP + asyncio(并发5) 20 页(含HTTP抓取)总耗时 {elapsed_b_ms:.1f}ms -> 均摊 {avg_b_ms:.1f}ms/页")
        print(f"  综合提速   : 单页均摊提速约 {speedup:.1f}x（零僵尸进程，优雅退出完成）")
        print(f"  代表样本   : 首条 [{all_items[0]['item_id']}] {all_items[0]['name']} | 末条 [{all_items[-1]['item_id']}] {all_items[-1]['name']}")
    finally:
        if node_proc is not None:
            if node_proc.stdin:
                try:
                    node_proc.stdin.close()
                except Exception:
                    pass
            try:
                node_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                node_proc.terminate()
                try:
                    node_proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    node_proc.kill()
        await api_runner.cleanup()


def main() -> None:
    asyncio.run(run_benchmark())


if __name__ == "__main__":
    main()
