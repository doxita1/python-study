"""
L11 实战一键编排脚本：本地 WebSocket RPC 全闭环演示（demo.py）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L11_local_rpc_ws_lab/demo.py

本脚本自动完成 6 步全闭环，且保证结束时 100% 优雅关闭子进程与随机端口服务：
    1. 启动本地模拟加密接口服务端（127.0.0.1 随机端口），严格校验页面闭包多轮签名；
    2. 启动本地 WebSocket RPC 桥接服务端（rpc_bridge_server.py，127.0.0.1 随机端口）；
    3. 拉起 simulated_browser_client.js（模拟浏览器标签页）自动连接 /ws 并注册 sign 动作；
    4. 负向验证：直接伪造假签名请求目标接口 -> 断言被拒绝 HTTP 403；
    5. 正向采集：Python 爬虫通过 1 行 HTTP GET 调用本地 /call?action=sign -> 拿真签名连续抓取 3 页 HTTP 200；
    6. finally 块彻底关闭 RPC 服务、目标接口与 Node 子进程，零残留！
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

CASE_DIR = Path(__file__).resolve().parent
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from rpc_bridge_server import start_rpc_server

CLIENT_JS = CASE_DIR / "simulated_browser_client.js"

# 与模拟页面闭包内约定一致的后端验签逻辑（现实中由目标网站后端持有）
PAGE_CLOSURE_SECRET = "BROW_SESSION_CLOSURE_2026"
CANVAS_FP_SALT = "fp_canvas_9c4e"

MOCK_FEED_ROWS: list[dict[str, Any]] = [
    {"id": f"ITEM-{i:03d}", "title": title, "score": score}
    for i, (title, score) in enumerate(
        [
            ("WebSocket 双向长连接原理", 9.6),
            ("浏览器闭包函数暴露与调用", 9.4),
            ("零还原高效率接单工作流", 9.8),
            ("异步采集队列与限速控制", 9.2),
            ("结构化结果落盘 Excel 交付", 9.5),
            ("RPC 断线重连与健康检查", 9.3),
        ],
        start=1,
    )
]


def verify_target_sign(page: int, keyword: str, ts: int, nonce: str, sign: str) -> bool:
    canonical = f"page={page}&keyword={keyword}&ts={ts}&nonce={nonce}"
    round1 = hmac.new(
        PAGE_CLOSURE_SECRET.encode("utf-8"),
        f"{CANVAS_FP_SALT}|{canonical}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    folded = f"{round1[16:48]}:{round1[:16]}"
    expected = "rpc_" + hashlib.sha256(folded.encode("utf-8")).hexdigest()[:32]
    return hmac.compare_digest(expected, sign)


async def start_mock_target_api() -> tuple[web.AppRunner, int]:
    """启动模拟加密业务接口（127.0.0.1 随机端口）。"""
    app = web.Application()

    async def handle_feed(request: web.Request) -> web.Response:
        try:
            page = int(request.query.get("page", "1"))
            keyword = str(request.query.get("keyword", "all"))
            ts = int(request.query.get("ts", "0"))
            nonce = str(request.query.get("nonce", ""))
            sign = str(request.query.get("sign", ""))
        except ValueError:
            return web.json_response({"code": 400, "msg": "bad params"}, status=400)

        if not nonce or not verify_target_sign(page, keyword, ts, nonce, sign):
            return web.json_response({"code": 403, "msg": "invalid rpc closure sign"}, status=403)

        start = (page - 1) * 2
        items = MOCK_FEED_ROWS[start : start + 2]
        return web.json_response({"code": 0, "msg": "ok", "page": page, "items": items}, status=200)

    app.router.add_get("/api/v1/feed", handle_feed)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host="127.0.0.1", port=0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[attr-defined]
    return runner, port


async def wait_for_rpc_client(
    session: aiohttp.ClientSession,
    rpc_port: int,
    proc: subprocess.Popen[str],
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    health_url = f"http://127.0.0.1:{rpc_port}/health"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr_tail = (proc.stderr.read() if proc.stderr else "").strip()
            raise RuntimeError(f"模拟浏览器客户端异常提前退出 (code={proc.returncode}): {stderr_tail}")
        try:
            async with session.get(health_url, timeout=aiohttp.ClientTimeout(total=1.5)) as resp:
                data = await resp.json()
                if data.get("client_count", 0) >= 1:
                    return data
        except Exception:
            pass
        await asyncio.sleep(0.05)
    raise TimeoutError("等待模拟浏览器 WebSocket 客户端注册超时！")


def _stop_child_process(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()


async def run_demo() -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("未检测到 node 可执行文件，请确保 Node.js v22+ 在 PATH 中。")

    api_runner: web.AppRunner | None = None
    rpc_runner: web.AppRunner | None = None
    browser_proc: subprocess.Popen[str] | None = None

    try:
        # 1) 启动模拟目标加密接口 + 本地 WS RPC 桥接服务
        api_runner, api_port = await start_mock_target_api()
        rpc_runner, rpc_port, _ = await start_rpc_server("127.0.0.1", 0)

        # 2) 拉起模拟浏览器标签页连接 /ws
        browser_proc = subprocess.Popen(
            [
                node_bin,
                str(CLIENT_JS),
                "--url",
                f"ws://127.0.0.1:{rpc_port}/ws",
                "--group",
                "sign_lab",
                "--client-id",
                "chrome-tab-1",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )

        # 显式 trust_env=False 绕过本地代理，避免 127.0.0.1 被系统代理拦截
        async with aiohttp.ClientSession(trust_env=False) as session:
            health = await wait_for_rpc_client(session, rpc_port, browser_proc)
            worker_id = health["clients"][0]["client_id"]

            # 3) 负向验证：不走 RPC 随便伪造签名 -> 服务端返回 HTTP 403
            now_ts = int(time.time())
            bad_url = (
                f"http://127.0.0.1:{api_port}/api/v1/feed"
                f"?page=1&keyword=rpc_lab&ts={now_ts}&nonce=fake&sign=rpc_00000000"
            )
            async with session.get(bad_url, timeout=aiohttp.ClientTimeout(total=3)) as bad_resp:
                bad_status = bad_resp.status
            if bad_status != 403:
                raise AssertionError(f"伪造签名预期返回 403，实际为 HTTP {bad_status}")

            # 4) 正向采集 3 页：Python 发 1 个 HTTP /call -> 浏览器闭包算签名 -> 拿 HTTP 200 数据
            collected: list[dict[str, Any]] = []
            rpc_logs: list[str] = []
            for page in (1, 2, 3):
                call_url = f"http://127.0.0.1:{rpc_port}/call"
                call_params = {
                    "action": "sign",
                    "group": "sign_lab",
                    "page": str(page),
                    "keyword": "rpc_lab",
                    "ts": str(now_ts + page),
                }
                async with session.get(
                    call_url, params=call_params, timeout=aiohttp.ClientTimeout(total=5)
                ) as rpc_resp:
                    rpc_data = await rpc_resp.json()
                    if rpc_resp.status != 200 or not rpc_data.get("ok"):
                        raise AssertionError(f"第 {page} 页 RPC 调用失败: {rpc_data}")
                    signed = rpc_data["result"]

                feed_url = f"http://127.0.0.1:{api_port}/api/v1/feed"
                feed_params = {
                    "page": str(signed["page"]),
                    "keyword": str(signed["keyword"]),
                    "ts": str(signed["ts"]),
                    "nonce": str(signed["nonce"]),
                    "sign": str(signed["sign"]),
                }
                async with session.get(
                    feed_url, params=feed_params, timeout=aiohttp.ClientTimeout(total=3)
                ) as api_resp:
                    api_data = await api_resp.json()
                    if api_resp.status != 200 or api_data.get("code") != 0:
                        raise AssertionError(f"第 {page} 页目标接口请求失败: HTTP {api_resp.status}, {api_data}")
                    collected.extend(api_data["items"])
                    rpc_logs.append(f"P{page}(seq={signed['tabSeq']}, {signed['sign'][:14]}...)")

        print("[L11 本地 WebSocket RPC 实战（逃课大招）] PASS")
        print(f"  本地服务就绪 : RPC桥接=127.0.0.1:{rpc_port} | 目标接口=127.0.0.1:{api_port}")
        print(f"  浏览器接入   : worker={worker_id} (actions=['sign']) 自动握手注册成功")
        print(f"  负向校验     : 伪造假签名直连目标接口 -> HTTP {bad_status} (PASS)")
        print(f"  RPC 跨页签名 : 3/3 页全部 HTTP 200 -> {' | '.join(rpc_logs)}")
        print(
            f"  采回数据样本 : 共 {len(collected)} 条 -> "
            + " / ".join(f"{r['id']}:{r['title']}" for r in collected[:3])
        )
    finally:
        # 先优雅关闭服务端（会向 WS 发送关闭帧触发客户端自退），再强制兜底清理子进程
        if rpc_runner is not None:
            await rpc_runner.cleanup()
        if api_runner is not None:
            await api_runner.cleanup()
        _stop_child_process(browser_proc)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
