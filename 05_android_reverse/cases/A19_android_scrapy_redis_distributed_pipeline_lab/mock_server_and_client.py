"""
A19 — 第 30 讲压轴架构：App 逆向签名微服务 + 类 Scrapy-Redis 分布式去重队列 + asyncio 多消费者限速并发实战

零外部 Redis、全本地异步闭环（仅用 `.venv` 已内置 `aiohttp` + 标准库）：
  1. 用 `aiohttp.web` 在本地临时端口同时启动两个异步服务：
       - **模拟 Unidbg/RPC 签名微服务** (`POST /rpc/sign`, `GET /health`)
       - **加密 App 业务 API** (`GET /api/v3/dist-feed?page=1..12`，校验 `X-App-Sign`，并故意在 Page 4 首次返回瞬时 `HTTP 429`)
  2. 向 `InMemoryRedisQueue` 推入 12 个页面任务 + 4 个故意重复任务，验证 `SADD` 原子去重拦截 4 个重复项；
  3. 验证无签名直连 App API -> `HTTP 403`；
  4. 启动 3 个并发 `asyncio` 消费者（受 `asyncio.Semaphore(3)` 限速保护）：
       - 自动从队列 `RPOP` 取任务 -> 调用签名微服务 -> 请求 App API -> 遇到瞬时 `HTTP 429` 自动 `requeue` 重试；
       - 最终零丢页、零重复采回 **36/36 条唯一数据** (`HTTP 200`)，优雅关闭全部 `aiohttp` 站点与会话！
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

CASE_DIR = Path(__file__).resolve().parent
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from distributed_queue_sim import InMemoryRedisQueue  # noqa: E402

DIST_SIGN_SECRET = b"a19_distributed_app_sign_2026"


def compute_app_sign(path: str, page: int, ts: int, worker_id: str) -> str:
    msg = f"GET|{path}|page={page}|ts={ts}|worker={worker_id}".encode("utf-8")
    return "dist_" + hmac.new(DIST_SIGN_SECRET, msg, hashlib.sha256).hexdigest()[:32]


async def start_sign_service() -> tuple[web.AppRunner, str, dict[str, int]]:
    metrics = {"sign_calls": 0}

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response({"status": "UP", "service": "unidbg-rpc-sign-pool", "calls": metrics["sign_calls"]})

    async def handle_sign(request: web.Request) -> web.Response:
        body = await request.json()
        page = int(body["page"])
        ts = int(body["ts"])
        worker_id = str(body["worker_id"])
        path = str(body["path"])
        metrics["sign_calls"] += 1
        return web.json_response({"ok": True, "sign": compute_app_sign(path, page, ts, worker_id)})

    app = web.Application()
    app.router.add_get("/health", handle_health)
    app.router.add_post("/rpc/sign", handle_sign)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, f"http://127.0.0.1:{port}", metrics


async def start_target_app_api() -> tuple[web.AppRunner, str, dict[str, int]]:
    state = {"p4_hits": 0, "transient_429_count": 0}

    async def handle_feed(request: web.Request) -> web.Response:
        page = int(request.query.get("page", "1"))
        ts_raw = request.headers.get("X-App-Ts", "")
        worker_id = request.headers.get("X-Worker-Id", "")
        sign = request.headers.get("X-App-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            return web.json_response({"code": 403, "error": "missing_sign_headers"}, status=403)

        expected = compute_app_sign(request.path, page, ts, worker_id)
        if not sign or not hmac.compare_digest(expected, sign):
            return web.json_response({"code": 403, "error": "invalid_app_sign"}, status=403)

        # 故意在 Page 4 首次请求返回瞬时 HTTP 429，测试分布式队列 requeue 自动恢复能力
        if page == 4:
            state["p4_hits"] += 1
            if state["p4_hits"] == 1:
                state["transient_429_count"] += 1
                return web.json_response({"code": 429, "error": "rate_limit_retry_later"}, status=429)

        items = [
            {"item_id": f"D{page:02d}-{idx}", "page": page, "title": f"分布式采集商品 P{page:02d}-#{idx}"}
            for idx in (1, 2, 3)
        ]
        return web.json_response({"code": 200, "page": page, "items": items})

    app = web.Application()
    app.router.add_get("/api/v3/dist-feed", handle_feed)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, f"http://127.0.0.1:{port}", state


async def run_distributed_demo() -> None:
    sign_runner, sign_base, sign_metrics = await start_sign_service()
    api_runner, api_base, api_state = await start_target_app_api()

    queue = InMemoryRedisQueue()
    # 1. 入队 12 页任务 + 4 个重复入队请求（检验 SADD 去重）
    for page in range(1, 13):
        assert queue.enqueue_unique(f"page:{page}", {"page": page}) is True
    for dup_page in (1, 2, 5, 12):
        assert queue.enqueue_unique(f"page:{dup_page}", {"page": dup_page}) is False

    collected_by_id: dict[str, dict[str, Any]] = {}
    worker_counts: dict[str, int] = {"w1": 0, "w2": 0, "w3": 0}
    in_flight = 0
    done_event = asyncio.Event()
    sem = asyncio.Semaphore(3)

    try:
        # 强制 trust_env=False 绕过系统代理，避免 localhost 502
        async with aiohttp.ClientSession(trust_env=False) as session:
            # 2. 负向验证：未签名直连 -> HTTP 403
            async with session.get(f"{api_base}/api/v3/dist-feed?page=1") as resp_403:
                st_unsigned = resp_403.status
                assert st_unsigned == 403

            async with session.get(f"{sign_base}/health") as resp_health:
                assert resp_health.status == 200

            async def worker(worker_id: str) -> None:
                nonlocal in_flight
                while True:
                    task = queue.pop_task()
                    if task is None:
                        if in_flight == 0 and queue.llen() == 0:
                            done_event.set()
                            return
                        await asyncio.sleep(0.01)
                        continue

                    in_flight += 1
                    try:
                        async with sem:
                            page = int(task.payload["page"])
                            ts = int(time.time())
                            async with session.post(
                                f"{sign_base}/rpc/sign",
                                json={"path": "/api/v3/dist-feed", "page": page, "ts": ts, "worker_id": worker_id},
                            ) as s_resp:
                                assert s_resp.status == 200
                                sign_val = (await s_resp.json())["sign"]

                            async with session.get(
                                f"{api_base}/api/v3/dist-feed?page={page}",
                                headers={"X-App-Ts": str(ts), "X-Worker-Id": worker_id, "X-App-Sign": sign_val},
                            ) as a_resp:
                                if a_resp.status == 429 and task.attempts < 3:
                                    queue.requeue(task)
                                    await asyncio.sleep(0.02)
                                    continue
                                assert a_resp.status == 200, f"page={page} unexpected status={a_resp.status}"
                                data = await a_resp.json()
                                for item in data["items"]:
                                    collected_by_id[item["item_id"]] = item
                                worker_counts[worker_id] += 1
                    finally:
                        in_flight -= 1

            await asyncio.gather(worker("w1"), worker("w2"), worker("w3"))

        q_stats = queue.stats()
        assert len(collected_by_id) == 36
        assert q_stats["enqueued"] == 12 and q_stats["duplicates_skipped"] == 4
        assert api_state["transient_429_count"] == 1 and q_stats["requeued"] == 1
        assert sum(worker_counts.values()) == 12

        sorted_ids = sorted(collected_by_id.keys())
        print("[A19 第30讲压轴架构 | App 签名微服务 + 类 Scrapy-Redis 去重队列 + 3消费者并发限速] PASS")
        print(
            f"  队列去重与重放   : 入队={q_stats['enqueued']} | SADD拦重={q_stats['duplicates_skipped']} | "
            f"瞬时429重入队={q_stats['requeued']} | 无签名->HTTP {st_unsigned}"
        )
        print(
            f"  并发调度与采回   : 3个asyncio消费者分工={worker_counts} | "
            f"签名微服务签发={sign_metrics['sign_calls']}次 | 采回={len(collected_by_id)}/36 条唯一数据"
        )
        print(f"  首尾数据确认     : {sorted_ids[0]} .. {sorted_ids[-1]} | 异步服务端与会话已优雅关闭")
    finally:
        await sign_runner.cleanup()
        await api_runner.cleanup()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    asyncio.run(run_distributed_demo())


if __name__ == "__main__":
    main()
