"""
L11 实战组件 1：本地 WebSocket RPC 桥接服务端（rpc_bridge_server.py）

架构定位（零额外第三方依赖，直接复用 .venv 已安装的 aiohttp）：
    - `GET /ws`   : 供浏览器标签页 / Node 模拟页面通过 WebSocket 长连接接入并注册可用动作（如 sign）
    - `GET /call` : 供 Python 爬虫通过一次普通 HTTP 请求远程调用浏览器里的 JS 函数并同步拿回 JSON 结果
    - `POST /call`: 同上，支持传递 JSON 请求体参数
    - `GET /health`: 查看当前在线的浏览器客户端与已注册动作列表

独立运行方式：
    .venv/Scripts/python.exe 02_js_reverse/cases/L11_local_rpc_ws_lab/rpc_bridge_server.py --port 8765
自检模式（绑定随机端口校验 /health 后立即退出）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L11_local_rpc_ws_lab/rpc_bridge_server.py --self-test
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
import uuid
from typing import Any

from aiohttp import WSMsgType, web


class RpcBridgeHub:
    """管理浏览器 WebSocket 长连接与 HTTP->WS 请求/响应配对的核心路由表。"""

    def __init__(self) -> None:
        self.clients: dict[str, dict[str, Any]] = {}
        self.pending: dict[str, tuple[str, asyncio.Future[Any]]] = {}

    def register(
        self,
        client_id: str,
        ws: web.WebSocketResponse,
        group: str,
        actions: list[str],
    ) -> None:
        self.clients[client_id] = {
            "ws": ws,
            "group": group,
            "actions": set(actions),
            "connected_at": round(time.time(), 2),
        }

    def unregister(self, client_id: str) -> None:
        self.clients.pop(client_id, None)
        # 清理该客户端尚未返回的挂起请求，避免调用方傻等超时
        for req_id, (owner_id, fut) in list(self.pending.items()):
            if owner_id == client_id and not fut.done():
                fut.set_exception(RuntimeError(f"RPC client '{client_id}' disconnected"))
                self.pending.pop(req_id, None)

    def resolve_response(self, req_id: str, ok: bool, result: Any, error: str | None = None) -> None:
        entry = self.pending.pop(req_id, None)
        if not entry:
            return
        _, fut = entry
        if fut.done():
            return
        if ok:
            fut.set_result(result)
        else:
            fut.set_exception(RuntimeError(error or "Remote JS execution failed"))

    def pick_client(self, action: str, group: str | None = None) -> tuple[str, dict[str, Any]] | None:
        for cid, info in self.clients.items():
            if info["ws"].closed:
                continue
            if group and info["group"] != group:
                continue
            if action in info["actions"]:
                return cid, info
        return None

    async def invoke(
        self,
        action: str,
        params: dict[str, Any],
        *,
        group: str | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        picked = self.pick_client(action, group=group)
        if not picked:
            raise LookupError(f"No online RPC worker supports action='{action}' (group={group or '*'})")

        client_id, info = picked
        req_id = uuid.uuid4().hex[:12]
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self.pending[req_id] = (client_id, fut)

        try:
            await info["ws"].send_json(
                {
                    "type": "request",
                    "req_id": req_id,
                    "action": action,
                    "params": params,
                }
            )
            result = await asyncio.wait_for(fut, timeout=timeout)
            return {
                "ok": True,
                "action": action,
                "group": info["group"],
                "client_id": client_id,
                "result": result,
            }
        except asyncio.TimeoutError as exc:
            self.pending.pop(req_id, None)
            raise TimeoutError(f"RPC call timeout (>{timeout}s) for action='{action}'") from exc

    async def close_all_clients(self) -> None:
        for cid, info in list(self.clients.items()):
            ws = info["ws"]
            if not ws.closed:
                await ws.close(code=1000, message=b"server shutdown")
            self.unregister(cid)


def create_rpc_app(hub: RpcBridgeHub | None = None) -> tuple[web.Application, RpcBridgeHub]:
    """构建 aiohttp Web 应用（暴露 /health、/ws、/call 三个端点）。"""
    bridge_hub = hub or RpcBridgeHub()
    app = web.Application()
    app["hub"] = bridge_hub

    async def handle_health(_request: web.Request) -> web.Response:
        summary = [
            {
                "client_id": cid,
                "group": info["group"],
                "actions": sorted(info["actions"]),
            }
            for cid, info in bridge_hub.clients.items()
            if not info["ws"].closed
        ]
        return web.json_response({"ok": True, "client_count": len(summary), "clients": summary})

    async def handle_ws(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=20.0)
        await ws.prepare(request)
        registered_id: str | None = None

        try:
            async for msg in ws:
                if msg.type != WSMsgType.TEXT:
                    continue
                try:
                    data = json.loads(msg.data)
                except json.JSONDecodeError:
                    continue

                msg_type = data.get("type")
                if msg_type == "register":
                    registered_id = str(data.get("client_id") or f"client-{uuid.uuid4().hex[:6]}")
                    group = str(data.get("group") or "default")
                    actions = [str(a) for a in data.get("actions", ["sign"])]
                    bridge_hub.register(registered_id, ws, group, actions)
                    await ws.send_json({"type": "registered", "client_id": registered_id, "group": group})
                elif msg_type == "response":
                    req_id = str(data.get("req_id") or "")
                    bridge_hub.resolve_response(
                        req_id,
                        bool(data.get("ok", False)),
                        data.get("result"),
                        str(data.get("error")) if data.get("error") is not None else None,
                    )
        finally:
            if registered_id:
                bridge_hub.unregister(registered_id)
        return ws

    async def handle_call(request: web.Request) -> web.Response:
        params: dict[str, Any] = dict(request.query)
        if request.method == "POST":
            try:
                body = await request.json()
                if isinstance(body, dict):
                    params.update(body)
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body"}, status=400)

        action = str(params.pop("action", "sign"))
        group = params.pop("group", None)
        timeout = float(params.pop("timeout", 5.0))

        try:
            payload = await bridge_hub.invoke(
                action,
                params,
                group=str(group) if group else None,
                timeout=timeout,
            )
            return web.json_response(payload, status=200)
        except LookupError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=503)
        except TimeoutError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=504)
        except Exception as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=500)

    app.router.add_get("/health", handle_health)
    app.router.add_get("/ws", handle_ws)
    app.router.add_get("/call", handle_call)
    app.router.add_post("/call", handle_call)

    async def on_shutdown(_app: web.Application) -> None:
        await bridge_hub.close_all_clients()

    app.on_shutdown.append(on_shutdown)
    return app, bridge_hub


async def start_rpc_server(
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[web.AppRunner, int, RpcBridgeHub]:
    """以编程方式启动 RPC 桥接服务，返回 (runner, actual_port, hub) 便于 demo.py 集成。"""
    app, hub = create_rpc_app()
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host=host, port=port)
    await site.start()

    sockets = site._server.sockets  # type: ignore[attr-defined]
    actual_port = int(sockets[0].getsockname()[1])
    return runner, actual_port, hub


async def _run_self_test() -> None:
    import aiohttp

    runner, port, _ = await start_rpc_server("127.0.0.1", 0)
    try:
        async with aiohttp.ClientSession(trust_env=False) as session:
            async with session.get(f"http://127.0.0.1:{port}/health", timeout=aiohttp.ClientTimeout(total=3)) as resp:
                data = await resp.json()
                assert resp.status == 200 and data["ok"] is True
        print(f"[L11 rpc_bridge_server] --self-test PASS (ephemeral port={port}, /health=200)")
    finally:
        await runner.cleanup()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="L11 本地 WebSocket RPC 桥接服务端")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口（默认 8765，0 表示随机空闲端口）")
    parser.add_argument("--self-test", action="store_true", help="启动自检后立即退出")
    args = parser.parse_args()

    if args.self_test:
        asyncio.run(_run_self_test())
        return

    app, _ = create_rpc_app()
    print(f"[L11 rpc_bridge_server] 已启动 -> http://{args.host}:{args.port} (WS: ws://{args.host}:{args.port}/ws)")
    web.run_app(app, host=args.host, port=args.port, print=None, access_log=None)


if __name__ == "__main__":
    main()
