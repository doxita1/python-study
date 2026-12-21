"""
L12 实战案例：WebSocket 建链加签 + Protobuf 二进制帧实时收发全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L12_websocket_protobuf_lab/mock_server_and_client.py

验证流程（100% 本地闭环，零外部依赖，自动绑定随机空闲端口并设置 trust_env=False 绕过系统代理）：
    1. 验证纯 Python 与 Node (NodeRunner -> ws_sign.js) 算出的 WS 握手签名 100% 一致；
    2. 负向测试：未签名或篡改签名的 WS 握手请求被服务端直接拒收 (HTTP 403)；
    3. 正向实战：携带合法签名建链，实时接收 5 条二进制 Protobuf 弹幕/礼物/点赞帧并精准解码！
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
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

from proto_codec import decode_live_event, dissect_wire_fields, encode_live_event

CASE_DIR = Path(__file__).resolve().parent
WS_SIGN_JS = CASE_DIR / "ws_sign.js"
WS_SALT = "WS_PROTO_SALT_2026"
WS_SECRET = b"WS_HANDSHAKE_SECRET_2026"

SAMPLE_LIVE_EVENTS: list[dict[str, Any]] = [
    {
        "msg_id": 2001,
        "event_type": "danmaku",
        "sender": {"uid": 10086, "nickname": "阿杰学爬虫", "level": 8},
        "content": "终于看懂 Protobuf 里的 0x08 和 0x12 了！",
        "value": 1,
        "ts_ms": 1700000001001,
    },
    {
        "msg_id": 2002,
        "event_type": "gift",
        "sender": {"uid": 20042, "nickname": "星辰大海", "level": 23},
        "content": "送出 火箭 x1",
        "value": 1000,
        "ts_ms": 1700000001250,
    },
    {
        "msg_id": 2003,
        "event_type": "like",
        "sender": {"uid": 30019, "nickname": "数据分析小张", "level": 5},
        "content": "点亮小红心",
        "value": 15,
        "ts_ms": 1700000001500,
    },
    {
        "msg_id": 2004,
        "event_type": "danmaku",
        "sender": {"uid": 40077, "nickname": "接单老手", "level": 31},
        "content": "记住 WS 建链要同时校验 ts 和 sign",
        "value": 1,
        "ts_ms": 1700000001780,
    },
    {
        "msg_id": 2005,
        "event_type": "gift",
        "sender": {"uid": 50008, "nickname": "Python学习者", "level": 14},
        "content": "送出 咖啡 x3",
        "value": 30,
        "ts_ms": 1700000002100,
    },
]


def sign_ws_handshake_py(room_id: str, timestamp: int | str | None = None) -> dict[str, str]:
    ts = str(timestamp if timestamp is not None else int(time.time()))
    raw = f"{room_id}|{ts}|{WS_SALT}".encode("utf-8")
    sign = hmac.new(WS_SECRET, raw, hashlib.sha256).hexdigest()
    return {"room_id": room_id, "ts": ts, "sign": sign}


async def _ws_live_handler(request: web.Request) -> web.StreamResponse:
    room_id = request.query.get("room_id", "")
    ts_str = request.query.get("ts", "")
    recv_sign = request.query.get("sign", "")

    try:
        ts_int = int(ts_str)
    except ValueError:
        return web.Response(status=403, text="missing or invalid ts")

    if not room_id or abs(int(time.time()) - ts_int) > 60:
        return web.Response(status=403, text="invalid room_id or expired ts")

    expected = sign_ws_handshake_py(room_id, ts_str)["sign"]
    if recv_sign != expected:
        return web.Response(status=403, text="invalid ws handshake sign")

    ws = web.WebSocketResponse()
    await ws.prepare(request)
    try:
        for ev in SAMPLE_LIVE_EVENTS:
            await ws.send_bytes(encode_live_event(ev))
    finally:
        await ws.close()
    return ws


async def run_lab() -> None:
    app = web.Application()
    app.router.add_get("/ws/live", _ws_live_handler)
    app_runner = web.AppRunner(app)
    await app_runner.setup()
    site = web.TCPSite(app_runner, "127.0.0.1", 0)
    await site.start()

    assert site._server is not None and site._server.sockets
    port = site._server.sockets[0].getsockname()[1]
    ws_base = f"ws://127.0.0.1:{port}/ws/live"

    try:
        room_id = "room_8801"
        now_ts = int(time.time())

        # 1) Python vs Node (NodeRunner -> ws_sign.js) 握手签名逐字节验算
        py_sig = sign_ws_handshake_py(room_id, now_ts)
        js_sig = NodeRunner(WS_SIGN_JS).call("signWsHandshake", room_id, now_ts)
        if py_sig["sign"] != js_sig["sign"]:
            raise AssertionError("Python 与 Node 生成的 WebSocket 握手签名不一致！")

        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            # 2) 负向验证：篡改签名的 WS 握手应被拒收 HTTP 403
            tampered_url = f"{ws_base}?room_id={room_id}&ts={now_ts}&sign={'0' * 64}"
            rejected_status = 0
            try:
                async with session.ws_connect(tampered_url):
                    raise AssertionError("篡改签名的 WS 握手竟然成功了！")
            except aiohttp.WSServerHandshakeError as err:
                rejected_status = err.status
            assert rejected_status == 403, f"预期拒收 403，实际返回 {rejected_status}"

            # 3) 正向采集：合法握手 -> 接收 5 条二进制 Protobuf 帧 -> 逐帧解码验证
            valid_url = f"{ws_base}?room_id={room_id}&ts={py_sig['ts']}&sign={py_sig['sign']}"
            raw_frames: list[bytes] = []
            decoded_events: list[dict[str, Any]] = []
            async with session.ws_connect(valid_url) as ws:
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        raw_frames.append(msg.data)
                        decoded_events.append(decode_live_event(msg.data))
                    elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED):
                        break

        assert decoded_events == SAMPLE_LIVE_EVENTS, "解码出的事件列表与服务端推送不一致！"
        first_tags = ", ".join(
            f"f{x['field']}({x['tag_hex']})" for x in dissect_wire_fields(raw_frames[0])
        )

        print("[L12 WebSocket 建链加签 + Protobuf 二进制帧靶场] 全链路验证 PASS")
        print(f"  本地WS靶场 : ws://127.0.0.1:{port}/ws/live | Python == Node 握手签名: PASS")
        print(f"  握手鉴权   : 篡改签名 -> HTTP {rejected_status} (拒绝升级) | 合法签名 -> 建链成功")
        print(f"  首帧剖析   : {len(raw_frames[0])} bytes | Hex={raw_frames[0][:12].hex(' ')}... | Tags={first_tags}")
        print(f"  解码统计   : 共收发并校验 {len(decoded_events)} 条二进制 Protobuf 帧（弹幕/礼物/点赞），样本:")
        for idx, ev in enumerate(decoded_events[:3], start=1):
            u = ev["sender"]
            print(f"    {idx}. [{ev['event_type']:<7}] {u['nickname']}(Lv.{u['level']}) -> {ev['content']} (val={ev['value']})")
    finally:
        await app_runner.cleanup()


def main() -> None:
    asyncio.run(run_lab())


if __name__ == "__main__":
    main()
