"""
A24 — 直播 / 金融行情 App 第 24 关：`OkHttpClient.newWebSocket` 建链签名 + 二进制 Protobuf 弹幕/行情流解析实战

零外部依赖（复用 `.venv` 内置 `aiohttp` + 纯 Python Protobuf Wire 编解码）：
  1. 启动本地异步 WebSocket 服务端 (`/ws/live?room=8801`)：
       - 握手阶段严格校验 `X-Ws-Sign = HMAC-SHA256(room_id + "|" + device_id + "|" + ts)`，无签名/错签直接拒为 `HTTP 403`；
       - 握手通过后连续推送 **5 帧真实二进制 Protobuf** 实时事件（`danmaku` 弹幕、`gift` 礼物、`quote` 实时行情）；
  2. 客户端先验证无签名握手被拒 (`HTTP 403`)，再携带正确签名建链并逐帧解码全部 5 条二进制 Protobuf 消息，
     打印结构化解析结果并优雅关闭异步服务端！
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import sys
import time
from typing import Any

import aiohttp
from aiohttp import web

WS_HMAC_SECRET = b"okhttp_ws_live_secret_2026"


# ---------------------------------------------------------------------------
# 纯 Python 最小 Protobuf Wire 编解码器（LiveEvent: 1=seq, 2=type, 3=sender, 4=content, 5=value）
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while offset < len(buf):
        b = buf[offset]
        offset += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, offset
        shift += 7
    raise ValueError("varint_truncated")


def encode_live_event(seq: int, event_type: str, sender: str, content: str, value: int) -> bytes:
    def _v(fn: int, num: int) -> bytes:
        return encode_varint((fn << 3) | 0) + encode_varint(num)

    def _s(fn: int, text: str) -> bytes:
        raw = text.encode("utf-8")
        return encode_varint((fn << 3) | 2) + encode_varint(len(raw)) + raw

    return _v(1, seq) + _s(2, event_type) + _s(3, sender) + _s(4, content) + _v(5, value)


def decode_live_event(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    off = 0
    while off < len(buf):
        tag, off = decode_varint(buf, off)
        fn, wt = tag >> 3, tag & 0x7
        if wt == 0:
            val, off = decode_varint(buf, off)
            if fn == 1:
                out["seq"] = val
            elif fn == 5:
                out["value"] = val
        elif wt == 2:
            length, off = decode_varint(buf, off)
            chunk = buf[off : off + length].decode("utf-8")
            off += length
            if fn == 2:
                out["event_type"] = chunk
            elif fn == 3:
                out["sender"] = chunk
            elif fn == 4:
                out["content"] = chunk
        else:
            raise ValueError(f"unsupported_wire_type:{wt}")
    return out


def compute_ws_sign(room_id: str, device_id: str, ts: int) -> str:
    msg = f"{room_id}|{device_id}|{ts}".encode("utf-8")
    return hmac.new(WS_HMAC_SECRET, msg, hashlib.sha256).hexdigest()


LIVE_EVENTS: list[dict[str, Any]] = [
    {"seq": 1, "event_type": "danmaku", "sender": "逆向萌新A", "content": "前排打卡！讲得很清楚", "value": 0},
    {"seq": 2, "event_type": "quote", "sender": "MARKET_FEED", "content": "COFFEE-FUT-2609", "value": 24850},
    {"seq": 3, "event_type": "gift", "sender": "VIP观众B", "content": "送出 火箭×1", "value": 500},
    {"seq": 4, "event_type": "danmaku", "sender": "爬虫工程师C", "content": "Protobuf二进制帧解析真快", "value": 0},
    {"seq": 5, "event_type": "quote", "sender": "MARKET_FEED", "content": "COFFEE-FUT-2609", "value": 24910},
]


async def start_ws_server() -> tuple[web.AppRunner, str]:
    async def ws_handler(request: web.Request) -> web.StreamResponse:
        room_id = request.query.get("room", "")
        device_id = request.headers.get("X-Device-Id", "")
        ts_raw = request.headers.get("X-Ws-Ts", "")
        sign = request.headers.get("X-Ws-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            return web.json_response({"code": 403, "error": "missing_ws_sign"}, status=403)

        expected = compute_ws_sign(room_id, device_id, ts)
        if not sign or not hmac.compare_digest(expected, sign):
            return web.json_response({"code": 403, "error": "invalid_ws_sign"}, status=403)

        ws = web.WebSocketResponse()
        await ws.prepare(request)
        for ev in LIVE_EVENTS:
            frame = encode_live_event(ev["seq"], ev["event_type"], ev["sender"], ev["content"], ev["value"])
            await ws.send_bytes(frame)
        await ws.close()
        return ws

    app = web.Application()
    app.router.add_get("/ws/live", ws_handler)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, f"http://127.0.0.1:{port}"


async def run_ws_demo() -> None:
    runner, http_base = await start_ws_server()
    ws_url = http_base.replace("http://", "ws://") + "/ws/live?room=8801"

    try:
        async with aiohttp.ClientSession(trust_env=False) as session:
            # 1. 反例：无签名握手 -> HTTP 403
            st_unsigned = 0
            try:
                async with session.ws_connect(ws_url):
                    raise AssertionError("无签名 WebSocket 握手不应成功")
            except aiohttp.WSServerHandshakeError as exc:
                st_unsigned = exc.status
            assert st_unsigned == 403

            # 2. 正例：携带 X-Ws-Sign 建链并接收 5 帧二进制 Protobuf 流
            ts = int(time.time())
            device_id = "android_ws_demo_01"
            sign = compute_ws_sign("8801", device_id, ts)

            decoded_events: list[dict[str, Any]] = []
            total_bytes = 0
            async with session.ws_connect(
                ws_url,
                headers={"X-Device-Id": device_id, "X-Ws-Ts": str(ts), "X-Ws-Sign": sign},
            ) as ws:
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        total_bytes += len(msg.data)
                        decoded_events.append(decode_live_event(msg.data))

            assert len(decoded_events) == 5
            assert [e["event_type"] for e in decoded_events] == ["danmaku", "quote", "gift", "danmaku", "quote"]
            assert decoded_events[2]["value"] == 500 and decoded_events[4]["value"] == 24910

            print("[A24 直播/行情 App | OkHttp WebSocket 建链签名 + 二进制 Protobuf 实时流解析] PASS")
            print(f"  建链鉴权校验 : 无签名握手 -> HTTP {st_unsigned} | HMAC-SHA256 握手 -> 101 Switching Protocols")
            print(f"  二进制流解包 : 共接收 {len(decoded_events)} 帧 ({total_bytes}B) | 类型={','.join(e['event_type'] for e in decoded_events)}")
            print(
                f"  关键事件样本 : #{decoded_events[0]['seq']}[{decoded_events[0]['event_type']}] {decoded_events[0]['content']} | "
                f"#{decoded_events[2]['seq']}[{decoded_events[2]['event_type']}] {decoded_events[2]['content']}(val={decoded_events[2]['value']})"
            )
    finally:
        await runner.cleanup()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    asyncio.run(run_ws_demo())


if __name__ == "__main__":
    main()
