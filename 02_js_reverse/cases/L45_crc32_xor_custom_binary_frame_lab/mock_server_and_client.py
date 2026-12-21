"""
L45 实战验证脚本：私有二进制 WebSocket 流协议靶场（DataView vs struct + AES-128-CBC + CRC32 校验）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（零额外依赖，绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 跨语言帧级逐字节互验：Python (`struct.pack(">HBBII")`) 与 Node (`DataView`) 对同一载荷构造出的
       二进制字节帧（含 Magic/Version/Seq/BodyLen/AES载荷/CRC32）100% 逐字节一致！
    2. 启动本地 `aiohttp` 二进制 WebSocket 行情服务端 `/ws/stream`；
    3. 负向验证：将合法二进制帧翻转 1 个 bit 后发送 -> 服务端 CRC32 拦截并回传错误帧 (`msgType=0xFF, crc32_mismatch`)；
    4. 正向双端实战：
       - Frame 1（纯 Python 封包订阅 `BTC-USDT`）-> 收到服务端加密二进制行情帧 -> CRC32 验真并解密；
       - Frame 2（Node `DataView` 封包订阅 `ETH-USDT`）-> 收到服务端加密二进制行情帧 -> Python & Node 双端解包校验！
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import WSMsgType, web

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from binary_frame import FrameIntegrityError, pack_binary_frame, unpack_binary_frame
from toolkit.node_runner import NodeRunner

FRAME_JS = CASE_DIR / "binary_frame.js"

MSG_SUB_REQ = 0x01
MSG_TICK_DATA = 0x02
MSG_ERROR = 0xFF

MOCK_TICKS: dict[str, dict[str, Any]] = {
    "BTC-USDT": {"symbol": "BTC-USDT", "last": 98420.5, "vol_24h": 18420},
    "ETH-USDT": {"symbol": "ETH-USDT", "last": 3625.8, "vol_24h": 92310},
}


async def start_binary_ws_server() -> tuple[web.AppRunner, int]:
    app = web.Application()

    async def handle_ws(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type != WSMsgType.BINARY:
                continue
            try:
                frame = unpack_binary_frame(msg.data)
            except FrameIntegrityError as exc:
                err_frame = pack_binary_frame(MSG_ERROR, 0, {"ok": False, "error": exc.code})
                await ws.send_bytes(err_frame)
                continue

            if frame["msgType"] == MSG_SUB_REQ:
                sym = str(frame["payload"].get("symbol", "")).upper()
                tick = MOCK_TICKS.get(sym, {"symbol": sym, "last": 0.0, "vol_24h": 0})
                reply = pack_binary_frame(MSG_TICK_DATA, frame["seq"] + 1, {"ok": True, "tick": tick})
                await ws.send_bytes(reply)
            else:
                err_frame = pack_binary_frame(MSG_ERROR, frame["seq"], {"ok": False, "error": "unknown_msg_type"})
                await ws.send_bytes(err_frame)
        return ws

    app.router.add_get("/ws/stream", handle_ws)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host="127.0.0.1", port=0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[attr-defined]
    return runner, port


async def run_demo() -> None:
    node = NodeRunner(FRAME_JS)

    # 1) 跨语言逐字节帧一致校验（Python struct == Node DataView）
    sub_btc = {"symbol": "BTC-USDT", "channel": "ticks"}
    py_frame1 = pack_binary_frame(MSG_SUB_REQ, 1001, sub_btc)
    node_frame1 = node.call("packFrameHex", MSG_SUB_REQ, 1001, sub_btc)
    assert py_frame1.hex() == node_frame1["frame_hex"], "Python 与 Node 二进制封包字节流不一致！"

    runner, port = await start_binary_ws_server()
    ws_url = f"http://127.0.0.1:{port}/ws/stream"

    try:
        async with aiohttp.ClientSession(trust_env=False) as session:
            async with session.ws_connect(ws_url, timeout=5.0) as ws:
                # 2) 负向验证：将合法帧尾部 CRC 翻转 1 bit -> 服务端拦截并返回 0xFF crc32_mismatch
                corrupted = bytearray(py_frame1)
                corrupted[-1] ^= 0x01
                await ws.send_bytes(bytes(corrupted))
                err_msg = await ws.receive(timeout=5.0)
                assert err_msg.type == WSMsgType.BINARY
                err_decoded = unpack_binary_frame(err_msg.data)
                assert err_decoded["msgType"] == MSG_ERROR and err_decoded["payload"]["error"] == "crc32_mismatch"

                # 3) 正向 Frame 1：发送 Python 封包的 BTC-USDT 订阅帧 -> 解包服务端二进制行情帧
                await ws.send_bytes(py_frame1)
                r1 = await ws.receive(timeout=5.0)
                assert r1.type == WSMsgType.BINARY
                tick1 = unpack_binary_frame(r1.data)
                assert tick1["msgType"] == MSG_TICK_DATA and tick1["payload"]["tick"]["symbol"] == "BTC-USDT"

                # 4) 正向 Frame 2：发送 Node DataView 封包的 ETH-USDT 订阅帧 -> 双端解包校验
                sub_eth = {"symbol": "ETH-USDT", "channel": "ticks"}
                node_frame2_hex = node.call("packFrameHex", MSG_SUB_REQ, 2001, sub_eth)["frame_hex"]
                await ws.send_bytes(bytes.fromhex(node_frame2_hex))
                r2 = await ws.receive(timeout=5.0)
                assert r2.type == WSMsgType.BINARY
                tick2_py = unpack_binary_frame(r2.data)
                tick2_js = node.call("unpackFrameHex", r2.data.hex())
                assert tick2_py["payload"] == tick2_js["payload"]
                assert tick2_py["payload"]["tick"]["symbol"] == "ETH-USDT"

        t1 = tick1["payload"]["tick"]
        t2 = tick2_py["payload"]["tick"]
        print("[L45 私有二进制流协议实战 | DataView vs struct + AES-CBC + CRC32 校验] PASS")
        print(
            f"  跨语言逐字节一致 : Py(struct) == Node(DataView) 完整帧 ({len(py_frame1)}B, header={py_frame1[:12].hex()})"
        )
        print(
            f"  负向 CRC32 拦截  : 翻转 1 bit -> 服务端拒收并回传 0xFF ({err_decoded['payload']['error']})"
        )
        print(
            f"  二进制 WS 采回   : F1(Python)->{t1['symbol']}=${t1['last']} | F2(Node DataView)->{t2['symbol']}=${t2['last']} (双端解包一致)"
        )
    finally:
        await runner.cleanup()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    asyncio.run(run_demo())


if __name__ == "__main__":
    main()
