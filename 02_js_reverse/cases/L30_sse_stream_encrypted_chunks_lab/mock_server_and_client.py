"""
L30 实战案例：现代 AI/实时数据流 SSE (`text/event-stream`) 签名鉴权 + 分片解密 + Last-Event-ID 断线续传

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/mock_server_and_client.py

本靶场完整还原现代流式接口（AI 对话流 / 实时研报推送）的核心逆向链路：
    1. 校验 Python == Node (sse_crypto.js via NodeRunner) 的流签名与分片密文逐字节一致；
    2. 未签名请求直连 SSE 端点 -> 服务端拒收 HTTP 403；
    3. 模拟真实断线续传：
       - 第 1 次连接接收 id=1、id=2 两片密文后主动模拟网络断开；
       - 携带 `Last-Event-ID: 2` 重算 `X-Stream-Sign` 发起第 2 次续传，精准补收 id=3、4、5 + `event: done`；
    4. 拼接全部 5 片解密明文，与 `done` 帧下发的整文 SHA-256 摘要逐字核对 100% MATCH！
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
SSE_CRYPTO_JS = CASE_DIR / "sse_crypto.js"

SSE_SIGN_SECRET = b"SSE_STREAM_SECRET_2026"
SSE_SIGN_SALT = "SSE_V30_SALT"
AES_KEY = b"SseStreamKey16By"
AES_IV = b"SseStreamIv16Byt"

PLAIN_CHUNKS: list[str] = [
    "[1/5] 2026 实时流式数据摘要启动：",
    "[2/5] 第一阶段指标完成同步，增量密文校验正常；",
    "[3/5] 断线重连后由 Last-Event-ID=2 精准续传，零重复零丢失；",
    "[4/5] 每帧 AES-128-CBC 分片独立解密并按序缓冲；",
    "[5/5] 全部 5 片汇总完毕，准备校验整文 SHA-256。",
]
FULL_PLAINTEXT = "".join(PLAIN_CHUNKS)
FULL_SHA256 = hashlib.sha256(FULL_PLAINTEXT.encode("utf-8")).hexdigest()


def sign_stream_request_py(topic: str, ts: int | str, last_event_id: str = "0") -> str:
    raw = f"{topic}|{ts}|{last_event_id}|{SSE_SIGN_SALT}".encode("utf-8")
    return hmac.new(SSE_SIGN_SECRET, raw, hashlib.sha256).hexdigest()


def encrypt_chunk_py(plain_utf8: str) -> str:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    enc = cipher.encrypt(pad(plain_utf8.encode("utf-8"), AES.block_size))
    return base64.b64encode(enc).decode("ascii")


def decrypt_chunk_py(cipher_b64: str) -> str:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    plain = unpad(cipher.decrypt(base64.b64decode(cipher_b64)), AES.block_size)
    return plain.decode("utf-8")


async def _sse_stream_handler(request: web.Request) -> web.StreamResponse:
    topic = request.query.get("topic", "ai_report")
    ts_str = request.headers.get("X-Timestamp", "")
    recv_sign = request.headers.get("X-Stream-Sign", "")
    last_id_str = request.headers.get("Last-Event-ID", "0")

    try:
        ts_int = int(ts_str)
        last_id = int(last_id_str)
    except ValueError:
        return web.json_response({"code": 403, "msg": "bad timestamp or last_event_id"}, status=403)

    if abs(int(time.time()) - ts_int) > 60:
        return web.json_response({"code": 401, "msg": "timestamp expired"}, status=401)

    expected = sign_stream_request_py(topic, ts_str, last_id_str)
    if recv_sign != expected:
        return web.json_response({"code": 403, "msg": "invalid X-Stream-Sign"}, status=403)

    resp = web.StreamResponse(
        status=200,
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await resp.prepare(request)

    try:
        # 仅推送 id > last_id 的未收分片（真实 Last-Event-ID 断线续传协议）
        for idx, text in enumerate(PLAIN_CHUNKS, start=1):
            if idx <= last_id:
                continue
            ct_b64 = encrypt_chunk_py(text)
            frame = f"id: {idx}\nevent: chunk\ndata: {ct_b64}\n\n"
            await resp.write(frame.encode("utf-8"))

        done_payload = json.dumps({"total_chunks": len(PLAIN_CHUNKS), "sha256": FULL_SHA256})
        await resp.write(f"id: 6\nevent: done\ndata: {done_payload}\n\n".encode("utf-8"))
        await resp.write_eof()
    except (ConnectionResetError, asyncio.CancelledError):
        pass
    return resp


async def _consume_sse(
    session: aiohttp.ClientSession,
    url: str,
    headers: dict[str, str],
    *,
    stop_after_id: int | None = None,
) -> list[dict[str, str]]:
    """逐行解析标准 SSE 帧（以空行 \\n\\n 划分单个事件），支持在指定 id 处模拟断线"""
    events: list[dict[str, str]] = []
    async with session.get(url, headers=headers) as resp:
        assert resp.status == 200, f"SSE 连接失败: HTTP {resp.status}"
        cur: dict[str, str] = {}
        async for raw_line in resp.content:
            line = raw_line.decode("utf-8").rstrip("\r\n")
            if line == "":
                if cur:
                    events.append(cur)
                    ev_id = int(cur.get("id", "0"))
                    cur = {}
                    if stop_after_id is not None and ev_id >= stop_after_id:
                        break
                continue
            if line.startswith(":"):
                continue  # SSE 注释心跳行
            if ":" in line:
                field, val = line.split(":", 1)
                cur[field.strip()] = val.lstrip(" ")
    return events


async def run_lab() -> None:
    app = web.Application()
    app.router.add_get("/api/stream/events", _sse_stream_handler)
    app_runner = web.AppRunner(app)
    await app_runner.setup()
    site = web.TCPSite(app_runner, "127.0.0.1", 0)
    await site.start()

    assert site._server is not None and site._server.sockets
    port = site._server.sockets[0].getsockname()[1]
    stream_url = f"http://127.0.0.1:{port}/api/stream/events?topic=ai_report"
    node_runner = NodeRunner(SSE_CRYPTO_JS)

    try:
        # 1) 验证 Python == Node (sse_crypto.js) 签名与 AES 分片密文 100% 逐字节一致
        fixed_ts = str(int(time.time()))
        py_sig = sign_stream_request_py("ai_report", fixed_ts, "2")
        js_sig = node_runner.call("signStreamRequest", "ai_report", fixed_ts, "2")["sign"]
        assert py_sig == js_sig, "Python 与 Node 的 X-Stream-Sign 不一致"

        py_ct = encrypt_chunk_py(PLAIN_CHUNKS[0])
        js_ct = node_runner.call("encryptChunk", PLAIN_CHUNKS[0])
        assert py_ct == js_ct and node_runner.call("decryptChunk", py_ct) == PLAIN_CHUNKS[0]

        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            # 2) 负向测试：未签名直连 SSE 端点 -> 403
            async with session.get(stream_url) as bad_resp:
                bad_status = bad_resp.status
            assert bad_status == 403, f"预期无签名返回 403，实际返回 {bad_status}"

            # 3) 第 1 轮连接：从 id=0 起收，收到 id=2 后主动模拟网络断线！
            ts1 = str(int(time.time()))
            hdrs1 = {
                "X-Timestamp": ts1,
                "Last-Event-ID": "0",
                "X-Stream-Sign": sign_stream_request_py("ai_report", ts1, "0"),
            }
            part1_events = await _consume_sse(session, stream_url, hdrs1, stop_after_id=2)
            assert [ev["id"] for ev in part1_events] == ["1", "2"]

            # 4) 第 2 轮断线续传：携带 Last-Event-ID: 2 重签续传，精准补收 id=3..5 + done！
            ts2 = str(int(time.time()))
            hdrs2 = {
                "X-Timestamp": ts2,
                "Last-Event-ID": "2",
                "X-Stream-Sign": sign_stream_request_py("ai_report", ts2, "2"),
            }
            part2_events = await _consume_sse(session, stream_url, hdrs2)
            chunk_ids_p2 = [ev["id"] for ev in part2_events if ev.get("event") == "chunk"]
            assert chunk_ids_p2 == ["3", "4", "5"], f"续传分片 ID 异常: {chunk_ids_p2}"

        # 5) 合并解密 5 片密文，并校验整文 SHA-256 与 done 事件一致
        all_chunk_events = [ev for ev in (part1_events + part2_events) if ev.get("event") == "chunk"]
        done_event = next(ev for ev in part2_events if ev.get("event") == "done")
        done_meta = json.loads(done_event["data"])

        decrypted_parts = [decrypt_chunk_py(ev["data"]) for ev in all_chunk_events]
        merged_text = "".join(decrypted_parts)
        merged_sha256 = hashlib.sha256(merged_text.encode("utf-8")).hexdigest()
        assert merged_sha256 == done_meta["sha256"] == FULL_SHA256

        print("[L30 SSE 加密流 + Last-Event-ID 断线续传靶场] 全链路验证 PASS")
        print(f"  跨端校验   : Python == Node(sse_crypto.js) 签名与AES分片逐字节一致 | 未签名拦截 HTTP {bad_status}")
        print(f"  断线续传   : 第1轮收 id={ [e['id'] for e in part1_events] } 模拟断线 -> Last-Event-ID=2 补收 id={chunk_ids_p2} + done")
        print(f"  整文校验   : 5 片合并 SHA-256 == done.sha256 ({merged_sha256[:24]}...) -> 100% MATCH")
        print(f"  还原预览   : {decrypted_parts[0]}{decrypted_parts[2]}")
    finally:
        await app_runner.cleanup()


def main() -> None:
    asyncio.run(run_lab())


if __name__ == "__main__":
    main()
