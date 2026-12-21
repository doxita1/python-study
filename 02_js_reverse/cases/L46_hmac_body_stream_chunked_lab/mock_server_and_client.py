"""
L46 实战案例：Transfer-Encoding: chunked + 逐行加密 NDJSON 流式响应全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L46_hmac_body_stream_chunked_lab/mock_server_and_client.py

本靶场精准复现大数据/日志/流式检索接口的 3 个核心痛点：
    1. 服务端故意把 6 行加密 NDJSON + 1 行 Trailer 切成【不规则字节块】（跨行截断！），
       直接按 chunk 解 JSON 会报错，整包调 json.loads() 也会报 JSONDecodeError: Extra data！
    2. 未签名请求直接拦截 HTTP 403；
    3. 客户端用「换行符字节缓冲器」逐行切出完整 JSON -> 逐行校验 HMAC -> AES-128-CBC 解密
       -> 与尾部 Trailer SHA-256 摘要核对 100% MATCH！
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
NDJSON_JS = CASE_DIR / "ndjson_stream.js"

NDJSON_SIGN_SECRET = b"NDJSON_STREAM_SECRET_2026"
NDJSON_SIGN_SALT = "NDJSON_V46_SALT"
LINE_MAC_SECRET = b"NDJSON_LINE_MAC_KEY_2026"
AES_KEY = b"NdjsonAesKey16By"
AES_IV = b"NdjsonAesIv16Byt"

PLAIN_ROWS: list[dict[str, Any]] = [
    {"id": f"ND-{i:02d}", "event": name, "metric": round(10.5 * i, 1)}
    for i, name in enumerate(
        [
            "分块流式索引初始化",
            "华东集群实时日志入库",
            "异步增量指标聚合完成",
            "跨行分包边界缓冲测试",
            "逐行密文MAC完整性核验",
            "尾部摘要校验准备就绪",
        ],
        start=1,
    )
]


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sign_ndjson_query_py(query_str: str, ts: int | str) -> str:
    raw = f"{query_str}|{ts}|{NDJSON_SIGN_SALT}".encode("utf-8")
    return hmac.new(NDJSON_SIGN_SECRET, raw, hashlib.sha256).hexdigest()


def encrypt_row_py(row_obj: dict[str, Any], seq: int) -> dict[str, Any]:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    ct_b64 = base64.b64encode(
        cipher.encrypt(pad(canonical_json(row_obj).encode("utf-8"), AES.block_size))
    ).decode("ascii")
    mac = hmac.new(LINE_MAC_SECRET, f"{seq}|{ct_b64}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return {"seq": seq, "cipher": ct_b64, "mac": mac}


def decrypt_row_py(seq: int, cipher_b64: str, mac_hex: str) -> dict[str, Any]:
    expected = hmac.new(LINE_MAC_SECRET, f"{seq}|{cipher_b64}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if mac_hex != expected:
        raise ValueError(f"第 {seq} 行 MAC 不匹配")
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    plain = unpad(cipher.decrypt(base64.b64decode(cipher_b64)), AES.block_size)
    return json.loads(plain.decode("utf-8"))


async def _ndjson_stream_handler(request: web.Request) -> web.StreamResponse:
    query_str = request.query.get("q", "logs_2026")
    ts_str = request.headers.get("X-Timestamp", "")
    recv_sign = request.headers.get("X-Ndjson-Sign", "")

    try:
        if abs(int(time.time()) - int(ts_str)) > 60:
            return web.json_response({"code": 401, "msg": "timestamp expired"}, status=401)
    except ValueError:
        return web.json_response({"code": 403, "msg": "missing timestamp or sign"}, status=403)

    if recv_sign != sign_ndjson_query_py(query_str, ts_str):
        return web.json_response({"code": 403, "msg": "invalid X-Ndjson-Sign"}, status=403)

    # 拼装完整 6 行密文 NDJSON + 1 行 Trailer 摘要
    lines: list[str] = []
    digest_hasher = hashlib.sha256()
    for seq, row in enumerate(PLAIN_ROWS, start=1):
        digest_hasher.update(canonical_json(row).encode("utf-8"))
        lines.append(json.dumps(encrypt_row_py(row, seq), separators=(",", ":")))
    lines.append(
        json.dumps({"type": "trailer", "count": len(PLAIN_ROWS), "digest": digest_hasher.hexdigest()}, separators=(",", ":"))
    )
    full_blob = ("\n".join(lines) + "\n").encode("utf-8")

    resp = web.StreamResponse(
        status=200,
        headers={"Content-Type": "application/x-ndjson; charset=utf-8"},
    )
    await resp.prepare(request)

    # 故意按不规则字节长度（29B / 47B / 19B）跨行切分发送，模拟真实 chunked 网络拆包！
    chunk_sizes = (29, 47, 19, 53)
    pos = 0
    step = 0
    while pos < len(full_blob):
        sz = chunk_sizes[step % len(chunk_sizes)]
        await resp.write(full_blob[pos : pos + sz])
        pos += sz
        step += 1
    await resp.write_eof()
    return resp


async def run_lab() -> None:
    app = web.Application()
    app.router.add_get("/api/stream/ndjson", _ndjson_stream_handler)
    app_runner = web.AppRunner(app)
    await app_runner.setup()
    site = web.TCPSite(app_runner, "127.0.0.1", 0)
    await site.start()

    assert site._server is not None and site._server.sockets
    port = site._server.sockets[0].getsockname()[1]
    stream_url = f"http://127.0.0.1:{port}/api/stream/ndjson?q=logs_2026"
    runner = NodeRunner(NDJSON_JS)

    try:
        # 1) 验证 Python == Node (ndjson_stream.js) 签名、逐行密文与 MAC 100% 逐字节一致
        now_ts = str(int(time.time()))
        py_sig = sign_ndjson_query_py("logs_2026", now_ts)
        js_sig = runner.call("signNdjsonQuery", "logs_2026", now_ts)["sign"]
        assert py_sig == js_sig

        py_enc1 = encrypt_row_py(PLAIN_ROWS[0], 1)
        js_enc1 = runner.call("encryptNdjsonRow", PLAIN_ROWS[0], 1)
        assert py_enc1 == js_enc1
        assert runner.call("decryptNdjsonRow", py_enc1["seq"], py_enc1["cipher"], py_enc1["mac"]) == PLAIN_ROWS[0]

        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
            # 2) 负向验证：未签名请求 -> HTTP 403
            async with session.get(stream_url) as bad_resp:
                bad_status = bad_resp.status
            assert bad_status == 403

            # 3) 正向拉取不规则分块 NDJSON：使用换行符字节缓冲逐行解析！
            hdrs = {"X-Timestamp": now_ts, "X-Ndjson-Sign": py_sig}
            raw_chunks_count = 0
            raw_body_all = bytearray()
            line_buf = bytearray()
            parsed_records: list[dict[str, Any]] = []
            trailer: dict[str, Any] | None = None

            async with session.get(stream_url, headers=hdrs) as resp:
                assert resp.status == 200
                # 按固定 37 字节小块读取，强制在 JSON 行正中间截断，真实考验换行符缓冲重组！
                async for chunk in resp.content.iter_chunked(37):
                    raw_chunks_count += 1
                    raw_body_all.extend(chunk)
                    line_buf.extend(chunk)
                    while b"\n" in line_buf:
                        nl_idx = line_buf.index(b"\n")
                        raw_line = bytes(line_buf[:nl_idx]).strip()
                        del line_buf[: nl_idx + 1]
                        if not raw_line:
                            continue
                        obj = json.loads(raw_line.decode("utf-8"))
                        if obj.get("type") == "trailer":
                            trailer = obj
                        else:
                            parsed_records.append(decrypt_row_py(obj["seq"], obj["cipher"], obj["mac"]))

        # 4) 验证反面教材：整包直接 json.loads() 必然报 Extra data！
        extra_data_caught = False
        try:
            json.loads(raw_body_all.decode("utf-8"))
        except json.JSONDecodeError as exc:
            extra_data_caught = "Extra data" in str(exc)
        assert extra_data_caught, "整包 NDJSON 直接 json.loads 预期应触发 Extra data 错误"

        # 5) 校验 6 条解密结果 + 整包 Trailer SHA-256 摘要 100% 一致
        assert trailer is not None and trailer["count"] == len(PLAIN_ROWS)
        assert parsed_records == PLAIN_ROWS
        verify_hasher = hashlib.sha256()
        for row in parsed_records:
            verify_hasher.update(canonical_json(row).encode("utf-8"))
        assert verify_hasher.hexdigest() == trailer["digest"]

        print("[L46 Chunked 逐行加密 NDJSON 流式响应靶场] 全链路验证 PASS")
        print(f"  跨端与拦禁 : Python == Node 签名/密文/MAC 一致 | 未签名拦截 HTTP {bad_status}")
        print(f"  拆包与反面 : 收到 {raw_chunks_count} 个不规则网络分块 | 整包 resp.json() 触发预期 Extra data 报错")
        print(f"  流式解密   : 缓冲重组 {len(parsed_records)}/{trailer['count']} 行 + Trailer SHA-256 ({trailer['digest'][:20]}...) 100% MATCH")
        print(f"  代表样本   : 首条 [{parsed_records[0]['id']}] {parsed_records[0]['event']} | 末条 [{parsed_records[-1]['id']}] {parsed_records[-1]['event']}")
    finally:
        await app_runner.cleanup()


def main() -> None:
    asyncio.run(run_lab())


if __name__ == "__main__":
    main()
