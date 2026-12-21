"""
A23: Native SO 魔改经典 —— 自定义 Base64 码表 + 魔改 MD5 初始魔数 (0x13579bdf) 混合降维实战。

演示面对魔改 SO 算法时的两条工程路线（混合降维策略）：
- 路线 A（纯 Python 精准还原）：用 str.maketrans 替换 64 字符自定义码表 + 纯 Python 魔改 MD5（仅 init_a=0x13579BDF）
- 路线 B（黑盒 RPC / Unidbg 快速止血）：通过 toolkit.frida_rpc_bridge.LocalMockRpcBridge 模拟直接调用 SO 拿签名

本脚本依次验证：
1. 自检标准 RFC-1321 MD5（init_a=0x67452301）== hashlib.md5 100% 字节一致（证明其余逻辑完全标准，仅魔改了 A！）
2. 反例 1：标准 base64 + 标准 hashlib.md5 -> HTTP 403 (custom_so_mismatch)
3. 反例 2：只改了自定义 Base64 码表但仍用标准 hashlib.md5 -> HTTP 403 (custom_so_mismatch)
4. 双路线一致性：纯 Python 还原签名 == LocalMockRpcBridge 黑盒 RPC 签名 100% 字符完全一致！
5. 真请求拉取：Page 1（纯 Python 还原）& Page 2（黑盒 RPC 桥）均通过服务端校验（HTTP 200，6 条商品）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.frida_rpc_bridge import LocalMockRpcBridge, invoke_http_rpc  # noqa: E402

STD_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CUSTOM_B64_ALPHABET = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_"
ENCODE_TRANS = str.maketrans(STD_B64_ALPHABET, CUSTOM_B64_ALPHABET)
DECODE_TRANS = str.maketrans(CUSTOM_B64_ALPHABET, STD_B64_ALPHABET)

SO_INTERNAL_SALT = "A23#NativeSoSalt2026"
TWEAKED_MD5_INIT_A = 0x13579BDF

_MD5_SHIFTS = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)
_MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]

SO_ITEM_PAGES = {
    1: [
        {"id": "SO-101", "title": "IDA .rodata 自定义 Base64 码表识别", "price": 99.0},
        {"id": "SO-102", "title": "魔改 MD5 初始魔数 0x13579BDF 还原", "price": 129.0},
        {"id": "SO-103", "title": "str.maketrans 一行映射自定义码表", "price": 49.0},
    ],
    2: [
        {"id": "SO-201", "title": "黑盒 RPC / Unidbg 快速出数降维策略", "price": 119.0},
        {"id": "SO-202", "title": "黑盒 RPC 与纯 Python 交叉对拍验证", "price": 89.0},
        {"id": "SO-203", "title": "Native SO 魔改算法全链路回归清单", "price": 79.0},
    ],
}


def _rotl32(x: int, s: int) -> int:
    return ((x << s) | (x >> (32 - s))) & 0xFFFFFFFF


def md5_digest_custom(data: bytes, init_a: int = TWEAKED_MD5_INIT_A) -> bytes:
    """RFC 1321 MD5（支持自定义初始魔数 init_a；当 init_a=0x67452301 时与标准 hashlib.md5 100% 一致）。"""
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += struct.pack("<Q", bit_len)

    a0 = init_a & 0xFFFFFFFF
    b0 = 0xEFCDAB89
    c0 = 0x98BADCFE
    d0 = 0x10325476

    for offset in range(0, len(padded), 64):
        chunk = struct.unpack_from("<16I", padded, offset)
        a, b, c, d = a0, b0, c0, d0
        for i in range(64):
            if i < 16:
                f = (b & c) | ((~b) & d)
                g = i
            elif i < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * i) % 16
            temp = (a + f + _MD5_K[i] + chunk[g]) & 0xFFFFFFFF
            a, d, c, b = d, c, b, (b + _rotl32(temp, _MD5_SHIFTS[i])) & 0xFFFFFFFF

        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF

    return struct.pack("<4I", a0, b0, c0, d0)


def custom_b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").translate(ENCODE_TRANS)


def custom_b64_decode(encoded: str) -> bytes:
    return base64.b64decode(encoded.translate(DECODE_TRANS), validate=True)


def compute_so_custom_sign(payload_text: str, ts: str) -> str:
    raw = f"{payload_text}|{ts}|{SO_INTERNAL_SALT}".encode("utf-8")
    digest16 = md5_digest_custom(raw, init_a=TWEAKED_MD5_INIT_A)
    return custom_b64_encode(digest16)


class CustomSoApiHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/api/so/v1/items":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-So-Ts", "")
        client_token = self.headers.get("X-So-Token", "")
        length = int(self.headers.get("Content-Length", "0"))
        body_text = self.rfile.read(length).decode("utf-8")

        expected = compute_so_custom_sign(body_text, ts)
        if not (ts and hmac.compare_digest(expected, client_token)):
            self._send_json(403, {"error": "custom_so_mismatch"})
            return

        req = json.loads(body_text)
        page = int(req.get("page", 1))
        items = SO_ITEM_PAGES.get(page, SO_ITEM_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "items": items})


def post_so(opener: urllib.request.OpenerDirector, url: str, body_text: str, ts: str, token: str) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-So-Ts": ts,
            "X-So-Token": token,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    # 0. 验证纯 Python MD5 在标准魔数 0x67452301 下与 hashlib.md5 100% 字节一致
    probe = b"RFC1321-parity-check-2026"
    assert md5_digest_custom(probe, init_a=0x67452301) == hashlib.md5(probe).digest()
    assert custom_b64_decode(custom_b64_encode(probe)) == probe

    server = ThreadingHTTPServer(("127.0.0.1", 0), CustomSoApiHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/so/v1/items"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # 同时拉起 LocalMockRpcBridge 模拟黑盒 RPC / Unidbg 调用 libcustom_sign.so
    rpc_handlers = {
        "so_sign": lambda params: {"token": compute_so_custom_sign(str(params["payload"]), str(params["ts"]))}
    }

    try:
        with LocalMockRpcBridge(rpc_handlers) as rpc_bridge:
            ts = str(int(time.time()))
            p1_body = json.dumps({"page": 1, "scene": "SO魔改MD5与自定义Base64"}, ensure_ascii=False, separators=(",", ":"))
            raw_for_hash = f"{p1_body}|{ts}|{SO_INTERNAL_SALT}".encode("utf-8")

            # 1. 反例 1：标准 Base64 + 标准 hashlib.md5 -> HTTP 403
            std_token = base64.b64encode(hashlib.md5(raw_for_hash).digest()).decode("ascii")
            st_std, r_std = post_so(opener, api_url, p1_body, ts, std_token)
            assert st_std == 403 and r_std["error"] == "custom_so_mismatch"

            # 2. 反例 2：改了自定义 Base64 但仍用标准 hashlib.md5 -> HTTP 403
            half_token = custom_b64_encode(hashlib.md5(raw_for_hash).digest())
            st_half, r_half = post_so(opener, api_url, p1_body, ts, half_token)
            assert st_half == 403 and r_half["error"] == "custom_so_mismatch"

            # 3. 混合降维对拍：纯 Python 还原 == 黑盒 LocalMockRpcBridge 100% 字符相等
            py_token1 = compute_so_custom_sign(p1_body, ts)
            rpc_res1 = invoke_http_rpc(rpc_bridge.base_url, "so_sign", {"payload": p1_body, "ts": ts})
            rpc_token1 = rpc_res1["result"]["token"] if "result" in rpc_res1 else rpc_res1["token"]
            assert py_token1 == rpc_token1

            # 4. Page 1（纯 Python 精准还原）-> HTTP 200
            st_p1, r_p1 = post_so(opener, api_url, p1_body, ts, py_token1)
            assert st_p1 == 200 and r_p1["count"] == 3

            # 5. Page 2（黑盒 LocalMockRpcBridge 签名）-> HTTP 200
            p2_body = json.dumps({"page": 2, "scene": "黑盒RPC降维调用"}, ensure_ascii=False, separators=(",", ":"))
            rpc_res2 = invoke_http_rpc(rpc_bridge.base_url, "so_sign", {"payload": p2_body, "ts": ts})
            rpc_token2 = rpc_res2["result"]["token"] if "result" in rpc_res2 else rpc_res2["token"]
            st_p2, r_p2 = post_so(opener, api_url, p2_body, ts, rpc_token2)
            assert st_p2 == 200 and r_p2["count"] == 3

            print("[A23 Native SO Custom Base64 & Tweaked MD5 (0x13579bdf) Lab] PASS")
            print("  1. Standard RFC-1321 MD5 sanity == hashlib.md5: OK | Pure Python == Black-box RPC parity: 100% MATCH")
            print(f"  2. Traps: std b64+md5 -> HTTP {st_std} ({r_std['error']}); custom b64 + std md5 -> HTTP {st_half}")
            print(f"  3. Page 1 (Pure Python restored): HTTP {st_p1} | items={r_p1['count']} | first='{r_p1['items'][0]['title']}'")
            print(f"  4. Page 2 (LocalMockRpcBridge): HTTP {st_p2} | items={r_p2['count']} | first='{r_p2['items'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
