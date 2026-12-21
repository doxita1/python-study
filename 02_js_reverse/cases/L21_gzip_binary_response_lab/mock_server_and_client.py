"""
L21 实战验证脚本：本地双模式二进制响应靶场（AES(Gzip 1f 8b) 与 Zlib(78 9c) 包 AES）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L21_gzip_binary_response_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 跨语言双向互通验算：Python 编码 -> Node 解码，且 Node 编码 -> Python 解码，双模式 100% 一致；
    2. 模拟新手高频踩坑：对 AES 解密后的 `1f 8b` 字节流直接 `.decode("utf-8")` -> 实证抛出 `UnicodeDecodeError`；
    3. 启动本地双接口靶场：
       - `GET /api/binary/enc-gzip` -> 返回 `application/octet-stream`（`IV(16B) + AES(gzip(json))`）；
       - `GET /api/binary/b64-zlib` -> 返回 JSON（`Base64(zlib(AES(json)))`）；
    4. 按魔数头（`1f 8b` / `78 9c`）正确排序解密与解压，双接口均 HTTP 200 完整还原业务数据！
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from binary_codec import (
    decode_b64_zlib,
    decode_enc_gzip,
    encode_b64_zlib,
    encode_enc_gzip,
)
from toolkit.node_runner import NodeRunner

CODEC_JS = CASE_DIR / "binary_codec.js"

MOCK_A_DATA: dict[str, Any] = {
    "endpoint": "enc-gzip",
    "items": [
        {"id": "GZ-01", "title": "先 Gzip 压缩再 AES 加密（application/octet-stream）", "qty": 120},
        {"id": "GZ-02", "title": "解密后首两字节必为 1f 8b，不可直接 UTF-8 解码", "qty": 85},
    ],
}

MOCK_B_DATA: dict[str, Any] = {
    "endpoint": "b64-zlib",
    "items": [
        {"id": "ZL-01", "title": "先 AES 加密再 Zlib 压缩（Base64 包装 JSON）", "qty": 64},
        {"id": "ZL-02", "title": "Base64 解码首两字节为 78 9c，必须先 inflate 再 AES 解密", "qty": 42},
    ],
}


class _BinaryApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/api/binary/enc-gzip":
            raw = encode_enc_gzip(MOCK_A_DATA, iv=bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90"))
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/api/binary/b64-zlib":
            payload_b64 = encode_b64_zlib(MOCK_B_DATA)
            raw = json.dumps({"code": 0, "payload": payload_b64}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        self.send_response(404)
        self.end_headers()


def _get_raw(url: str) -> tuple[int, str, bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    node = NodeRunner(CODEC_JS)

    # 1) 双向跨语言互通校验（Py <-> Node）
    py_a_raw = encode_enc_gzip(MOCK_A_DATA)
    node_dec_a = node.call("decodeEncGzip", base64.b64encode(py_a_raw).decode("ascii"))
    assert node_dec_a["data"] == MOCK_A_DATA and node_dec_a["magic_hex"] == "1f8b"

    node_enc_a = node.call("encodeEncGzip", MOCK_A_DATA)
    py_dec_a = decode_enc_gzip(base64.b64decode(node_enc_a["raw_b64"]))
    assert py_dec_a["data"] == MOCK_A_DATA and py_dec_a["magic_hex"] == "1f8b"

    py_b_b64 = encode_b64_zlib(MOCK_B_DATA)
    node_dec_b = node.call("decodeB64Zlib", py_b_b64)
    assert node_dec_b["data"] == MOCK_B_DATA and node_dec_b["magic_hex"] == "789c"

    node_enc_b = node.call("encodeB64Zlib", MOCK_B_DATA)
    py_dec_b = decode_b64_zlib(node_enc_b["payload"])
    assert py_dec_b["data"] == MOCK_B_DATA and py_dec_b["magic_hex"] == "789c"

    # 2) 启动本地双模式二进制接口靶场
    server = ThreadingHTTPServer(("127.0.0.1", 0), _BinaryApiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 通道 A：application/octet-stream -> 拆 16B IV -> AES 解密 -> 抓 1f 8b 魔数 -> gunzip
        status_a, ctype_a, raw_a = _get_raw(f"{base_url}/api/binary/enc-gzip")
        assert status_a == 200 and "octet-stream" in ctype_a
        decoded_a = decode_enc_gzip(raw_a)

        # 实证新手坑：对解密后的 Gzip 字节直接 .decode("utf-8") 必然报错
        utf8_failed_as_expected = False
        try:
            decoded_a["decrypted_bytes"].decode("utf-8")
        except UnicodeDecodeError:
            utf8_failed_as_expected = True
        assert utf8_failed_as_expected, "预期对 1f 8b 字节直接 UTF-8 解码会抛出 UnicodeDecodeError！"
        assert decoded_a["data"] == MOCK_A_DATA

        # 通道 B：Base64 JSON -> 抓 78 9c 魔数 -> 先 zlib 解压 -> 再 AES 解密
        status_b, _, raw_b = _get_raw(f"{base_url}/api/binary/b64-zlib")
        assert status_b == 200
        wrapper_b = json.loads(raw_b.decode("utf-8"))
        decoded_b = decode_b64_zlib(wrapper_b["payload"])
        assert decoded_b["data"] == MOCK_B_DATA

        print("[L21 二进制响应与压缩嵌套逆向 | AES + Gzip(1f 8b) / Zlib(78 9c)] PASS")
        print("  跨语言互验     : Py <-> Node 双向加密/压缩/解密/解压 100% 一致")
        print(
            f"  通道 A (先压后加): HTTP {status_a} ({ctype_a}, {len(raw_a)}B) | "
            f"解密魔数={decoded_a['magic_hex']} ({decoded_a['magic_label']}) | 直接UTF-8报错=True"
        )
        print(
            f"  通道 B (先加后压): HTTP {status_b} (Base64包装) | "
            f"外层魔数={decoded_b['magic_hex']} ({decoded_b['magic_label']}) | 解压后AES块={decoded_b['ct_len']}B"
        )
        print(
            f"  还原数据校验   : 通道A {len(decoded_a['data']['items'])} 条 ({decoded_a['data']['items'][0]['id']}) | "
            f"通道B {len(decoded_b['data']['items'])} 条 ({decoded_b['data']['items'][0]['id']})"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
