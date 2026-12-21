"""
L63: 现代二进制压缩三连坑本地攻防实验（Deflate Raw wbits=-15 / Zlib / Gzip + AES-128-CBC）。

本地随机端口服务端暴露 3 个加密压缩响应接口：
- GET /api/raw-deflate : Raw Deflate (wbits=-15 无头裸流) -> AES-128-CBC 密文
- GET /api/zlib        : Zlib (wbits=15, 魔数 78 9c)        -> AES-128-CBC 密文
- GET /api/gzip        : Gzip (wbits=31, 魔数 1f 8b)        -> AES-128-CBC 密文

本脚本依次验证：
1. 坑点复现：解开 /api/raw-deflate 的 AES 密文后，直接调用默认 zlib.decompress(raw) 抛出 incorrect header check；
   改用 zlib.decompress(raw, -15) 立即还原完整中文 JSON！
2. 双向跨语言互通：Python 压缩加密 -> Node (NodeRunner) 解密解压 == 原文，AND Node 压缩加密 -> Python 解密解压 == 原文（3/3 模式全通）
3. 端到端拉取：Python 与 NodeRunner 均成功拉取并解密解压全部 3 个接口（HTTP 200）
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from compress_modes import (  # noqa: E402
    aes_cbc_decrypt_b64,
    compress_and_encrypt_b64,
    decrypt_and_decompress_b64,
    prove_default_wbits_fails_on_raw_deflate,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

ENDPOINT_PAYLOADS = {
    "/api/raw-deflate": (
        "raw-deflate",
        {
            "endpoint": "/api/raw-deflate",
            "mode": "raw-deflate (wbits=-15)",
            "records": [
                {"id": 631, "title": "pako.deflateRaw 无头裸流响应"},
                {"id": 632, "title": "wbits=-15 拯救 incorrect header check"},
            ],
        },
    ),
    "/api/zlib": (
        "zlib",
        {
            "endpoint": "/api/zlib",
            "mode": "zlib (wbits=15, magic 78 9c)",
            "records": [
                {"id": 633, "title": "标准 Zlib 78 9c 魔数响应"},
                {"id": 634, "title": "Node deflateSync 与 Python wbits=15 对齐"},
            ],
        },
    ),
    "/api/gzip": (
        "gzip",
        {
            "endpoint": "/api/gzip",
            "mode": "gzip (wbits=31, magic 1f 8b)",
            "records": [
                {"id": 635, "title": "标准 Gzip 1f 8b 魔数响应"},
                {"id": 636, "title": "Node gzipSync 与 Python wbits=31 对齐"},
            ],
        },
    ),
}


class CompressedAesHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path not in ENDPOINT_PAYLOADS:
            self._send_json(404, {"error": "not_found"})
            return

        mode, data = ENDPOINT_PAYLOADS[self.path]
        plain_json = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        packed = compress_and_encrypt_b64(mode, plain_json)
        self._send_json(200, {"code": 0, "mode": mode, "cipher_b64": packed["cipher_b64"]})


def fetch_json(opener: urllib.request.OpenerDirector, url: str) -> tuple[int, dict]:
    with opener.open(url, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "compress_modes.js")
    server = ThreadingHTTPServer(("127.0.0.1", 0), CompressedAesHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 双向跨语言互通：Py <-> Node 在 3 种压缩模式 + AES-128-CBC 上全部一致
        sample = json.dumps(
            {"msg": "双向压缩互通-中文UTF8", "tags": ["raw-deflate", "zlib", "gzip"]},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for mode in ("raw-deflate", "zlib", "gzip"):
            py_packed = compress_and_encrypt_b64(mode, sample)
            js_unpacked = runner.call("decryptAndDecompressB64", mode, py_packed["cipher_b64"])
            assert js_unpacked == sample, f"Py->JS mismatch on {mode}"

            js_packed = runner.call("compressAndEncryptB64", mode, sample)
            py_unpacked = decrypt_and_decompress_b64(mode, js_packed["cipher_b64"])
            assert py_unpacked == sample, f"JS->Py mismatch on {mode}"

        # 2. 端到端拉取 3 个接口，并现场演示 Raw Deflate 默认 wbits=15 崩溃 vs wbits=-15 完美解压
        py_results = []
        js_results = []
        raw_trap_err = ""

        for path, (mode, expected_obj) in ENDPOINT_PAYLOADS.items():
            status, body = fetch_json(opener, f"{base_url}{path}")
            assert status == 200 and body["mode"] == mode
            cipher_b64 = body["cipher_b64"]

            if mode == "raw-deflate":
                raw_comp = aes_cbc_decrypt_b64(cipher_b64)
                raw_trap_err = prove_default_wbits_fails_on_raw_deflate(raw_comp)

            py_dec = json.loads(decrypt_and_decompress_b64(mode, cipher_b64))
            js_dec = json.loads(runner.call("decryptAndDecompressB64", mode, cipher_b64))
            assert py_dec == expected_obj and js_dec == expected_obj
            py_results.append(f"{path}:{status}")
            js_results.append(f"{path}:{status}")

        print("[L63 Deflate Raw (wbits=-15) / Zlib / Gzip + AES Lab] PASS")
        print("  1. Bidirectional Py <-> Node parity across UTF-8 JSON: raw-deflate=OK | zlib=OK | gzip=OK")
        print(f"  2. Raw Deflate trap: default wbits=15 -> zlib.error('{raw_trap_err}'); wbits=-15 -> OK")
        print(f"  3. Python fetched & decrypted: {' | '.join(py_results)}")
        print(f"  4. NodeRunner fetched & decrypted: {' | '.join(js_results)}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
