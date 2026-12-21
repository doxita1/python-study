"""
L53: 冷门对称加密排坑本地攻防实验（AES-128-CFB-128 / AES-128-OFB / AES-128-CBC + ZeroPadding）。

本地随机端口运行 3 个密文接口：
- POST /api/cfb       : 严格要求 AES-128-CFB (segment_size=128) 加密 JSON 请求体，返回同模式加密响应
- POST /api/ofb       : 严格要求 AES-128-OFB 加密 JSON 请求体，返回同模式加密响应
- POST /api/cbc-zero  : 严格要求 AES-128-CBC + ZeroPadding 加密 JSON 请求体，返回同模式加密响应

本脚本依次验证：
1. 三大模式（CFB-128 / OFB / CBC+ZeroPadding）在中文 UTF-8 JSON 上 Python == Node (CryptoJS) 100% 逐字节相同
2. 坑点 1（CFB 默认 segment_size=8）：发往 /api/cfb -> 服务端解密乱码直接拒绝（HTTP 403）
3. 坑点 2（ZeroPadding 误用 pkcs7 unpad）：本地触发 ValueError('Padding is incorrect.')；正确 rstrip(b'\\x00') 完美还原中文 JSON
4. 全链路联调：Python 与 Node (NodeRunner) 分别请求 /api/cfb、/api/ofb、/api/cbc-zero -> 全部 HTTP 200 并成功解密响应！
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from aes_modes_zero import (  # noqa: E402
    decrypt_cbc_zero_hex,
    decrypt_cfb128_hex,
    decrypt_ofb_hex,
    encrypt_cbc_zero_hex,
    encrypt_cfb8_bad_hex,
    encrypt_cfb128_hex,
    encrypt_ofb_hex,
    prove_pkcs7_unpad_fails_on_zero_padding,
)
from toolkit.node_runner import NodeRunner  # noqa: E402


MODE_CODECS = {
    "/api/cfb": ("AES-128-CFB-128", decrypt_cfb128_hex, encrypt_cfb128_hex),
    "/api/ofb": ("AES-128-OFB", decrypt_ofb_hex, encrypt_ofb_hex),
    "/api/cbc-zero": ("AES-128-CBC-ZeroPadding", decrypt_cbc_zero_hex, encrypt_cbc_zero_hex),
}


class AesModesHandler(BaseHTTPRequestHandler):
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
        if self.path not in MODE_CODECS:
            self._send_json(404, {"error": "not_found"})
            return

        mode_name, dec_fn, enc_fn = MODE_CODECS[self.path]
        length = int(self.headers.get("Content-Length", "0"))
        try:
            req_envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            cipher_hex = str(req_envelope.get("cipher_hex", ""))
            plain_text = dec_fn(cipher_hex)
            payload = json.loads(plain_text)
            if not isinstance(payload, dict) or "query" not in payload:
                raise ValueError("missing query field")
        except Exception:
            self._send_json(
                403,
                {"error": "decrypt_or_padding_mismatch", "expected_mode": mode_name},
            )
            return

        resp_plain = json.dumps(
            {
                "mode": mode_name,
                "client": payload.get("client", "unknown"),
                "query": payload["query"],
                "records": [
                    {"sku": f"{mode_name}-01", "name": f"{payload['query']}（已验证）", "stock": 42},
                    {"sku": f"{mode_name}-02", "name": "跨语言零误差密文通道", "stock": 18},
                ],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        self._send_json(200, {"code": 0, "cipher_hex": enc_fn(resp_plain)})


def post_cipher(
    opener: urllib.request.OpenerDirector, url: str, cipher_hex: str
) -> tuple[int, dict]:
    data = json.dumps({"cipher_hex": cipher_hex}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "aes_modes_zero.js")
    server = ThreadingHTTPServer(("127.0.0.1", 0), AesModesHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 三种模式在中文 UTF-8 JSON 上 Python == Node (CryptoJS) 100% 字节一致性验证
        sample_json = json.dumps(
            {"client": "parity", "query": "冷门AES模式-中文UTF8测试", "page": 1},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        py_cfb = encrypt_cfb128_hex(sample_json)
        py_ofb = encrypt_ofb_hex(sample_json)
        py_zero = encrypt_cbc_zero_hex(sample_json)
        js_all = runner.call("encryptAllModes", sample_json)

        assert py_cfb == js_all["cfb_hex"], "AES-128-CFB (segment_size=128) parity mismatch!"
        assert py_ofb == js_all["ofb_hex"], "AES-128-OFB parity mismatch!"
        assert py_zero == js_all["cbc_zero_hex"], "AES-128-CBC + ZeroPadding parity mismatch!"

        # 2. 坑点 1：pycryptodome 默认 segment_size=8 与 CryptoJS 字节不同，请求 /api/cfb 被服务端拒绝（HTTP 403）
        bad_cfb8 = encrypt_cfb8_bad_hex(sample_json)
        assert bad_cfb8 != py_cfb
        st_bad_cfb, r_bad_cfb = post_cipher(opener, f"{base_url}/api/cfb", bad_cfb8)
        assert st_bad_cfb == 403 and r_bad_cfb["error"] == "decrypt_or_padding_mismatch"

        # 3. 坑点 2：对 CryptoJS ZeroPadding 密文调用标准 pkcs7 unpad 必然抛出 ValueError
        pkcs7_err = prove_pkcs7_unpad_fails_on_zero_padding(js_all["cbc_zero_hex"])
        assert decrypt_cbc_zero_hex(js_all["cbc_zero_hex"]) == sample_json

        # 4. 全链路联调：Python 与 NodeRunner 分别打通 3 个加密端点并双向解密响应
        py_ok = []
        js_ok = []
        endpoints = [
            ("/api/cfb", encrypt_cfb128_hex, decrypt_cfb128_hex, "encryptCfbHex", "decryptCfbHex"),
            ("/api/ofb", encrypt_ofb_hex, decrypt_ofb_hex, "encryptOfbHex", "decryptOfbHex"),
            ("/api/cbc-zero", encrypt_cbc_zero_hex, decrypt_cbc_zero_hex, "encryptCbcZeroHex", "decryptCbcZeroHex"),
        ]

        for path, py_enc, py_dec, js_enc_name, js_dec_name in endpoints:
            py_req = json.dumps({"client": "python", "query": f"Py请求{path}"}, ensure_ascii=False, separators=(",", ":"))
            st1, body1 = post_cipher(opener, f"{base_url}{path}", py_enc(py_req))
            assert st1 == 200
            resp1 = json.loads(py_dec(body1["cipher_hex"]))
            assert resp1["client"] == "python" and len(resp1["records"]) == 2
            py_ok.append(f"{path}:{st1}")

            js_req = json.dumps({"client": "node", "query": f"Node请求{path}"}, ensure_ascii=False, separators=(",", ":"))
            js_cipher = runner.call(js_enc_name, js_req)
            st2, body2 = post_cipher(opener, f"{base_url}{path}", js_cipher)
            assert st2 == 200
            resp2 = json.loads(runner.call(js_dec_name, body2["cipher_hex"]))
            assert resp2["client"] == "node" and len(resp2["records"]) == 2
            js_ok.append(f"{path}:{st2}")

        print("[L53 AES-128-CFB-128 / OFB / ZeroPadding Lab] PASS")
        print("  1. Python == Node (CryptoJS) parity on UTF-8 Chinese JSON: CFB-128=MATCH | OFB=MATCH | CBC+ZeroPadding=MATCH")
        print(f"  2. Trap 1 (CFB default segment_size=8): rejected with HTTP {st_bad_cfb} ({r_bad_cfb['error']})")
        print(f"  3. Trap 2 (ZeroPadding -> pkcs7 unpad): trapped ValueError('{pkcs7_err}'), manual ZeroPadding OK")
        print(f"  4. Python live endpoints: {' | '.join(py_ok)}")
        print(f"  5. NodeRunner live endpoints: {' | '.join(js_ok)}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
