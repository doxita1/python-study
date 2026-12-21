"""
L56: RFC 7516 5 段式 JWE (RSA-OAEP-256 + A256GCM) 双向互通本地实战。

本地随机端口服务端提供：
1. GET  /api/jwks        -> 下发服务端 2048-bit RSA 公钥（标准 RFC 7517 JWKS）
2. POST /api/jwe/orders  -> 接收 5 段式 JWE 密文请求，校验 RSA-OAEP-256 解包 CEK 与 AES-256-GCM AAD 完整性后返回业务订单

本脚本依次验证：
- 双向 RFC 7516 互通：Python 加密 -> Node 解密 == 原文，AND Node 加密 -> Python 解密 == 原文
- AAD 完整性防篡改：仅修改 JWE 第 1 段 Protected Header -> 服务端拦截并返回 HTTP 403 (invalid_jwe_aad)
- 端到端拉取：拉取 /api/jwks 后，Page 1 由 Python 封装 JWE 请求（HTTP 200），Page 2 由 NodeRunner 封装 JWE 请求（HTTP 200）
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

from jwe_compact import (  # noqa: E402
    JweAadError,
    JweFormatError,
    b64url_encode,
    decrypt_jwe_compact,
    encrypt_jwe_compact,
    generate_rsa_jwk_pair,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

ORDER_PAGES = {
    1: [
        {"order_no": "JWE-101", "item": "企业级 JWE 五段式密文令牌", "amount": 256.0},
        {"order_no": "JWE-102", "item": "RSA-OAEP-256 密钥包裹", "amount": 128.0},
        {"order_no": "JWE-103", "item": "A256GCM Protected Header AAD", "amount": 512.0},
    ],
    2: [
        {"order_no": "JWE-201", "item": "NodeRunner 跨语言 JWE 互通", "amount": 199.0},
        {"order_no": "JWE-202", "item": "JWKS 公钥动态拉取演练", "amount": 88.0},
        {"order_no": "JWE-203", "item": "RFC 7516 防篡改认证标签", "amount": 320.0},
    ],
}


def make_handler(keypair: dict):
    class JweServerHandler(BaseHTTPRequestHandler):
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
            if self.path == "/api/jwks":
                self._send_json(200, {"keys": [keypair["jwk_public"]]})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/api/jwe/orders":
                self._send_json(404, {"error": "not_found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                jwe_token = str(body.get("jwe", ""))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            try:
                header, plain_text = decrypt_jwe_compact(jwe_token, keypair["private_pem"])
            except JweFormatError as exc:
                self._send_json(400, {"error": "invalid_jwe_format", "detail": str(exc)})
                return
            except JweAadError as exc:
                self._send_json(403, {"error": "invalid_jwe_aad", "detail": str(exc)})
                return

            req_obj = json.loads(plain_text)
            page = int(req_obj.get("page", 1))
            items = ORDER_PAGES.get(page, ORDER_PAGES[1])
            self._send_json(
                200,
                {
                    "code": 0,
                    "alg": header["alg"],
                    "enc": header["enc"],
                    "page": page,
                    "count": len(items),
                    "orders": items,
                },
            )

    return JweServerHandler


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "jwe_compact.js")
    keypair = generate_rsa_jwk_pair(kid="demo-rsa-2026")
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(keypair))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 从 /api/jwks 获取服务端公开 JWK 公钥
        st_jwks, jwks = http_json(opener, "GET", f"{base_url}/api/jwks")
        assert st_jwks == 200 and len(jwks["keys"]) == 1
        pub_jwk = jwks["keys"][0]

        # 2. 双向 RFC 7516 互通验证：Py 加密 -> Node 解密 & Node 加密 -> Py 解密
        msg_py2js = json.dumps({"dir": "py->js", "note": "中文载荷JWE互通测试"}, ensure_ascii=False, separators=(",", ":"))
        jwe_from_py = encrypt_jwe_compact(msg_py2js, pub_jwk, pub_jwk["kid"])
        assert len(jwe_from_py.split(".")) == 5
        dec_by_js = runner.call("decryptJweCompact", jwe_from_py, keypair["private_pem"])
        assert dec_by_js["plaintext"] == msg_py2js

        msg_js2py = json.dumps({"dir": "js->py", "note": "Node生成JWE由Python解开"}, ensure_ascii=False, separators=(",", ":"))
        jwe_from_js = runner.call("encryptJweCompact", msg_js2py, pub_jwk, pub_jwk["kid"])
        assert len(jwe_from_js.split(".")) == 5
        _, dec_by_py = decrypt_jwe_compact(jwe_from_js, keypair["private_pem"])
        assert dec_by_py == msg_js2py

        # 3. 篡改第 1 段 Protected Header -> 破坏 AES-GCM AAD 认证 -> HTTP 403 invalid_jwe_aad
        parts = jwe_from_py.split(".")
        tampered_hdr = b64url_encode(
            json.dumps({"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "evil-kid"}, separators=(",", ":")).encode("utf-8")
        )
        tampered_jwe = ".".join([tampered_hdr, *parts[1:]])
        st_tamper, r_tamper = http_json(opener, "POST", f"{base_url}/api/jwe/orders", {"jwe": tampered_jwe})
        assert st_tamper == 403 and r_tamper.get("error") == "invalid_jwe_aad"

        # 4. Page 1（Python 封装 5 段式 JWE）-> HTTP 200
        p1_plain = json.dumps({"page": 1, "client": "python"}, separators=(",", ":"))
        p1_jwe = encrypt_jwe_compact(p1_plain, pub_jwk, pub_jwk["kid"])
        st_p1, r_p1 = http_json(opener, "POST", f"{base_url}/api/jwe/orders", {"jwe": p1_jwe})
        assert st_p1 == 200 and r_p1["count"] == 3

        # 5. Page 2（NodeRunner 封装 5 段式 JWE）-> HTTP 200
        p2_plain = json.dumps({"page": 2, "client": "node"}, separators=(",", ":"))
        p2_jwe = runner.call("encryptJweCompact", p2_plain, pub_jwk, pub_jwk["kid"])
        st_p2, r_p2 = http_json(opener, "POST", f"{base_url}/api/jwe/orders", {"jwe": p2_jwe})
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[L56 RFC 7516 5-Segment JWE (RSA-OAEP-256 + A256GCM) Lab] PASS")
        print("  1. Bidirectional RFC 7516 parity: Py->JS decrypt=OK | JS->Py decrypt=OK (5 segments)")
        print(f"  2. Protected Header AAD tamper check: HTTP {st_tamper} ({r_tamper['error']})")
        print(f"  3. Page 1 (Python JWE): HTTP {st_p1} | orders={r_p1['count']} | first='{r_p1['orders'][0]['item']}'")
        print(f"  4. Page 2 (NodeRunner JWE): HTTP {st_p2} | orders={r_p2['count']} | first='{r_p2['orders'][0]['item']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
