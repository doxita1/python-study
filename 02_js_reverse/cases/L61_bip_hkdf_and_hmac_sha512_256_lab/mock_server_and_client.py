"""
L61: 64 位神秘哈希排坑本地攻防实验（SHA3-256 / HMAC-SHA3-256 & BLAKE2s-256）。

本地随机端口服务端（POST /api/v1/quotes）同时校验两个 64 位十六进制请求头：
- X-Blake2-Digest : BLAKE2s-256(body_utf8)
- X-Sha3-Sign     : HMAC-SHA3-256(secret, METHOD\nPATH\nTIMESTAMP\nX-Blake2-Digest)

本脚本依次验证：
1. 中文 UTF-8 JSON 上 Python stdlib == Node v24 内置 crypto 在 SHA3-256 / HMAC-SHA3-256 / BLAKE2s-256 100% 字节一致
2. 反例 1：把同样是 64 位的标准 HMAC-SHA256 放进 X-Sha3-Sign -> 服务端拦截（HTTP 403 invalid_modern_hash）
3. 反例 2：把同样是 64 位的标准 SHA-256 放进 X-Blake2-Digest -> 服务端拦截（HTTP 403 invalid_modern_hash）
4. 真请求拉取：Page 1 由 Python 签名（HTTP 200），Page 2 由 NodeRunner 签名（HTTP 200）
"""

from __future__ import annotations

import hashlib
import hmac
import json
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
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from modern_hash import (  # noqa: E402
    bad_standard_hmac_sha256_hex,
    sign_modern_request,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

QUOTE_PAGES = {
    1: [
        {"code": "AU9999", "name": "SHA3-256 实时行情凭证", "price": 582.40},
        {"code": "AG9999", "name": "BLAKE2s-256 正文摘要校验", "price": 7.42},
        {"code": "CU2606", "name": "四类 64 位哈希速辨指南", "price": 76850.0},
    ],
    2: [
        {"code": "AL2606", "name": "Node v24 原生 sha3-256 对齐", "price": 20340.0},
        {"code": "ZN2606", "name": "Node v24 原生 blake2s256 对齐", "price": 24180.0},
        {"code": "NI2606", "name": "Keccak 与 NIST SHA3 差异辨析", "price": 134500.0},
    ],
}


class ModernHashHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v1/quotes":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-Timestamp", "")
        client_blake2 = self.headers.get("X-Blake2-Digest", "")
        client_sha3 = self.headers.get("X-Sha3-Sign", "")
        length = int(self.headers.get("Content-Length", "0"))
        body_text = self.rfile.read(length).decode("utf-8")

        expected = sign_modern_request("POST", self.path, ts, body_text)
        ok_blake2 = hmac.compare_digest(expected["blake2_digest"], client_blake2)
        ok_sha3 = hmac.compare_digest(expected["sha3_sign"], client_sha3)
        if not (ts and ok_blake2 and ok_sha3):
            self._send_json(403, {"error": "invalid_modern_hash"})
            return

        req_obj = json.loads(body_text)
        page = int(req_obj.get("page", 1))
        items = QUOTE_PAGES.get(page, QUOTE_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "quotes": items})


def post_quotes(
    opener: urllib.request.OpenerDirector,
    url: str,
    body_text: str,
    ts: str,
    blake2_digest: str,
    sha3_sign: str,
) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Timestamp": ts,
            "X-Blake2-Digest": blake2_digest,
            "X-Sha3-Sign": sha3_sign,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "modern_hash.js")
    server = ThreadingHTTPServer(("127.0.0.1", 0), ModernHashHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v1/quotes"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        p1_body = json.dumps({"page": 1, "market": "上海期货-中文UTF8"}, ensure_ascii=False, separators=(",", ":"))

        # 1. Python stdlib == Node v24 built-in crypto 100% 字节一致性验证
        py_sig = sign_modern_request("POST", "/api/v1/quotes", ts, p1_body)
        js_sig = runner.call(
            "signModernRequest",
            {"method": "POST", "path": "/api/v1/quotes", "timestamp": ts, "body_text": p1_body},
        )
        assert py_sig["sha3_body_hash"] == js_sig["sha3_body_hash"]
        assert py_sig["blake2_digest"] == js_sig["blake2_digest"]
        assert py_sig["sha3_sign"] == js_sig["sha3_sign"]

        # 2. 反例 1：误用同样 64 位的标准 HMAC-SHA256 -> HTTP 403 invalid_modern_hash
        canonical = f"POST\n/api/v1/quotes\n{ts}\n{py_sig['blake2_digest']}"
        wrong_hmac_sha256 = bad_standard_hmac_sha256_hex(canonical)
        assert len(wrong_hmac_sha256) == 64
        st_bad1, r_bad1 = post_quotes(opener, api_url, p1_body, ts, py_sig["blake2_digest"], wrong_hmac_sha256)
        assert st_bad1 == 403 and r_bad1["error"] == "invalid_modern_hash"

        # 3. 反例 2：误用同样 64 位的标准 SHA-256 冒充 BLAKE2s-256 -> HTTP 403 invalid_modern_hash
        wrong_sha256_body = hashlib.sha256(p1_body.encode("utf-8")).hexdigest()
        st_bad2, r_bad2 = post_quotes(opener, api_url, p1_body, ts, wrong_sha256_body, py_sig["sha3_sign"])
        assert st_bad2 == 403 and r_bad2["error"] == "invalid_modern_hash"

        # 4. Page 1（Python 签名）-> HTTP 200
        st_p1, r_p1 = post_quotes(opener, api_url, p1_body, ts, py_sig["blake2_digest"], py_sig["sha3_sign"])
        assert st_p1 == 200 and r_p1["count"] == 3

        # 5. Page 2（NodeRunner 签名）-> HTTP 200
        p2_body = json.dumps({"page": 2, "market": "大宗商品-Node"}, ensure_ascii=False, separators=(",", ":"))
        js_p2 = runner.call(
            "signModernRequest",
            {"method": "POST", "path": "/api/v1/quotes", "timestamp": ts, "body_text": p2_body},
        )
        st_p2, r_p2 = post_quotes(opener, api_url, p2_body, ts, js_p2["blake2_digest"], js_p2["sha3_sign"])
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[L61 SHA3-256 / HMAC-SHA3-256 & BLAKE2s-256 Lab] PASS")
        print("  1. Python stdlib == Node v24 crypto parity (UTF-8 JSON): SHA3-256=MATCH | HMAC-SHA3-256=MATCH | BLAKE2s-256=MATCH")
        print(f"  2. 64-hex traps: HMAC-SHA256 -> HTTP {st_bad1} ({r_bad1['error']}); SHA256 digest -> HTTP {st_bad2} ({r_bad2['error']})")
        print(f"  3. Page 1 (Python signed): HTTP {st_p1} | quotes={r_p1['count']} | first='{r_p1['quotes'][0]['name']}'")
        print(f"  4. Page 2 (NodeRunner signed): HTTP {st_p2} | quotes={r_p2['count']} | first='{r_p2['quotes'][0]['name']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
