"""
L52: Ed25519 确定性非对称签名双向零误差实战。

本地随机端口运行 Detached Ed25519 验签服务端（POST /api/v1/ledger），依次验证：
1. 相同 PKCS#8 密钥 + 相同规范待签串：Python 与 Node (NodeRunner) 产出的 64 字节签名 100% 逐字节完全一致（确定性，区别于 ECDSA 每次随机）
2. 双向交叉验签：Python 公钥验 Node 签名 == True，Node 公钥验 Python 签名 == True
3. 篡改拦截：签完名后改动 1 个请求体字符 -> 服务端拒绝（HTTP 403）
4. 真请求拉取：Page 1 由纯 Python 签名请求（HTTP 200），Page 2 由 NodeRunner 签名请求（HTTP 200）
"""

from __future__ import annotations

import json
import secrets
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

from ed25519_sign import (  # noqa: E402
    RFC8032_DEMO_SEED_HEX,
    build_canonical_string,
    keypair_from_seed_hex,
    sign_api_request,
    verify_message_hex,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

LEDGER_PAGES = {
    1: [
        {"tx_id": "ED-101", "item": "Ed25519 确定性签发凭证", "amount": 120.5},
        {"tx_id": "ED-102", "item": "RFC 8032 测试向量对齐", "amount": 88.0},
        {"tx_id": "ED-103", "item": "Detached Header 验签通道", "amount": 64.0},
    ],
    2: [
        {"tx_id": "ED-201", "item": "NodeRunner 跨语言零误差调用", "amount": 156.0},
        {"tx_id": "ED-202", "item": "SPKI 公钥防篡改核验", "amount": 42.0},
        {"tx_id": "ED-203", "item": "无 DER/P1363 坑点体验", "amount": 99.9},
    ],
}


def make_handler(public_pem: str):
    seen_nonces: set[str] = set()
    lock = threading.Lock()

    class Ed25519LedgerHandler(BaseHTTPRequestHandler):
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
            if self.path != "/api/v1/ledger":
                self._send_json(404, {"error": "not_found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            ts = self.headers.get("X-Timestamp", "")
            nonce = self.headers.get("X-Nonce", "")
            sig_hex = self.headers.get("X-Ed25519-Sig", "")

            if not ts or not nonce or not sig_hex:
                self._send_json(403, {"error": "missing_signature_headers"})
                return

            canonical, _ = build_canonical_string("POST", self.path, ts, nonce, raw_body)
            if not verify_message_hex(canonical, sig_hex, public_pem):
                self._send_json(403, {"error": "invalid_ed25519_signature"})
                return

            with lock:
                if nonce in seen_nonces:
                    self._send_json(403, {"error": "replay_nonce_detected"})
                    return
                seen_nonces.add(nonce)

            req_obj = json.loads(raw_body)
            page = int(req_obj.get("page", 1))
            items = LEDGER_PAGES.get(page, LEDGER_PAGES[1])
            self._send_json(200, {"code": 0, "page": page, "count": len(items), "items": items})

    return Ed25519LedgerHandler


def post_signed(
    opener: urllib.request.OpenerDirector,
    url: str,
    body_text: str,
    ts: str,
    nonce: str,
    sig_hex: str,
) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Timestamp": ts,
            "X-Nonce": nonce,
            "X-Ed25519-Sig": sig_hex,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "ed25519_sign.js")
    py_kp = keypair_from_seed_hex(RFC8032_DEMO_SEED_HEX)
    js_kp = runner.call("keypairFromSeedHex", RFC8032_DEMO_SEED_HEX)
    assert py_kp["public_raw_hex"] == js_kp["public_raw_hex"], "Public key derivation mismatch!"

    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(py_kp["public_pem"]))
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v1/ledger"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 确定性字节级一致性验证：同一条请求 Python 与 Node 产出完全相同的 64 字节签名
        sample_ts = str(int(time.time()))
        sample_nonce = "parity_fixed_nonce_01"
        sample_body = json.dumps({"page": 1, "currency": "CNY", "note": "确定性签名对齐"}, ensure_ascii=False, separators=(",", ":"))

        py_signed = sign_api_request("POST", "/api/v1/ledger", sample_ts, sample_nonce, sample_body, py_kp["private_pem"])
        js_signed = runner.call(
            "signApiRequest",
            {
                "method": "POST",
                "path": "/api/v1/ledger",
                "timestamp": sample_ts,
                "nonce": sample_nonce,
                "body_text": sample_body,
                "private_pem": js_kp["private_pem"],
            },
        )
        assert py_signed["signature_hex"] == js_signed["signature_hex"], "Deterministic Ed25519 parity FAILED!"
        assert py_signed["sig_bytes"] == 64

        # 2. 双向交叉验签（Python 公钥验 Node 签名 & Node 公钥验 Python 签名）
        py_verifies_js = verify_message_hex(str(py_signed["canonical"]), str(js_signed["signature_hex"]), py_kp["public_pem"])
        js_verifies_py = runner.call(
            "verifyMessageHex",
            str(js_signed["canonical"]),
            str(py_signed["signature_hex"]),
            js_kp["public_pem"],
        )
        assert py_verifies_js is True and js_verifies_py is True

        # 3. 篡改请求体测试 -> 服务端严格拒绝（HTTP 403）
        tampered_body = sample_body.replace('"page":1', '"page":9')
        st_tamper, r_tamper = post_signed(
            opener, api_url, tampered_body, sample_ts, sample_nonce, str(py_signed["signature_hex"])
        )
        assert st_tamper == 403 and r_tamper.get("error") == "invalid_ed25519_signature"

        # 4. Page 1：纯 Python 签名请求 -> HTTP 200
        p1_ts = str(int(time.time()))
        p1_nonce = f"py_{secrets.token_hex(6)}"
        p1_body = json.dumps({"page": 1, "client": "python"}, separators=(",", ":"))
        p1_sig = sign_api_request("POST", "/api/v1/ledger", p1_ts, p1_nonce, p1_body, py_kp["private_pem"])
        st_p1, r_p1 = post_signed(opener, api_url, p1_body, p1_ts, p1_nonce, str(p1_sig["signature_hex"]))
        assert st_p1 == 200 and r_p1["count"] == 3

        # 5. Page 2：NodeRunner 签名请求 -> HTTP 200
        p2_ts = str(int(time.time()))
        p2_nonce = f"js_{secrets.token_hex(6)}"
        p2_body = json.dumps({"page": 2, "client": "node"}, separators=(",", ":"))
        p2_sig = runner.call(
            "signApiRequest",
            {
                "method": "POST",
                "path": "/api/v1/ledger",
                "timestamp": p2_ts,
                "nonce": p2_nonce,
                "body_text": p2_body,
                "private_pem": js_kp["private_pem"],
            },
        )
        st_p2, r_p2 = post_signed(opener, api_url, p2_body, p2_ts, p2_nonce, str(p2_sig["signature_hex"]))
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[L52 Ed25519 Deterministic Detached Signature Lab] PASS")
        print(f"  1. Python == Node 64-byte deterministic parity: 100% EXACT MATCH (sig_bytes={py_signed['sig_bytes']})")
        print(f"  2. Cross-verify: Py->JS={py_verifies_js} | JS->Py={js_verifies_py}")
        print(f"  3. Tampered body check: HTTP {st_tamper} ({r_tamper['error']})")
        print(f"  4. Page 1 (Python signed): HTTP {st_p1} | items={r_p1['count']} | first='{r_p1['items'][0]['item']}'")
        print(f"  5. Page 2 (NodeRunner signed): HTTP {st_p2} | items={r_p2['count']} | first='{r_p2['items'][0]['item']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
