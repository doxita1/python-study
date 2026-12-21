"""
L27 实战验证脚本：企业级双向信封加密靶场（RSA-OAEP-SHA256 + AES-256-GCM 请求与响应双加密）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 服务端启动时动态生成 2048 位 RSA 密钥对，暴露 `GET /api/pubkey` 与 `POST /api/secure/orders`；
    2. 跨语言双向互通验算：Node `crypto` 与 Python `pycryptodome` 双向解包 OAEP-SHA256 + AES-256-GCM 100% 一致；
    3. 负向验证：错误使用 pycryptodome 默认的 OAEP-SHA1（未传 `hashAlgo=SHA256`）-> 服务端拒收 HTTP 403；
    4. 正向双向实战：
       - 第 1 页由纯 Python 构造临时 AES-256 会话密钥并封包 -> 服务端解包并用同一会话密钥加密响应 -> Python 解密 HTTP 200；
       - 第 2 页由 Node (`envelope_crypto.js` via `NodeRunner`) 封包 -> 服务端加密响应 -> Node 解密 HTTP 200！
"""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from envelope_crypto import (
    REQ_AAD,
    RESP_AAD,
    aes256_gcm_decrypt,
    aes256_gcm_encrypt,
    build_envelope_request,
    decrypt_envelope_response,
    generate_rsa_keypair_pem,
    rsa_oaep_sha256_decrypt,
)
from toolkit.node_runner import NodeRunner

ENVELOPE_JS = CASE_DIR / "envelope_crypto.js"

MOCK_ORDERS: list[dict[str, Any]] = [
    {"order_no": "ENT-2026-01", "buyer": "华东智慧供应链集团", "amount_wan": 128.5},
    {"order_no": "ENT-2026-02", "buyer": "西部冷链数字科技公司", "amount_wan": 76.0},
    {"order_no": "ENT-2026-03", "buyer": "华南医疗器械采购中心", "amount_wan": 245.0},
    {"order_no": "ENT-2026-04", "buyer": "北方能源装备联合体", "amount_wan": 188.8},
]


class _EnvelopeServer(ThreadingHTTPServer):
    def __init__(
        self,
        addr: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        pub_pem: str,
        priv_pem: str,
    ) -> None:
        super().__init__(addr, handler_cls)
        self.pub_pem = pub_pem
        self.priv_pem = priv_pem


class _EnvelopeHandler(BaseHTTPRequestHandler):
    server: _EnvelopeServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/pubkey":
            self._send_json(200, {"code": 0, "alg": "RSA-OAEP-SHA256", "publicKeyPem": self.server.pub_pem})
            return
        self._send_json(404, {"code": 404, "msg": "not found"})

    def do_POST(self) -> None:
        if self.path != "/api/secure/orders":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            env = json.loads(self.rfile.read(length).decode("utf-8"))
            enc_key = str(env["encKey"])
            iv = base64.b64decode(env["iv"])
            aad = str(env.get("aad") or REQ_AAD)
            cipher_b64 = str(env["cipher"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid envelope payload"})
            return

        # 1) 用服务端 RSA 私钥以 OAEP-SHA256 解包临时 AES-256 会话密钥
        try:
            session_key = rsa_oaep_sha256_decrypt(enc_key, self.server.priv_pem)
            if len(session_key) != 32:
                raise ValueError("session key must be 32 bytes")
        except Exception:
            self._send_json(403, {"code": 403, "msg": "RSA-OAEP-SHA256 unwrap failed"})
            return

        # 2) 用解包后的会话密钥校验 AAD + AuthTag 并解密业务请求
        try:
            req_plain = aes256_gcm_decrypt(cipher_b64, session_key, iv, aad)
        except Exception:
            self._send_json(403, {"code": 403, "msg": "AES-256-GCM auth/decrypt failed"})
            return

        page = max(1, int(req_plain.get("page", 1)))
        start = (page - 1) * 2
        items = MOCK_ORDERS[start : start + 2]

        # 3) 反向使用同一个临时 AES-256 会话密钥加密响应（客户端可直接解开！）
        resp_iv = os.urandom(12)
        resp_cipher = aes256_gcm_encrypt(
            {"page": page, "total": len(MOCK_ORDERS), "items": items},
            session_key,
            resp_iv,
            RESP_AAD,
        )
        self._send_json(
            200,
            {
                "code": 0,
                "iv": base64.b64encode(resp_iv).decode("ascii"),
                "aad": RESP_AAD,
                "cipher": resp_cipher,
            },
        )


def _request_json(url: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if body is None:
        req = urllib.request.Request(url, method="GET")
    else:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    pub_pem, priv_pem = generate_rsa_keypair_pem(2048)
    node = NodeRunner(ENVELOPE_JS)

    # 1) 跨语言固定 Key/IV 逐字节一致校验（AES-GCM 密文+AuthTag 完全一致）
    fixed_key = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    fixed_iv = bytes.fromhex("a1b2c3d4e5f60718293a4b5c")
    parity_payload = {"page": 1, "ts": 1700000000}
    py_fixed = build_envelope_request(parity_payload, pub_pem, session_key=fixed_key, iv=fixed_iv)
    node_fixed = node.call("buildEnvelopeRequest", parity_payload, pub_pem, fixed_key.hex(), fixed_iv.hex())
    assert py_fixed["body"]["cipher"] == node_fixed["body"]["cipher"], "Py 与 Node AES-256-GCM 密文不一致！"
    assert rsa_oaep_sha256_decrypt(node_fixed["body"]["encKey"], priv_pem) == fixed_key

    server = _EnvelopeServer(("127.0.0.1", 0), _EnvelopeHandler, pub_pem, priv_pem)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 2) 动态拉取服务端 2048 位 RSA 公钥
        st_pk, pk_resp = _request_json(f"{base_url}/api/pubkey")
        assert st_pk == 200 and "BEGIN PUBLIC KEY" in pk_resp["publicKeyPem"]
        live_pub_pem = pk_resp["publicKeyPem"]

        now_ts = int(time.time())

        # 3) 负向测试：OAEP 误用 SHA-1（pycryptodome 默认陷阱）-> 服务端拒收 HTTP 403
        bad_sha1 = build_envelope_request({"page": 1, "ts": now_ts}, live_pub_pem, use_sha1_bug=True)
        st_bad, _ = _request_json(f"{base_url}/api/secure/orders", bad_sha1["body"])
        assert st_bad == 403, f"OAEP-SHA1 预期被拒收 403，实际 HTTP {st_bad}"

        # 4) 正向 Page 1（纯 Python 封包 + 解密双向响应）
        py_req = build_envelope_request({"page": 1, "ts": now_ts}, live_pub_pem)
        st_p1, resp_p1 = _request_json(f"{base_url}/api/secure/orders", py_req["body"])
        assert st_p1 == 200
        plain_p1 = decrypt_envelope_response(resp_p1, py_req["sessionKeyHex"])

        # 5) 正向 Page 2（Node crypto 封包 + Node 解密双向响应）
        node_req = node.call("buildEnvelopeRequest", {"page": 2, "ts": now_ts + 1}, live_pub_pem)
        st_p2, resp_p2 = _request_json(f"{base_url}/api/secure/orders", node_req["body"])
        assert st_p2 == 200
        plain_p2 = node.call("decryptEnvelopeResponse", resp_p2, node_req["sessionKeyHex"])

        all_orders = plain_p1["items"] + plain_p2["items"]
        assert len(all_orders) == 4

        print("[L27 企业级信封加密实战 | RSA-OAEP-SHA256 + AES-256-GCM 双向加密] PASS")
        print("  跨语言互验     : Py == Node AES-256-GCM(ct+tag16) 逐字节一致 | OAEP-SHA256 双向解包 PASS")
        print(f"  负向坑点验证   : 误用 OAEP-SHA1(未指定hashAlgo) -> 服务端拒收 HTTP {st_bad}")
        print(f"  双向加密采集   : GET /api/pubkey(200) -> P1(Python, HTTP {st_p1}) + P2(Node, HTTP {st_p2})")
        print(
            f"  解密业务样本   : 共 {len(all_orders)} 条 -> "
            + " / ".join(f"{o['order_no']}:{o['buyer']}(¥{o['amount_wan']}万)" for o in all_orders[:2])
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
