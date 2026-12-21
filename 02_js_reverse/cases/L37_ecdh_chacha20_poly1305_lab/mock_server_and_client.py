"""
L37 实战案例：ECDH (P-256) 密钥协商 + HKDF-SHA256 + ChaCha20-Poly1305 双向加密全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/mock_server_and_client.py

本靶场完整验证 4 项前沿密码套件互操作标准：
    1. POST /api/ecdh/handshake 交换未压缩 P-256 公钥 (`04...`)，Python 与 Node 独立派生 100% 一致的 32B HKDF 密钥；
    2. 固定 12B Nonce 下 Python 与 Node 的 ChaCha20-Poly1305 (ct + tag16) 100% 逐字节一致且双向互解密 PASS；
    3. 篡改 1 字节 Tag 或篡改 AAD -> 服务端拒收 HTTP 403；
    4. 第 1 页由纯 Python 端完成握手+双向加密采集 (HTTP 200)，第 2 页由 Node (NodeRunner) 完成握手+双向加密采集 (HTTP 200)！
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from ecdh_chacha import (
    DEFAULT_AAD,
    chacha_decrypt,
    chacha_encrypt,
    derive_session_key_hex,
    generate_ecdh_keypair,
)

CASE_DIR = Path(__file__).resolve().parent
ECDH_CHACHA_JS = CASE_DIR / "ecdh_chacha.js"

MOCK_STREAM_RECORDS: list[dict[str, Any]] = [
    {"seq": i, "metric": name, "score": score}
    for i, (name, score) in enumerate(
        [
            ("ECDH-P256 前向安全密钥协商", 99.2),
            ("HKDF-SHA256 密钥派生标准化", 98.5),
            ("ChaCha20-Poly1305 移动端加速", 97.8),
            ("12字节 Nonce 唯一性合规审计", 99.0),
            ("AAD 附加认证防重放绑定", 98.9),
            ("跨语言零依赖安全信道测试", 99.6),
        ],
        start=1,
    )
]


def _make_handler(sessions: dict[str, str], lock: threading.Lock) -> type[BaseHTTPRequestHandler]:
    class _EcdhChachaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

            if self.path == "/api/ecdh/handshake":
                try:
                    req = json.loads(raw_body)
                    client_pub = str(req["client_pub"])
                    srv_kp = generate_ecdh_keypair()
                    sess_key = derive_session_key_hex(srv_kp["private_hex"], client_pub)
                    sid = f"ecdh_{secrets.token_hex(6)}"
                    with lock:
                        sessions[sid] = sess_key
                    self._send_json(200, {"code": 0, "session_id": sid, "server_pub": srv_kp["public_hex"]})
                except Exception as exc:
                    self._send_json(400, {"code": 400, "msg": f"handshake failed: {exc}"})
                return

            if self.path != "/api/secure/stream":
                self._send_json(404, {"code": 404, "msg": "not found"})
                return

            try:
                env = json.loads(raw_body)
                sid = str(env["session_id"])
                nonce_hex = str(env["nonce"])
                aad_str = str(env.get("aad", ""))
                data_b64 = str(env["data"])
            except Exception:
                self._send_json(400, {"code": 400, "msg": "bad envelope"})
                return

            with lock:
                sess_key = sessions.get(sid)
            if not sess_key or aad_str != DEFAULT_AAD:
                self._send_json(403, {"code": 403, "msg": "invalid session or aad"})
                return

            try:
                query = chacha_decrypt(data_b64, sess_key, nonce_hex, aad_str)
            except Exception:
                self._send_json(403, {"code": 403, "msg": "chacha_auth_failed"})
                return

            page = max(1, int(query.get("page", 1)))
            size = max(1, min(10, int(query.get("page_size", 3))))
            start = (page - 1) * size
            resp_plain = {"page": page, "total": len(MOCK_STREAM_RECORDS), "items": MOCK_STREAM_RECORDS[start : start + size]}
            enc_resp = chacha_encrypt(resp_plain, sess_key, aad_str=DEFAULT_AAD)
            self._send_json(200, {"code": 0, "nonce": enc_resp["nonce"], "aad": enc_resp["aad"], "data": enc_resp["data"]})

    return _EcdhChachaHandler


def _post_local(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    sessions: dict[str, str] = {}
    lock = threading.Lock()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(sessions, lock))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    runner = NodeRunner(ECDH_CHACHA_JS)

    try:
        # 1) 验证跨语言 ECDH + HKDF 派生密钥与 ChaCha20-Poly1305 密文 100% 逐字节一致
        py_kp = generate_ecdh_keypair()
        js_kp = runner.call("generateEcdhKeypair")
        py_shared_key = derive_session_key_hex(py_kp["private_hex"], js_kp["public_hex"])
        js_shared_key = runner.call("deriveSessionKeyHex", js_kp["private_hex"], py_kp["public_hex"])
        assert py_shared_key == js_shared_key, "Python 与 Node ECDH+HKDF 密钥不一致！"

        fixed_nonce = "11223344556677889900aabb"
        probe_msg = {"page": 1, "page_size": 3, "tag": "双向ChaCha20"}
        py_ct = chacha_encrypt(probe_msg, py_shared_key, nonce_hex24=fixed_nonce)
        js_ct = runner.call("chachaEncrypt", probe_msg, js_shared_key, fixed_nonce)
        assert py_ct["data"] == js_ct["data"]
        assert chacha_decrypt(js_ct["data"], py_shared_key, fixed_nonce) == probe_msg
        assert runner.call("chachaDecrypt", py_ct["data"], js_shared_key, fixed_nonce) == probe_msg

        # 2) 第 1 页：纯 Python 客户端握手 + 篡改拦截测试 + 双向 ChaCha20-Poly1305 请求
        st_hs1, hs1 = _post_local(f"{base_url}/api/ecdh/handshake", {"client_pub": py_kp["public_hex"]})
        assert st_hs1 == 200
        py_sess_key = derive_session_key_hex(py_kp["private_hex"], hs1["server_pub"])

        req1_enc = chacha_encrypt({"page": 1, "page_size": 3}, py_sess_key)
        # 负向测试：篡改末尾 1 字节 Tag + 篡改 AAD -> 均 HTTP 403
        raw_bad = bytearray(base64.b64decode(req1_enc["data"]))
        raw_bad[-1] ^= 0x01
        bad_tag_st, _ = _post_local(
            f"{base_url}/api/secure/stream",
            {"session_id": hs1["session_id"], "nonce": req1_enc["nonce"], "aad": DEFAULT_AAD, "data": base64.b64encode(bytes(raw_bad)).decode("ascii")},
        )
        bad_aad_st, _ = _post_local(
            f"{base_url}/api/secure/stream",
            {"session_id": hs1["session_id"], "nonce": req1_enc["nonce"], "aad": "bad:aad", "data": req1_enc["data"]},
        )
        assert bad_tag_st == 403 and bad_aad_st == 403

        st1, raw1 = _post_local(
            f"{base_url}/api/secure/stream",
            {"session_id": hs1["session_id"], "nonce": req1_enc["nonce"], "aad": req1_enc["aad"], "data": req1_enc["data"]},
        )
        assert st1 == 200
        page1 = chacha_decrypt(raw1["data"], py_sess_key, raw1["nonce"], raw1["aad"])

        # 3) 第 2 页：Node 客户端握手 + 双向 ChaCha20-Poly1305 请求 (NodeRunner)
        st_hs2, hs2 = _post_local(f"{base_url}/api/ecdh/handshake", {"client_pub": js_kp["public_hex"]})
        assert st_hs2 == 200
        js_sess_key = runner.call("deriveSessionKeyHex", js_kp["private_hex"], hs2["server_pub"])
        req2_enc = runner.call("chachaEncrypt", {"page": 2, "page_size": 3}, js_sess_key)
        st2, raw2 = _post_local(
            f"{base_url}/api/secure/stream",
            {"session_id": hs2["session_id"], "nonce": req2_enc["nonce"], "aad": req2_enc["aad"], "data": req2_enc["data"]},
        )
        assert st2 == 200
        page2 = runner.call("chachaDecrypt", raw2["data"], js_sess_key, raw2["nonce"], raw2["aad"])

        all_items = page1["items"] + page2["items"]
        print("[L37 ECDH(P-256) + HKDF-SHA256 + ChaCha20-Poly1305 靶场] 全链路验证 PASS")
        print("  跨端一致性 : ECDH+HKDF 32B密钥 & ChaCha20-Poly1305(ct+tag16) Python == Node PASS")
        print(f"  防篡改测试 : 篡改Tag -> HTTP {bad_tag_st} | 篡改AAD -> HTTP {bad_aad_st}")
        print(f"  双向加密流 : 纯Python握手采集(p1)->HTTP {st1} | Node握手采集(p2)->HTTP {st2} (共 {len(all_items)} 条)")
        for idx, row in enumerate([page1["items"][0], page2["items"][0]], start=1):
            print(f"    {idx}. #{row['seq']} {row['metric']} | 评分 {row['score']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
