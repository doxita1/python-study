"""
L57: scrypt (N/r/p) 客户端密钥派生 + AES-256-GCM 跨语言对齐本地实战。

本地随机端口服务端提供两步交互：
1. GET  /api/kdf/params -> 下发单会话随机 salt_hex（16 字节）及 scrypt 参数 (N=16384, r=8, p=1, dkLen=32)
2. POST /api/kdf/vault  -> 校验 X-Kdf-Proof 并用派生密钥解密 AES-256-GCM 请求体，再返回 AES-256-GCM 加密的保险箱数据

本脚本依次验证：
1. Python hashlib.scrypt (maxmem=64MiB) == Node crypto.scryptSync 100% 逐字节相同
2. 反例 1：把成本因子 N 从 16384 错写成 8192 -> 服务端拦截（HTTP 403）
3. 反例 2：把 32 位 hex 盐当 UTF-8 字符串而不是 bytes.fromhex() -> 服务端拦截（HTTP 403）
4. 真请求拉取：Python (Page 1) 与 NodeRunner (Page 2) 均完整走通并解密返回记录（HTTP 200）
"""

from __future__ import annotations

import hmac
import json
import secrets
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

from scrypt_kdf import (  # noqa: E402
    compute_kdf_proof,
    decrypt_vault_payload,
    derive_key_bad_utf8_salt_hex,
    derive_key_hex,
    encrypt_vault_payload,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

DEMO_PASSPHRASE = "L57#DemoVaultPassphrase2026"

VAULT_PAGES = {
    1: [
        {"record_id": "KDF-101", "label": "scrypt N=16384 内存困难派生", "level": "HIGH"},
        {"record_id": "KDF-102", "label": "maxmem=64MiB 防越界保护", "level": "HIGH"},
        {"record_id": "KDF-103", "label": "AES-256-GCM 双向加密保险箱", "level": "HIGH"},
    ],
    2: [
        {"record_id": "KDF-201", "label": "Node crypto.scryptSync 零误差对齐", "level": "HIGH"},
        {"record_id": "KDF-202", "label": "原始十六进制盐字节解码验证", "level": "HIGH"},
        {"record_id": "KDF-203", "label": "会话级 AAD 绑定防重放", "level": "HIGH"},
    ],
}


class KdfSessionStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, dict] = {}

    def create_session(self) -> dict:
        session_id = f"kdf_{secrets.token_hex(8)}"
        salt_hex = secrets.token_hex(16)
        params = {
            "session_id": session_id,
            "salt_hex": salt_hex,
            "N": 16384,
            "r": 8,
            "p": 1,
            "dkLen": 32,
        }
        derived_key = bytes.fromhex(
            derive_key_hex(DEMO_PASSPHRASE, salt_hex, n=16384, r=8, p=1, dk_len=32)
        )
        with self._lock:
            self._sessions[session_id] = {**params, "derived_key": derived_key}
        return params

    def get(self, session_id: str) -> dict | None:
        with self._lock:
            return self._sessions.get(session_id)


def make_handler(store: KdfSessionStore):
    class ScryptVaultHandler(BaseHTTPRequestHandler):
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
            if self.path == "/api/kdf/params":
                self._send_json(200, store.create_session())
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/api/kdf/vault":
                self._send_json(404, {"error": "not_found"})
                return

            session_id = self.headers.get("X-Session-Id", "")
            proof = self.headers.get("X-Kdf-Proof", "")
            session = store.get(session_id)
            if session is None or not proof:
                self._send_json(403, {"error": "invalid_session_or_proof"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                envelope = json.loads(self.rfile.read(length).decode("utf-8"))
                iv_hex = str(envelope["iv_hex"])
                ct_hex = str(envelope["ciphertext_hex"])
                tag_hex = str(envelope["tag_hex"])
            except Exception:
                self._send_json(400, {"error": "invalid_envelope"})
                return

            key_bytes = session["derived_key"]
            expected_proof = compute_kdf_proof(key_bytes, session_id, iv_hex)
            if not hmac.compare_digest(expected_proof, proof):
                self._send_json(403, {"error": "invalid_kdf_proof"})
                return

            try:
                plain = decrypt_vault_payload(key_bytes, session_id, iv_hex, ct_hex, tag_hex)
                req_obj = json.loads(plain)
            except Exception:
                self._send_json(403, {"error": "aes_gcm_decrypt_failed"})
                return

            page = int(req_obj.get("page", 1))
            items = VAULT_PAGES.get(page, VAULT_PAGES[1])
            resp_plain = json.dumps(
                {"page": page, "count": len(items), "records": items},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            enc_resp = encrypt_vault_payload(key_bytes, session_id, resp_plain)
            self._send_json(
                200,
                {
                    "code": 0,
                    "iv_hex": enc_resp["iv_hex"],
                    "ciphertext_hex": enc_resp["ciphertext_hex"],
                    "tag_hex": enc_resp["tag_hex"],
                },
            )

    return ScryptVaultHandler


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict | None = None,
) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "scrypt_kdf.js")
    store = KdfSessionStore()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 拉取会话 KDF 参数并验证 Python == Node 100% 字节级一致
        st_p, params1 = http_json(opener, "GET", f"{base_url}/api/kdf/params")
        assert st_p == 200
        py_dk = derive_key_hex(
            DEMO_PASSPHRASE, params1["salt_hex"], params1["N"], params1["r"], params1["p"], params1["dkLen"]
        )
        js_dk = runner.call(
            "deriveKeyHex",
            DEMO_PASSPHRASE,
            params1["salt_hex"],
            params1["N"],
            params1["r"],
            params1["p"],
            params1["dkLen"],
        )
        assert py_dk == js_dk and len(py_dk) == 64

        # 2. 反例 1：把成本因子 N 错写成 8192（而非 16384）-> HTTP 403
        wrong_n_key = bytes.fromhex(
            derive_key_hex(DEMO_PASSPHRASE, params1["salt_hex"], n=8192, r=8, p=1, dk_len=32)
        )
        bad_n_env = encrypt_vault_payload(wrong_n_key, params1["session_id"], json.dumps({"page": 1}))
        st_bad_n, r_bad_n = http_json(
            opener,
            "POST",
            f"{base_url}/api/kdf/vault",
            body={k: bad_n_env[k] for k in ("iv_hex", "ciphertext_hex", "tag_hex")},
            headers={"X-Session-Id": params1["session_id"], "X-Kdf-Proof": bad_n_env["proof"]},
        )
        assert st_bad_n == 403 and r_bad_n["error"] == "invalid_kdf_proof"

        # 3. 反例 2：把十六进制盐字符串当 UTF-8 编码而不是 bytes.fromhex() -> HTTP 403
        wrong_salt_key = bytes.fromhex(
            derive_key_bad_utf8_salt_hex(DEMO_PASSPHRASE, params1["salt_hex"], n=16384, r=8, p=1, dk_len=32)
        )
        bad_salt_env = encrypt_vault_payload(wrong_salt_key, params1["session_id"], json.dumps({"page": 1}))
        st_bad_salt, r_bad_salt = http_json(
            opener,
            "POST",
            f"{base_url}/api/kdf/vault",
            body={k: bad_salt_env[k] for k in ("iv_hex", "ciphertext_hex", "tag_hex")},
            headers={"X-Session-Id": params1["session_id"], "X-Kdf-Proof": bad_salt_env["proof"]},
        )
        assert st_bad_salt == 403 and r_bad_salt["error"] == "invalid_kdf_proof"

        # 4. 正例 1：Python 完成 Page 1 加密请求并解密响应（HTTP 200）
        key_bytes = bytes.fromhex(py_dk)
        p1_env = encrypt_vault_payload(
            key_bytes, params1["session_id"], json.dumps({"page": 1, "client": "python"}, separators=(",", ":"))
        )
        st_p1, r_p1 = http_json(
            opener,
            "POST",
            f"{base_url}/api/kdf/vault",
            body={k: p1_env[k] for k in ("iv_hex", "ciphertext_hex", "tag_hex")},
            headers={"X-Session-Id": params1["session_id"], "X-Kdf-Proof": p1_env["proof"]},
        )
        assert st_p1 == 200
        dec_p1 = json.loads(
            decrypt_vault_payload(
                key_bytes, params1["session_id"], r_p1["iv_hex"], r_p1["ciphertext_hex"], r_p1["tag_hex"]
            )
        )
        assert dec_p1["count"] == 3

        # 5. 正例 2：新会话由 NodeRunner 完成 scrypt 派生 + Page 2 加解密（HTTP 200）
        _, params2 = http_json(opener, "GET", f"{base_url}/api/kdf/params")
        p2_env = runner.call(
            "encryptVaultPayload",
            {
                "passphrase": DEMO_PASSPHRASE,
                **params2,
                "plaintext": json.dumps({"page": 2, "client": "node"}, separators=(",", ":")),
            },
        )
        st_p2, r_p2 = http_json(
            opener,
            "POST",
            f"{base_url}/api/kdf/vault",
            body={k: p2_env[k] for k in ("iv_hex", "ciphertext_hex", "tag_hex")},
            headers={"X-Session-Id": params2["session_id"], "X-Kdf-Proof": p2_env["proof"]},
        )
        assert st_p2 == 200
        dec_p2 = json.loads(
            runner.call(
                "decryptVaultPayload",
                {
                    "passphrase": DEMO_PASSPHRASE,
                    **params2,
                    "iv_hex": r_p2["iv_hex"],
                    "ciphertext_hex": r_p2["ciphertext_hex"],
                    "tag_hex": r_p2["tag_hex"],
                },
            )
        )
        assert dec_p2["count"] == 3

        print("[L57 scrypt (N/r/p) Client KDF + AES-256-GCM Lab] PASS")
        print("  1. Python hashlib.scrypt == Node crypto.scryptSync (N=16384,r=8,p=1): 100% BYTE MATCH (32B)")
        print(f"  2. Trap checks: wrong N=8192 -> HTTP {st_bad_n} ({r_bad_n['error']}); UTF-8 hex salt -> HTTP {st_bad_salt} ({r_bad_salt['error']})")
        print(f"  3. Page 1 (Python scrypt+GCM): HTTP {st_p1} | records={dec_p1['count']} | first='{dec_p1['records'][0]['label']}'")
        print(f"  4. Page 2 (NodeRunner scrypt+GCM): HTTP {st_p2} | records={dec_p2['count']} | first='{dec_p2['records'][0]['label']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
