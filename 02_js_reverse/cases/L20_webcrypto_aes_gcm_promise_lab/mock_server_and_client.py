"""
L20 实战案例：Web Crypto API (`crypto.subtle`) PBKDF2 + AES-256-GCM 双向互通全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/mock_server_and_client.py

本靶场一次性验证 4 个现代前端加密关键点（100% 本地闭环，绕过系统代理）：
    1. Python `hashlib.pbkdf2_hmac` == Node `crypto.subtle.deriveKey` 32 字节密钥逐字节一致；
    2. 固定 IV 下 Python `ct + tag` == Node `crypto.subtle` ArrayBuffer 100% 逐字节一致，且双向互解密 PASS；
    3. 篡改 1 字节密文 OR 篡改 AAD -> GCM 认证标签校验失败 -> 服务端拒收 HTTP 403；
    4. 第 1 页用纯 Python AES-GCM 请求并解密响应 (HTTP 200)，第 2 页用 NodeRunner 调用异步 `crypto.subtle` (HTTP 200)！
"""

from __future__ import annotations

import base64
import json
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

from python_gcm_solution import (
    DEFAULT_AAD,
    derive_aes256_key,
    gcm_decrypt_payload,
    gcm_encrypt_payload,
)

CASE_DIR = Path(__file__).resolve().parent
WEBCRYPTO_JS = CASE_DIR / "webcrypto_target.js"

MOCK_SECURE_RECORDS: list[dict[str, Any]] = [
    {"doc_id": f"WC-2026-{i:03d}", "title": title, "level": lvl}
    for i, (title, lvl) in enumerate(
        [
            ("WebCrypto AES-GCM 认证加密接口规范", "公开"),
            ("现代浏览器 ArrayBuffer 内存视图解析", "公开"),
            ("PBKDF2 迭代密钥派生安全基线", "公开"),
            ("前后端 AAD 附加认证数据防篡改实践", "公开"),
            ("异步 Promise 链路与 DevTools 观测指南", "公开"),
            ("高并发采集下的零拷贝加解密优化", "公开"),
        ],
        start=1,
    )
]


class _WebCryptoGcmHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v4/secure/records":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            env = json.loads(self.rfile.read(length).decode("utf-8"))
            iv_hex = str(env["iv"])
            data_b64 = str(env["data"])
            aad_str = str(env.get("aad", ""))
        except Exception:
            self._send_json(400, {"code": 400, "msg": "bad gcm envelope"})
            return

        # 强校验预期 AAD，并执行 AES-256-GCM 验签解密
        if aad_str != DEFAULT_AAD:
            self._send_json(403, {"code": 403, "msg": "aad mismatch"})
            return
        try:
            query = gcm_decrypt_payload(iv_hex, data_b64, aad_str)
        except Exception:
            self._send_json(403, {"code": 403, "msg": "gcm auth tag verification failed"})
            return

        page = max(1, int(query.get("page", 1)))
        page_size = max(1, min(10, int(query.get("page_size", 3))))
        start = (page - 1) * page_size
        resp_plain = {
            "page": page,
            "total": len(MOCK_SECURE_RECORDS),
            "items": MOCK_SECURE_RECORDS[start : start + page_size],
        }
        enc_resp = gcm_encrypt_payload(resp_plain, aad_str=DEFAULT_AAD)
        self._send_json(
            200,
            {"code": 0, "msg": "ok", "iv": enc_resp["iv"], "aad": enc_resp["aad"], "data": enc_resp["data"]},
        )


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
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WebCryptoGcmHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/v4/secure/records"
    runner = NodeRunner(WEBCRYPTO_JS)

    try:
        # 1) 核对 PBKDF2 派生密钥 Python == Node crypto.subtle 逐字节一致
        py_key_hex = derive_aes256_key().hex()
        js_key_hex = runner.call("deriveAes256KeyHex")
        assert py_key_hex == js_key_hex, "PBKDF2 派生密钥不一致！"

        # 2) 固定 IV 下核对 Python ct+tag == Node crypto.subtle 100% 逐字节一致 + 双向互解密
        fixed_iv = "00112233445566778899aabb"
        p1_query = {"page": 1, "page_size": 3, "query": "WebCrypto"}
        py_enc_fixed = gcm_encrypt_payload(p1_query, iv_hex=fixed_iv, aad_str=DEFAULT_AAD)
        js_enc_fixed = runner.call("encryptPayload", p1_query, fixed_iv, DEFAULT_AAD)
        assert py_enc_fixed["data"] == js_enc_fixed["data"], "固定 IV 下 GCM 密文+AuthTag 不一致！"

        assert gcm_decrypt_payload(js_enc_fixed["iv"], js_enc_fixed["data"], js_enc_fixed["aad"]) == p1_query
        assert runner.call("decryptPayload", py_enc_fixed["iv"], py_enc_fixed["data"], py_enc_fixed["aad"]) == p1_query

        # 3) 负向验证：篡改 1 字节密文 & 篡改 AAD 均被服务端拦截 HTTP 403
        raw_ct = bytearray(base64.b64decode(py_enc_fixed["data"]))
        raw_ct[2] ^= 0xFF
        bad_ct_st, _ = _post_local(
            endpoint,
            {"iv": py_enc_fixed["iv"], "aad": DEFAULT_AAD, "data": base64.b64encode(bytes(raw_ct)).decode("ascii")},
        )
        bad_aad_st, _ = _post_local(
            endpoint,
            {"iv": py_enc_fixed["iv"], "aad": "tampered:aad", "data": py_enc_fixed["data"]},
        )
        assert bad_ct_st == 403 and bad_aad_st == 403

        # 4) 正向双端采集：第 1 页用纯 Python，第 2 页用 NodeRunner 调异步 crypto.subtle！
        p1_env = gcm_encrypt_payload({"page": 1, "page_size": 3})
        st1, raw1 = _post_local(endpoint, {"iv": p1_env["iv"], "aad": p1_env["aad"], "data": p1_env["data"]})
        assert st1 == 200
        page1 = gcm_decrypt_payload(raw1["iv"], raw1["data"], raw1["aad"])

        p2_env = runner.call("encryptPayload", {"page": 2, "page_size": 3})
        st2, raw2 = _post_local(endpoint, {"iv": p2_env["iv"], "aad": p2_env["aad"], "data": p2_env["data"]})
        assert st2 == 200
        page2 = runner.call("decryptPayload", raw2["iv"], raw2["data"], raw2["aad"])

        all_items = page1["items"] + page2["items"]
        print("[L20 Web Crypto API (PBKDF2 + AES-256-GCM) 实战靶场] 全链路验证 PASS")
        print("  跨端逐字节校验: PBKDF2密钥 & AES-256-GCM(ct+tag16) Python == Node crypto.subtle PASS")
        print(f"  完整性校验    : 篡改1字节密文 -> HTTP {bad_ct_st} | 篡改AAD -> HTTP {bad_aad_st}")
        print(f"  双端异步采集  : 纯Python(p1)->HTTP {st1} | NodeRunner异步crypto.subtle(p2)->HTTP {st2}")
        print(f"  解密记录汇总  : 2 页共 {len(all_items)} 条（总计 {page1['total']} 条），代表样本:")
        for idx, row in enumerate([page1["items"][0], page2["items"][0]], start=1):
            print(f"    {idx}. [{row['doc_id']}] {row['title']} ({row['level']})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
