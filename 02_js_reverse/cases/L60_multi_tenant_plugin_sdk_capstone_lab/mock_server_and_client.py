"""
L60 第 60 关架构压轴：多站点插件化逆向签名 SDK（SignerRegistry）三租户统一路由实战

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理，零残留进程）：
    1. 启动单一多租户模拟网关，同时暴露 3 套完全异构加密规则的客户接口：
       - `POST /tenant/alpha/data` : 规范串 HMAC-SHA256 + AES-128-CBC 响应
       - `POST /tenant/beta/data`  : AES-256-GCM 双向认证加密（带 AAD）
       - `POST /tenant/gamma/data` : Node 多轮魔改签名 + RC4 密文响应
    2. 负向验证：未签名请求与跨租户混用签名（用 alpha 签名打 beta 接口）均被拒收 HTTP 403；
    3. 统一业务主循环：通过 `with SignerRegistry.session() as reg:` 用完全相同的 3 行调用代码
       遍历采集全部 3 个异构租户（各 3 条 = 共 9 条记录，全部 HTTP 200）；
    4. 退出后断言 Gamma 的 `PersistentNodeWorker` 已 100% 关闭回收（`LEAKED_NODE_PIDS=0`）！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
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

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

CASE_DIR = Path(__file__).resolve().parent
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from signer_registry import (
    ALPHA_AES_IV,
    ALPHA_AES_KEY,
    ALPHA_HMAC_SECRET,
    BETA_GCM_KEY,
    BETA_REQ_AAD,
    BETA_RESP_AAD,
    GammaTenantSigner,
    SignerRegistry,
)

GAMMA_SECRET = b"L60_TENANT_GAMMA_SECRET_2026"
GAMMA_RC4_KEY = b"L60_GAMMA_RC4_KEY"

TENANT_DATA: dict[str, list[dict[str, Any]]] = {
    "alpha": [
        {"id": "A-01", "tenant": "alpha", "title": "客户A 招投标规范串 HMAC 标段 #1"},
        {"id": "A-02", "tenant": "alpha", "title": "客户A 招投标规范串 HMAC 标段 #2"},
        {"id": "A-03", "tenant": "alpha", "title": "客户A 招投标规范串 HMAC 标段 #3"},
    ],
    "beta": [
        {"id": "B-01", "tenant": "beta", "title": "客户B 现代 SaaS AES-256-GCM 账单 #1"},
        {"id": "B-02", "tenant": "beta", "title": "客户B 现代 SaaS AES-256-GCM 账单 #2"},
        {"id": "B-03", "tenant": "beta", "title": "客户B 现代 SaaS AES-256-GCM 账单 #3"},
    ],
    "gamma": [
        {"id": "G-01", "tenant": "gamma", "title": "客户C 遗留多轮签名+RC4 订单 #1"},
        {"id": "G-02", "tenant": "gamma", "title": "客户C 遗留多轮签名+RC4 订单 #2"},
        {"id": "G-03", "tenant": "gamma", "title": "客户C 遗留多轮签名+RC4 订单 #3"},
    ],
}


def _rc4_encrypt_hex(plain_utf8: str) -> str:
    data = plain_utf8.encode("utf-8")
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + GAMMA_RC4_KEY[i % len(GAMMA_RC4_KEY)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out).hex()


class _MultiTenantRouterHandler(BaseHTTPRequestHandler):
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
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"code": 400, "error": "invalid_json"})
            return

        hdr_tenant = str(self.headers.get("X-Tenant", "")).strip()
        ts_raw = str(self.headers.get("X-Ts", "")).strip()

        # === 租户 Alpha：HMAC-SHA256 + AES-128-CBC 响应 ===
        if self.path == "/tenant/alpha/data":
            got_sig = str(self.headers.get("X-Alpha-Sign", "")).strip()
            if hdr_tenant != "alpha" or not ts_raw.isdigit() or not got_sig:
                self._send_json(403, {"code": 403, "error": "alpha_auth_failed"})
                return
            params_only = {k: v for k, v in body.items() if k != "ts"}
            canon = "&".join(f"{k}={v}" for k, v in sorted(params_only.items()))
            exp = hmac.new(ALPHA_HMAC_SECRET, f"alpha|{canon}|{int(ts_raw)}".encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(got_sig, exp):
                self._send_json(403, {"code": 403, "error": "alpha_sign_mismatch"})
                return
            plain = json.dumps({"items": TENANT_DATA["alpha"]}, ensure_ascii=False).encode("utf-8")
            enc_b64 = base64.b64encode(AES.new(ALPHA_AES_KEY, AES.MODE_CBC, ALPHA_AES_IV).encrypt(pad(plain, 16))).decode("ascii")
            self._send_json(200, {"code": 0, "tenant": "alpha", "data": enc_b64})
            return

        # === 租户 Beta：AES-256-GCM 双向认证加密 ===
        if self.path == "/tenant/beta/data":
            if hdr_tenant != "beta" or self.headers.get("X-Beta-KeyId") != "k2026":
                self._send_json(403, {"code": 403, "error": "beta_auth_failed"})
                return
            try:
                iv = base64.b64decode(body["iv"])
                raw = base64.b64decode(body["cipher"])
                ct, tag = raw[:-16], raw[-16:]
                dec = AES.new(BETA_GCM_KEY, AES.MODE_GCM, nonce=iv)
                dec.update(str(body.get("aad", BETA_REQ_AAD)).encode("utf-8"))
                json.loads(dec.decrypt_and_verify(ct, tag).decode("utf-8"))
            except Exception:
                self._send_json(403, {"code": 403, "error": "beta_gcm_decrypt_failed"})
                return

            resp_iv = os.urandom(12)
            resp_plain = json.dumps({"items": TENANT_DATA["beta"]}, ensure_ascii=False).encode("utf-8")
            enc = AES.new(BETA_GCM_KEY, AES.MODE_GCM, nonce=resp_iv)
            enc.update(BETA_RESP_AAD.encode("utf-8"))
            r_ct, r_tag = enc.encrypt_and_digest(resp_plain)
            self._send_json(
                200,
                {
                    "code": 0,
                    "tenant": "beta",
                    "iv": base64.b64encode(resp_iv).decode("ascii"),
                    "aad": BETA_RESP_AAD,
                    "cipher": base64.b64encode(r_ct + r_tag).decode("ascii"),
                },
            )
            return

        # === 租户 Gamma：Node 多轮魔改签名 + RC4 密文响应 ===
        if self.path == "/tenant/gamma/data":
            got_tok = str(self.headers.get("X-Gamma-Token", "")).strip()
            if hdr_tenant != "gamma" or not ts_raw.isdigit() or not got_tok:
                self._send_json(403, {"code": 403, "error": "gamma_auth_failed"})
                return
            page = int(body.get("page", 1))
            r1 = hmac.new(GAMMA_SECRET, f"gamma|page={page}|ts={int(ts_raw)}".encode("utf-8"), hashlib.sha256).hexdigest()
            folded = f"{r1[32:]}:{r1[:32]}"
            exp_tok = "gm_" + hashlib.sha256(folded.encode("utf-8")).hexdigest()[:32]
            if not hmac.compare_digest(got_tok, exp_tok):
                self._send_json(403, {"code": 403, "error": "gamma_token_mismatch"})
                return
            plain = json.dumps({"items": TENANT_DATA["gamma"]}, ensure_ascii=False)
            self._send_json(200, {"code": 0, "tenant": "gamma", "cipherHex": _rc4_encrypt_hex(plain)})
            return

        self._send_json(404, {"code": 404, "error": "unknown_tenant"})


def _post_tenant(base_url: str, tenant: str, req_pkg: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(req_pkg.get("headers", {}))
    req = urllib.request.Request(
        f"{base_url}/tenant/{tenant}/data",
        data=json.dumps(req_pkg.get("body", {}), ensure_ascii=False).encode("utf-8"),
        headers=hdrs,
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MultiTenantRouterHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    gamma_ref: GammaTenantSigner | None = None
    try:
        now_ts = int(time.time())
        all_records: list[dict[str, Any]] = []
        per_tenant_counts: dict[str, int] = {}

        with SignerRegistry.session() as reg:
            # 1) 负向验证 A：未签名直连 -> HTTP 403
            st_unauth, _ = _post_tenant(base_url, "alpha", {"headers": {}, "body": {"page": 1}})
            assert st_unauth == 403

            # 2) 负向验证 B：跨租户错配（把 alpha 签名发到 beta 路由）-> HTTP 403
            alpha_pkg = reg.get("alpha").sign_request({"page": 1}, now_ts)
            st_cross, _ = _post_tenant(base_url, "beta", alpha_pkg)
            assert st_cross == 403

            # 3) 统一主循环：3 行标准化代码透明驱动 3 套完全异构的加密租户！
            for idx, tenant_id in enumerate(SignerRegistry.list_tenants(), start=1):
                signer = reg.get(tenant_id)
                if isinstance(signer, GammaTenantSigner):
                    gamma_ref = signer
                req_pkg = signer.sign_request({"page": 1}, now_ts + idx)
                status, resp = _post_tenant(base_url, tenant_id, req_pkg)
                if status != 200 or resp.get("code") != 0:
                    raise AssertionError(f"租户 {tenant_id} 采集失败: HTTP {status}, {resp}")
                items = signer.decrypt_response(resp)
                per_tenant_counts[tenant_id] = len(items)
                all_records.extend(items)

        assert gamma_ref is not None and not gamma_ref.is_worker_alive(), "Gamma 常驻 Worker 退出后未回收！"
        assert len(all_records) == 9 and all(c == 3 for c in per_tenant_counts.values())

        print("[L60 第60关架构压轴 | 多站点插件化逆向签名 SDK (SignerRegistry) 三租户统一路由] PASS")
        print(f"  租户隔离校验   : 无签名 -> HTTP {st_unauth} | 跨租户错配(alpha->beta) -> HTTP {st_cross}")
        print(
            "  统一调度采回   : alpha(HMAC+AES-CBC, 3条) + beta(AES-256-GCM, 3条) + gamma(PersistentNodeWorker+RC4, 3条) = 共 9 条"
        )
        print("  资源回收验证   : SignerRegistry.session() 退栈自动回收 Gamma Node Worker (is_alive=False)")
        print(f"  多租户样本     : [{all_records[0]['id']}] / [{all_records[3]['id']}] / [{all_records[6]['id']}]")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
