"""
L35 实战验证脚本：localStorage 动态初始化密钥链 + Storage.prototype Hook + 3 页有状态采集靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L35_storage_stateful_key_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动双接口有状态靶场：
       - `POST /api/session/init` -> 下发单次会话专属 `sessionId` + `bootstrapSeed`（密钥绝不硬编码）；
       - `POST /api/orders/query` -> 强校验 `X-Session-Id` + `X-Req-Sign` + AES-128-CBC 请求体；
    2. 负向验证：跳过 `/api/session/init` 直接调业务接口 -> 服务端拒收 HTTP 403；
    3. Hook 与跨语言验证：运行 `storage_key_flow.js` 的 `Storage.prototype` Hook 抓出 `_sec_ctx`，
       并确认 Python 与 Node 派生的 16B 动态 Key/IV 与请求密文 100% 逐字节一致；
    4. 正向 3 页有状态采集：第 1–2 页纯 Python，第 3 页 NodeRunner -> 3/3 全部 HTTP 200（共 9 条订单）！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

STORAGE_JS = CASE_DIR / "storage_key_flow.js"
KDF_PEPPER = "L35_STORAGE_KDF_PEPPER_2026"

MOCK_STATEFUL_ORDERS: list[dict[str, Any]] = [
    {"order_id": f"ST-2026-{i:02d}", "product": f"企业云端节点套餐 #{i}", "amount": 1200 + i * 150}
    for i in range(1, 10)
]


def derive_session_material_py(session_id: str, bootstrap_seed: str) -> dict[str, str]:
    key_bytes = hashlib.sha256(f"{session_id}|{bootstrap_seed}|{KDF_PEPPER}".encode("utf-8")).digest()[:16]
    iv_bytes = hashlib.sha256(f"{bootstrap_seed}|IV|{session_id}".encode("utf-8")).digest()[:16]
    return {"sid": session_id, "keyHex": key_bytes.hex(), "ivHex": iv_bytes.hex()}


def build_stateful_request_py(
    material: dict[str, str],
    query_obj: dict[str, Any],
    ts: int,
) -> dict[str, Any]:
    key_bytes = bytes.fromhex(material["keyHex"])
    iv_bytes = bytes.fromhex(material["ivHex"])
    plain = json.dumps(query_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher_b64 = base64.b64encode(AES.new(key_bytes, AES.MODE_CBC, iv_bytes).encrypt(pad(plain, 16))).decode("ascii")
    req_sign = hmac.new(
        material["keyHex"].encode("utf-8"),
        f"{material['sid']}|{cipher_b64}|{ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "headers": {
            "X-Session-Id": material["sid"],
            "X-Ts": str(ts),
            "X-Req-Sign": req_sign,
        },
        "body": {"cipher": cipher_b64},
    }


class _StatefulSessionServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.sessions: dict[str, dict[str, str]] = {}


class _StatefulSessionHandler(BaseHTTPRequestHandler):
    server: _StatefulSessionServer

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
        if self.path == "/api/session/init":
            sid = f"sess_{secrets.token_hex(8)}"
            seed = f"boot_{secrets.token_hex(12)}"
            material = derive_session_material_py(sid, seed)
            self.server.sessions[sid] = material
            self._send_json(200, {"code": 0, "sessionId": sid, "bootstrapSeed": seed})
            return

        if self.path == "/api/orders/query":
            sid = str(self.headers.get("X-Session-Id", "")).strip()
            ts_raw = str(self.headers.get("X-Ts", "")).strip()
            got_sign = str(self.headers.get("X-Req-Sign", "")).strip().lower()
            material = self.server.sessions.get(sid)
            if not material or not ts_raw.isdigit() or not got_sign:
                self._send_json(403, {"code": 403, "msg": "missing or uninitialized session"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                req_json = json.loads(self.rfile.read(length).decode("utf-8"))
                cipher_b64 = str(req_json["cipher"])
            except Exception:
                self._send_json(400, {"code": 400, "msg": "bad request body"})
                return

            expected_sign = hmac.new(
                material["keyHex"].encode("utf-8"),
                f"{sid}|{cipher_b64}|{int(ts_raw)}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(got_sign, expected_sign):
                self._send_json(403, {"code": 403, "msg": "invalid X-Req-Sign"})
                return

            try:
                key_bytes = bytes.fromhex(material["keyHex"])
                iv_bytes = bytes.fromhex(material["ivHex"])
                plain = unpad(AES.new(key_bytes, AES.MODE_CBC, iv_bytes).decrypt(base64.b64decode(cipher_b64)), 16)
                query = json.loads(plain.decode("utf-8"))
            except Exception:
                self._send_json(403, {"code": 403, "msg": "AES decrypt failed with dynamic session key"})
                return

            page = max(1, int(query.get("page", 1)))
            page_size = max(1, min(10, int(query.get("pageSize", 3))))
            start = (page - 1) * page_size
            items = MOCK_STATEFUL_ORDERS[start : start + page_size]
            self._send_json(200, {"code": 0, "page": page, "total": len(MOCK_STATEFUL_ORDERS), "items": items})
            return

        self._send_json(404, {"code": 404, "msg": "not found"})


def _post_json(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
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

    server = _StatefulSessionServer(("127.0.0.1", 0), _StatefulSessionHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1) 负向验证：未走 /api/session/init 直接请求业务接口 -> 服务端拒收 HTTP 403
        st_uninit, _ = _post_json(
            f"{base_url}/api/orders/query",
            {"cipher": "AAAA"},
            headers={"X-Session-Id": "unknown_sid", "X-Ts": "1700000000", "X-Req-Sign": "0" * 64},
        )
        assert st_uninit == 403, f"未初始化会话预期返回 403，实际 HTTP {st_uninit}"

        # 2) 调用 /api/session/init 获取动态种子，演示 Storage.prototype Hook 捕获 + Py/Node 双端一致
        st_init, init_resp = _post_json(f"{base_url}/api/session/init", {})
        assert st_init == 200 and init_resp["code"] == 0
        sid = init_resp["sessionId"]
        seed = init_resp["bootstrapSeed"]

        now_ts = int(time.time())
        node = NodeRunner(STORAGE_JS)
        hook_res = node.call("demoStorageHookCapture", sid, seed, {"page": 1, "pageSize": 3}, now_ts)
        py_mat = derive_session_material_py(sid, seed)
        py_req1 = build_stateful_request_py(py_mat, {"page": 1, "pageSize": 3}, now_ts)

        assert hook_res["hookLogs"]["sets"][0]["hitTarget"] is True, "Storage.prototype.setItem Hook 未命中 _sec_ctx！"
        assert hook_res["material"] == py_mat, "Py 与 Node 派生的动态会话密钥不一致！"
        assert hook_res["request"] == py_req1, "Py 与 Node 构造的有状态加密请求不一致！"

        # 3) 正向 3 页有状态采集（P1 & P2 纯 Python，P3 NodeRunner）
        collected: list[dict[str, Any]] = []
        for page in (1, 2, 3):
            q = {"page": page, "pageSize": 3}
            req_pkg = (
                build_stateful_request_py(py_mat, q, now_ts + page)
                if page <= 2
                else node.call("buildStatefulRequest", sid, seed, q, now_ts + page)
            )
            st, resp = _post_json(f"{base_url}/api/orders/query", req_pkg["body"], req_pkg["headers"])
            if st != 200 or resp.get("code") != 0:
                raise AssertionError(f"第 {page} 页有状态查询失败: HTTP {st}, {resp}")
            collected.extend(resp["items"])

        assert len(collected) == 9

        print("[L35 localStorage 动态初始化密钥链 + Storage.prototype Hook 实战] PASS")
        print(f"  未初始化拦截   : 跳过 /api/session/init 直接查单 -> 服务端拒收 HTTP {st_uninit}")
        print(
            f"  Hook 捕获验证  : Storage.prototype.setItem 捕获 key='_sec_ctx' | "
            f"Py == Node 动态 Key={py_mat['keyHex'][:16]}..."
        )
        print("  3页有状态采集  : P1/P2(Python) + P3(NodeRunner) 全部 HTTP 200")
        print(
            f"  采回订单样本   : 共 {len(collected)} 条 -> "
            f"{collected[0]['order_id']} {collected[0]['product']}(¥{collected[0]['amount']}) .. "
            f"{collected[-1]['order_id']}"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
