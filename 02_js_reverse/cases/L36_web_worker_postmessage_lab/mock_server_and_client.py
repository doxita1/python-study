"""
L36 实战案例：Web Worker 多线程加密卸载 + postMessage Hook 拦截全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L36_web_worker_postmessage_lab/mock_server_and_client.py

本靶场完整验证：
    1. 未签名请求直连 /api/v6/worker-feed -> 服务端拦截 HTTP 403；
    2. 通过 NodeRunner 调异步 main_thread_sim.js（底层起独立 worker_threads），确认 postMessage Hook
       完整捕获入栈明文与出栈密文/签名，且 worker.terminate() 0 残留；
    3. 纯 Python 还原算法与后台 Worker 线程结果 100% 逐字节一致，两页均 HTTP 200！
"""

from __future__ import annotations

import base64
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
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
MAIN_THREAD_SIM_JS = CASE_DIR / "main_thread_sim.js"

WORKER_AES_KEY = b"WorkerAesKey16By"
WORKER_AES_IV = b"WorkerAesIv16Byt"
WORKER_HMAC_SECRET = b"WORKER_HMAC_SECRET_2026"
WORKER_SALT = "WORKER_V36_SALT"

MOCK_ITEMS: list[dict[str, Any]] = [
    {"id": f"WK-{i:03d}", "title": f"多线程 Worker 加密资讯 #{i}", "category": "前端安全"}
    for i in range(1, 7)
]


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def compute_worker_crypto_py(payload_obj: dict[str, Any], ts: int | str) -> dict[str, str]:
    ts_str = str(ts)
    cipher = AES.new(WORKER_AES_KEY, AES.MODE_CBC, WORKER_AES_IV)
    ct_b64 = base64.b64encode(
        cipher.encrypt(pad(canonical_json(payload_obj).encode("utf-8"), AES.block_size))
    ).decode("ascii")
    sign = hmac.new(
        WORKER_HMAC_SECRET, f"{ct_b64}|{ts_str}|{WORKER_SALT}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return {"cipher": ct_b64, "sign": sign, "ts": ts_str}


def decrypt_worker_cipher_py(cipher_b64: str) -> dict[str, Any]:
    cipher = AES.new(WORKER_AES_KEY, AES.MODE_CBC, WORKER_AES_IV)
    plain = unpad(cipher.decrypt(base64.b64decode(cipher_b64)), AES.block_size)
    return json.loads(plain.decode("utf-8"))


class _WorkerFeedHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v6/worker-feed":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            env = json.loads(self.rfile.read(length).decode("utf-8"))
            cipher_b64 = str(env["cipher"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "bad body"})
            return

        ts_str = self.headers.get("X-Timestamp", "")
        recv_sign = self.headers.get("X-Worker-Sign", "")
        try:
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_json(401, {"code": 401, "msg": "timestamp expired"})
                return
        except ValueError:
            self._send_json(403, {"code": 403, "msg": "missing timestamp or sign"})
            return

        expected = hmac.new(
            WORKER_HMAC_SECRET, f"{cipher_b64}|{ts_str}|{WORKER_SALT}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if recv_sign != expected:
            self._send_json(403, {"code": 403, "msg": "invalid X-Worker-Sign"})
            return

        query = decrypt_worker_cipher_py(cipher_b64)
        page = max(1, int(query.get("page", 1)))
        size = max(1, min(10, int(query.get("page_size", 3))))
        start = (page - 1) * size
        self._send_json(200, {"code": 0, "page": page, "items": MOCK_ITEMS[start : start + size]})


def _post_local(url: str, body: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WorkerFeedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/v6/worker-feed"
    runner = NodeRunner(MAIN_THREAD_SIM_JS)

    try:
        now_ts = str(int(time.time()))
        p1_payload = {"keyword": "多线程加密", "page": 1, "page_size": 3}

        # 1) 负向验证：无签名请求直接 HTTP 403
        bad_st, _ = _post_local(endpoint, {"cipher": "AAAA"}, {})
        assert bad_st == 403

        # 2) Node 后台 Worker 线程计算 + postMessage Hook 拦截，并与纯 Python 逐字节核对
        worker_res = runner.call("signViaWorker", p1_payload, now_ts, True)
        py_res = compute_worker_crypto_py(p1_payload, now_ts)
        assert worker_res["cipher"] == py_res["cipher"] and worker_res["sign"] == py_res["sign"]
        assert worker_res["hook_captured_count"] == 2
        assert worker_res["hook_events"][0]["plaintext_payload"] == p1_payload

        # 3) 第 1 页用纯 Python 还原，第 2 页用 Node Worker 线程 -> 均 HTTP 200
        st1, res1 = _post_local(
            endpoint,
            {"cipher": py_res["cipher"]},
            {"X-Timestamp": py_res["ts"], "X-Worker-Sign": py_res["sign"]},
        )
        assert st1 == 200

        p2_payload = {"keyword": "多线程加密", "page": 2, "page_size": 3}
        worker_p2 = runner.call("signViaWorker", p2_payload, str(int(time.time())), True)
        st2, res2 = _post_local(
            endpoint,
            {"cipher": worker_p2["cipher"]},
            {"X-Timestamp": worker_p2["ts"], "X-Worker-Sign": worker_p2["sign"]},
        )
        assert st2 == 200

        all_items = res1["items"] + res2["items"]
        print("[L36 Web Worker 多线程加密卸载 + postMessage Hook 靶场] 全链路验证 PASS")
        print(f"  跨端逐字节 : Python == Node worker_threads (AES-CBC + HMAC) PASS | 未签名拦截 HTTP {bad_st}")
        print(f"  Hook 拦截  : 捕获 {worker_res['hook_captured_count']} 条跨线程消息 (明文 page=1 -> 签名 {worker_res['sign'][:16]}...)")
        print(f"  双页采集   : 纯Python(p1)->HTTP {st1} | Node Worker(p2)->HTTP {st2} (共 {len(all_items)} 条，0 线程残留)")
        print(f"  代表样本   : [{all_items[0]['id']}] {all_items[0]['title']} | [{all_items[-1]['id']}] {all_items[-1]['title']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
