"""
L43 实战案例：跨域嵌套 iframe + window.postMessage 通信 + origin 校验全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L43_nested_iframe_postmessage_lab/mock_server_and_client.py

本靶场验证：
    1. 运行双 vm 隔离 iframe 模拟器 (iframe_bridge_sim.js via NodeRunner)，确认恶意域消息被忽略，
       且只读 addEventListener("message") Hook 捕获全部 3 条跨帧通信事件；
    2. 校验纯 Python 还原的 X-Frame-Sign 与子 iframe 计算结果 100% 逐字节一致；
    3. 负向验证：伪造 X-Widget-Origin -> 服务端拒收 HTTP 403；
    4. 正向采集：第 1 页用纯 Python 签名 (HTTP 200)，第 2 页用 Node iframe 模拟签名 (HTTP 200)！
"""

from __future__ import annotations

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

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
IFRAME_SIM_JS = CASE_DIR / "iframe_bridge_sim.js"

PARENT_ORIGIN = "https://portal.example.test"
WIDGET_ORIGIN = "https://widget.example.test"
WIDGET_SECRET = b"IFRAME_WIDGET_SECRET_2026"
WIDGET_SALT = "WIDGET_V43_SALT"

MOCK_WIDGET_ITEMS: list[dict[str, Any]] = [
    {"widget_id": f"WDG-{i:03d}", "title": f"跨域嵌入行情组件数据 #{i}", "value": round(100.5 + i * 12.3, 1)}
    for i in range(1, 7)
]


def sign_iframe_widget_py(parent_origin: str, nonce: str, page: int, ts: int | str) -> str:
    canonical = f"{parent_origin}|{nonce}|{page}|{ts}|{WIDGET_SALT}".encode("utf-8")
    return hmac.new(WIDGET_SECRET, canonical, hashlib.sha256).hexdigest()


class _WidgetDataHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/widget/data":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        page = max(1, int(payload.get("page", 1)))

        w_origin = self.headers.get("X-Widget-Origin", "")
        p_origin = self.headers.get("X-Parent-Origin", "")
        nonce = self.headers.get("X-Nonce", "")
        ts_str = self.headers.get("X-Timestamp", "")
        recv_sign = self.headers.get("X-Frame-Sign", "")

        if w_origin != WIDGET_ORIGIN or p_origin != PARENT_ORIGIN:
            self._send_json(403, {"code": 403, "msg": "untrusted_widget_origin"})
            return

        try:
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_json(401, {"code": 401, "msg": "timestamp_expired"})
                return
        except ValueError:
            self._send_json(403, {"code": 403, "msg": "missing_timestamp"})
            return

        expected = sign_iframe_widget_py(p_origin, nonce, page, ts_str)
        if recv_sign != expected:
            self._send_json(403, {"code": 403, "msg": "invalid_frame_sign"})
            return

        start = (page - 1) * 3
        self._send_json(200, {"code": 0, "page": page, "items": MOCK_WIDGET_ITEMS[start : start + 3]})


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
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WidgetDataHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/widget/data"
    runner = NodeRunner(IFRAME_SIM_JS)

    try:
        now_ts = str(int(time.time()))
        nonce1 = secrets.token_hex(6)

        # 1) 运行双 vm 隔离 iframe 模拟器，验证 origin 拦截、Hook 捕获与 Python == Node 签名一致
        sim_p1 = runner.call("runIframeBridgeFlow", 1, nonce1, now_ts)
        py_sign1 = sign_iframe_widget_py(PARENT_ORIGIN, nonce1, 1, now_ts)
        assert sim_p1["rejected_untrusted_origin"] is True
        assert sim_p1["hook_captured_count"] == 3  # 1 条恶意域探测 + 1 条父->子 INIT + 1 条子->父 ACK
        assert sim_p1["sign"] == py_sign1

        # 2) 负向验证：伪造 X-Widget-Origin -> HTTP 403
        forged_hdrs = {
            "X-Widget-Origin": "https://evil.example.test",
            "X-Parent-Origin": PARENT_ORIGIN,
            "X-Nonce": nonce1,
            "X-Timestamp": now_ts,
            "X-Frame-Sign": py_sign1,
        }
        bad_st, bad_resp = _post_local(endpoint, {"page": 1}, forged_hdrs)
        assert bad_st == 403 and bad_resp.get("msg") == "untrusted_widget_origin"

        # 3) 正向采集：第 1 页纯 Python，第 2 页 Node iframe 桥接模拟 -> 均 HTTP 200
        good_hdrs1 = {**forged_hdrs, "X-Widget-Origin": WIDGET_ORIGIN}
        st1, res1 = _post_local(endpoint, {"page": 1}, good_hdrs1)
        assert st1 == 200

        sim_p2 = runner.call("runIframeBridgeFlow", 2, secrets.token_hex(6), str(int(time.time())))
        good_hdrs2 = {
            "X-Widget-Origin": sim_p2["widget_origin"],
            "X-Parent-Origin": sim_p2["parent_origin"],
            "X-Nonce": sim_p2["nonce"],
            "X-Timestamp": sim_p2["ts"],
            "X-Frame-Sign": sim_p2["sign"],
        }
        st2, res2 = _post_local(endpoint, {"page": 2}, good_hdrs2)
        assert st2 == 200

        all_items = res1["items"] + res2["items"]
        print("[L43 跨域 iframe postMessage + origin 校验靶场] 全链路验证 PASS")
        print(f"  跨端与Hook : Python == Node iframe 签名一致 | Hook 捕获 {sim_p1['hook_captured_count']} 条跨帧消息 (拦截恶意域=True)")
        print(f"  Origin风控 : 伪造子域 Origin -> HTTP {bad_st} ({bad_resp.get('msg')})")
        print(f"  双页采集   : 纯Python(p1)->HTTP {st1} | Node iframe桥接(p2)->HTTP {st2} (共 {len(all_items)} 条组件数据)")
        print(f"  代表样本   : [{all_items[0]['widget_id']}] {all_items[0]['title']} | [{all_items[-1]['widget_id']}] {all_items[-1]['title']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
