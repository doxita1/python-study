"""
L16 实战验证脚本：Cookie 反爬 30 秒分诊（HttpOnly 免逆向流 vs 前端 JS 写 document.cookie 还原流）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/mock_server_and_client.py

本脚本 100% 本地闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 通道 A（/api/httponly-flow）：服务端下发 `Set-Cookie: sid=...; HttpOnly` ->
       证明 `requests.Session()` 自动接管即可 HTTP 200，完全零逆向！
    2. 通道 B（/api/js-cookie-flow）：服务端下发 `_seed` 普通 Cookie，前端 JS 需写入 `_v_token` ->
       - 不带 `_v_token` 直接请求 -> HTTP 403；
       - 用 NodeRunner 调用 `js_cookie_gen.js` 并与纯 Python 实现逐字节交叉验算；
       - 将 `_v_token` 注入 `session.cookies` 后重发 -> HTTP 200 采回数据！
    3. 演示 `Object.defineProperty(document, 'cookie')` Hook 成功抓获写入语句。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import requests

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

COOKIE_JS = CASE_DIR / "js_cookie_gen.js"
COOKIE_SALT = "L16_JS_COOKIE_SALT_2026"
SERVER_HTTPONLY_SID = "srv_httponly_session_2026"
SERVER_JS_SEED = "seed_8f3a2c91"
DEMO_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0"


def compute_validation_cookie_py(seed: str, ts: int, user_agent: str) -> str:
    """纯 Python 精确还原前端 `_v_token` Cookie 生成算法。"""
    ua_hash = hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:16]
    canonical = f"{seed}|{ts}|{ua_hash}"
    sig = hmac.new(COOKIE_SALT.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"v1_{ts}_{sig}"


def _parse_cookie_header(raw_header: str | None) -> dict[str, str]:
    jar: dict[str, str] = {}
    if not raw_header:
        return jar
    c = SimpleCookie()
    c.load(raw_header)
    for k, morsel in c.items():
        jar[k] = morsel.value
    return jar


class _CookieTriageHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(
        self,
        status: int,
        body: dict[str, Any],
        set_cookies: list[str] | None = None,
    ) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for cookie_line in set_cookies or []:
            self.send_header("Set-Cookie", cookie_line)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        cookies = _parse_cookie_header(self.headers.get("Cookie"))
        ua = self.headers.get("User-Agent", "")

        # === 通道 A：纯服务端 HttpOnly Cookie（无需 JS 逆向）===
        if self.path == "/api/httponly-flow/init":
            self._send_json(
                200,
                {"code": 0, "msg": "httponly session issued"},
                set_cookies=[f"sid={SERVER_HTTPONLY_SID}; Path=/; HttpOnly"],
            )
            return

        if self.path == "/api/httponly-flow/data":
            if cookies.get("sid") != SERVER_HTTPONLY_SID:
                self._send_json(401, {"code": 401, "msg": "missing httponly sid"})
                return
            self._send_json(
                200,
                {
                    "code": 0,
                    "channel": "httponly",
                    "items": [{"id": "A-01", "note": "服务端 Set-Cookie 免逆向直接通过"}],
                },
            )
            return

        # === 通道 B：前端 JS 计算并写入 document.cookie ===
        if self.path == "/api/js-cookie-flow/challenge":
            self._send_json(
                200,
                {"code": 0, "msg": "seed issued; frontend JS must set _v_token cookie"},
                set_cookies=[f"_seed={SERVER_JS_SEED}; Path=/"],
            )
            return

        if self.path == "/api/js-cookie-flow/data":
            seed = cookies.get("_seed", "")
            v_token = cookies.get("_v_token", "")
            if not seed or not v_token or not v_token.startswith("v1_"):
                self._send_json(403, {"code": 403, "msg": "missing or invalid JS _v_token cookie"})
                return

            parts = v_token.split("_")
            if len(parts) != 3:
                self._send_json(403, {"code": 403, "msg": "malformed _v_token"})
                return

            try:
                ts = int(parts[1])
            except ValueError:
                self._send_json(403, {"code": 403, "msg": "invalid ts in _v_token"})
                return

            expected = compute_validation_cookie_py(seed, ts, ua)
            if not hmac.compare_digest(v_token, expected):
                self._send_json(403, {"code": 403, "msg": "JS _v_token verification failed"})
                return

            self._send_json(
                200,
                {
                    "code": 0,
                    "channel": "js_cookie",
                    "items": [
                        {"id": "B-01", "title": "前端 JS 校验 Cookie 还原成功"},
                        {"id": "B-02", "title": "已验证 Python 与 Node 输出逐字节一致"},
                    ],
                },
            )
            return

        self._send_json(404, {"code": 404, "msg": "not found"})


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CookieTriageHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1) 通道 A：HttpOnly 服务端 Cookie —— requests.Session() 零逆向自动通关
        sess_a = requests.Session()
        sess_a.trust_env = False
        r_init = sess_a.get(f"{base_url}/api/httponly-flow/init", timeout=5)
        r_data_a = sess_a.get(f"{base_url}/api/httponly-flow/data", timeout=5)
        if r_init.status_code != 200 or r_data_a.status_code != 200:
            raise AssertionError(f"通道 A 失败: init={r_init.status_code}, data={r_data_a.status_code}")

        # 2) 通道 B 负向测试：只拿 _seed 不算前端 _v_token -> 吃 HTTP 403
        sess_b = requests.Session()
        sess_b.trust_env = False
        sess_b.headers.update({"User-Agent": DEMO_UA})
        r_chal = sess_b.get(f"{base_url}/api/js-cookie-flow/challenge", timeout=5)
        r_denied = sess_b.get(f"{base_url}/api/js-cookie-flow/data", timeout=5)
        if r_chal.status_code != 200 or r_denied.status_code != 403:
            raise AssertionError(f"通道 B 负向校验异常: chal={r_chal.status_code}, denied={r_denied.status_code}")

        seed_val = sess_b.cookies.get("_seed")
        if not seed_val:
            raise AssertionError("未从服务端响应中收到 _seed Cookie！")

        # 3) NodeRunner 与纯 Python 双端交叉验算 _v_token，并验证 document.cookie Hook
        now_ts = int(time.time())
        runner = NodeRunner(COOKIE_JS)
        node_res = runner.call("computeValidationCookie", seed_val, now_ts, DEMO_UA)
        py_token = compute_validation_cookie_py(seed_val, now_ts, DEMO_UA)
        if node_res["v_token"] != py_token:
            raise AssertionError(f"Python 与 Node 生成的 _v_token 不一致: {py_token} vs {node_res['v_token']}")

        hook_demo = runner.call("demoCookieSetterHook", seed_val, now_ts, DEMO_UA)
        if not hook_demo["interceptedWrites"][0]["matchedTargetKey"]:
            raise AssertionError("document.cookie Hook 未捕获 _v_token 写入！")

        # 4) 将还原的 _v_token 注入 Session.cookies 后请求业务数据 -> HTTP 200
        sess_b.cookies.set("_v_token", py_token, domain="127.0.0.1", path="/")
        r_ok = sess_b.get(f"{base_url}/api/js-cookie-flow/data", timeout=5)
        body_b = r_ok.json()
        if r_ok.status_code != 200 or body_b.get("code") != 0:
            raise AssertionError(f"通道 B 注入 _v_token 后仍失败: HTTP {r_ok.status_code}, {body_b}")

        print("[L16 Cookie 反爬分诊 + 前端 document.cookie 还原实战] PASS")
        print(f"  通道 A (HttpOnly免逆向) : init -> data 自动携带 Set-Cookie -> HTTP {r_data_a.status_code} (0行逆向)")
        print(f"  通道 B (未补 JS Cookie) : 仅有 _seed 缺少 _v_token -> 服务端拒收 HTTP {r_denied.status_code}")
        print(f"  双端验算 & Hook 验证    : Python == Node (_v_token={py_token[:24]}...) | cookie Hook 命中=True")
        print(
            f"  通道 B (注入后采回)     : HTTP {r_ok.status_code} | 采回 {len(body_b['items'])} 条 -> "
            + " / ".join(it["title"] for it in body_b["items"])
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
