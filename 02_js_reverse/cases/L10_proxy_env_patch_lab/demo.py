"""
L10 实战验证脚本：本地模拟靶场（粗糙 {} 吃 403 -> Proxy 诊断暗坑 -> 原型链精准补齐拿 200）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L10_proxy_env_patch_lab/demo.py

本脚本完全本地自闭环（绑定 127.0.0.1 随机空闲端口，显式绕过系统代理）：
    1. 启动模拟商品接口 GET /api/products?page=<p>&ts=<ts>&token=<tok>；
    2. 阶段 1（踩坑）：运行 step1_proxy_probe.js（粗糙 {} 环境）-> 靶标静默吐出 fake_ 签名 -> 发往服务端被拒收 HTTP 403；
    3. 阶段 2（诊断）：展示 Proxy 探针自动捕获的缺失属性与原型链异常清单；
    4. 阶段 3（通关）：运行 step2_patched_env.js（原型链 + native toString 精准补齐）-> 请求第 1、2 页全部 HTTP 200！
"""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

PROBE_JS = CASE_DIR / "step1_proxy_probe.js"
PATCHED_JS = CASE_DIR / "step2_patched_env.js"

EXPECTED_HOST = "shop.lab.local"
EXPECTED_SID = "demo_session_2026"
LAB_SECRET = "L10_ENV_SECRET_2026"

MOCK_PRODUCTS: list[dict[str, Any]] = [
    {"sku": "SKU-1001", "name": "工业温湿度记录仪", "price": 299},
    {"sku": "SKU-1002", "name": "便携式激光测距仪", "price": 185},
    {"sku": "SKU-1003", "name": "蓝牙条码扫描枪", "price": 240},
    {"sku": "SKU-1004", "name": "高精度电子秤", "price": 320},
]


def compute_expected_real_token(page: int, ts: int) -> str:
    """服务端独立复算真实签名，拒绝一切 fake_ 投毒令牌。"""
    canonical = (
        f"{EXPECTED_HOST}|page={page}|ts={ts}|sid={EXPECTED_SID}"
        f"|tag=[object Navigator]|wd=false|native=1|{LAB_SECRET}"
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    return f"real_{digest}"


class _EnvGuardHandler(BaseHTTPRequestHandler):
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
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/products":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        try:
            page = int(qs.get("page", ["1"])[0])
            ts = int(qs.get("ts", ["0"])[0])
            token = str(qs.get("token", [""])[0])
        except ValueError:
            self._send_json(400, {"code": 400, "msg": "bad query parameters"})
            return

        expected = compute_expected_real_token(page, ts)
        if token != expected:
            self._send_json(403, {"code": 403, "msg": "rejected: invalid or poisoned env token"})
            return

        start = (page - 1) * 2
        items = MOCK_PRODUCTS[start : start + 2]
        self._send_json(200, {"code": 0, "msg": "ok", "page": page, "items": items})


def _get_local_json(url: str) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EnvGuardHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/api/products"

    try:
        now_ts = int(time.time())
        probe_runner = NodeRunner(PROBE_JS)
        patched_runner = NodeRunner(PATCHED_JS)

        # 阶段 1：粗糙 {} 环境 -> 静默返回 fake_ 签名 -> 请求服务端吃 HTTP 403
        probe_report = probe_runner.call("runProxyProbe", 1, now_ts)
        fake_token = probe_report["token"]
        if not fake_token.startswith("fake_"):
            raise AssertionError(f"粗糙环境预期应产生 fake_ 投毒签名，实际得到: {fake_token}")

        status_bad, _ = _get_local_json(f"{base_url}?page=1&ts={now_ts}&token={fake_token}")
        if status_bad != 403:
            raise AssertionError(f"假签名预期被服务端 403 拦截，实际 HTTP {status_bad}")

        # 阶段 2 & 3：原型链 + native toString 精准补齐 -> 连续请求 2 页全部 HTTP 200
        fetched_items: list[dict[str, Any]] = []
        valid_tokens: list[str] = []
        for page in (1, 2):
            signed = patched_runner.call("generateValidToken", page, now_ts + page)
            tok = signed["token"]
            if not signed.get("envOk") or not tok.startswith("real_"):
                raise AssertionError(f"补环境后仍未生成真实签名: {signed}")
            status_ok, body = _get_local_json(
                f"{base_url}?page={page}&ts={now_ts + page}&token={tok}"
            )
            if status_ok != 200 or body.get("code") != 0:
                raise AssertionError(f"第 {page} 页请求失败: HTTP {status_ok}, body={body}")
            valid_tokens.append(tok)
            fetched_items.extend(body["items"])

        print("[L10 补环境与原型链检测实战 | Proxy诊断 -> 原型链补齐] PASS")
        print(
            f"  阶段 1 (粗糙 {{}}) : 静默吐出 {fake_token[:18]}... (失败 {probe_report['failedChecksCount']}/7 项) -> 服务端返回 HTTP {status_bad}"
        )
        print(
            f"  阶段 2 (Proxy探针): 拦截 {probe_report['totalEvents']} 次访问，定位 {len(probe_report['missingItems'])} 处暗坑: "
            + ", ".join(probe_report["missingItems"][:5])
        )
        print(
            f"  阶段 3 (精准补环境): 原型链 + [native code] 补齐 -> Page 1 & Page 2 全部 HTTP 200"
        )
        print(f"  合法签名样本     : {valid_tokens[0]}")
        print(
            f"  采回数据样本     : 共 {len(fetched_items)} 条 -> "
            + " | ".join(f"{it['sku']}:{it['name']}(¥{it['price']})" for it in fetched_items[:3])
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
