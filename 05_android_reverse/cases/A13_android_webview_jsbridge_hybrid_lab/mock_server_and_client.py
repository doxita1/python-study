"""
A13 — 混合开发 App 第 13 关：WebView H5 + `@JavascriptInterface` 跨端双层签名实战

完整本地跨语言闭环（JS Layer-1 + Java-restored Layer-2，零手机、零外部依赖）：
  1. 用 Node.js 真实执行 `webview_page_sign.js` 生成 Layer-1 H5 载荷，并校验与纯 Python Layer-1 100% 一致；
  2. 用纯 Python 还原 `HybridWebViewBridge.java` 的 `@JavascriptInterface nativeSign()` (Layer-2 HMAC-SHA256)；
  3. 启动本地临时端口 Hybrid App API (`GET /api/hybrid/offers?page=1..2`)：
       - 仅带 Layer-1 H5 签名（缺少 Android Java Bridge Layer-2）-> HTTP 403 (`missing_java_bridge_layer`)
       - 篡改 Layer-2 签名 -> HTTP 403 (`invalid_hybrid_sign`)
       - 完整 JS Layer-1 + Java Layer-2 双层签名 -> 采回 2 页共 6 条数据 (`HTTP 200`)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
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
WEBVIEW_JS = CASE_DIR / "webview_page_sign.js"

H5_LAYER1_SALT = "h5_webview_salt_v1"
APP_BRIDGE_KEY = b"android_jsbridge_layer2_secret_2026"

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"offer_id": "HYB-101", "channel": "WebView活动页", "title": "双端联名满减券 A"},
        {"offer_id": "HYB-102", "channel": "WebView活动页", "title": "跨端桥接专享折扣 B"},
        {"offer_id": "HYB-103", "channel": "WebView活动页", "title": "混合容器会员礼包 C"},
    ],
    2: [
        {"offer_id": "HYB-201", "channel": "WebView活动页", "title": "JSBridge 二次验签券 D"},
        {"offer_id": "HYB-202", "channel": "WebView活动页", "title": "H5 详情页实时价 E"},
        {"offer_id": "HYB-203", "channel": "WebView活动页", "title": "原生容器结算单 F"},
    ],
}


def py_layer1_payload(params: dict[str, Any], ts: int) -> dict[str, str]:
    canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    h5_hash16 = hashlib.sha256(f"{canonical}|ts={ts}|{H5_LAYER1_SALT}".encode("utf-8")).hexdigest()[:16]
    return {
        "canonical": canonical,
        "h5Hash16": h5_hash16,
        "layer1Payload": f"{canonical}|ts={ts}|h5={h5_hash16}",
    }


def node_layer1_payload(params: dict[str, Any], ts: int) -> dict[str, str]:
    """真实调用 webview_page_sign.js 生成 H5 Layer-1 载荷，验证 JS ↔ Python 100% 对齐。"""
    proc = subprocess.run(
        ["node", str(WEBVIEW_JS), "--params", json.dumps(params, ensure_ascii=False), "--ts", str(ts)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def java_bridge_layer2_sign(layer1_payload: str) -> str:
    """还原 HybridWebViewBridge.java `@JavascriptInterface nativeSign(layer1Payload)`。"""
    parts = layer1_payload.split("|h5=")
    h5_tag = parts[1] if len(parts) == 2 else "0000000000000000"
    mac32 = hmac.new(APP_BRIDGE_KEY, f"bridge_v2|{layer1_payload}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"hyb_{h5_tag}_{mac32}"


class HybridApiHandler(BaseHTTPRequestHandler):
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
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/hybrid/offers":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        cat = qs.get("cat", ["hybrid"])[0]
        ts_raw = self.headers.get("X-H5-Ts", "")
        h5_payload = self.headers.get("X-H5-Payload", "")
        hybrid_sign = self.headers.get("X-Hybrid-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_ts"})
            return

        expected_l1 = py_layer1_payload({"page": page, "cat": cat}, ts)["layer1Payload"]
        if h5_payload != expected_l1:
            self._send_json(403, {"code": 403, "error": "invalid_layer1_payload"})
            return

        if not hybrid_sign.startswith("hyb_"):
            self._send_json(403, {"code": 403, "error": "missing_java_bridge_layer"})
            return

        expected_l2 = java_bridge_layer2_sign(expected_l1)
        if not hmac.compare_digest(expected_l2, hybrid_sign):
            self._send_json(403, {"code": 403, "error": "invalid_hybrid_sign"})
            return

        self._send_json(200, {"code": 200, "page": page, "items": MOCK_PAGES.get(page, [])})


def http_get(opener: urllib.request.OpenerDirector, url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), HybridApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"

    try:
        ts = int(time.time())
        p1_params = {"page": 1, "cat": "hybrid"}

        # 1. 验证 Node.js (webview_page_sign.js) 与 Python Layer-1 载荷 100% 逐字节一致
        js_l1 = node_layer1_payload(p1_params, ts)
        py_l1 = py_layer1_payload(p1_params, ts)
        assert js_l1 == py_l1

        # 2. 反例 1：只带 H5 Layer-1（未调用 AndroidBridge Layer-2）-> HTTP 403
        st_l1_only, body_l1_only = http_get(
            opener,
            f"{base_url}/api/hybrid/offers?page=1&cat=hybrid",
            headers={
                "X-H5-Ts": str(ts),
                "X-H5-Payload": js_l1["layer1Payload"],
                "X-Hybrid-Sign": f"h5only_{js_l1['h5Hash16']}",
            },
        )
        assert st_l1_only == 403 and body_l1_only["error"] == "missing_java_bridge_layer"

        # 3. 反例 2：篡改 Java Layer-2 签名 -> HTTP 403
        good_l2 = java_bridge_layer2_sign(js_l1["layer1Payload"])
        bad_l2 = good_l2[:-1] + ("0" if good_l2[-1] != "0" else "1")
        st_tampered, body_tampered = http_get(
            opener,
            f"{base_url}/api/hybrid/offers?page=1&cat=hybrid",
            headers={"X-H5-Ts": str(ts), "X-H5-Payload": js_l1["layer1Payload"], "X-Hybrid-Sign": bad_l2},
        )
        assert st_tampered == 403 and body_tampered["error"] == "invalid_hybrid_sign"

        # 4. 正例：完整 JS Layer-1 + Java Layer-2 双层签名采回 2 页共 6 条
        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            l1 = node_layer1_payload({"page": page, "cat": "hybrid"}, ts) if page == 1 else py_layer1_payload({"page": page, "cat": "hybrid"}, ts)
            l2_sign = java_bridge_layer2_sign(l1["layer1Payload"])
            st, body = http_get(
                opener,
                f"{base_url}/api/hybrid/offers?page={page}&cat=hybrid",
                headers={"X-H5-Ts": str(ts), "X-H5-Payload": l1["layer1Payload"], "X-Hybrid-Sign": l2_sign},
            )
            assert st == 200 and len(body["items"]) == 3
            collected.extend(body["items"])

        assert len(collected) == 6
        print("[A13 混合开发 App | WebView H5 + @JavascriptInterface 跨端双层签名] PASS")
        print("  Layer-1 跨语言对齐 : Node(webview_page_sign.js) == Python (h5Hash16 & layer1Payload 100% 一致)")
        print(f"  单层/篡改拦截校验  : 仅H5单层->{st_l1_only} ({body_l1_only['error']}) | 篡改Java层->{st_tampered}")
        print(f"  双层签名采回成功   : JS Layer-1 + Java Layer-2 -> 2 页共 {len(collected)} 条 ({collected[0]['offer_id']}..{collected[-1]['offer_id']})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
