"""
A14 — iOS 逆向进阶第 14 关：Objective-C `VCSPUtil` / `CCHmac` 联调 + iOS Frida RPC 服务实战

复用本模块 `toolkit/frida_rpc_bridge.py` 的 `LocalMockRpcBridge` 与 `invoke_http_rpc`，
在 Windows 本地零设备闭环演示 iOS 逆向课程第 04–06 讲的核心工作流：
  1. 启动 `LocalMockRpcBridge` 模拟 iPhone 进程内导出的 `ios_sign` RPC 服务（实现 `+[VCSPUtil signWithParams:timestamp:]`
     的 `CCHmac(kCCHmacAlgSHA256)` + `base64EncodedStringWithOptions:0` 签名）；
  2. 启动本地临时端口 iOS App API 服务端 (`GET /api/ios/v2/catalog?page=1..3`)；
  3. 验证无签名 / 篡改签名均被拒绝 -> HTTP 403；
  4. 通过 `invoke_http_rpc(bridge.base_url, "ios_sign", ...)` 连续签发 3 页并采回 9 条数据 (HTTP 200)，
     退出上下文自动关闭 RPC 桥接与 API 服务端，零进程残留！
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
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.frida_rpc_bridge import LocalMockRpcBridge, invoke_http_rpc  # noqa: E402

IOS_VCSP_SECRET = b"ios_vcsp_hmac_secret_2026"

MOCK_IOS_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"sku": "IOS-101", "brand": "VCSP精选", "title": "降噪无线耳机 Pro"},
        {"sku": "IOS-102", "brand": "VCSP精选", "title": "磁吸便携充电宝 10000mAh"},
        {"sku": "IOS-103", "brand": "VCSP精选", "title": "超薄碳纤维手机壳"},
    ],
    2: [
        {"sku": "IOS-201", "brand": "VCSP精选", "title": "雷电4高速数据线 1.5m"},
        {"sku": "IOS-202", "brand": "VCSP精选", "title": "桌面无线三合一充底座"},
        {"sku": "IOS-203", "brand": "VCSP精选", "title": "蓝牙多设备静音键盘"},
    ],
    3: [
        {"sku": "IOS-301", "brand": "VCSP精选", "title": "便携折叠笔记本支架"},
        {"sku": "IOS-302", "brand": "VCSP精选", "title": "Type-C 千兆网口扩展坞"},
        {"sku": "IOS-303", "brand": "VCSP精选", "title": "智能屏幕挂灯 护眼版"},
    ],
}


def vcsp_cchmac_sha256_sign(params: dict[str, Any], ts: str) -> str:
    """精确还原 Objective-C `+[VCSPUtil signWithParams:timestamp:]`（CCHmac SHA256 + Base64 options=0）。"""
    canonical_pairs = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    canonical = f"{canonical_pairs}|ts={ts}|ios_v2"
    digest = hmac.new(IOS_VCSP_SECRET, canonical.encode("utf-8"), hashlib.sha256).digest()
    b64 = base64.b64encode(digest).decode("ascii")
    return f"iosv_{b64}"


class IosCatalogApiHandler(BaseHTTPRequestHandler):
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
        if parsed.path != "/api/ios/v2/catalog":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        page = qs.get("page", ["1"])[0]
        channel = qs.get("channel", ["appstore"])[0]
        ts = self.headers.get("X-iOS-Ts", "")
        sign = self.headers.get("X-iOS-Sign", "")

        if not ts or not sign:
            self._send_json(403, {"code": 403, "error": "missing_ios_sign"})
            return

        expected = vcsp_cchmac_sha256_sign({"channel": channel, "page": page}, ts)
        if not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_ios_sign"})
            return

        page_int = int(page)
        self._send_json(200, {"code": 200, "page": page_int, "items": MOCK_IOS_PAGES.get(page_int, [])})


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

    rpc_counter = {"calls": 0}

    def _rpc_ios_sign(payload: dict[str, Any]) -> dict[str, str]:
        rpc_counter["calls"] += 1
        params = dict(payload.get("params") or {})
        ts = str(payload.get("ts") or int(time.time()))
        return {"sign": vcsp_cchmac_sha256_sign(params, ts), "ts": ts}

    api_server = ThreadingHTTPServer(("127.0.0.1", 0), IosCatalogApiHandler)
    threading.Thread(target=api_server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    api_base = f"http://127.0.0.1:{api_server.server_address[1]}"

    try:
        with LocalMockRpcBridge({"ios_sign": _rpc_ios_sign}) as bridge:
            # 1. 检查 RPC 桥接器健康状态
            st_health, health_body = http_get(opener, f"{bridge.base_url}/health")
            assert st_health == 200 and health_body["ok"] is True and "ios_sign" in health_body["actions"]

            # 2. 反例：未签名 & 篡改签名 -> HTTP 403
            st_unsigned, _ = http_get(opener, f"{api_base}/api/ios/v2/catalog?page=1&channel=appstore")
            assert st_unsigned == 403

            st_tampered, body_tampered = http_get(
                opener,
                f"{api_base}/api/ios/v2/catalog?page=1&channel=appstore",
                headers={"X-iOS-Ts": str(int(time.time())), "X-iOS-Sign": "iosv_tampered_invalid_signature"},
            )
            assert st_tampered == 403 and body_tampered["error"] == "invalid_ios_sign"

            # 3. 正例：通过 iOS Frida RPC 网关连续签发并采回 3 页共 9 条数据
            collected: list[dict[str, Any]] = []
            for page in (1, 2, 3):
                ts_str = str(int(time.time()))
                rpc_resp = invoke_http_rpc(
                    bridge.base_url,
                    "ios_sign",
                    {"params": {"channel": "appstore", "page": str(page)}, "ts": ts_str},
                )
                assert rpc_resp["ok"] is True
                sign_res = rpc_resp["result"]

                st_api, body_api = http_get(
                    opener,
                    f"{api_base}/api/ios/v2/catalog?page={page}&channel=appstore",
                    headers={
                        "User-Agent": "iOSDemo/5.2 (iPhone; iOS 17.4)",
                        "X-iOS-Ts": sign_res["ts"],
                        "X-iOS-Sign": sign_res["sign"],
                    },
                )
                assert st_api == 200 and len(body_api["items"]) == 3
                collected.extend(body_api["items"])

            assert len(collected) == 9 and rpc_counter["calls"] == 3

        print("[A14 iOS 逆向进阶 | Objective-C VCSPUtil/CCHmac + iOS Frida RPC 3页采集] PASS")
        print(f"  RPC 桥接与拦截校验 : /health -> HTTP {st_health} | 无签名 -> {st_unsigned} | 篡改签名 -> {st_tampered}")
        print(f"  3 页 RPC 采回成功  : LocalMockRpcBridge 签发 {rpc_counter['calls']} 次 -> iOS API 3/3 HTTP 200 (共 {len(collected)} 条)")
        print(f"  首尾样本确认       : {collected[0]['sku']} ({collected[0]['title']}) .. {collected[-1]['sku']} ({collected[-1]['title']})")
        print("  资源回收校验       : LocalMockRpcBridge 上下文已自动关闭，零后台进程残留")
    finally:
        api_server.shutdown()
        api_server.server_close()


if __name__ == "__main__":
    main()
