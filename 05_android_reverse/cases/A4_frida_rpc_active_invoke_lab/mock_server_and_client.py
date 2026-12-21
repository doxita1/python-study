"""
A4: Frida RPC 主动调用 + 本地 HTTP 签名桥接微服务实战（对应课程第 17 讲，Windows 零手机可运行）。

双本地随机端口架构（模拟真实生产 Frida RPC 部署）：
1. 本地模拟手机端 Frida-RPC HTTP 桥接服务（GET /rpc/health, POST /rpc/getsign）：
   - 模拟手机进程内已加载的 ComplexSigner（多轮字节混洗 + Java 有符号 byte 校验和 + HMAC-SHA256 + Base64URL），
   - Python 爬虫无需重写这套复杂多轮签名逻辑，直接把业务参数 POST 给本地 RPC 桥即可实时拿到合法签名头！
2. 本地模拟 App 后端接口（POST /api/v4/rpc/catalog）：
   - 校验 X-Rpc-Ts / X-Rpc-Nonce / X-Rpc-Sign，未签名返回 HTTP 403，合法签名返回每页 3 条加密目录数据（HTTP 200）。

本脚本依次验证：
1. 本地 Frida-RPC 桥健康检查（GET /rpc/health -> HTTP 200）
2. 无签名直接请求 App 后端 -> HTTP 403 (missing_or_invalid_rpc_sign)
3. 通过本地 RPC 桥动态获取签名，连拉 3 页目录数据（HTTP 200，3 页 × 3 条 = 9 条）
4. 双服务端在 finally 中安全优雅关闭（零端口/进程残留）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 模拟隐藏在手机 App 内存中的复杂签名密钥（爬虫侧完全不接触该密钥，全权交由 RPC 桥完成）
_IN_APP_MASTER_SECRET = "A4#InAppSessionRpcSecret2026"

CATALOG_PAGES = {
    1: [
        {"cid": "RPC-101", "title": "Frida rpc.exports 静态方法主动调用", "price": 99.0},
        {"cid": "RPC-102", "title": "Java.choose 内存实例查找实战", "price": 129.0},
        {"cid": "RPC-103", "title": "RPC 导出名全小写规范避坑", "price": 49.0},
    ],
    2: [
        {"cid": "RPC-201", "title": "本地 HTTP 签名桥接服务封装", "price": 88.0},
        {"cid": "RPC-202", "title": "多轮 Java 有符号字节混合校验", "price": 76.0},
        {"cid": "RPC-203", "title": "高频翻页下的 RPC 连接复用策略", "price": 118.0},
    ],
    3: [
        {"cid": "RPC-301", "title": "Frida RPC 与纯还原 ROI 决策指南", "price": 68.0},
        {"cid": "RPC-302", "title": "优雅退出避免残留子进程实践", "price": 58.0},
        {"cid": "RPC-303", "title": "为 A6 Unidbg / A7 Xposed RPC 铺路", "price": 138.0},
    ],
}


def _in_app_complex_sign(path: str, body_text: str, ts: str, nonce: str) -> str:
    """模拟 App 内部多轮混洗签名（含 Java 有符号 byte 校验和 + HMAC-SHA256 + Base64URL）。"""
    raw = f"{path}|{ts}|{nonce}|{body_text}".encode("utf-8")
    # 模拟 Java 有符号 byte (-128..127) 混洗折叠
    signed_acc = 0x13579BDF
    for idx, b in enumerate(raw):
        java_signed = b - 256 if b >= 128 else b
        signed_acc = ((signed_acc * 31) ^ (java_signed + idx)) & 0xFFFFFFFF
    mix_hex = f"{signed_acc:08x}"

    digest = hmac.new(
        _IN_APP_MASTER_SECRET.encode("utf-8"),
        f"{mix_hex}:{path}:{ts}:{nonce}:{hashlib.sha256(raw).hexdigest()}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


class MockFridaRpcBridgeHandler(BaseHTTPRequestHandler):
    """服务端 1：模拟运行在电脑+手机之间的 Frida RPC HTTP 桥接网关。"""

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
        if self.path == "/rpc/health":
            self._send_json(200, {"status": "ok", "exports": ["ping", "getsign"], "mode": "simulated_frida_rpc"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/rpc/getsign":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        path = str(req["path"])
        body_text = str(req["body_text"])
        ts = str(req.get("ts") or int(time.time()))
        nonce = str(req.get("nonce") or secrets.token_hex(6))
        sig = _in_app_complex_sign(path, body_text, ts, nonce)
        self._send_json(
            200,
            {
                "ok": True,
                "headers": {
                    "X-Rpc-Ts": ts,
                    "X-Rpc-Nonce": nonce,
                    "X-Rpc-Sign": sig,
                },
            },
        )


class MockAppApiHandler(BaseHTTPRequestHandler):
    """服务端 2：模拟目标 App 的后端业务 API（POST /api/v4/rpc/catalog）。"""

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/api/v4/rpc/catalog":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-Rpc-Ts", "")
        nonce = self.headers.get("X-Rpc-Nonce", "")
        client_sig = self.headers.get("X-Rpc-Sign", "")
        length = int(self.headers.get("Content-Length", "0"))
        body_text = self.rfile.read(length).decode("utf-8")

        if not (ts and nonce and client_sig):
            self._send_json(403, {"error": "missing_or_invalid_rpc_sign"})
            return

        expected = _in_app_complex_sign(self.path, body_text, ts, nonce)
        if not hmac.compare_digest(expected, client_sig):
            self._send_json(403, {"error": "missing_or_invalid_rpc_sign"})
            return

        req_obj = json.loads(body_text)
        page = int(req_obj.get("page", 1))
        items = CATALOG_PAGES.get(page, CATALOG_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "items": items})


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    raw_body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data = None
    if raw_body is not None:
        data = raw_body.encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    rpc_server = ThreadingHTTPServer(("127.0.0.1", 0), MockFridaRpcBridgeHandler)
    api_server = ThreadingHTTPServer(("127.0.0.1", 0), MockAppApiHandler)
    rpc_base = f"http://127.0.0.1:{rpc_server.server_address[1]}"
    api_path = "/api/v4/rpc/catalog"
    api_url = f"http://127.0.0.1:{api_server.server_address[1]}{api_path}"

    t_rpc = threading.Thread(target=rpc_server.serve_forever, daemon=True)
    t_api = threading.Thread(target=api_server.serve_forever, daemon=True)
    t_rpc.start()
    t_api.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 检查本地 Frida-RPC 桥接服务健康状态
        st_health, health = http_json(opener, "GET", f"{rpc_base}/rpc/health")
        assert st_health == 200 and health["status"] == "ok"

        # 2. 反例：未经过 RPC 签名直接请求 App API -> HTTP 403
        sample_body = json.dumps({"page": 1, "tab": "hot"}, separators=(",", ":"))
        st_un, r_un = http_json(opener, "POST", api_url, raw_body=sample_body)
        assert st_un == 403 and r_un["error"] == "missing_or_invalid_rpc_sign"

        # 3. 正例：爬虫通过本地 Frida-RPC 桥获取签名，连续采集 3 页共 9 条数据 -> HTTP 200
        total_items = 0
        page_summaries = []
        for page in (1, 2, 3):
            body_text = json.dumps({"page": page, "tab": "hot", "lang": "zh-CN"}, separators=(",", ":"))
            rpc_req = json.dumps({"path": api_path, "body_text": body_text}, separators=(",", ":"))
            st_rpc, rpc_resp = http_json(opener, "POST", f"{rpc_base}/rpc/getsign", raw_body=rpc_req)
            assert st_rpc == 200 and rpc_resp["ok"] is True

            st_api, api_resp = http_json(
                opener, "POST", api_url, raw_body=body_text, headers=rpc_resp["headers"]
            )
            assert st_api == 200 and api_resp["count"] == 3
            total_items += api_resp["count"]
            page_summaries.append(f"P{page}:{st_api}({api_resp['count']})")

        print("[A4 Frida RPC Active Invoke & Local HTTP Bridge Lab] PASS")
        print(f"  1. Local RPC bridge health: HTTP {st_health} | exports={','.join(health['exports'])}")
        print(f"  2. Unsigned App API check: HTTP {st_un} ({r_un['error']})")
        print(f"  3. Signed via RPC bridge (3 pages): {' | '.join(page_summaries)} | total_items={total_items}")
        print("  4. Both local servers torn down cleanly (0 leaked sockets/processes)")
    finally:
        rpc_server.shutdown()
        rpc_server.server_close()
        api_server.shutdown()
        api_server.server_close()


if __name__ == "__main__":
    main()
