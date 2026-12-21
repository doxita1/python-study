"""
A2: OkHttp3 Interceptor HMAC-SHA256 签名还原与篡改校验实战（对应课程第 10-14 讲，Windows 零手机可运行）。

本地随机端口服务端（POST /api/v2/orders/search）精确校验 AuthInterceptor.java 中的签名协议：
  X-Body-Md5  = MD5(raw_body_bytes)
  X-App-Sign  = HMAC-SHA256(APP_HMAC_SECRET, METHOD\\nPATH\\nCANONICAL_QUERY\\nX-Device-Ts\\nX-Body-Md5)

本脚本依次验证：
1. 无签名请求 -> HTTP 403 (missing_auth_headers)
2. 篡改请求头 X-Device-Ts -> HTTP 403 (invalid_hmac_sign)
3. 签完名后篡改 1 个请求体字符 -> HTTP 403 (invalid_body_md5_or_sign)
4. 精确还原 OkHttp3 拦截器签名，拉取 Page 1 与 Page 2（HTTP 200，共 6 条订单）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_HMAC_SECRET = "A2#DemoOkHttpHmacKey2026"

ORDER_PAGES = {
    1: [
        {"order_id": "A2-1001", "title": "OkHttp3 统一拦截器抓包实战", "price": 88.0},
        {"order_id": "A2-1002", "title": "Frida Hook Java 重载定位技巧", "price": 66.0},
        {"order_id": "A2-1003", "title": "Body MD5 + HMAC-SHA256 防篡改", "price": 99.0},
    ],
    2: [
        {"order_id": "A2-2001", "title": "Query 字典序规范化对齐实战", "price": 58.0},
        {"order_id": "A2-2002", "title": "Android 请求头签名校验排错", "price": 72.0},
        {"order_id": "A2-2003", "title": "Python 复现 App 接口高并发采集", "price": 108.0},
    ],
}


def canonical_query_from_qs(query_string: str) -> str:
    """对齐 AuthInterceptor.buildCanonicalQuery：按参数名升序拼接 k=v。"""
    parsed = urllib.parse.parse_qs(query_string, keep_blank_values=True)
    parts = [f"{k}={parsed[k][0]}" for k in sorted(parsed.keys())]
    return "&".join(parts)


def compute_okhttp_headers(
    method: str,
    path: str,
    query_string: str,
    body_bytes: bytes,
    ts: str,
    secret: str = APP_HMAC_SECRET,
) -> dict[str, str]:
    body_md5 = hashlib.md5(body_bytes).hexdigest()
    canon_q = canonical_query_from_qs(query_string)
    signing_str = f"{method.upper()}\n{path}\n{canon_q}\n{ts}\n{body_md5}"
    app_sign = hmac.new(
        secret.encode("utf-8"),
        signing_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "X-Device-Ts": ts,
        "X-Body-Md5": body_md5,
        "X-App-Sign": app_sign,
    }


class OkHttpHmacHandler(BaseHTTPRequestHandler):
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
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/v2/orders/search":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-Device-Ts", "")
        client_md5 = self.headers.get("X-Body-Md5", "")
        client_sign = self.headers.get("X-App-Sign", "")
        if not (ts and client_md5 and client_sign):
            self._send_json(403, {"error": "missing_auth_headers"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)
        expected = compute_okhttp_headers("POST", parsed.path, parsed.query, raw_body, ts)

        if not hmac.compare_digest(expected["X-Body-Md5"], client_md5):
            self._send_json(403, {"error": "invalid_body_md5_or_sign"})
            return
        if not hmac.compare_digest(expected["X-App-Sign"], client_sign):
            self._send_json(403, {"error": "invalid_hmac_sign"})
            return

        req_obj = json.loads(raw_body.decode("utf-8"))
        page = int(req_obj.get("page", 1))
        items = ORDER_PAGES.get(page, ORDER_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "orders": items})


def post_request(
    opener: urllib.request.OpenerDirector,
    url: str,
    body_bytes: bytes,
    headers: dict[str, str],
) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json; charset=utf-8", **headers}
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method="POST")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), OkHttpHmacHandler)
    port = server.server_address[1]
    query = "sort=sales&city=shanghai"
    path = "/api/v2/orders/search"
    url = f"http://127.0.0.1:{port}{path}?{query}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        body1 = json.dumps({"page": 1, "keyword": "安卓抓包"}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        # 1. 反例：无签名请求头 -> HTTP 403
        st_un, r_un = post_request(opener, url, body1, {})
        assert st_un == 403 and r_un["error"] == "missing_auth_headers"

        # 2. 反例：签完名后篡改 X-Device-Ts -> HTTP 403
        hdrs_good = compute_okhttp_headers("POST", path, query, body1, ts)
        hdrs_bad_ts = {**hdrs_good, "X-Device-Ts": str(int(ts) + 1)}
        st_ts, r_ts = post_request(opener, url, body1, hdrs_bad_ts)
        assert st_ts == 403 and r_ts["error"] == "invalid_hmac_sign"

        # 3. 反例：签完名后篡改 1 个请求体字符 -> HTTP 403
        tampered_body = body1.replace(b'"page":1', b'"page":9')
        st_body, r_body = post_request(opener, url, tampered_body, hdrs_good)
        assert st_body == 403 and r_body["error"] == "invalid_body_md5_or_sign"

        # 4. 正例：精确还原 OkHttp3 拦截器签名，拉取 Page 1 与 Page 2 -> HTTP 200
        st_p1, r_p1 = post_request(opener, url, body1, hdrs_good)
        assert st_p1 == 200 and r_p1["count"] == 3

        body2 = json.dumps({"page": 2, "keyword": "Frida观测"}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        hdrs_p2 = compute_okhttp_headers("POST", path, query, body2, ts)
        st_p2, r_p2 = post_request(opener, url, body2, hdrs_p2)
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[A2 OkHttp3 Interceptor HMAC-SHA256 Lab] PASS")
        print(f"  1. Unsigned check: HTTP {st_un} ({r_un['error']})")
        print(f"  2. Tamper checks: altered ts -> HTTP {st_ts} ({r_ts['error']}); altered body -> HTTP {st_body} ({r_body['error']})")
        print(f"  3. Page 1 signed: HTTP {st_p1} | orders={r_p1['count']} | first='{r_p1['orders'][0]['title']}'")
        print(f"  4. Page 2 signed: HTTP {st_p2} | orders={r_p2['count']} | first='{r_p2['orders'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
