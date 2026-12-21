"""
L6 实战案例：本地动态请求头 + 双重 HMAC-SHA512 全链路验证靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L6_dynamic_header_hmac_lab/mock_server_and_client.py

验证流程（100% 本地闭环，自动绑定 127.0.0.1 随机空闲端口并绕过系统代理）：
    1. Python (sign_solution.py) vs Node (NodeRunner -> target_frontend_sign.js) 逐字节验算；
    2. 负向验证：请求体被篡改导致 X-Content-MD5 与签名失配 -> 服务端拒收 HTTP 403；
    3. 正向实战：第 1 页用纯 Python 签名 (HTTP 200)，第 2 页用 NodeRunner 签名 (HTTP 200)！
"""

from __future__ import annotations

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

# 引入仓库统一的 NodeRunner
MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from sign_solution import (
    build_signed_headers,
    canonical_json_body,
    compute_content_md5,
    derive_dynamic_header_key,
)

CASE_DIR = Path(__file__).resolve().parent
FRONTEND_SIGN_JS = CASE_DIR / "target_frontend_sign.js"
API_PATH = "/api/v2/enterprise/search"

# 模拟企业工商公开检索库
MOCK_ENTERPRISES: list[dict[str, Any]] = [
    {"ent_id": f"ENT-2026-{i:03d}", "name": name, "region": region, "capital_wan": cap}
    for i, (name, region, cap) in enumerate(
        [
            ("星河智能科技有限公司", "浙江", 5000),
            ("青云数据服务有限公司", "浙江", 1200),
            ("远景工业互联网有限公司", "浙江", 8000),
            ("数智供应链科技有限公司", "浙江", 3600),
            ("华东精密传感有限公司", "浙江", 2500),
            ("领航云算信息有限公司", "浙江", 4200),
        ],
        start=1,
    )
]


class _DynamicHmacHandler(BaseHTTPRequestHandler):
    """模拟严格校验动态 Header 键名、HMAC 值、时间戳与 X-Content-MD5 的商业后端"""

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
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != API_PATH:
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")

        # 1. 校验时间戳窗口（60 秒防重放）
        ts_header = self.headers.get("X-Timestamp", "")
        try:
            ts_int = int(ts_header)
        except ValueError:
            self._send_json(401, {"code": 401, "msg": "missing or invalid timestamp"})
            return
        if abs(int(time.time()) - ts_int) > 60:
            self._send_json(401, {"code": 401, "msg": "timestamp expired"})
            return

        # 2. 校验 X-Content-MD5 与实际请求体一致
        recv_md5 = self.headers.get("X-Content-MD5", "")
        expected_md5 = compute_content_md5(raw_body)
        if recv_md5 != expected_md5:
            self._send_json(403, {"code": 403, "msg": "content-md5 mismatch"})
            return

        # 3. 推导并提取动态 Header 键名与值
        expected_dyn_key = derive_dynamic_header_key(parsed.path)
        recv_dyn_val = self.headers.get(expected_dyn_key, "")
        if not recv_dyn_val:
            self._send_json(403, {"code": 403, "msg": "missing dynamic header key"})
            return

        # 4. 还原 query 字典并核验第二重 HMAC-SHA512 签名
        query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query_dict = {k: v for k, v in query_pairs}
        expected = build_signed_headers(parsed.path, query_dict, raw_body, timestamp=ts_header)
        if recv_dyn_val != expected["dynamic_header_value"]:
            self._send_json(403, {"code": 403, "msg": "invalid dynamic hmac signature"})
            return

        page = max(1, int(query_dict.get("page", "1")))
        size = max(1, min(10, int(query_dict.get("size", "3"))))
        start = (page - 1) * size
        self._send_json(
            200,
            {
                "code": 0,
                "msg": "ok",
                "page": page,
                "total": len(MOCK_ENTERPRISES),
                "items": MOCK_ENTERPRISES[start : start + size],
            },
        )


def _post_local(
    base_url: str,
    api_path: str,
    query_obj: dict[str, Any],
    raw_body: str,
    headers: dict[str, str],
) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    qs = urllib.parse.urlencode(query_obj)
    full_url = f"{base_url}{api_path}?{qs}"
    req_headers = {"Content-Type": "application/json; charset=utf-8", **headers}
    req = urllib.request.Request(
        full_url,
        data=raw_body.encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DynamicHmacHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    runner = NodeRunner(FRONTEND_SIGN_JS)

    try:
        now_ts = int(time.time())
        body_p1 = canonical_json_body({"region": "浙江", "industry": "软件服务"})
        query_p1 = {"keyword": "科技", "page": 1, "size": 3}

        # Step 1: Python vs Node 逐字节交叉验算
        py_signed = build_signed_headers(API_PATH, query_p1, body_p1, timestamp=now_ts)
        node_signed = runner.call("buildSignedHeaders", API_PATH, query_p1, body_p1, now_ts)
        if py_signed["headers"] != node_signed["headers"]:
            raise AssertionError("Python 与 Node 生成的动态请求头不一致！")

        # Step 2: 负向验证 —— 篡改 POST 请求体导致 Content-MD5 校验失败 (HTTP 403)
        tampered_body = canonical_json_body({"region": "北京", "industry": "篡改测试"})
        bad_status, bad_resp = _post_local(
            base_url, API_PATH, query_p1, tampered_body, py_signed["headers"]
        )
        assert bad_status == 403, f"预期篡改请求体返回 403，实际返回 {bad_status}"

        # Step 3: 正向采集 —— 第 1 页用纯 Python，第 2 页用 NodeRunner
        st1, res1 = _post_local(base_url, API_PATH, query_p1, body_p1, py_signed["headers"])
        assert st1 == 200, f"Python 签名第 1 页失败: {st1} {res1}"

        query_p2 = {"keyword": "科技", "page": 2, "size": 3}
        body_p2 = canonical_json_body({"region": "浙江", "industry": "软件服务"})
        node_signed_p2 = runner.call("buildSignedHeaders", API_PATH, query_p2, body_p2, int(time.time()))
        st2, res2 = _post_local(base_url, API_PATH, query_p2, body_p2, node_signed_p2["headers"])
        assert st2 == 200, f"Node 签名第 2 页失败: {st2} {res2}"

        all_items = res1["items"] + res2["items"]
        print("[L6 动态Header + 双HMAC 商业靶场] 全链路验证 PASS")
        print(f"  本地靶场    : 127.0.0.1:{port} | Python == Node 逐字节一致: PASS")
        print(f"  动态头示例  : key={py_signed['dynamic_header_key']} | md5={py_signed['content_md5']}")
        print(f"  篡改拦截    : 篡改Body -> HTTP {bad_status} ({bad_resp.get('msg')}) | 正常采集 -> HTTP {st1}/{st2}")
        print(f"  采得条数    : 2 页共 {len(all_items)} 条（总计 {res1['total']} 家企业），代表样本:")
        for idx, row in enumerate([res1["items"][0], res2["items"][0]], start=1):
            print(f"    {idx}. [{row['ent_id']}] {row['name']} | {row['region']} | 注册资本 {row['capital_wan']} 万")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
