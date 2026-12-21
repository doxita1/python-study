"""
L22 实战验证脚本：现代 GraphQL 单入口靶场（operationName 路由 + Persisted Query + 加密 variables + HMAC）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L22_graphql_signed_query_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动单一 `/graphql` 接口，同时承载 `GetAppConfig`、`SearchProducts`、`GetProductDetail` 3 个操作；
    2. 验算纯 Python 与 Node (`gql_sign.js`) 生成的 `variables.cipher` 与 `X-Gql-Sign` 100% 逐字节一致；
    3. 负向验证 A：传错 `extensions.persistedQuery.sha256Hash` -> 返回标准 `PersistedQueryNotFound` 错误；
    4. 负向验证 B：缺失/伪造 `X-Gql-Sign` 请求头 -> 服务端拒绝 HTTP 403；
    5. 正向采集：调用 `GetAppConfig`，随后用纯 Python(第 1 页) + NodeRunner(第 2 页) 抓回 6 条商品，
       再复用同一个 `/graphql` URL 查询 `GetProductDetail` 详情全部 HTTP 200！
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

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

GQL_JS = CASE_DIR / "gql_sign.js"

GQL_HMAC_SECRET = "L22_GQL_HMAC_SECRET_2026"
GQL_AES_KEY = b"L22_GQL_AES_KEY6"
GQL_AES_IV = b"L22_GQL_AES_IV06"

SEARCH_QUERY_DOC = (
    "query SearchProducts($cipher: String!) { searchProducts(cipher: $cipher) { total items { sku name price } } }"
)
DETAIL_QUERY_DOC = (
    "query GetProductDetail($sku: String!) { productDetail(sku: $sku) { sku name price stock } }"
)
SEARCH_QUERY_HASH = hashlib.sha256(SEARCH_QUERY_DOC.encode("utf-8")).hexdigest()
DETAIL_QUERY_HASH = hashlib.sha256(DETAIL_QUERY_DOC.encode("utf-8")).hexdigest()

MOCK_PRODUCTS: list[dict[str, Any]] = [
    {"sku": "KB-101", "name": "客制化铝坨坨机械键盘 75%", "price": 499, "stock": 38},
    {"sku": "KB-102", "name": "静音红轴办公机械键盘 104键", "price": 269, "stock": 120},
    {"sku": "KB-103", "name": "三模热插拔矮轴便携机械键盘", "price": 359, "stock": 54},
    {"sku": "KB-104", "name": "复古PBT键帽无线机械键盘", "price": 319, "stock": 76},
    {"sku": "KB-105", "name": "磁轴低延迟竞技机械键盘", "price": 589, "stock": 22},
    {"sku": "KB-106", "name": "分体人体工学机械键盘", "price": 699, "stock": 15},
]


def encrypt_variables_py(vars_obj: dict[str, Any]) -> str:
    raw = json.dumps(vars_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(GQL_AES_KEY, AES.MODE_CBC, GQL_AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def decrypt_variables_py(cipher_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_b64)
    decipher = AES.new(GQL_AES_KEY, AES.MODE_CBC, GQL_AES_IV)
    return json.loads(unpad(decipher.decrypt(raw), 16).decode("utf-8"))


def sign_gql_headers_py(operation_name: str, query_hash: str, cipher_str: str, ts: int) -> dict[str, str]:
    canonical = f"{operation_name}|{query_hash}|{cipher_str}|{ts}"
    sign = hmac.new(GQL_HMAC_SECRET.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"X-Timestamp": str(ts), "X-Gql-Sign": sign}


def build_search_request_py(keyword: str, page: int, page_size: int, ts: int) -> dict[str, Any]:
    cipher = encrypt_variables_py({"keyword": keyword, "page": page, "pageSize": page_size})
    headers = sign_gql_headers_py("SearchProducts", SEARCH_QUERY_HASH, cipher, ts)
    body = {
        "operationName": "SearchProducts",
        "variables": {"cipher": cipher},
        "extensions": {"persistedQuery": {"version": 1, "sha256Hash": SEARCH_QUERY_HASH}},
    }
    return {"headers": headers, "body": body}


class _GraphqlHandler(BaseHTTPRequestHandler):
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
        if self.path != "/graphql":
            self._send_json(404, {"errors": [{"message": "endpoint not found"}]})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"errors": [{"message": "invalid JSON body"}]})
            return

        op_name = str(payload.get("operationName") or "")
        variables = payload.get("variables") or {}
        pq = (payload.get("extensions") or {}).get("persistedQuery") or {}
        pq_hash = str(pq.get("sha256Hash") or "")

        # 操作 1：公开配置（用于模拟 Network 中与业务混在一起的噪音 /graphql 请求）
        if op_name == "GetAppConfig":
            self._send_json(200, {"data": {"appConfig": {"apiVersion": "2026.4", "persistedQueryOnly": True}}})
            return

        # 操作 2：受保护的商品搜索（校验 Persisted Query Hash + X-Gql-Sign + AES 加密 variables）
        if op_name == "SearchProducts":
            if pq_hash != SEARCH_QUERY_HASH:
                self._send_json(
                    200,
                    {
                        "errors": [
                            {
                                "message": "PersistedQueryNotFound",
                                "extensions": {"code": "PERSISTED_QUERY_NOT_FOUND"},
                            }
                        ]
                    },
                )
                return

            cipher_str = str(variables.get("cipher") or "")
            ts_str = self.headers.get("X-Timestamp", "")
            got_sign = self.headers.get("X-Gql-Sign", "")
            if not cipher_str or not ts_str.isdigit():
                self._send_json(403, {"errors": [{"message": "missing X-Gql-Sign or cipher"}]})
                return

            expected = sign_gql_headers_py(op_name, pq_hash, cipher_str, int(ts_str))["X-Gql-Sign"]
            if not hmac.compare_digest(got_sign, expected):
                self._send_json(403, {"errors": [{"message": "invalid X-Gql-Sign"}]})
                return

            try:
                query = decrypt_variables_py(cipher_str)
            except Exception:
                self._send_json(400, {"errors": [{"message": "variables.cipher decrypt failed"}]})
                return

            page = max(1, int(query.get("page", 1)))
            page_size = max(1, min(10, int(query.get("pageSize", 3))))
            start = (page - 1) * page_size
            items = [
                {"sku": p["sku"], "name": p["name"], "price": p["price"]}
                for p in MOCK_PRODUCTS[start : start + page_size]
            ]
            self._send_json(200, {"data": {"searchProducts": {"total": len(MOCK_PRODUCTS), "items": items}}})
            return

        # 操作 3：商品详情查询
        if op_name == "GetProductDetail":
            if pq_hash != DETAIL_QUERY_HASH:
                self._send_json(200, {"errors": [{"message": "PersistedQueryNotFound"}]})
                return
            sku = str(variables.get("sku") or "")
            matched = next((p for p in MOCK_PRODUCTS if p["sku"] == sku), None)
            self._send_json(200, {"data": {"productDetail": matched}})
            return

        self._send_json(400, {"errors": [{"message": f"unknown operationName: {op_name}"}]})


def _post_gql(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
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

    node = NodeRunner(GQL_JS)
    now_ts = int(time.time())

    # 1) Python vs Node 逐字节一致性验算
    py_req1 = build_search_request_py("机械键盘", 1, 3, now_ts)
    node_req1 = node.call("buildSearchProductsRequest", "机械键盘", 1, 3, now_ts)
    if py_req1 != node_req1:
        raise AssertionError(f"Python 与 Node GraphQL 请求不一致！\n  py  ={py_req1}\n  node={node_req1}")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _GraphqlHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/graphql"

    try:
        # 2) 公开操作 GetAppConfig（演示同一个 /graphql URL 承载不同业务操作）
        st_cfg, cfg_data = _post_gql(endpoint, {"operationName": "GetAppConfig", "variables": {}})
        assert st_cfg == 200 and cfg_data["data"]["appConfig"]["persistedQueryOnly"] is True

        # 3) 负向 A：错误 persistedQuery sha256Hash -> PersistedQueryNotFound
        bad_hash_body = dict(py_req1["body"])
        bad_hash_body["extensions"] = {"persistedQuery": {"version": 1, "sha256Hash": "0" * 64}}
        st_pq, pq_resp = _post_gql(endpoint, bad_hash_body, py_req1["headers"])
        assert st_pq == 200 and pq_resp["errors"][0]["message"] == "PersistedQueryNotFound"

        # 4) 负向 B：未带 X-Gql-Sign -> HTTP 403
        st_unauth, _ = _post_gql(endpoint, py_req1["body"], headers={"X-Timestamp": str(now_ts)})
        assert st_unauth == 403

        # 5) 正向采集：第 1 页用纯 Python，第 2 页用 NodeRunner，外加 1 次详情查询
        st_p1, resp_p1 = _post_gql(endpoint, py_req1["body"], py_req1["headers"])
        assert st_p1 == 200 and "errors" not in resp_p1

        node_req2 = node.call("buildSearchProductsRequest", "机械键盘", 2, 3, now_ts + 1)
        st_p2, resp_p2 = _post_gql(endpoint, node_req2["body"], node_req2["headers"])
        assert st_p2 == 200 and "errors" not in resp_p2

        all_products = (
            resp_p1["data"]["searchProducts"]["items"]
            + resp_p2["data"]["searchProducts"]["items"]
        )
        assert len(all_products) == 6

        first_sku = all_products[0]["sku"]
        st_det, det_resp = _post_gql(
            endpoint,
            {
                "operationName": "GetProductDetail",
                "variables": {"sku": first_sku},
                "extensions": {"persistedQuery": {"version": 1, "sha256Hash": DETAIL_QUERY_HASH}},
            },
        )
        assert st_det == 200 and det_resp["data"]["productDetail"]["stock"] == 38

        print("[L22 现代 GraphQL 单入口 + Persisted Query + 加密 variables 实战] PASS")
        print(f"  双端一致性校验 : Python == Node (cipher & X-Gql-Sign 100% 逐字节一致)")
        print(f"  负向拦截验证   : 错 sha256Hash -> PersistedQueryNotFound | 缺 X-Gql-Sign -> HTTP {st_unauth}")
        print(f"  单入口多操作   : GetAppConfig(200) + SearchProducts P1/P2(200) + GetProductDetail(200)")
        print(
            f"  采集结果样本   : 共 {len(all_products)} 件商品 | "
            f"{all_products[0]['sku']} {all_products[0]['name']} (¥{all_products[0]['price']}, 库存={det_resp['data']['productDetail']['stock']})"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
