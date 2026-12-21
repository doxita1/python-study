"""
L3 实战案例：本地全链路商业级靶场（请求体 AES-CBC 加密 + SHA256 防篡改签名 + 响应体 AES-CBC 解密）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L3_aes_request_response_lab/mock_server_and_client.py

本脚本完全本地自闭环（自动绑定 127.0.0.1 随机空闲端口，绕过系统代理，零外部网络抖动）：
    1. 启动模拟商业接口服务端 /api/v1/orders/search（严格校验时间戳、SHA256 签名与 AES 密文）；
    2. 验算 Python 版与 Node 版生成的加密请求体 100% 逐字节一致；
    3. 负向测试：验证篡改签名时服务端返回 HTTP 403；
    4. 正向实战：第 1 页由 Python 加密请求、第 2 页由 Node 加密请求，全部成功解密还原业务数据！
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from crypto_solution import (
    aes_decrypt_json,
    aes_encrypt_json,
    build_signed_request,
    parse_encrypted_response,
    sign_request,
)

CASE_DIR = Path(__file__).resolve().parent
CRYPTO_JS = CASE_DIR / "crypto_solution.js"

# 模拟真实商业接单的招投标 / 数据采购记录
MOCK_ORDERS: list[dict[str, Any]] = [
    {"order_id": f"BID-2026-{i:03d}", "title": title, "region": region, "budget_wan": budget}
    for i, (title, region, budget) in enumerate(
        [
            ("智慧农业传感器数据采集平台", "四川", 48.5),
            ("城市公共交通客流分析系统", "浙江", 120.0),
            ("政务公开目录结构化归档项目", "福建", 35.0),
            ("工业园区能耗在线监测接口改造", "江苏", 82.0),
            ("跨境电商价格合规监测数据集", "广东", 26.8),
            ("高校科研文献公开索引同步服务", "北京", 64.0),
            ("县域农机补贴公开信息汇总系统", "河南", 41.2),
            ("新能源汽车充电桩分布统计平台", "上海", 95.0),
        ],
        start=1,
    )
]


class _EncryptedOrderHandler(BaseHTTPRequestHandler):
    """模拟目标网站后端：校验签名 -> 解密请求体 -> 加密响应体"""

    def log_message(self, format: str, *args: Any) -> None:
        # 静默标准库 HTTP 访问日志，保持终端输出清爽
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/v1/orders/search":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            req_json = json.loads(self.rfile.read(length).decode("utf-8"))
            payload = str(req_json["payload"])
            ts = int(req_json["ts"])
            sign = str(req_json["sign"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid request envelope"})
            return

        # 1. 时效性校验（防重放，允许 60 秒窗口）
        if abs(int(time.time()) - ts) > 60:
            self._send_json(401, {"code": 401, "msg": "timestamp expired"})
            return

        # 2. 签名校验（防篡改）
        expected_sign = sign_request(payload, ts)
        if sign != expected_sign:
            self._send_json(403, {"code": 403, "msg": "invalid signature"})
            return

        # 3. 解密业务载荷
        try:
            query = aes_decrypt_json(payload)
        except Exception:
            self._send_json(400, {"code": 400, "msg": "aes decrypt failed"})
            return

        page = max(1, int(query.get("page", 1)))
        page_size = max(1, min(10, int(query.get("page_size", 3))))
        start = (page - 1) * page_size
        items = MOCK_ORDERS[start : start + page_size]

        # 4. 加密业务响应返回（模拟真实接口 response.data 为密文字符串）
        response_plain = {
            "page": page,
            "page_size": page_size,
            "total": len(MOCK_ORDERS),
            "items": items,
        }
        encrypted_resp = aes_encrypt_json(response_plain)
        self._send_json(200, {"code": 0, "msg": "ok", "data": encrypted_resp})


def _post_local_json(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """直连 127.0.0.1（显式禁用系统代理，防止 Clash/全局代理拦截本地靶场）"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _build_with_node(params: dict[str, Any], ts: int) -> dict[str, Any]:
    proc = subprocess.run(
        ["node", str(CRYPTO_JS), "--build", json.dumps(params, ensure_ascii=False), str(ts)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout)


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EncryptedOrderHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/v1/orders/search"

    try:
        now_ts = int(time.time())
        p1_query = {"category": "gov_bid", "page": 1, "page_size": 3}

        # 1) Python vs Node 逐字节交叉验算
        py_req = build_signed_request(p1_query, timestamp=now_ts)
        node_req = _build_with_node(p1_query, now_ts)
        if py_req != node_req:
            raise AssertionError("Python 与 Node 构造的加密请求体不一致！")

        # 2) 负向验证：篡改签名应被后端拒收 (HTTP 403)
        tampered = dict(py_req)
        tampered["sign"] = "0" * 64
        bad_status, _ = _post_local_json(endpoint, tampered)
        assert bad_status == 403, f"预期篡改签名返回 403，实际返回 {bad_status}"

        # 3) 正向采集：第 1 页用 Python 签名，第 2 页用 Node 签名
        st1, raw1 = _post_local_json(endpoint, py_req)
        assert st1 == 200
        page1_data = parse_encrypted_response(raw1)

        p2_query = {"category": "gov_bid", "page": 2, "page_size": 3}
        node_req_p2 = _build_with_node(p2_query, int(time.time()))
        st2, raw2 = _post_local_json(endpoint, node_req_p2)
        assert st2 == 200
        page2_data = parse_encrypted_response(raw2)

        all_items = page1_data["items"] + page2_data["items"]
        print("[L3 AES-CBC 双向加解密实战靶场] 全链路验证 PASS")
        print(f"  本地靶场地址 : 127.0.0.1:{port} | Python == Node 密文与签名一致: PASS")
        print(f"  防篡改校验   : 篡改签名 -> HTTP {bad_status} (拦截成功) | 合法请求 -> HTTP {st1}/{st2}")
        print(f"  加密响应示例 : data={raw1['data'][:28]}... (密文 len={len(raw1['data'])})")
        print(f"  解密还原条数 : 2 页共 {len(all_items)} 条（总库 {page1_data['total']} 条），前 3 条样本:")
        for idx, row in enumerate(all_items[:3], start=1):
            print(f"    {idx}. [{row['order_id']}] {row['title']} | {row['region']} | 预算 {row['budget_wan']} 万")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
