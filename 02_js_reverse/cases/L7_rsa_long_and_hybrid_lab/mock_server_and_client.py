"""
L7 实战案例：两步接口（动态拉公钥 -> MD5 + RSA encryptLong 分段加密）全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/mock_server_and_client.py

本靶场模拟真实招投标系统（如五矿/观鸟记录/产权交易中心）：
    - 服务端每次启动都动态生成全新 1024-bit RSA 密钥对（写死公钥必败！）；
    - 接口 1: POST /api/public-key   -> 下发本次会话的 PEM 公钥；
    - 接口 2: POST /api/tender/list  -> 接收 {"param": "<RSA分段密文Base64>"}，服务端逐块解密、
      校验 13 位毫秒级 timeStamp 与内部 MD5 sign，返回分页招标数据！
"""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.PublicKey import RSA

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from rsa_long import (
    build_encrypted_tender_param,
    canonical_json,
    rsa_decrypt_long,
    rsa_encrypt_long,
    rsa_encrypt_single_naive,
    sign_with_md5,
)

CASE_DIR = Path(__file__).resolve().parent
RSA_LONG_JS = CASE_DIR / "rsa_long.js"

MOCK_TENDERS: list[dict[str, Any]] = [
    {"tender_no": f"ZB-2026-{i:04d}", "title": title, "province": prov, "amount_wan": amt}
    for i, (title, prov, amt) in enumerate(
        [
            ("矿区新能源微电网储能系统公开招标", "内蒙古", 680.0),
            ("选矿厂自动化控制柜升级改造采购", "湖南", 215.5),
            ("露天矿无人驾驶运输调度平台建设", "新疆", 940.0),
            ("工业水处理在线监测传感器年度框架采购", "江西", 132.0),
            ("冶炼车间余热发电并网配电设备招标", "云南", 455.0),
            ("物流园区智慧仓储条码终端设备采购", "河北", 88.6),
        ],
        start=1,
    )
]


def _make_handler(priv_pem: str, pub_pem: str) -> type[BaseHTTPRequestHandler]:
    class _TenderRsaHandler(BaseHTTPRequestHandler):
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
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

            if self.path == "/api/public-key":
                self._send_json(
                    200,
                    {"code": 0, "msg": "ok", "keyBits": 1024, "publicKey": pub_pem},
                )
                return

            if self.path != "/api/tender/list":
                self._send_json(404, {"code": 404, "msg": "not found"})
                return

            try:
                envelope = json.loads(raw_body)
                param_b64 = str(envelope["param"])
                plain_str = rsa_decrypt_long(param_b64, priv_pem)
                payload = json.loads(plain_str)
            except Exception as exc:
                self._send_json(400, {"code": 400, "msg": f"rsa decrypt failed: {exc}"})
                return

            # 1. 校验 13 位毫秒时间戳（允许 60 秒窗口）
            ts_ms = int(payload.get("timeStamp", 0))
            if abs(round(time.time() * 1000) - ts_ms) > 60_000:
                self._send_json(401, {"code": 401, "msg": "timestamp expired"})
                return

            # 2. 校验密文内部携带的 MD5 sign
            recv_sign = str(payload.get("sign", ""))
            expected_sign = sign_with_md5(payload)
            if recv_sign != expected_sign:
                self._send_json(403, {"code": 403, "msg": "inner md5 sign mismatch"})
                return

            page = max(1, int(payload.get("page", 1)))
            page_size = max(1, min(10, int(payload.get("pageSize", 3))))
            start = (page - 1) * page_size
            self._send_json(
                200,
                {
                    "code": 0,
                    "msg": "ok",
                    "page": page,
                    "total": len(MOCK_TENDERS),
                    "items": MOCK_TENDERS[start : start + page_size],
                },
            )

    return _TenderRsaHandler


def _post_json(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    # 服务端启动时现场生成一次性 1024-bit RSA 密钥对（强制客户端走两步协议！）
    key_pair = RSA.generate(1024)
    priv_pem = key_pair.export_key("PEM").decode("ascii")
    pub_pem = key_pair.publickey().export_key("PEM").decode("ascii")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(priv_pem, pub_pem))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    runner = NodeRunner(RSA_LONG_JS)

    try:
        # Step 1: 先调 /api/public-key 动态拉取公钥
        st_pk, pk_resp = _post_json(f"{base_url}/api/public-key", {})
        assert st_pk == 200 and "BEGIN PUBLIC KEY" in pk_resp["publicKey"]
        live_pub_pem = pk_resp["publicKey"]

        # 构造 >220 字节的真实中文查询参数（故意超过 1024-bit RSA 117 字节单块上限）
        base_query = {
            "page": 1,
            "pageSize": 3,
            "keyword": "新能源微电网与自动化设备采购",
            "department": "集团招标采购管理中心",
            "region": "全国公开招标区域",
            "noticeType": "PUBLIC_TENDER_NOTICE",
            "filterTag": "equipment_upgrade_2026_q1",
        }

        # Step 2: 验证普通单块 RSA 直接加密超长明文必定失败
        naive_failed = False
        try:
            rsa_encrypt_single_naive(canonical_json(base_query), live_pub_pem)
        except ValueError:
            naive_failed = True
        assert naive_failed, "单块 RSA 加密超长 JSON 预期应失败"

        # Step 3: 纯 Python encryptLong 加密并拉取第 1 页 (HTTP 200)
        py_built = build_encrypted_tender_param(base_query, live_pub_pem)
        assert py_built["plain_byte_len"] > 200 and py_built["chunk_count"] >= 2
        st1, res1 = _post_json(f"{base_url}/api/tender/list", {"param": py_built["param"]})
        assert st1 == 200, f"Python encryptLong 第 1 页失败: {st1} {res1}"

        # Step 4: Node (node-forge) encryptLong 加密并拉取第 2 页 (HTTP 200，验证跨语言互通！)
        p2_query = {**base_query, "page": 2}
        node_built = runner.call("buildEncryptedTenderParam", p2_query, live_pub_pem)
        st2, res2 = _post_json(f"{base_url}/api/tender/list", {"param": node_built["param"]})
        assert st2 == 200, f"Node encryptLong 第 2 页失败: {st2} {res2}"

        # Step 5: 负向验证 —— 密文内部篡改 MD5 sign 被服务端精准拦截 (HTTP 403)
        tampered_payload = {**base_query, "timeStamp": round(time.time() * 1000), "sign": "f" * 32}
        tampered_enc = rsa_encrypt_long(canonical_json(tampered_payload), live_pub_pem)
        bad_st, bad_resp = _post_json(f"{base_url}/api/tender/list", {"param": tampered_enc["cipher_b64"]})
        assert bad_st == 403, f"预期篡改内部 MD5 返回 403，实际返回 {bad_st}"

        all_items = res1["items"] + res2["items"]
        print("[L7 两步动态公钥 + RSA encryptLong 招标靶场] 全链路验证 PASS")
        print(f"  第1步动态公钥: POST /api/public-key -> HTTP {st_pk} (1024-bit PEM 实时下发)")
        print(f"  单块vs分段   : 单块直接加密=报错(超117B上限) | 分段 encryptLong={py_built['plain_byte_len']}B 切分 {py_built['chunk_count']} 块")
        print(f"  跨语言互通   : Python(p1)->HTTP {st1} | Node node-forge(p2)->HTTP {st2} | 篡改MD5->HTTP {bad_st} ({bad_resp.get('msg')})")
        print(f"  采得招标记录 : 2 页共 {len(all_items)} 条（总计 {res1['total']} 条），代表样本:")
        for idx, row in enumerate([res1["items"][0], res2["items"][0]], start=1):
            print(f"    {idx}. [{row['tender_no']}] {row['title']} | {row['province']} | {row['amount_wan']} 万")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
