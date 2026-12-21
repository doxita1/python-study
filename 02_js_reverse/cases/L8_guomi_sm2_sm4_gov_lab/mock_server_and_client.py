"""
L8 实战案例：政企国密 SM3 + SM2(04+C1C3C2) + SM4-CBC 混合信封全链路验证靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/mock_server_and_client.py

本靶场一次性验证 5 个真实政企逆向关键点（100% 本地自闭环，绕过系统代理）：
    1. Python (gmssl) vs Node (sm-crypto) 的 SM3 签名与 SM4-CBC 密文 100% 逐字节一致；
    2. SM2 (04 前缀 + 国标 C1C3C2 mode=1) 双向跨语言互通解密 PASS；
    3. 篡改 X-Sm3-Sign 请求头 -> 服务端精准拦截 HTTP 403；
    4. 第 1 页采用纯 Python (gmssl) 加密请求并解密 SM4-CBC 响应 -> HTTP 200；
    5. 第 2 页采用 Python HTTP + Node (sm-crypto via NodeRunner) 混合架构 -> HTTP 200！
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

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from guomi_crypto import (
    DEMO_SM2_PRIVATE_KEY,
    DEMO_SM2_PUBLIC_KEY,
    GOV_SIGN_SALT,
    build_gov_request,
    canonical_json,
    decrypt_gov_response,
    sm2_decrypt_c1c3c2,
    sm2_encrypt_c1c3c2,
    sm3_sign,
    sm4_cbc_decrypt_hex,
    sm4_cbc_encrypt_hex,
)

CASE_DIR = Path(__file__).resolve().parent
GUOMI_JS = CASE_DIR / "guomi_crypto.js"
API_PATH = "/api/gov/subsidy/query"

# 模拟政务农机补贴 / 医保公开目录数据
MOCK_GOV_RECORDS: list[dict[str, Any]] = [
    {"record_no": f"GOV-SM-2026-{i:03d}", "item_name": name, "city": city, "subsidy_yuan": amt}
    for i, (name, city, amt) in enumerate(
        [
            ("履带式谷物联合收割机购置补贴", "绵阳", 24800),
            ("智能植保无人驾驶航空器补贴", "德阳", 12000),
            ("轮式拖拉机（120马力及以上）补贴", "眉山", 18500),
            ("高速插秧机公开公示补贴项目", "南充", 15200),
            ("果园轨道运输机山地农机补贴", "宜宾", 9600),
            ("烘干机粮食产后处理设施补贴", "泸州", 31000),
        ],
        start=1,
    )
]


class _GovGuomiHandler(BaseHTTPRequestHandler):
    """模拟政企国密后端：验 SM3 -> SM2 解开会话 SM4 密钥 -> SM4 解请求 -> SM4 加密响应"""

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
        if self.path != API_PATH:
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            enc_key = str(body["encKey"])
            enc_data = str(body["encData"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid guomi envelope"})
            return

        # 1. 校验时间戳窗口
        ts_str = self.headers.get("X-Timestamp", "")
        try:
            ts_int = int(ts_str)
        except ValueError:
            self._send_json(401, {"code": 401, "msg": "invalid timestamp"})
            return
        if abs(int(time.time()) - ts_int) > 60:
            self._send_json(401, {"code": 401, "msg": "timestamp expired"})
            return

        # 2. 校验 X-Sm3-Sign 防篡改摘要
        recv_sm3 = self.headers.get("X-Sm3-Sign", "")
        expected_sm3 = sm3_sign(canonical_json({"encData": enc_data, "encKey": enc_key}), ts_str, GOV_SIGN_SALT)
        if recv_sm3 != expected_sm3:
            self._send_json(403, {"code": 403, "msg": "sm3 sign mismatch"})
            return

        # 3. 强制要求 SM2 密文带 "04" 前缀并按 C1C3C2 解出一次性 SM4 会话密钥
        if not enc_key.lower().startswith("04"):
            self._send_json(400, {"code": 400, "msg": "encKey missing 04 prefix"})
            return
        try:
            session = json.loads(sm2_decrypt_c1c3c2(enc_key, DEMO_SM2_PRIVATE_KEY))
            sess_key = str(session["key"])
            sess_iv = str(session["iv"])
            query = json.loads(sm4_cbc_decrypt_hex(enc_data, sess_key, sess_iv))
        except Exception as exc:
            self._send_json(400, {"code": 400, "msg": f"guomi decrypt failed: {exc}"})
            return

        page = max(1, int(query.get("page", 1)))
        page_size = max(1, min(10, int(query.get("page_size", 3))))
        start = (page - 1) * page_size
        resp_plain = {
            "page": page,
            "page_size": page_size,
            "total": len(MOCK_GOV_RECORDS),
            "items": MOCK_GOV_RECORDS[start : start + page_size],
        }

        # 4. 用同一把会话 SM4-CBC 密钥加密业务响应体
        enc_resp = sm4_cbc_encrypt_hex(canonical_json(resp_plain), sess_key, sess_iv)
        self._send_json(200, {"code": 0, "msg": "ok", "encResp": enc_resp})


def _post_local(url: str, body: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req_headers = {"Content-Type": "application/json; charset=utf-8", **headers}
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GovGuomiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}{API_PATH}"
    runner = NodeRunner(GUOMI_JS)

    try:
        # 1) 验证 Python (gmssl) vs Node (sm-crypto) 的 SM3 与 SM4-CBC 逐字节一致
        fixed_key = "31323334353637383930616263646566"  # 16 bytes hex
        fixed_iv = "66656463626130393837363534333231"   # 16 bytes hex
        probe_plain = canonical_json({"page": 1, "province": "四川", "tag": "国密互通"})

        py_sm3 = sm3_sign(probe_plain, 1700000000)
        js_sm3 = runner.call("sm3Sign", probe_plain, 1700000000)
        assert py_sm3 == js_sm3, f"SM3 不一致: py={py_sm3} vs js={js_sm3}"

        py_sm4 = sm4_cbc_encrypt_hex(probe_plain, fixed_key, fixed_iv)
        js_sm4 = runner.call("sm4CbcEncryptHex", probe_plain, fixed_key, fixed_iv)
        assert py_sm4 == js_sm4, "SM4-CBC 密文不一致！"

        # 2) 验证 SM2 (04 + C1C3C2) 双向跨语言解密互通
        py_sm2_ct = sm2_encrypt_c1c3c2("sm2_py_to_node_测试", DEMO_SM2_PUBLIC_KEY, True)
        assert py_sm2_ct.startswith("04")
        js_dec_from_py = runner.call("sm2DecryptC1C3C2", py_sm2_ct, DEMO_SM2_PRIVATE_KEY)
        assert js_dec_from_py == "sm2_py_to_node_测试"

        js_sm2_ct = runner.call("sm2EncryptC1C3C2", "sm2_node_to_py_测试", DEMO_SM2_PUBLIC_KEY, True)
        assert js_sm2_ct.startswith("04")
        py_dec_from_js = sm2_decrypt_c1c3c2(js_sm2_ct, DEMO_SM2_PRIVATE_KEY)
        assert py_dec_from_js == "sm2_node_to_py_测试"

        # 3) 负向验证：篡改 X-Sm3-Sign 应被服务端拦截 (HTTP 403)
        p1_req = build_gov_request({"page": 1, "page_size": 3, "province": "四川"})
        bad_headers = {**p1_req["headers"], "X-Sm3-Sign": "0" * 64}
        bad_st, bad_resp = _post_local(endpoint, p1_req["body"], bad_headers)
        assert bad_st == 403, f"预期篡改 SM3 返回 403，实际返回 {bad_st}"

        # 4) 正向采集第 1 页：纯 Python (gmssl) 加密请求 + 解密响应
        st1, raw1 = _post_local(endpoint, p1_req["body"], p1_req["headers"])
        assert st1 == 200, f"纯 Python 国密请求失败: {st1} {raw1}"
        page1 = decrypt_gov_response(raw1["encResp"], p1_req["sessionKeyHex"], p1_req["sessionIvHex"])

        # 5) 正向采集第 2 页：Python HTTP + Node (sm-crypto) 混合架构！
        p2_req = runner.call("buildGovRequest", {"page": 2, "page_size": 3, "province": "四川"}, DEMO_SM2_PUBLIC_KEY)
        st2, raw2 = _post_local(endpoint, p2_req["body"], p2_req["headers"])
        assert st2 == 200, f"Python+Node 混合国密请求失败: {st2} {raw2}"
        page2 = runner.call("decryptGovResponse", raw2["encResp"], p2_req["sessionKeyHex"], p2_req["sessionIvHex"])

        all_items = page1["items"] + page2["items"]
        print("[L8 政企国密 SM3+SM2+SM4 混合信封靶场] 全链路验证 PASS")
        print("  跨语言校验 : SM3 & SM4-CBC 逐字节一致 PASS | SM2(04+C1C3C2) 双向互通解密 PASS")
        print(f"  防篡改测试 : 篡改 X-Sm3-Sign -> HTTP {bad_st} ({bad_resp.get('msg')})")
        print(f"  双架构采集 : 纯Python gmssl(p1)->HTTP {st1} | Python+Node sm-crypto(p2)->HTTP {st2}")
        print(f"  加密响应体 : encResp={raw1['encResp'][:32]}... (SM4-CBC 密文 len={len(raw1['encResp'])})")
        print(f"  解密记录数 : 2 页共 {len(all_items)} 条（总计 {page1['total']} 条公示记录），代表样本:")
        for idx, row in enumerate([page1["items"][0], page2["items"][0]], start=1):
            print(f"    {idx}. [{row['record_no']}] {row['item_name']} | {row['city']} | 补贴 {row['subsidy_yuan']} 元")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
