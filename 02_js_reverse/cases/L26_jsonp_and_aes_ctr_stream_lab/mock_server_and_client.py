"""
L26 实战案例：电商 / H5 JSONP 回调加签 + AES-128-CTR 流模式加解密全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/mock_server_and_client.py

本靶场模拟真实电商 H5 接口（GET /api/h5/goods?callback=mtopjsonp1&page=1&keyword=...&ts=...&sign=...）：
    1. 校验 Python == Node (NodeRunner -> jsonp_ctr.js) 的 JSONP MD5 签名与 AES-128-CTR 密文逐字节一致；
    2. 负向测试：随意篡改 callback 名称但不重算 sign -> 服务端拒收 HTTP 403；
    3. 正向采集：第 1 页 (mtopjsonp1) 由纯 Python 签名并解密，第 2 页 (mtopjsonp2) 由 NodeRunner 签名并解密，
       全部安全剥离 JSONP 外壳（0 eval）并还原流加密商品数据！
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

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from jsonp_ctr import (
    aes128_ctr_decrypt,
    aes128_ctr_encrypt,
    extract_jsonp_payload,
    sign_jsonp_query,
)

CASE_DIR = Path(__file__).resolve().parent
JSONP_CTR_JS = CASE_DIR / "jsonp_ctr.js"

MOCK_H5_GOODS: list[dict[str, Any]] = [
    {"sku": f"H5-{i:04d}", "title": title, "price": price, "sales": sales}
    for i, (title, price, sales) in enumerate(
        [
            ("主动降噪真无线蓝牙耳机 Pro", 299.0, 12800),
            ("开放式运动挂耳蓝牙耳机", 189.0, 6400),
            ("超长续航通勤蓝牙耳机 Mini", 149.0, 9200),
            ("低延迟电竞无线蓝牙耳机", 239.0, 5100),
            ("高清通话商务单耳蓝牙耳机", 99.0, 3800),
            ("HiFi 圈铁发烧蓝牙耳机", 459.0, 2150),
        ],
        start=1,
    )
]


class _JsonpGoodsHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_text(self, status: int, content_type: str, text: str) -> None:
        raw = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/h5/goods":
            self._send_text(404, "application/json", '{"ret":"NOT_FOUND"}')
            return

        qs = dict(urllib.parse.parse_qsl(parsed.query))
        callback = qs.get("callback", "")
        ts_str = qs.get("ts", "")
        keyword = qs.get("keyword", "")
        recv_sign = qs.get("sign", "")
        page = max(1, int(qs.get("page", "1")))

        if not callback or not ts_str:
            self._send_text(400, "application/json", '{"ret":"BAD_REQUEST"}')
            return

        try:
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_text(401, "application/json", '{"ret":"TS_EXPIRED"}')
                return
        except ValueError:
            self._send_text(401, "application/json", '{"ret":"BAD_TS"}')
            return

        expected_sign = sign_jsonp_query(callback, ts_str, keyword)
        if recv_sign != expected_sign:
            self._send_text(403, "application/json", '{"ret":"FAIL_SYS_ILLEGAL_ACCESS"}')
            return

        start = (page - 1) * 3
        plain_payload = {
            "page": page,
            "keyword": keyword,
            "total": len(MOCK_H5_GOODS),
            "goods": MOCK_H5_GOODS[start : start + 3],
        }
        enc = aes128_ctr_encrypt(plain_payload)
        envelope_json = json.dumps(
            {"ret": "SUCCESS", "page": page, "nonce": enc["nonce"], "cipher": enc["cipher_b64"]},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        # 典型电商 H5 JSONP 响应：text/javascript 包裹回调调用
        self._send_text(200, "text/javascript", f"{callback}({envelope_json});")


def _http_get_text(url: str) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _JsonpGoodsHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/api/h5/goods"
    runner = NodeRunner(JSONP_CTR_JS)

    try:
        now_ts = str(int(time.time()))
        keyword = "蓝牙耳机"

        # 1) Python vs Node 逐字节校验 JSONP MD5 签名 & 非 16 字节对齐的 AES-128-CTR 流密文
        fixed_nonce = "000102030405060708090a0b0c0d0e0f"
        probe_obj = {"ok": True, "tip": "非16倍长明文测试", "total": 9}
        py_sign_chk = sign_jsonp_query("mtopjsonp1", now_ts, keyword)
        js_sign_chk = runner.call("signJsonpQuery", "mtopjsonp1", now_ts, keyword)
        assert py_sign_chk == js_sign_chk

        py_ctr = aes128_ctr_encrypt(probe_obj, nonce_hex32=fixed_nonce)
        js_ctr = runner.call("aes128CtrEncrypt", probe_obj, fixed_nonce)
        assert py_ctr["cipher_b64"] == js_ctr["cipher_b64"]
        assert py_ctr["plain_byte_len"] == py_ctr["cipher_byte_len"] and py_ctr["plain_byte_len"] % 16 != 0

        # 2) 负向验证：修改 callback 名为 mtopjsonp99 但沿用 mtopjsonp1 的 sign -> 403!
        bad_qs = urllib.parse.urlencode(
            {"callback": "mtopjsonp99", "page": 1, "keyword": keyword, "ts": now_ts, "sign": py_sign_chk}
        )
        bad_st, bad_text = _http_get_text(f"{base_url}?{bad_qs}")
        assert bad_st == 403, f"预期篡改 callback 返回 403，实际返回 {bad_st}"

        # 3) 正向采集第 1 页 (mtopjsonp1)：纯 Python 签名 + 安全剥离 JSONP + Python AES-CTR 解密
        qs1 = urllib.parse.urlencode(
            {"callback": "mtopjsonp1", "page": 1, "keyword": keyword, "ts": now_ts, "sign": py_sign_chk}
        )
        st1, raw_js1 = _http_get_text(f"{base_url}?{qs1}")
        assert st1 == 200 and raw_js1.startswith("mtopjsonp1(")
        cb1, env1 = extract_jsonp_payload(raw_js1, expected_callback="mtopjsonp1")
        page1 = aes128_ctr_decrypt(env1["cipher"], env1["nonce"])

        # 4) 正向采集第 2 页 (mtopjsonp2)：NodeRunner 签名 + NodeRunner 解包并 AES-CTR 解密
        ts2 = str(int(time.time()))
        js_sign2 = runner.call("signJsonpQuery", "mtopjsonp2", ts2, keyword)
        qs2 = urllib.parse.urlencode(
            {"callback": "mtopjsonp2", "page": 2, "keyword": keyword, "ts": ts2, "sign": js_sign2}
        )
        st2, raw_js2 = _http_get_text(f"{base_url}?{qs2}")
        assert st2 == 200 and raw_js2.startswith("mtopjsonp2(")
        unwrapped2 = runner.call("extractJsonpPayload", raw_js2, "mtopjsonp2")
        page2 = runner.call("aes128CtrDecrypt", unwrapped2["data"]["cipher"], unwrapped2["data"]["nonce"])

        all_goods = page1["goods"] + page2["goods"]
        print("[L26 电商H5 JSONP回调加签 + AES-128-CTR 流模式靶场] 全链路验证 PASS")
        print(f"  跨端逐字节校验: MD5 & AES-128-CTR({py_ctr['plain_byte_len']}B=={py_ctr['cipher_byte_len']}B无填充) Python == Node PASS")
        print(f"  回调防篡改    : 篡改 callback -> HTTP {bad_st} ({bad_text}) | 合法请求 -> HTTP {st1}/{st2}")
        print(f"  安全解包示例  : {cb1}(...) 与 {unwrapped2['callback']}(...) 均无 eval() 剥离成功")
        print(f"  解密商品列表  : 2 页共 {len(all_goods)} 件（总计 {page1['total']} 件），代表样本:")
        for idx, g in enumerate([page1["goods"][0], page2["goods"][0]], start=1):
            print(f"    {idx}. [{g['sku']}] {g['title']} | ¥{g['price']} | 销量 {g['sales']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
