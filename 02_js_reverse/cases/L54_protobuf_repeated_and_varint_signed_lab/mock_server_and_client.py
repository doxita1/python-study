"""
L54 实战验证脚本：Protobuf 进阶 4 类线型靶场（ZigZag sint32/64 + double + float + packed repeated）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 跨语言逐字节一致校验：Python 与 Node (`proto_advanced_codec.js`) 对包含负数、经纬度双精度、单精度评分、
       中文 UTF-8 与 packed repeated 数组的 GeoQuotePacket 编出的二进制字节流 100% 逐字节相同；
    2. 实证 ZigZag 坑点：把 `sint32 price_delta = -42` 当普通无符号 varint 读会误读为 `83`；
    3. 负向验证：缺失 `X-Proto-Sign` 请求 `/api/proto/geo-quote` -> 服务端拒收 HTTP 403；
    4. 正向双端收发：Page 1（纯 Python 编解码）+ Page 2（Node `NodeRunner` 编解码）均返回二进制 Protobuf（HTTP 200）！
"""

from __future__ import annotations

import hmac
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from proto_advanced_codec import (
    decode_geo_quote,
    encode_geo_quote,
    read_field1_as_raw_unsigned_varint,
    sign_proto_bytes,
)
from toolkit.node_runner import NodeRunner

CODEC_JS = CASE_DIR / "proto_advanced_codec.js"


class _AdvProtoHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/proto/geo-quote":
            self._send_bytes(404, "text/plain", b"not found")
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)
        ts_raw = str(self.headers.get("X-Ts", "")).strip()
        got_sign = str(self.headers.get("X-Proto-Sign", "")).strip().lower()
        if not ts_raw.isdigit() or not got_sign:
            self._send_bytes(403, "application/json", b'{"error":"missing_proto_sign"}')
            return

        expected = sign_proto_bytes(raw_body, int(ts_raw))
        if not hmac.compare_digest(got_sign, expected):
            self._send_bytes(403, "application/json", b'{"error":"invalid_proto_sign"}')
            return

        req_msg = decode_geo_quote(raw_body)
        # 服务端返回加工后的二进制 Protobuf 响应（同样覆盖全部 4 类 Wire Type）
        resp_msg = {
            "price_delta": req_msg["price_delta"] - 10,
            "latitude": req_msg["latitude"],
            "longitude": req_msg["longitude"],
            "rating": req_msg["rating"],
            "station_name": f"{req_msg['station_name']}[已核验]",
            "sensor_ids": [*req_msg["sensor_ids"], 999],
            "balance_delta": req_msg["balance_delta"] - 512,
        }
        self._send_bytes(200, "application/x-protobuf", encode_geo_quote(resp_msg))


def _post_proto(url: str, raw_body: bytes, headers: dict[str, str]) -> tuple[int, str, bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("Content-Type", ""), err.read()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    node = NodeRunner(CODEC_JS)
    now_ts = int(time.time())

    # 1) 跨语言逐字节一致校验 + ZigZag 误读坑实证
    req1_obj = {
        "price_delta": -42,
        "latitude": 31.230416,
        "longitude": 121.473701,
        "rating": 4.75,
        "station_name": "上海陆家嘴监测站",
        "sensor_ids": [101, 205, 309, 412],
        "balance_delta": -1024,
    }
    py_raw1 = encode_geo_quote(req1_obj)
    py_sig1 = sign_proto_bytes(py_raw1, now_ts)
    node_built1 = node.call("buildSignedGeoQuoteHex", req1_obj, now_ts)
    assert py_raw1.hex() == node_built1["raw_hex"], "Py 与 Node Protobuf 进阶帧不一致！"
    assert py_sig1 == node_built1["headers"]["X-Proto-Sign"]

    misread_u = read_field1_as_raw_unsigned_varint(py_raw1)
    assert misread_u == 83, f"ZigZag(-42) 原始无符号应为 83，实际 {misread_u}"

    server = ThreadingHTTPServer(("127.0.0.1", 0), _AdvProtoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/proto/geo-quote"

    try:
        # 2) 负向验证：缺失签名 -> HTTP 403
        st_bad, _, _ = _post_proto(endpoint, py_raw1, {"Content-Type": "application/x-protobuf"})
        assert st_bad == 403

        # 3) 正向 P1（纯 Python 编解码）
        st_p1, ct_p1, resp_raw1 = _post_proto(
            endpoint,
            py_raw1,
            {"Content-Type": "application/x-protobuf", "X-Ts": str(now_ts), "X-Proto-Sign": py_sig1},
        )
        assert st_p1 == 200 and "x-protobuf" in ct_p1
        dec_p1 = decode_geo_quote(resp_raw1)
        assert dec_p1["price_delta"] == -52 and dec_p1["balance_delta"] == -1536 and dec_p1["sensor_ids"][-1] == 999

        # 4) 正向 P2（Node 编码发包 + Node 解码二进制响应）
        req2_obj = {
            "price_delta": -7,
            "latitude": 39.904211,
            "longitude": 116.407395,
            "rating": 9.25,
            "station_name": "北京国贸枢纽站",
            "sensor_ids": [501, 602],
            "balance_delta": -88888,
        }
        node_built2 = node.call("buildSignedGeoQuoteHex", req2_obj, now_ts + 1)
        st_p2, _, resp_raw2 = _post_proto(
            endpoint, bytes.fromhex(node_built2["raw_hex"]), node_built2["headers"]
        )
        assert st_p2 == 200
        dec_p2 = node.call("decodeGeoQuoteHex", resp_raw2.hex())
        assert dec_p2["price_delta"] == -17 and dec_p2["balance_delta"] == -89400

        print("[L54 Protobuf 进阶 4 类线型实战 | ZigZag/double/float/packed repeated] PASS")
        print(f"  跨语言逐字节一致 : Py == Node 完整帧 ({len(py_raw1)}B) & X-Proto-Sign 100% 相同")
        print(f"  ZigZag 坑点实证  : sint32(-42) 误当 uint32 读={misread_u} | 正确 ZigZag 解码=-42")
        print(f"  双端二进制收发   : 无签名 HTTP {st_bad} | P1(Python, HTTP {st_p1}) + P2(Node, HTTP {st_p2})")
        print(
            f"  解码响应样本     : P1={dec_p1['station_name']} (delta={dec_p1['price_delta']}, lat={dec_p1['latitude']}, sensors={dec_p1['sensor_ids']})"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
