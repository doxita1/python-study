"""
L34 实战验证脚本：MessagePack (`application/msgpack`) 零依赖双端一致编解码 + 原始二进制体签名靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L34_msgpack_binary_api_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 跨语言逐字节验证：Python (`msgpack_codec.py`) 与 Node (`msgpack_codec.js`) 生成的 MessagePack 原始字节流
       与 `X-Bin-Sign` 100% 逐字节完全一致（帧头 `83 a6 ...`）；
    2. 负向坑点验证：对 `json.dumps(payload)` 计算签名而非对实际发送的原始 MessagePack bytes 签名 -> 服务端拒收 HTTP 403；
    3. 正向双端实战：POST `application/msgpack` 到 `/api/v2/rpc-bin`（第 1 页纯 Python，第 2 页 NodeRunner），
       服务端校验二进制签名并同样返回 `application/msgpack` 二进制响应 -> 客户端解码还原 6 条业务记录（HTTP 200）！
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

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from msgpack_codec import MSGPACK_SIGN_SECRET, decode_msgpack, encode_msgpack, sign_binary_body
from toolkit.node_runner import NodeRunner

CODEC_JS = CASE_DIR / "msgpack_codec.js"

MOCK_RPC_RECORDS: list[dict[str, Any]] = [
    {"id": 101, "sku": "MP-01", "name": "工业边缘计算网关", "stock": 42},
    {"id": 102, "sku": "MP-02", "name": "高速光纤收发模块", "stock": 180},
    {"id": 103, "sku": "MP-03", "name": "多通道电流采集卡", "stock": 25},
    {"id": 104, "sku": "MP-04", "name": "导轨式RS485转换器", "stock": 310},
    {"id": 105, "sku": "MP-05", "name": "防爆型压力变送器", "stock": 19},
    {"id": 106, "sku": "MP-06", "name": "低功耗无线温控节点", "stock": 95},
]


class _MsgpackApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_msgpack(self, status: int, body_obj: dict[str, Any]) -> None:
        raw = encode_msgpack(body_obj)
        self.send_response(status)
        self.send_header("Content-Type", "application/msgpack")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/v2/rpc-bin":
            self._send_msgpack(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)
        ts_raw = str(self.headers.get("X-Ts", "")).strip()
        got_sign = str(self.headers.get("X-Bin-Sign", "")).strip().lower()
        if not ts_raw.isdigit() or not got_sign:
            self._send_msgpack(403, {"code": 403, "msg": "missing X-Ts or X-Bin-Sign"})
            return

        # 严格对实际传输的原始 MessagePack 二进制请求体做 HMAC 验签
        expected_sign = sign_binary_body(raw_body, int(ts_raw))
        if not hmac.compare_digest(got_sign, expected_sign):
            self._send_msgpack(403, {"code": 403, "msg": "binary body signature mismatch"})
            return

        try:
            req_obj = decode_msgpack(raw_body)
        except Exception:
            self._send_msgpack(400, {"code": 400, "msg": "invalid msgpack frame"})
            return

        page = max(1, int(req_obj.get("page", 1)))
        page_size = max(1, min(10, int(req_obj.get("pageSize", 3))))
        start = (page - 1) * page_size
        items = MOCK_RPC_RECORDS[start : start + page_size]

        self._send_msgpack(200, {"code": 0, "page": page, "total": len(MOCK_RPC_RECORDS), "items": items})


def _post_msgpack(url: str, raw_body: bytes, headers: dict[str, str]) -> tuple[int, str, bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/msgpack"}
    hdrs.update(headers)
    req = urllib.request.Request(url, data=raw_body, headers=hdrs, method="POST")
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

    # 1) 跨语言逐字节一致验算（Python bytes == Node Buffer）
    p1_obj = {"action": "query", "page": 1, "pageSize": 3}
    py_raw1 = encode_msgpack(p1_obj)
    py_sign1 = sign_binary_body(py_raw1, now_ts)
    node_built1 = node.call("buildSignedMsgpack", p1_obj, now_ts)
    assert py_raw1.hex() == node_built1["raw_hex"], "Python 与 Node MessagePack 二进制帧不一致！"
    assert py_sign1 == node_built1["headers"]["X-Bin-Sign"], "Python 与 Node X-Bin-Sign 不一致！"

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MsgpackApiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/v2/rpc-bin"

    try:
        # 2) 负向验证：拿 JSON 字符串去算签名而不是拿原始 MessagePack bytes 算签名 -> HTTP 403
        wrong_json_bytes = json.dumps(p1_obj, separators=(",", ":")).encode("utf-8")
        wrong_sign = hmac.new(
            MSGPACK_SIGN_SECRET, wrong_json_bytes + str(now_ts).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        st_bad, _, raw_bad = _post_msgpack(endpoint, py_raw1, {"X-Ts": str(now_ts), "X-Bin-Sign": wrong_sign})
        assert st_bad == 403 and decode_msgpack(raw_bad)["code"] == 403

        # 3) 正向 Page 1（Python 编码 + 签名 + 解码二进制响应）
        st_p1, ct_p1, resp_raw1 = _post_msgpack(endpoint, py_raw1, {"X-Ts": str(now_ts), "X-Bin-Sign": py_sign1})
        assert st_p1 == 200 and "application/msgpack" in ct_p1
        resp_p1 = decode_msgpack(resp_raw1)

        # 4) 正向 Page 2（Node 编码 + 签名 + Node 解码二进制响应）
        p2_obj = {"action": "query", "page": 2, "pageSize": 3}
        node_built2 = node.call("buildSignedMsgpack", p2_obj, now_ts + 1)
        st_p2, _, resp_raw2 = _post_msgpack(
            endpoint,
            base64.b64decode(node_built2["raw_b64"]),
            node_built2["headers"],
        )
        assert st_p2 == 200
        resp_p2 = node.call("decodeMsgpackBase64", base64.b64encode(resp_raw2).decode("ascii"))

        all_items = resp_p1["items"] + resp_p2["items"]
        assert len(all_items) == 6

        print("[L34 轻量二进制协议 | MessagePack 零依赖双端编解码 + 原始字节签名] PASS")
        print(f"  跨语言逐字节一致 : Py == Node 二进制帧 ({py_raw1[:8].hex(' ')}..., {len(py_raw1)}B) & X-Bin-Sign")
        print(f"  负向坑点验证     : 误对 JSON 文本算签名而非原始二进制 bytes -> 服务端拒收 HTTP {st_bad}")
        print(f"  二进制双端采回   : P1(Python, {ct_p1}, HTTP {st_p1}) + P2(Node, HTTP {st_p2}) 共 {len(all_items)} 条")
        print(
            f"  解码业务样本     : {all_items[0]['sku']} {all_items[0]['name']}(库存={all_items[0]['stock']}) | "
            f"{all_items[-1]['sku']} {all_items[-1]['name']}"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
