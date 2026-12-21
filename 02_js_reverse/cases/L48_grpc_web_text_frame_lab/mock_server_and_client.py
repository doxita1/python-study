"""
L48 实战案例：现代企业后台 gRPC-Web (`application/grpc-web-text`) 全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L48_grpc_web_text_frame_lab/mock_server_and_client.py

本靶场模拟 Envoy + gRPC-Web 后端（POST /pkg.CatalogService/ListItems）：
    1. 验证 Python 与 Node (NodeRunner -> grpc_web_codec.js) 编码的 Base64 gRPC-Web-Text 帧与签名 100% 逐字节一致；
    2. 验证反面踩坑：忘记剥离 5 字节头直接解析 Protobuf 会立即报错；未签名 POST 被拒收 HTTP 403；
    3. 第 1 页用纯 Python 发包并解析 0x00 Data 帧 + 0x80 Trailer 帧 (grpc-status == '0') -> HTTP 200；
    4. 第 2 页用 NodeRunner 发包并解析 -> HTTP 200！
"""

from __future__ import annotations

import base64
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

from grpc_web_codec import (
    build_signed_grpc_request,
    decode_grpc_web_text,
    decode_list_request_pb,
    decode_list_response_pb,
    encode_grpc_web_text,
    encode_list_response_pb,
    sign_grpc_raw_bytes,
)

CASE_DIR = Path(__file__).resolve().parent
GRPC_JS = CASE_DIR / "grpc_web_codec.js"
RPC_PATH = "/pkg.CatalogService/ListItems"

MOCK_CATALOG: list[dict[str, Any]] = [
    {"id": 100 + i, "name": name, "price_fen": price}
    for i, (name, price) in enumerate(
        [
            ("企业级 gRPC-Web 网关组件", 19900),
            ("Protobuf 高压缩传输 SDK", 29900),
            ("Envoy 边缘流量代理模块", 45000),
            ("微服务链路追踪探针", 15800),
            ("分布式配置中心客户端", 12000),
            ("零信任 API 签名中间件", 38800),
        ],
        start=1,
    )
]


class _GrpcWebHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_text(self, status: int, content_type: str, text: str) -> None:
        raw = text.encode("ascii")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != RPC_PATH:
            self._send_text(404, "text/plain", "not found")
            return

        length = int(self.headers.get("Content-Length", "0"))
        b64_body = self.rfile.read(length).decode("ascii")
        ts_str = self.headers.get("X-Timestamp", "")
        recv_sign = self.headers.get("X-Grpc-Sign", "")

        try:
            raw_frame_bytes = base64.b64decode(b64_body)
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_text(401, "text/plain", "timestamp expired")
                return
        except Exception:
            self._send_text(403, "text/plain", "invalid request or timestamp")
            return

        if recv_sign != sign_grpc_raw_bytes(raw_frame_bytes, ts_str):
            self._send_text(403, "text/plain", "invalid X-Grpc-Sign")
            return

        data_frames, _ = decode_grpc_web_text(b64_body)
        req = decode_list_request_pb(data_frames[0])
        page = max(1, int(req["page"]))
        size = max(1, min(10, int(req["page_size"])))
        start = (page - 1) * size

        resp_pb = encode_list_response_pb(page, len(MOCK_CATALOG), MOCK_CATALOG[start : start + size])
        resp_b64 = encode_grpc_web_text(
            resp_pb,
            trailers={"grpc-status": "0", "grpc-message": "OK"},
        )
        self._send_text(200, "application/grpc-web-text", resp_b64)


def _post_grpc(url: str, body_b64: str, headers: dict[str, str]) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=body_b64.encode("ascii"),
        headers={
            "Content-Type": "application/grpc-web-text",
            "Accept": "application/grpc-web-text",
            **headers,
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read().decode("ascii")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("ascii")


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GrpcWebHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}{RPC_PATH}"
    runner = NodeRunner(GRPC_JS)

    try:
        now_ts = str(int(time.time()))

        # 1) 验证 Python == Node 的 gRPC-Web-Text Base64 帧与 X-Grpc-Sign 100% 逐字节一致
        py_req1 = build_signed_grpc_request(1, 3, "企业网关", ts=now_ts)
        js_req1 = runner.call("buildSignedGrpcRequest", 1, 3, "企业网关", now_ts)
        assert py_req1["body_b64"] == js_req1["body_b64"]
        assert py_req1["sign"] == js_req1["sign"]

        # 2) 反面验证 A：忘记剥离 5 字节头直接喂给 Protobuf 解析器必报错
        raw_req_bytes = base64.b64decode(py_req1["body_b64"])
        header_trap_caught = False
        try:
            decode_list_request_pb(raw_req_bytes)
        except ValueError:
            header_trap_caught = True
        assert header_trap_caught

        # 反面验证 B：未签名 POST -> HTTP 403
        bad_st, _ = _post_grpc(endpoint, py_req1["body_b64"], {})
        assert bad_st == 403

        # 3) 第 1 页：纯 Python 发包并解析 0x00 Data 帧 + 0x80 Trailer 帧
        st1, resp_b64_1 = _post_grpc(
            endpoint,
            py_req1["body_b64"],
            {"X-Timestamp": py_req1["ts"], "X-Grpc-Sign": py_req1["sign"]},
        )
        assert st1 == 200
        frames1, trailers1 = decode_grpc_web_text(resp_b64_1)
        assert trailers1.get("grpc-status") == "0"
        page1 = decode_list_response_pb(frames1[0])

        # 4) 第 2 页：NodeRunner 发包并解析 0x00 Data 帧 + 0x80 Trailer 帧
        js_req2 = runner.call("buildSignedGrpcRequest", 2, 3, "企业网关", str(int(time.time())))
        st2, resp_b64_2 = _post_grpc(
            endpoint,
            js_req2["body_b64"],
            {"X-Timestamp": js_req2["ts"], "X-Grpc-Sign": js_req2["sign"]},
        )
        assert st2 == 200
        js_parsed2 = runner.call("parseGrpcListResponseText", resp_b64_2)
        assert js_parsed2["trailers"].get("grpc-status") == "0"
        page2 = js_parsed2["response"]

        all_items = page1["items"] + page2["items"]
        raw_resp1_hex = base64.b64decode(resp_b64_1)[:10].hex(" ")
        print("[L48 企业后台 gRPC-Web-Text (5B帧头 + Protobuf + Trailer) 靶场] 全链路 PASS")
        print(f"  跨端逐字节 : Python == Node Base64 帧与签名完全一致 | 未签名拦截 HTTP {bad_st} | 漏剥5B头陷阱=验证触发")
        print(f"  响应帧解剖 : 前10字节={raw_resp1_hex} (00=Data帧) | Trailer grpc-status={trailers1['grpc-status']} ({trailers1['grpc-message']})")
        print(f"  双页采集   : 纯Python(p1)->HTTP {st1} | NodeRunner(p2)->HTTP {st2} (共 {len(all_items)} 条服务目录)")
        for idx, it in enumerate([page1["items"][0], page2["items"][0]], start=1):
            print(f"    {idx}. [ID={it['id']}] {it['name']} | ¥{it['price_fen'] / 100:.2f}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
