"""
本地 100% 离线 Chrome F12 DevTools 实操演练靶场服务端（10 关满配版：playground_server.py）

零外部依赖（仅用 Python 标准库 `http.server` + `hashlib`），提供 10 个真实浏览器 F12 演练关卡：
  - Drill 1  (`/api/drill1/products`)              : XHR 动态 Header (`X-Token` + `X-Ts`)
  - Drill 2  (`/api/drill2/quotes`)                : 加密响应体 (`cipher`) -> 前端流解密 -> `JSON.parse`
  - Drill 3  (`/api/drill3/session-init`, `/orders`): `localStorage(_sec_k)` + `document.cookie(_demo_v)` 签名链
  - Drill 4  (`/api/drill4/webpack-search`)        : 迷你 Webpack 多模块包 (`X-Wp-Sign`)
  - Drill 5  (`/api/drill5/jsonp-stream`)          : 动态 `<script>` JSONP 回调加签 (`pgJsonpCb_*`)
  - Drill 6  (`/api/drill6/obf-sign`)              : OB 字符串数组移位 + 逗号表达式签名 (`X-Obf-Sign`)
  - Drill 7  (`/api/drill7/graphql`)               : 单入口 GraphQL 多 `operationName` (`GetConfig` + `SearchCatalog`)
  - Drill 8  (`/api/drill8/worker-sign`)           : 真实浏览器 `Blob URL` `Web Worker` + `postMessage` (`X-Worker-Sign`)
  - Drill 9  (`/api/drill9/sse-stream`)            : 原生 `text/event-stream` SSE 逐帧加密与流式解密 (`X-Stream-Sign`)
  - Drill 10 (`/api/drill10/wasm-sign`)            : 浏览器内联 `WebAssembly.instantiate` 线性内存签名 (`X-Wasm-Token`)

用法示例：
  # 1. 启动本地演练服务，然后用 Chrome 打开 http://127.0.0.1:8765 按 F12 实操
  .venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py
  .venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py --port 8765

  # 2. 自动化自测（临时端口拉起 -> 校验静态资源 200 / 10 关未签名 403 / 10 关合法签名 200 / 0 外链 CDN / 0 .wasm 落地）
  .venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py --self-test
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PLAYGROUND_DIR = Path(__file__).resolve().parent
STATIC_DIR = PLAYGROUND_DIR / "static"

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app_drills.js": ("app_drills.js", "application/javascript; charset=utf-8"),
    "/static/mini_webpack.js": ("mini_webpack.js", "application/javascript; charset=utf-8"),
    "/static/obf_drill.js": ("obf_drill.js", "application/javascript; charset=utf-8"),
    "/static/wasm_drill.js": ("wasm_drill.js", "application/javascript; charset=utf-8"),
}

SAFE_CALLBACK_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{1,63}$")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _xor_stream(raw_bytes: bytes, key_prefix: str, nonce: str) -> bytes:
    """与前端纯 JS XOR-SHA256 流解密 100% 逐字节对称的流式加解密工具。"""
    out = bytearray(len(raw_bytes))
    offset = 0
    block_idx = 0
    while offset < len(raw_bytes):
        key_block = hashlib.sha256(f"{key_prefix}|{nonce}|{block_idx}".encode("utf-8")).digest()
        for b in key_block:
            if offset >= len(raw_bytes):
                break
            out[offset] = raw_bytes[offset] ^ b
            offset += 1
        block_idx += 1
    return bytes(out)


def drill2_xor_stream(raw_bytes: bytes, nonce: str) -> bytes:
    """与 static/app_drills.js 中 decryptDrill2Response 100% 逐字节对称的流式 XOR 加密/解密。"""
    return _xor_stream(raw_bytes, "drill2_stream_key_2026", nonce)


def drill9_xor_stream(raw_bytes: bytes, nonce: str) -> bytes:
    """与 static/app_drills.js 中 decryptDrill9Chunk 100% 逐字节对称的 SSE 分片流加密/解密。"""
    return _xor_stream(raw_bytes, "drill9_sse_key_2026", nonce)


def calc_drill10_wasm_mix(raw_bytes: bytes, seed: int = 0x13572468) -> str:
    """与 static/wasm_drill.js 内联 WebAssembly 1.0 `mix_sign()` 100% 逐位一致的 32 位无符号混合哈希。"""
    acc = (seed ^ 0x5A3C1E79) & 0xFFFFFFFF
    for idx, byte in enumerate(raw_bytes):
        acc = (((acc * 31) & 0xFFFFFFFF) ^ ((byte + idx * 17) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return f"{acc:08x}"


def build_drill10_expected_token(uid: str, ts: str) -> tuple[str, str]:
    raw_bytes = f"wasm10|{uid}|{ts}|mem_salt".encode("utf-8")
    mix_hex = calc_drill10_wasm_mix(raw_bytes)
    suffix = sha256_hex(f"wasm10|{uid}|{ts}|{mix_hex}")[:24]
    return f"{mix_hex}_{suffix}", mix_hex


def parse_cookies(cookie_header: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in cookie_header.split(";"):
        part = item.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            result[k.strip()] = v.strip()
    return result


class PlaygroundHandler(BaseHTTPRequestHandler):
    """本地 F12 靶场 10 关请求处理器。"""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "quiet_logs", False):
            return
        super().log_message(format, *args)

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            obj = json.loads(raw)
            return obj if isinstance(obj, dict) else {}
        except json.JSONDecodeError:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        # 静态页面与外链 JS 资源
        if path in STATIC_FILES:
            fname, ctype = STATIC_FILES[path]
            file_path = STATIC_DIR / fname
            if not file_path.exists():
                self._send_json(404, {"error": f"missing static asset: {fname}"})
                return
            self._send_bytes(200, ctype, file_path.read_bytes())
            return

        if path == "/api/health":
            self._send_json(200, {"ok": True, "drills": 10})
            return

        # Drill 1: XHR 动态 Header (X-Token + X-Ts)
        if path == "/api/drill1/products":
            page = query.get("page", "1")
            ts = self.headers.get("X-Ts", "")
            token = self.headers.get("X-Token", "")
            expected = sha256_hex(f"drill1|page={page}|ts={ts}|salt=f12_xhr_lab")
            if not ts or token != expected:
                self._send_json(403, {"error": "invalid_drill1_token"})
                return
            self._send_json(
                200,
                {
                    "drill": 1,
                    "page": int(page) if page.isdigit() else 1,
                    "products": [
                        {"id": f"P-{page}01", "name": "机械键盘教学样本", "price": 299},
                        {"id": f"P-{page}02", "name": "显示器挂灯样本", "price": 149},
                        {"id": f"P-{page}03", "name": "桌面拓展坞样本", "price": 199},
                    ],
                },
            )
            return

        # Drill 2: 加密响应体（前端流解密 + JSON.parse）
        if path == "/api/drill2/quotes":
            if self.headers.get("X-Drill2-Client") != "browser-lab":
                self._send_json(403, {"error": "missing_drill2_client_header"})
                return
            nonce = secrets.token_hex(8)
            payload_obj = {
                "drill": 2,
                "quotes": [
                    {"code": "DEMO-A", "name": "云端指数", "price": 128.50},
                    {"code": "DEMO-B", "name": "数据工坊", "price": 86.20},
                    {"code": "DEMO-C", "name": "算法先锋", "price": 215.80},
                ],
            }
            plain_bytes = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            cipher_b64 = base64.b64encode(drill2_xor_stream(plain_bytes, nonce)).decode("ascii")
            self._send_json(200, {"nonce": nonce, "cipher": cipher_b64})
            return

        # Drill 3: localStorage(_sec_k) + document.cookie(_demo_v) 联合签名校验
        if path == "/api/drill3/orders":
            page = query.get("page", "1")
            seed = self.headers.get("X-Drill3-Seed", "")
            ts = self.headers.get("X-Drill3-Ts", "")
            sign = self.headers.get("X-Order-Sign", "")
            cookies = parse_cookies(self.headers.get("Cookie", ""))
            cookie_val = cookies.get("_demo_v", "")

            expected_sec_k = sha256_hex(f"{seed}|storage_kdf")[:32]
            expected_cookie = sha256_hex(f"{seed}|{ts}|cookie_salt")[:32]
            expected_sign = sha256_hex(f"{expected_sec_k}|{expected_cookie}|{page}")

            if not seed or not ts or cookie_val != expected_cookie or sign != expected_sign:
                self._send_json(403, {"error": "invalid_drill3_cookie_or_sign"})
                return
            self._send_json(
                200,
                {
                    "drill": 3,
                    "page": int(page) if page.isdigit() else 1,
                    "orders": [
                        {"orderNo": f"ORD-{page}01", "amount": 520.0, "status": "completed"},
                        {"orderNo": f"ORD-{page}02", "amount": 188.5, "status": "completed"},
                        {"orderNo": f"ORD-{page}03", "amount": 960.0, "status": "shipped"},
                    ],
                },
            )
            return

        # Drill 4: 迷你 Webpack 多模块包签名校验
        if path == "/api/drill4/webpack-search":
            keyword = query.get("keyword", "")
            page = query.get("page", "1")
            ts = self.headers.get("X-Wp-Ts", "")
            wp_sign = self.headers.get("X-Wp-Sign", "")
            expected = sha256_hex(f"wp4|{keyword}|{page}|{ts}|chunk_salt_88")[:40]
            if not ts or wp_sign != expected:
                self._send_json(403, {"error": "invalid_drill4_webpack_sign"})
                return
            self._send_json(
                200,
                {
                    "drill": 4,
                    "keyword": keyword,
                    "page": int(page) if page.isdigit() else 1,
                    "results": [
                        {"id": 1, "title": f"{keyword} Webpack 模块抽取教程"},
                        {"id": 2, "title": f"{keyword} 条件断点自动收集实操"},
                    ],
                },
            )
            return

        # Drill 5: 动态 <script> JSONP 回调签名校验
        if path == "/api/drill5/jsonp-stream":
            cb = query.get("callback", "")
            ts = query.get("ts", "")
            sign = query.get("sign", "")
            expected = sha256_hex(f"jsonp5|{cb}|{ts}|cb_salt_55")[:32]
            if not SAFE_CALLBACK_RE.match(cb) or not ts or sign != expected:
                self._send_json(403, {"error": "invalid_drill5_jsonp_sign"})
                return
            payload = {
                "drill": 5,
                "callback": cb,
                "items": [
                    {"sku": "JP-101", "name": "H5 限量款样本A", "price": 129.0},
                    {"sku": "JP-102", "name": "H5 限量款样本B", "price": 259.0},
                ],
            }
            js_body = f"{cb}({json.dumps(payload, ensure_ascii=False, separators=(',', ':'))});"
            self._send_bytes(200, "application/javascript; charset=utf-8", js_body.encode("utf-8"))
            return

        # Drill 6: OB 混淆 + 逗号表达式签名校验
        if path == "/api/drill6/obf-sign":
            uid = query.get("uid", "")
            ts = query.get("ts", "")
            sign = self.headers.get("X-Obf-Sign", "")
            expected = sha256_hex(f"obf6|{uid}|{ts}|ob_salt_99")[:36]
            if not uid or not ts or sign != expected:
                self._send_json(403, {"error": "invalid_drill6_obf_sign"})
                return
            self._send_json(
                200,
                {
                    "drill": 6,
                    "uid": uid,
                    "verified": True,
                    "message": "OB 字符串数组与逗号表达式签名校验通过！",
                },
            )
            return

        # Drill 8: Blob URL Web Worker 签名校验
        if path == "/api/drill8/worker-sign":
            task = query.get("task", "")
            ts = query.get("ts", "")
            sign = self.headers.get("X-Worker-Sign", "")
            expected = sha256_hex(f"worker8|{task}|{ts}|blob_salt_88")[:36]
            if not task or not ts or sign != expected:
                self._send_json(403, {"error": "invalid_drill8_worker_sign"})
                return
            self._send_json(
                200,
                {
                    "drill": 8,
                    "task": task,
                    "workerVerified": True,
                    "records": [
                        {"id": "WK-01", "status": "ok", "metric": 98.6},
                        {"id": "WK-02", "status": "ok", "metric": 99.2},
                    ],
                },
            )
            return

        # Drill 9: 原生 text/event-stream SSE 逐帧加密流
        if path == "/api/drill9/sse-stream":
            topic = query.get("topic", "quotes")
            ts = query.get("ts", "")
            sign = self.headers.get("X-Stream-Sign", "")
            expected = sha256_hex(f"sse9|{topic}|{ts}|sse_salt_99")[:32]
            if not topic or not ts or sign != expected:
                self._send_json(403, {"error": "invalid_drill9_sse_sign"})
                return

            frames: list[bytes] = []
            for seq in range(1, 4):
                nonce = secrets.token_hex(6)
                plain_obj = {
                    "seq": seq,
                    "topic": topic,
                    "title": f"{topic} 实时加密分片 #{seq}",
                    "price": round(100.0 + seq * 18.5, 2),
                }
                plain_bytes = json.dumps(plain_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                cipher_b64 = base64.b64encode(drill9_xor_stream(plain_bytes, nonce)).decode("ascii")
                data_json = json.dumps(
                    {"seq": seq, "nonce": nonce, "cipher": cipher_b64},
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                frames.append(f"id: {seq}\nevent: chunk\ndata: {data_json}\n\n".encode("utf-8"))
            frames.append(b'id: 4\nevent: done\ndata: {"total":3,"status":"ok"}\n\n')

            full_body = b"".join(frames)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(full_body)))
            self.end_headers()
            for idx, chunk in enumerate(frames):
                self.wfile.write(chunk)
                self.wfile.flush()
                if idx < len(frames) - 1 and not getattr(self.server, "quiet_logs", False):
                    time.sleep(0.08)
            return

        # Drill 10: 内联 WebAssembly 1.0 线性内存加签校验
        if path == "/api/drill10/wasm-sign":
            uid = query.get("uid", "")
            ts = query.get("ts", "")
            token = self.headers.get("X-Wasm-Token", "")
            expected_token, mix_hex = build_drill10_expected_token(uid, ts)
            if not uid or not ts or token != expected_token:
                self._send_json(403, {"error": "invalid_drill10_wasm_token"})
                return
            self._send_json(
                200,
                {
                    "drill": 10,
                    "uid": uid,
                    "wasmMixHex": mix_hex,
                    "verified": True,
                    "memoryLayout": "0x0000=UTF-8 明文输入 | 0x0100=WASM 写入 XOR 0x5A 缓冲",
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path

        if path == "/api/drill3/session-init":
            seed = secrets.token_hex(8)
            self._send_json(200, {"seed": seed, "keyHint": "sha256(seed + '|storage_kdf')[:32]"})
            return

        # Drill 7: 单入口 GraphQL 多 operationName
        if path == "/api/drill7/graphql":
            body = self._read_json_body()
            op = str(body.get("operationName", ""))
            variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}

            if op == "GetConfig":
                self._send_json(
                    200,
                    {"data": {"appConfig": {"version": "2.4", "saltHint": "gql7_salt"}}},
                )
                return

            if op == "SearchCatalog":
                keyword = str(variables.get("keyword", ""))
                ts = self.headers.get("X-Gql-Ts", "")
                gql_sign = self.headers.get("X-Gql-Sign", "")
                expected = sha256_hex(f"gql7|SearchCatalog|{keyword}|{ts}|gql7_salt")[:32]
                if not ts or gql_sign != expected:
                    self._send_json(403, {"errors": [{"message": "invalid_drill7_gql_sign"}]})
                    return
                self._send_json(
                    200,
                    {
                        "data": {
                            "searchCatalog": [
                                {"id": "GQL-1", "title": f"{keyword} 接口过滤实操"},
                                {"id": "GQL-2", "title": f"{keyword} Persisted Query 详解"},
                            ]
                        }
                    },
                )
                return

            self._send_json(400, {"errors": [{"message": f"unknown operationName: {op}"}]})
            return

        # Drill 9: 原生 text/event-stream SSE 逐帧加密流
        if path == "/api/drill9/sse-stream":
            topic = query.get("topic", "quotes")
            ts = query.get("ts", "")
            sign = self.headers.get("X-Stream-Sign", "")
            expected = sha256_hex(f"sse9|{topic}|{ts}|sse_salt_99")[:32]
            if not topic or not ts or sign != expected:
                self._send_json(403, {"error": "invalid_drill9_sse_sign"})
                return

            frames: list[bytes] = []
            for seq in range(1, 4):
                nonce = secrets.token_hex(6)
                plain_obj = {
                    "seq": seq,
                    "topic": topic,
                    "title": f"{topic} 实时加密分片 #{seq}",
                    "price": round(100.0 + seq * 18.5, 2),
                }
                plain_bytes = json.dumps(plain_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                cipher_b64 = base64.b64encode(drill9_xor_stream(plain_bytes, nonce)).decode("ascii")
                data_json = json.dumps(
                    {"seq": seq, "nonce": nonce, "cipher": cipher_b64},
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                frames.append(f"id: {seq}\nevent: chunk\ndata: {data_json}\n\n".encode("utf-8"))
            frames.append(b'id: 4\nevent: done\ndata: {"total":3,"status":"ok"}\n\n')

            full_body = b"".join(frames)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(full_body)))
            self.end_headers()
            for idx, chunk in enumerate(frames):
                self.wfile.write(chunk)
                self.wfile.flush()
                if idx < len(frames) - 1 and not getattr(self.server, "quiet_logs", False):
                    time.sleep(0.08)
            return

        # Drill 10: 内联 WebAssembly 1.0 线性内存加签校验
        if path == "/api/drill10/wasm-sign":
            uid = query.get("uid", "")
            ts = query.get("ts", "")
            token = self.headers.get("X-Wasm-Token", "")
            expected_token, mix_hex = build_drill10_expected_token(uid, ts)
            if not uid or not ts or token != expected_token:
                self._send_json(403, {"error": "invalid_drill10_wasm_token"})
                return
            self._send_json(
                200,
                {
                    "drill": 10,
                    "uid": uid,
                    "wasmMixHex": mix_hex,
                    "verified": True,
                    "memoryLayout": "0x0000=UTF-8 明文输入 | 0x0100=WASM 写入 XOR 0x5A 缓冲",
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})


def _http_call(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body_bytes: bytes | None = None,
) -> tuple[int, str, str]:
    data = body_bytes if body_bytes is not None else (b"" if method == "POST" else None)
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    try:
        with opener.open(req, timeout=10) as resp:
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, resp.read().decode("utf-8"), ctype
    except urllib.error.HTTPError as exc:
        ctype = exc.headers.get("Content-Type", "") if exc.headers else ""
        return exc.code, exc.read().decode("utf-8", errors="replace"), ctype


def run_self_test() -> None:
    """自动化端到端自测：静态资源 200 + 零外链 CDN + 零 .wasm 落地 + 10 关未签名 403 + 10 关合法签名 200。"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), PlaygroundHandler)
    server.quiet_logs = True  # type: ignore[attr-defined]
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        print("=" * 76)
        print("playground_server.py — 本地 Chrome F12 靶场 10 关自动化自测")
        print("=" * 76)

        # 1. 静态资源 & 零外部 CDN & 零 .wasm 二进制落地断言
        assert list(PLAYGROUND_DIR.rglob("*.wasm")) == [], "禁止在仓库内落地 .wasm 二进制文件！"
        for asset in (
            "/",
            "/static/app_drills.js",
            "/static/mini_webpack.js",
            "/static/obf_drill.js",
            "/static/wasm_drill.js",
            "/api/health",
        ):
            code, body, _ = _http_call(opener, "GET", base + asset)
            assert code == 200 and len(body) > 10, f"静态资源 {asset} 返回 {code}"
            if asset == "/":
                assert "https://" not in body and "http://" not in body, "index.html 发现外部 CDN 链接！"
            if asset == "/api/health":
                assert json.loads(body)["drills"] == 10
        print("  [PASS] 静态页面与 4 份外链 JS 资源 -> HTTP 200 | 外部 CDN=0 | 落地 .wasm=0")

        # 2. Drill 1
        c1_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill1/products?page=1")
        assert c1_bad == 403
        ts1 = str(int(time.time()))
        tok1 = sha256_hex(f"drill1|page=1|ts={ts1}|salt=f12_xhr_lab")
        c1_ok, b1, _ = _http_call(opener, "GET", f"{base}/api/drill1/products?page=1", {"X-Ts": ts1, "X-Token": tok1})
        assert c1_ok == 200 and len(json.loads(b1)["products"]) == 3
        print("  [PASS] Drill 1  (XHR + X-Token)         : 未签名 403 | 签名验证 200 (3 条商品)")

        # 3. Drill 2
        c2_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill2/quotes")
        assert c2_bad == 403
        c2_ok, b2, _ = _http_call(opener, "GET", f"{base}/api/drill2/quotes", {"X-Drill2-Client": "browser-lab"})
        assert c2_ok == 200
        env2 = json.loads(b2)
        plain2 = json.loads(drill2_xor_stream(base64.b64decode(env2["cipher"]), env2["nonce"]).decode("utf-8"))
        assert len(plain2["quotes"]) == 3
        print("  [PASS] Drill 2  (响应密文 + JSON.parse) : 缺头 403   | 解密还原 200 (3 条行情)")

        # 4. Drill 3
        c3_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill3/orders?page=1")
        assert c3_bad == 403
        c3_init, b3_init, _ = _http_call(opener, "POST", f"{base}/api/drill3/session-init")
        assert c3_init == 200
        seed3 = json.loads(b3_init)["seed"]
        ts3 = str(int(time.time()))
        sec_k = sha256_hex(f"{seed3}|storage_kdf")[:32]
        cookie_v = sha256_hex(f"{seed3}|{ts3}|cookie_salt")[:32]
        sign3 = sha256_hex(f"{sec_k}|{cookie_v}|1")
        c3_ok, b3, _ = _http_call(
            opener,
            "GET",
            f"{base}/api/drill3/orders?page=1",
            {"Cookie": f"_demo_v={cookie_v}", "X-Drill3-Seed": seed3, "X-Drill3-Ts": ts3, "X-Order-Sign": sign3},
        )
        assert c3_ok == 200 and len(json.loads(b3)["orders"]) == 3
        print("  [PASS] Drill 3  (Cookie + localStorage) : 未签名 403 | 状态联调 200 (3 条订单)")

        # 5. Drill 4
        c4_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill4/webpack-search?keyword=python&page=1")
        assert c4_bad == 403
        ts4 = str(int(time.time()))
        sign4 = sha256_hex(f"wp4|python|1|{ts4}|chunk_salt_88")[:40]
        c4_ok, b4, _ = _http_call(
            opener,
            "GET",
            f"{base}/api/drill4/webpack-search?keyword=python&page=1",
            {"X-Wp-Ts": ts4, "X-Wp-Sign": sign4},
        )
        assert c4_ok == 200 and len(json.loads(b4)["results"]) == 2
        print("  [PASS] Drill 4  (Webpack 多模块包)      : 未签名 403 | 模块签名 200 (2 条结果)")

        # 6. Drill 5 (JSONP)
        c5_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill5/jsonp-stream?callback=pgJsonpCb_1&ts=1700000000&sign=bad")
        assert c5_bad == 403
        ts5 = str(int(time.time()))
        cb5 = "pgJsonpCb_test"
        sign5 = sha256_hex(f"jsonp5|{cb5}|{ts5}|cb_salt_55")[:32]
        c5_ok, b5, _ = _http_call(opener, "GET", f"{base}/api/drill5/jsonp-stream?callback={cb5}&ts={ts5}&sign={sign5}")
        assert c5_ok == 200 and b5.startswith(f"{cb5}(") and b5.endswith(");")
        j5 = json.loads(b5[b5.find("(") + 1 : b5.rfind(")")])
        assert len(j5["items"]) == 2
        print("  [PASS] Drill 5  (JSONP 动态回调加签)    : 伪造 403   | JSONP 返回 200 (2 条商品)")

        # 7. Drill 6 (OB 混淆)
        c6_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill6/obf-sign?uid=u_10086&ts=1700000000")
        assert c6_bad == 403
        ts6 = str(int(time.time()))
        sign6 = sha256_hex(f"obf6|u_10086|{ts6}|ob_salt_99")[:36]
        c6_ok, b6, _ = _http_call(opener, "GET", f"{base}/api/drill6/obf-sign?uid=u_10086&ts={ts6}", {"X-Obf-Sign": sign6})
        assert c6_ok == 200 and json.loads(b6)["verified"] is True
        print("  [PASS] Drill 6  (OB 数组+逗号表达式)    : 未签名 403 | 混淆签名 200 (verified=True)")

        # 8. Drill 7 (GraphQL)
        cfg_body = json.dumps({"operationName": "GetConfig", "variables": {}}).encode("utf-8")
        c7_cfg, b7_cfg, _ = _http_call(opener, "POST", f"{base}/api/drill7/graphql", {"Content-Type": "application/json"}, cfg_body)
        assert c7_cfg == 200 and json.loads(b7_cfg)["data"]["appConfig"]["version"] == "2.4"

        search_body = json.dumps({"operationName": "SearchCatalog", "variables": {"keyword": "graphql"}}).encode("utf-8")
        c7_bad, _, _ = _http_call(opener, "POST", f"{base}/api/drill7/graphql", {"Content-Type": "application/json"}, search_body)
        assert c7_bad == 403
        ts7 = str(int(time.time()))
        sign7 = sha256_hex(f"gql7|SearchCatalog|graphql|{ts7}|gql7_salt")[:32]
        c7_ok, b7_ok, _ = _http_call(
            opener,
            "POST",
            f"{base}/api/drill7/graphql",
            {"Content-Type": "application/json", "X-Gql-Ts": ts7, "X-Gql-Sign": sign7},
            search_body,
        )
        assert c7_ok == 200 and len(json.loads(b7_ok)["data"]["searchCatalog"]) == 2
        print("  [PASS] Drill 7  (GraphQL 多操作筛选)    : 缺签 403   | GetConfig+SearchCatalog 200")

        # 9. Drill 8 (Blob Web Worker)
        c8_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill8/worker-sign?task=sync_price&ts=1700000000")
        assert c8_bad == 403
        ts8 = str(int(time.time()))
        sign8 = sha256_hex(f"worker8|sync_price|{ts8}|blob_salt_88")[:36]
        c8_ok, b8, _ = _http_call(
            opener,
            "GET",
            f"{base}/api/drill8/worker-sign?task=sync_price&ts={ts8}",
            {"X-Worker-Sign": sign8},
        )
        assert c8_ok == 200 and json.loads(b8)["workerVerified"] is True
        print("  [PASS] Drill 8  (Blob URL Web Worker)   : 未签名 403 | Worker 签名 200 (2 条记录)")

        # 10. Drill 9 (原生 SSE 流式加密帧)
        c9_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill9/sse-stream?topic=quotes&ts=1700000000")
        assert c9_bad == 403
        ts9 = str(int(time.time()))
        sign9 = sha256_hex(f"sse9|quotes|{ts9}|sse_salt_99")[:32]
        c9_ok, b9, ct9 = _http_call(
            opener,
            "GET",
            f"{base}/api/drill9/sse-stream?topic=quotes&ts={ts9}",
            {"X-Stream-Sign": sign9},
        )
        assert c9_ok == 200 and ct9.lower().startswith("text/event-stream")
        decoded_chunks = []
        saw_done = False
        for block in [blk.strip() for blk in b9.split("\n\n") if blk.strip()]:
            ev_name, data_str = "", ""
            for ln in block.splitlines():
                if ln.startswith("event:"):
                    ev_name = ln[6:].strip()
                elif ln.startswith("data:"):
                    data_str = ln[5:].strip()
            if ev_name == "chunk":
                env = json.loads(data_str)
                plain = json.loads(drill9_xor_stream(base64.b64decode(env["cipher"]), env["nonce"]).decode("utf-8"))
                decoded_chunks.append(plain)
            elif ev_name == "done":
                saw_done = json.loads(data_str).get("total") == 3
        assert len(decoded_chunks) == 3 and saw_done, f"SSE 解密帧数异常: {len(decoded_chunks)}"
        print("  [PASS] Drill 9  (原生 SSE 流式加密帧)   : 未签名 403 | text/event-stream 200 (3 帧解密+done)")

        # 11. Drill 10 (内联 WebAssembly 1.0 线性内存加签)
        c10_bad, _, _ = _http_call(opener, "GET", f"{base}/api/drill10/wasm-sign?uid=wasm_u01&ts=1700000000")
        assert c10_bad == 403
        ts10 = str(int(time.time()))
        tok10, mix10 = build_drill10_expected_token("wasm_u01", ts10)
        c10_ok, b10, _ = _http_call(
            opener,
            "GET",
            f"{base}/api/drill10/wasm-sign?uid=wasm_u01&ts={ts10}",
            {"X-Wasm-Token": tok10},
        )
        j10 = json.loads(b10)
        assert c10_ok == 200 and j10["verified"] is True and j10["wasmMixHex"] == mix10
        print(f"  [PASS] Drill 10 (内联 WASM 线性内存)    : 未签名 403 | WASM 校验 200 (mix=0x{mix10})")

        print("=" * 76)
        print("本地 Chrome F12 靶场 10/10 演练关卡全部自测通过！")
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="本地 100% 离线 Chrome F12 DevTools 实操演练靶场（10 关满配版）")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，仅限本机访问）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口（默认 8765）")
    parser.add_argument("--self-test", action="store_true", help="运行临时端口全自动 10 关自测后自动退出")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    server = ThreadingHTTPServer((args.host, args.port), PlaygroundHandler)
    print("=" * 72)
    print(f"Chrome F12 本地离线演练靶场（10 关）已启动: http://{args.host}:{args.port}")
    print("请在 Chrome 浏览器打开上述地址，按 F12 跟着页面 10 关实操练习（Ctrl+C 退出）。")
    print("=" * 72)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已收到退出信号，正在关闭靶场服务...")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
