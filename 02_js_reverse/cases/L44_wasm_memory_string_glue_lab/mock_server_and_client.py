"""
L44 实战验证脚本：WebAssembly.Memory 线性内存字符串胶水 + 双端等价验算靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L44_wasm_memory_string_glue_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（零外部编译工具、零 .wasm 二进制文件残留，绑定 127.0.0.1 随机空闲端口）：
    1. 跨语言验证：在多组含英文与中文 UTF-8 的载荷上，证明纯 Python 逻辑与 Node V8 原生
       `WebAssembly.instantiate()` 线性内存变换结果 (`transformed_hex` & 无符号 32 位 `checksum`) 100% 逐字节一致！
    2. 负向验证：未带 WASM 签名请求 `/api/wasm/audio-list` -> 服务端拒收 HTTP 403；
    3. 正向采集：第 1 页用纯 Python 还原算法，第 2 页用 Node 原生 WASM 线性内存胶水（via `NodeRunner`），
       双页均 HTTP 200 采回模拟音频节目数据！
"""

from __future__ import annotations

import hmac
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

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

WASM_GLUE_JS = CASE_DIR / "wasm_memory_glue.js"
WASM_MIX_KEY = 0x5A

MOCK_SHOWS: list[dict[str, Any]] = [
    {"show_id": "FM-101", "title": "WebAssembly 线性内存深度漫谈", "plays": 18200},
    {"show_id": "FM-102", "title": "从 HEAPU8 指针看穿 WASM 字符串传参", "plays": 14650},
    {"show_id": "FM-103", "title": "Python 与 V8 无符号 32 位乘法对齐", "plays": 21300},
    {"show_id": "FM-104", "title": "零二进制污染的纯 JS WASM 构造实践", "plays": 9840},
]


def mix_bytes_py(input_str: str, key: int = WASM_MIX_KEY) -> dict[str, Any]:
    """与 wasm_memory_glue.js 中手写 WASM 字节码 100% 等价的纯 Python 还原实现。"""
    raw = bytearray(input_str.encode("utf-8"))
    acc = 0x811C9DC5
    for i, b in enumerate(raw):
        mixed = b ^ ((key + i * 7) & 0xFF)
        raw[i] = mixed
        acc = ((acc ^ mixed) * 0x01000193) & 0xFFFFFFFF
    return {
        "byte_len": len(raw),
        "transformed_hex": raw.hex(),
        "checksum": acc,
        "checksum_hex": f"{acc:08x}",
    }


class _WasmGuardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/wasm/audio-list":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        try:
            page = int(qs.get("page", ["1"])[0])
            keyword = str(qs.get("kw", ["wasm"])[0])
            ts = int(qs.get("ts", ["0"])[0])
        except ValueError:
            self._send_json(400, {"code": 400, "msg": "bad query"})
            return

        got_hex = str(self.headers.get("X-Wasm-Hex", "")).strip().lower()
        got_chk = str(self.headers.get("X-Wasm-Checksum", "")).strip().lower()
        if not got_hex or not got_chk:
            self._send_json(403, {"code": 403, "msg": "missing WASM linear-memory signature"})
            return

        expected = mix_bytes_py(f"page={page}&kw={keyword}&ts={ts}", WASM_MIX_KEY)
        if not (
            hmac.compare_digest(got_hex, expected["transformed_hex"])
            and hmac.compare_digest(got_chk, expected["checksum_hex"])
        ):
            self._send_json(403, {"code": 403, "msg": "invalid WASM memory transform or checksum"})
            return

        start = (page - 1) * 2
        items = MOCK_SHOWS[start : start + 2]
        self._send_json(200, {"code": 0, "page": page, "items": items})


def _get_json(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    node = NodeRunner(WASM_GLUE_JS)

    # 1) 跨语言 UTF-8（含中文）精确验算：纯 Python == V8 原生 WASM 线性内存
    test_strings = [
        "page=1&kw=wasm&ts=1700000000",
        "page=2&kw=荔枝WASM内存胶水&ts=1700000001",
    ]
    wasm_size = 0
    for s in test_strings:
        py_r = mix_bytes_py(s, WASM_MIX_KEY)
        js_r = node.call("signWithWasmMemory", s, WASM_MIX_KEY)
        wasm_size = js_r["wasm_size_bytes"]
        assert py_r["transformed_hex"] == js_r["transformed_hex"], f"Hex 不一致: {s}"
        assert py_r["checksum"] == js_r["checksum"], f"Checksum 不一致: {s}"
        assert py_r["byte_len"] == js_r["byte_len"]

    server = ThreadingHTTPServer(("127.0.0.1", 0), _WasmGuardHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/api/wasm/audio-list"

    try:
        now_ts = int(time.time())

        # 2) 负向验证：未带 WASM 签名 -> HTTP 403
        st_bad, _ = _get_json(f"{base_url}?page=1&kw=wasm&ts={now_ts}")
        assert st_bad == 403

        # 3) 正向 Page 1（纯 Python 还原）+ Page 2（Node 原生 WASM 线性内存执行，含中文关键词）
        p1_str = f"page=1&kw=wasm&ts={now_ts}"
        p1_sig = mix_bytes_py(p1_str, WASM_MIX_KEY)
        st_p1, resp_p1 = _get_json(
            f"{base_url}?{urllib.parse.urlencode({'page': 1, 'kw': 'wasm', 'ts': now_ts})}",
            headers={"X-Wasm-Hex": p1_sig["transformed_hex"], "X-Wasm-Checksum": p1_sig["checksum_hex"]},
        )
        assert st_p1 == 200 and resp_p1["code"] == 0

        p2_kw = "荔枝WASM"
        p2_str = f"page=2&kw={p2_kw}&ts={now_ts + 1}"
        p2_sig = node.call("signWithWasmMemory", p2_str, WASM_MIX_KEY)
        st_p2, resp_p2 = _get_json(
            f"{base_url}?{urllib.parse.urlencode({'page': 2, 'kw': p2_kw, 'ts': now_ts + 1})}",
            headers={"X-Wasm-Hex": p2_sig["transformed_hex"], "X-Wasm-Checksum": p2_sig["checksum_hex"]},
        )
        assert st_p2 == 200 and resp_p2["code"] == 0

        all_shows = resp_p1["items"] + resp_p2["items"]
        assert len(all_shows) == 4

        print("[L44 WASM 线性内存字符串胶水实战 | WebAssembly.Memory + 指针/长度] PASS")
        print(
            f"  跨语言双端一致 : 纯Python == V8原生WASM({wasm_size}B 内存字节码) 2/2 中英文载荷 100% 一致"
        )
        print(f"  负向鉴权校验   : 缺失 WASM 内存签名头 -> 服务端拒收 HTTP {st_bad}")
        print(
            f"  双端采集通关   : P1(Python, HTTP {st_p1}) + P2(Node WASM 中文UTF-8 {p2_sig['byte_len']}B, HTTP {st_p2}, chk=0x{p2_sig['checksum_hex']})"
        )
        print(
            f"  节目样本       : 共 {len(all_shows)} 条 -> {all_shows[0]['show_id']}:{all_shows[0]['title']} | {all_shows[-1]['show_id']}"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
