"""
L33 实战验证脚本：严格时间窗（±5s）+ 30 秒时间片签名 + RTT 补偿时钟自校准实战

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L33_time_window_clock_skew_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动模拟远程行情服务端（其系统时钟刻意比本机快 +45,000ms，严格校验 ±5,000ms 时间窗与 30s 时间片）；
    2. 验算纯 Python 与 Node (`time_slice_sign.js` via `NodeRunner`) 签名 100% 逐字节一致；
    3. 踩坑对照：直接用本机 `time.time()` 签名请求 -> 虽算法完全正确但立刻吃 `HTTP 401 clock_skew_exceeded`！
    4. 时钟自校准：请求 `GET /api/server-time` 测量 RTT 并计算 `clock_offset_ms = server_time - local_mid`；
    5. 校准后通关：连续抓取 3 只标的（AAPL/NVDA 纯 Python，MSFT 走 NodeRunner）全部 `HTTP 200`！
"""

from __future__ import annotations

import hashlib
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

SIGN_JS = CASE_DIR / "time_slice_sign.js"

QUOTE_SALT = "L33_QUOTE_SALT_2026"
HMAC_SECRET = "L33_CLOCK_SKEW_SECRET_2026"
SLOT_MS = 30_000
SIMULATED_SERVER_SKEW_MS = 45_000  # 模拟远程服务端时钟比本机快 +45 秒
MAX_ALLOWED_SKEW_MS = 5_000        # 服务端严格允许窗口：±5 秒

MOCK_QUOTES: dict[str, dict[str, Any]] = {
    "AAPL": {"symbol": "AAPL", "price": 231.45, "change_pct": "+1.18%"},
    "NVDA": {"symbol": "NVDA", "price": 142.80, "change_pct": "+2.64%"},
    "MSFT": {"symbol": "MSFT", "price": 448.10, "change_pct": "+0.52%"},
}


def compute_time_slice_sign_py(symbol: str, ts_ms: int) -> dict[str, Any]:
    sym = symbol.strip().upper()
    slot = ts_ms // SLOT_MS
    canonical = f"{sym}|{ts_ms}|{slot}|{QUOTE_SALT}"
    sign = hmac.new(HMAC_SECRET.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"symbol": sym, "ts": ts_ms, "slot": slot, "sign": sign}


def _server_now_ms() -> int:
    return int(time.time() * 1000) + SIMULATED_SERVER_SKEW_MS


class _ClockSkewHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        now_srv = _server_now_ms()

        if parsed.path == "/api/server-time":
            self._send_json(
                200,
                {"code": 0, "serverTime": now_srv, "slotMs": SLOT_MS},
                extra_headers={"X-Server-Time": str(now_srv)},
            )
            return

        if parsed.path == "/api/quotes":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                symbol = str(qs.get("symbol", [""])[0]).upper()
                ts_ms = int(qs.get("ts", ["0"])[0])
                slot = int(qs.get("slot", ["-1"])[0])
                got_sign = str(qs.get("sign", [""])[0]).strip().lower()
            except ValueError:
                self._send_json(400, {"code": 400, "error": "bad_params"})
                return

            # 1) 严格 ±5 秒时钟漂移校验
            skew_ms = ts_ms - now_srv
            if abs(skew_ms) > MAX_ALLOWED_SKEW_MS:
                self._send_json(
                    401,
                    {"code": 401, "error": "clock_skew_exceeded", "skewMs": skew_ms},
                    extra_headers={"X-Server-Time": str(now_srv)},
                )
                return

            # 2) 30 秒时间片一致性校验
            if slot != ts_ms // SLOT_MS:
                self._send_json(401, {"code": 401, "error": "time_slot_mismatch"})
                return

            # 3) HMAC-SHA256 签名校验
            expected = compute_time_slice_sign_py(symbol, ts_ms)["sign"]
            if not hmac.compare_digest(got_sign, expected):
                self._send_json(403, {"code": 403, "error": "invalid_sign"})
                return

            quote = MOCK_QUOTES.get(symbol)
            if not quote:
                self._send_json(404, {"code": 404, "error": "symbol_not_found"})
                return

            self._send_json(200, {"code": 0, "serverTime": now_srv, "quote": quote})
            return

        self._send_json(404, {"code": 404, "error": "not_found"})


def _get_json(url: str) -> tuple[int, dict[str, Any], dict[str, str]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=5) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, json.loads(resp.read().decode("utf-8")), hdrs
    except urllib.error.HTTPError as err:
        hdrs = {k.lower(): v for k, v in err.headers.items()}
        return err.code, json.loads(err.read().decode("utf-8")), hdrs


def calibrate_clock_offset_ms(base_url: str) -> tuple[int, int]:
    """通过 RTT 中点法估算服务端与本机的精确时钟偏移（ms）。"""
    t0 = int(time.time() * 1000)
    status, data, _ = _get_json(f"{base_url}/api/server-time")
    t1 = int(time.time() * 1000)
    if status != 200:
        raise RuntimeError(f"获取服务端时间失败: HTTP {status}")
    rtt_ms = max(0, t1 - t0)
    local_mid = (t0 + t1) // 2
    offset_ms = int(data["serverTime"]) - local_mid
    return offset_ms, rtt_ms


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    node = NodeRunner(SIGN_JS)

    # 1) Python vs Node 签名逐字节一致性验算
    py_ref = compute_time_slice_sign_py("AAPL", 1700000000123)
    node_ref = node.call("computeTimeSliceSign", "AAPL", 1700000000123)
    assert py_ref == node_ref, f"Py 与 Node 时间片签名不一致: {py_ref} vs {node_ref}"

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ClockSkewHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 2) 踩坑对照：未校准本机时钟直发请求 -> HTTP 401 clock_skew_exceeded
        naive_ts = int(time.time() * 1000)
        naive_signed = compute_time_slice_sign_py("AAPL", naive_ts)
        qs_naive = urllib.parse.urlencode(naive_signed)
        st_skew, body_skew, _ = _get_json(f"{base_url}/api/quotes?{qs_naive}")
        assert st_skew == 401 and body_skew.get("error") == "clock_skew_exceeded", (
            f"未校准时钟预期 401 clock_skew_exceeded，实际 HTTP {st_skew}: {body_skew}"
        )

        # 3) RTT 补偿时钟自校准
        offset_ms, rtt_ms = calibrate_clock_offset_ms(base_url)
        assert abs(offset_ms - SIMULATED_SERVER_SKEW_MS) < 1000, f"校准偏差过大: {offset_ms}ms"

        # 4) 使用校准后时间戳连续拉取 3 只行情（前 2 只纯 Python，第 3 只 NodeRunner）
        quotes_out: list[str] = []
        for idx, sym in enumerate(("AAPL", "NVDA", "MSFT")):
            calibrated_ts = int(time.time() * 1000) + offset_ms
            signed = (
                compute_time_slice_sign_py(sym, calibrated_ts)
                if idx < 2
                else node.call("computeTimeSliceSign", sym, calibrated_ts)
            )
            qs = urllib.parse.urlencode(signed)
            st, body, _ = _get_json(f"{base_url}/api/quotes?{qs}")
            if st != 200 or body.get("code") != 0:
                raise AssertionError(f"{sym} 校准后请求仍失败: HTTP {st}, {body}")
            q = body["quote"]
            quotes_out.append(f"{q['symbol']}=${q['price']}({q['change_pct']})")

        print("[L33 严格时间窗(±5s) + 30秒时间片签名 + 时钟漂移自校准实战] PASS")
        print("  双端算法一致性 : Python == Node (slot & HMAC-SHA256 100% 逐字节一致)")
        print(
            f"  未校准踩坑对照 : 本机时钟慢 ~45s -> 服务端拒收 HTTP {st_skew} ({body_skew['error']})"
        )
        print(f"  RTT 时钟自校准 : offset={offset_ms:+d}ms (rtt={rtt_ms}ms) -> 自动对齐远程服务器时间片")
        print(f"  校准后批量采回 : 3/3 标的 HTTP 200 -> {' | '.join(quotes_out)}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
