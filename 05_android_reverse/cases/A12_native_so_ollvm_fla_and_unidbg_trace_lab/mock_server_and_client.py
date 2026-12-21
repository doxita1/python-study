"""
A12 — SO 进阶第 12 关：OLLVM 控制流平坦化 (`while-switch` 状态机) 认知 + Unidbg Hook/Trace 缓冲区还原实战

零手机、零 JDK 完整本地闭环：
  1. 在 Python 中完整模拟 `ollvm_pseudo.c` 的 OLLVM 控制流平坦化状态机（`0x1A2B3C4D -> 0x2B3C4D5E ->
     0x4D5E6F70 -> 0x5E6F7081 -> 0x6F708192`），同时模拟 Unidbg HookZz 在 5 个关键边界抓取中间缓冲区；
  2. 打印简洁的 5 步 Trace 执行日志，一眼看穿被平坦化隐藏的真实管道：
       `canonical + "|ts=" + ts + "|fla_salt_12" -> MD5(16B) -> XOR(0x37 + i*13 + (ts & 0xFF)) -> Base64URL(无'=')`；
  3. 验证去平坦化后的极简 Python 签名与 OLLVM 状态机 100% 逐字节一致，并在本地临时端口服务端验证：
       - 无签名 / 篡改签名 -> HTTP 403
       - 还原签名拉取 2 页共 6 条数据 -> HTTP 200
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
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

FLA_SALT = "fla_salt_12"

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"id": "FLA-101", "module": "libshield.so", "summary": "OLLVM 状态机入口块"},
        {"id": "FLA-102", "module": "libshield.so", "summary": "MD5 原始 16B 边界"},
        {"id": "FLA-103", "module": "libshield.so", "summary": "XOR 流掩码边界"},
    ],
    2: [
        {"id": "FLA-201", "module": "libshield.so", "summary": "Base64URL 无填充输出"},
        {"id": "FLA-202", "module": "libshield.so", "summary": "Unidbg HookZz 观测点"},
        {"id": "FLA-203", "module": "libshield.so", "summary": "Python 极简去平坦化还原"},
    ],
}


def ollvm_flattened_sign(canonical: str, ts: int, *, record_trace: bool = False) -> tuple[str, list[str]]:
    """
    忠实模拟 OLLVM `-mllvm -fla` 编译后的 while(true)+switch(state) 分发器。
    开启 record_trace=True 时模拟 Unidbg HookZz 记录 5 个边界快照。
    """
    state = 0x1A2B3C4D
    joined = ""
    md5_raw = b""
    xor_buf = b""
    b64_token = ""
    trace_log: list[str] = []

    while True:
        if state == 0x4D5E6F70:
            # 阶段 3（源码顺序被打乱）：16B 逐字节 XOR 掩码
            ts_low = ts & 0xFF
            xor_buf = bytes(md5_raw[i] ^ ((0x37 + i * 13 + ts_low) & 0xFF) for i in range(16))
            if record_trace:
                trace_log.append(f"[Step 3 | 0x4D5E6F70] xor_masked(16B) = {xor_buf.hex()}")
            state = 0x5E6F7081
        elif state == 0x1A2B3C4D:
            # 阶段 1（入口）：拼接 canonical + ts + 盐
            joined = f"{canonical}|ts={ts}|{FLA_SALT}"
            if record_trace:
                trace_log.append(f"[Step 1 | 0x1A2B3C4D] canonical_input = {joined}")
            state = 0x2B3C4D5E
        elif state == 0x5E6F7081:
            # 阶段 4：无 '=' 填充的 Base64URL 编码
            b64_token = base64.urlsafe_b64encode(xor_buf).decode("ascii").rstrip("=")
            if record_trace:
                trace_log.append(f"[Step 4 | 0x5E6F7081] b64url_no_pad   = {b64_token}")
            state = 0x6F708192
        elif state == 0x2B3C4D5E:
            # 阶段 2：MD5 原始 16 字节摘要
            md5_raw = hashlib.md5(joined.encode("utf-8")).digest()
            if record_trace:
                trace_log.append(f"[Step 2 | 0x2B3C4D5E] md5_raw(16B)    = {md5_raw.hex()}")
            state = 0x4D5E6F70
        elif state == 0x6F708192:
            # 阶段 5（出口）：加前缀返回
            final_sign = f"fla_{b64_token}"
            if record_trace:
                trace_log.append(f"[Step 5 | 0x6F708192] final_sign      = {final_sign}")
            return final_sign, trace_log
        else:
            raise RuntimeError(f"非法 OLLVM 状态常量: {hex(state)}")


def restored_clean_sign(canonical: str, ts: int) -> str:
    """根据 Unidbg 5 步 Trace 还原出的极简 4 行纯 Python 签名函数（完全甩掉平坦化噪音！）。"""
    md5_raw = hashlib.md5(f"{canonical}|ts={ts}|{FLA_SALT}".encode("utf-8")).digest()
    xor_buf = bytes(md5_raw[i] ^ ((0x37 + i * 13 + (ts & 0xFF)) & 0xFF) for i in range(16))
    return "fla_" + base64.urlsafe_b64encode(xor_buf).decode("ascii").rstrip("=")


class OllvmApiHandler(BaseHTTPRequestHandler):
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
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/ollvm/items":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return
        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        cat = qs.get("cat", ["so"])[0]
        ts_raw = self.headers.get("X-Fla-Ts", "")
        sign = self.headers.get("X-Fla-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_ts"})
            return

        expected, _ = ollvm_flattened_sign(f"cat={cat}&page={page}", ts, record_trace=False)
        if not sign or not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_fla_sign"})
            return

        self._send_json(200, {"code": 200, "page": page, "items": MOCK_PAGES.get(page, [])})


def http_get(opener: urllib.request.OpenerDirector, url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    ts = int(time.time())
    # 1. 运行 OLLVM 状态机 Trace，直观还原隐藏管道并验证去平坦化 Python 100% 一致
    fla_sig, trace_lines = ollvm_flattened_sign("cat=so&page=1", ts, record_trace=True)
    clean_sig = restored_clean_sign("cat=so&page=1", ts)
    assert fla_sig == clean_sig and len(trace_lines) == 5

    server = ThreadingHTTPServer(("127.0.0.1", 0), OllvmApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 2. 反例：无签名 & 篡改签名 -> HTTP 403
        st_unsigned, _ = http_get(opener, f"{base_url}/api/ollvm/items?page=1&cat=so")
        assert st_unsigned == 403

        bad_sig = clean_sig[:-1] + ("A" if clean_sig[-1] != "A" else "B")
        st_tampered, body_tampered = http_get(
            opener,
            f"{base_url}/api/ollvm/items?page=1&cat=so",
            headers={"X-Fla-Ts": str(ts), "X-Fla-Sign": bad_sig},
        )
        assert st_tampered == 403 and body_tampered["error"] == "invalid_fla_sign"

        # 3. 正例：使用去平坦化后的极简 Python 签名采回 2 页共 6 条
        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            sig = restored_clean_sign(f"cat=so&page={page}", ts)
            st, body = http_get(
                opener,
                f"{base_url}/api/ollvm/items?page={page}&cat=so",
                headers={"X-Fla-Ts": str(ts), "X-Fla-Sign": sig},
            )
            assert st == 200 and len(body["items"]) == 3
            collected.extend(body["items"])

        assert len(collected) == 6
        print("[A12 SO 进阶 | OLLVM 控制流平坦化状态机 + Unidbg Hook/Trace 缓冲区还原] PASS")
        for line in trace_lines:
            print(f"  {line}")
        print(f"  等价与拦截校验 : OLLVM状态机 == 去平坦化Python | 无签名->{st_unsigned} | 篡改签名->{st_tampered}")
        print(f"  双页正向采回   : 2 页共 {len(collected)} 条 (首尾: {collected[0]['id']}..{collected[-1]['id']})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
