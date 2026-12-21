"""
A11: 纯 Smali 汇编读解 + packed-switch 控制流 + Java 有符号 byte[] 陷阱实战。

精确对照 ObfSign.smali 中的每一条 Dalvik 指令：
1. packed-switch p1: 0 -> CH0_ANDROID_2026 | 1 -> CH1_FINANCE_2026 | 2 -> CH2_LOGISTICS_2026 | default -> CH_DEF_2026
2. joined = f"{payload}|{salt}" -> UTF-8 字节数组
3. aget-byte 符号扩展陷阱：Dalvik 的 byte 范围是 -128..127，32 位寄存器乘法/加法自然回绕 (& 0xFFFFFFFF)！
   - 纯英文 ASCII (0..127) 时有符号与无符号完全相同 -> 新手极易被纯英文测试假象骗过！
   - 一旦出现中文 UTF-8（字节全在 0x80..0xEF，有符号为负！），无符号写法立刻算错！
4. prefix = f"{acc:08x}" -> sha256(f"{prefix}|{joined}")

本脚本依次验证：
1. 纯英文 ASCII 上有符号 vs 无符号偶然相等（揭露新手最容易上当的“英文测试通过假象”）
2. 换成中文 UTF-8 载荷：无符号 Python 写法被服务端拒绝（HTTP 403 invalid_smali_sign）
3. packed-switch 选错分支（mode=0 冒充 mode=1）-> 服务端拒绝（HTTP 403 invalid_smali_sign）
4. 按 ObfSign.smali 精确还原的有符号算法，连拉 mode=1 (Page 1) 与 mode=2 (Page 2) 均返回 HTTP 200（6 条记录）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PACKED_SWITCH_SALTS = {
    0: "CH0_ANDROID_2026",
    1: "CH1_FINANCE_2026",
    2: "CH2_LOGISTICS_2026",
}
DEFAULT_SALT = "CH_DEF_2026"

SMALI_PAGES = {
    1: [
        {"sid": "SM-101", "title": "packed-switch 混淆分支还原实战", "channel": "金融通道"},
        {"sid": "SM-102", "title": "Dalvik aget-byte 有符号字节扩展解析", "channel": "金融通道"},
        {"sid": "SM-103", "title": "JADX 报 Method dump skipped 急救路径", "channel": "金融通道"},
    ],
    2: [
        {"sid": "SM-201", "title": "寄存器 p0/p1 与 v0..v5 逐行追踪表", "channel": "物流通道"},
        {"sid": "SM-202", "title": "32 位回绕运算 (& 0xFFFFFFFF) 对齐", "channel": "物流通道"},
        {"sid": "SM-203", "title": "中英文双样本 First Divergence 验证", "channel": "物流通道"},
    ],
}


def smali_sign_correct(payload: str, channel_mode: int) -> str:
    """精确还原 ObfSign.smali：packed-switch + Java 有符号 byte (-128..127) + 32 位回绕 + SHA-256。"""
    salt = PACKED_SWITCH_SALTS.get(channel_mode, DEFAULT_SALT)
    joined = f"{payload}|{salt}"
    acc = 0x5A3C
    for b in joined.encode("utf-8"):
        signed_b = b - 256 if b >= 128 else b
        acc = ((acc * 31) + signed_b) & 0xFFFFFFFF
    return hashlib.sha256(f"{acc:08x}|{joined}".encode("utf-8")).hexdigest()


def smali_sign_buggy_unsigned(payload: str, channel_mode: int) -> str:
    """反例实现：直接把 Python bytes (0..255) 当 Java byte 累加，纯英文巧合通过，中文必翻车！"""
    salt = PACKED_SWITCH_SALTS.get(channel_mode, DEFAULT_SALT)
    joined = f"{payload}|{salt}"
    acc = 0x5A3C
    for b in joined.encode("utf-8"):
        acc = ((acc * 31) + b) & 0xFFFFFFFF
    return hashlib.sha256(f"{acc:08x}|{joined}".encode("utf-8")).hexdigest()


class SmaliSignHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/api/v1/smali/items":
            self._send_json(404, {"error": "not_found"})
            return

        client_sign = self.headers.get("X-Smali-Sign", "")
        mode_hdr = self.headers.get("X-Channel-Mode", "")
        length = int(self.headers.get("Content-Length", "0"))
        body_text = self.rfile.read(length).decode("utf-8")

        try:
            mode = int(mode_hdr)
        except ValueError:
            self._send_json(403, {"error": "invalid_smali_sign"})
            return

        expected = smali_sign_correct(body_text, mode)
        if not hmac.compare_digest(expected, client_sign):
            self._send_json(403, {"error": "invalid_smali_sign"})
            return

        req = json.loads(body_text)
        page = int(req.get("page", 1))
        items = SMALI_PAGES.get(page, SMALI_PAGES[1])
        self._send_json(200, {"code": 0, "mode": mode, "page": page, "count": len(items), "items": items})


def post_smali(
    opener: urllib.request.OpenerDirector,
    url: str,
    body_text: str,
    mode: int,
    sign: str,
) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Channel-Mode": str(mode),
            "X-Smali-Sign": sign,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    # 0. 揭露“纯英文巧合通过假象”：ASCII 字节全部 <= 127，所以有符号 == 无符号
    ascii_probe = '{"page":1,"q":"hello"}'
    assert smali_sign_correct(ascii_probe, 1) == smali_sign_buggy_unsigned(ascii_probe, 1)

    server = ThreadingHTTPServer(("127.0.0.1", 0), SmaliSignHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v1/smali/items"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        p1_body = json.dumps({"page": 1, "q": "中文触发有符号byte陷阱"}, ensure_ascii=False, separators=(",", ":"))
        p2_body = json.dumps({"page": 2, "q": "物流分支packed_switch"}, ensure_ascii=False, separators=(",", ":"))

        # 1. 反例 1：无符号 Python 字节循环在中文 UTF-8 上直接翻车 -> HTTP 403
        buggy_sig = smali_sign_buggy_unsigned(p1_body, channel_mode=1)
        st_unsigned, r_unsigned = post_smali(opener, api_url, p1_body, mode=1, sign=buggy_sig)
        assert st_unsigned == 403 and r_unsigned["error"] == "invalid_smali_sign"

        # 2. 反例 2：packed-switch 分支错选（拿 mode=0 的盐去算 mode=1）-> HTTP 403
        wrong_branch_sig = smali_sign_correct(p1_body, channel_mode=0)
        st_branch, r_branch = post_smali(opener, api_url, p1_body, mode=1, sign=wrong_branch_sig)
        assert st_branch == 403 and r_branch["error"] == "invalid_smali_sign"

        # 3. 正例：精确翻译 ObfSign.smali（mode=1 Page 1 & mode=2 Page 2）-> HTTP 200
        st_p1, r_p1 = post_smali(opener, api_url, p1_body, mode=1, sign=smali_sign_correct(p1_body, 1))
        assert st_p1 == 200 and r_p1["count"] == 3

        st_p2, r_p2 = post_smali(opener, api_url, p2_body, mode=2, sign=smali_sign_correct(p2_body, 2))
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[A11 Smali packed-switch & Java Signed byte[] Lab] PASS")
        print("  1. ASCII illusion check: signed == unsigned on pure ASCII (True), diverges immediately on UTF-8 Chinese!")
        print(f"  2. Trap checks: naive unsigned byte -> HTTP {st_unsigned} ({r_unsigned['error']}); wrong switch branch -> HTTP {st_branch}")
        print(f"  3. Page 1 (pswitch_1 / finance): HTTP {st_p1} | items={r_p1['count']} | first='{r_p1['items'][0]['title']}'")
        print(f"  4. Page 2 (pswitch_2 / logistics): HTTP {st_p2} | items={r_p2['count']} | first='{r_p2['items'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
