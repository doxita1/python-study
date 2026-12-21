"""
A18 — 游戏/资讯 App Native SO 第 18 关：`android_dlopen_ext` 延迟加载 + C 层 `RC4` + ARM64 小端序 `CRC32` 封包校验实战

零手机、零外部依赖完整本地闭环：
  1. 用纯 Python 精确还原 `native_rc4_pseudo.c` 中的 `RC4 + ARM64 小端序 4 字节无符号 CRC32` 二进制封包协议；
  2. 启动本地临时端口二进制接口 (`POST /api/game/frame`)：
       - 先校验末尾 4 字节小端无符号 CRC32（`zlib.crc32(ct) & 0xFFFFFFFF`），校验通过才执行 RC4 解密；
       - 反例 1：把 RC4 密文任意翻转 1 个 bit -> `HTTP 403 (crc32_mismatch)`
       - 反例 2：误把 CRC32 按大端序 `>I` 打包 -> `HTTP 403 (crc32_mismatch)`
       - 正例：正确 `RC4 + 小端 <I CRC32` 双向通信，拉取并解包 2 页共 6 条游戏/资讯数据 (`HTTP 200`)！
"""

from __future__ import annotations

import json
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

RC4_FRAME_KEY = b"game_net_rc4_secret_2026"

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"news_id": "GM-101", "category": "版本公告", "title": "ARM64 渲染管线升级日志"},
        {"news_id": "GM-102", "category": "赛事快讯", "title": "春季锦标赛积分榜更新"},
        {"news_id": "GM-103", "category": "社区热帖", "title": "低延迟帧同步协议科普"},
    ],
    2: [
        {"news_id": "GM-201", "category": "版本公告", "title": "跨平台资源热更说明"},
        {"news_id": "GM-202", "category": "赛事快讯", "title": "季后赛对阵日程发布"},
        {"news_id": "GM-203", "category": "社区热帖", "title": "二进制封包校验实践分享"},
    ],
}


def rc4_crypt(data: bytes, key: bytes) -> bytes:
    """标准 RC4 流密码加/解密（与 C 伪代码 native_rc4_pseudo.c 逐字节等价）。"""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def pack_rc4_crc32_frame(payload_obj: dict[str, Any], *, big_endian_bug: bool = False) -> bytes:
    """打包帧：[RC4(json_bytes)][CRC32_4B]（ARM64 正确格式为小端无符号 `<I`）。"""
    plain = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = rc4_crypt(plain, RC4_FRAME_KEY)
    crc = zlib.crc32(ct) & 0xFFFFFFFF
    fmt = ">I" if big_endian_bug else "<I"
    return ct + struct.pack(fmt, crc)


def unpack_rc4_crc32_frame(frame: bytes) -> dict[str, Any]:
    """拆包帧：先严格校验尾部 4B ARM64 小端无符号 CRC32，通过后再 RC4 解密解析 JSON。"""
    if len(frame) < 5:
        raise ValueError("frame_too_short")
    ct, trailer = frame[:-4], frame[-4:]
    expected_crc = zlib.crc32(ct) & 0xFFFFFFFF
    actual_crc = struct.unpack("<I", trailer)[0]
    if actual_crc != expected_crc:
        raise ValueError("crc32_mismatch")
    plain = rc4_crypt(ct, RC4_FRAME_KEY)
    return json.loads(plain.decode("utf-8"))


class GameFrameApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_raw(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/api/game/frame":
            self._send_raw(404, "application/json", b'{"error":"not_found"}')
            return
        length = int(self.headers.get("Content-Length", "0"))
        frame = self.rfile.read(length)
        try:
            req_obj = unpack_rc4_crc32_frame(frame)
        except ValueError as exc:
            err = json.dumps({"code": 403, "error": str(exc)}).encode("utf-8")
            self._send_raw(403, "application/json; charset=utf-8", err)
            return

        page = int(req_obj.get("page", 1))
        resp_frame = pack_rc4_crc32_frame({"code": 200, "page": page, "items": MOCK_PAGES.get(page, [])})
        self._send_raw(200, "application/octet-stream", resp_frame)


def post_frame(opener: urllib.request.OpenerDirector, url: str, frame: bytes) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=frame,
        headers={"Content-Type": "application/octet-stream"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), GameFrameApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    api_url = f"http://127.0.0.1:{port}/api/game/frame"

    try:
        ts = int(time.time())
        valid_p1 = pack_rc4_crc32_frame({"page": 1, "ts": ts, "channel": "news"})

        # 反例 1：密文翻转 1 bit -> HTTP 403 (crc32_mismatch)
        flipped = bytearray(valid_p1)
        flipped[3] ^= 0x01
        st_flip, body_flip = post_frame(opener, api_url, bytes(flipped))
        assert st_flip == 403 and json.loads(body_flip.decode("utf-8"))["error"] == "crc32_mismatch"

        # 反例 2：误用大端序 (>I) 打包 CRC32 -> HTTP 403 (crc32_mismatch)
        bad_endian = pack_rc4_crc32_frame({"page": 1, "ts": ts, "channel": "news"}, big_endian_bug=True)
        st_endian, body_endian = post_frame(opener, api_url, bad_endian)
        assert st_endian == 403 and json.loads(body_endian.decode("utf-8"))["error"] == "crc32_mismatch"

        # 正例：双向 RC4 + ARM64 小端无符号 CRC32 采集 2 页共 6 条
        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            req_frame = pack_rc4_crc32_frame({"page": page, "ts": ts, "channel": "news"})
            st, resp_frame = post_frame(opener, api_url, req_frame)
            assert st == 200
            decoded = unpack_rc4_crc32_frame(resp_frame)
            assert decoded["page"] == page and len(decoded["items"]) == 3
            collected.extend(decoded["items"])

        assert len(collected) == 6
        print("[A18 Native SO 延迟加载 | android_dlopen_ext + RC4 流加密 + ARM64 小端序 CRC32] PASS")
        print(f"  帧完整性拦截 : 1-bit 密文篡改 -> HTTP {st_flip} (crc32_mismatch) | 大端序 >I CRC32 -> HTTP {st_endian}")
        print(f"  双向封包解包 : RC4 + 小端无符号 <I CRC32 -> 2 页共 {len(collected)} 条 ({collected[0]['news_id']}..{collected[-1]['news_id']})")
        print(f"  首条样本确认 : [{collected[0]['category']}] {collected[0]['title']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
