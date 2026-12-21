"""
A28: Unity IL2CPP 结构认知 (libil2cpp.so + global-metadata.dat 0xFAB11BAF) + 公开排行榜二进制协议实战。

严格合规声明：
本关仅教授只读的 APK 跨平台架构识别、global-metadata.dat 文件头格式认知（0xFAB11BAF），
以及合法公开排行榜 API 的二进制帧编解码与签名核验，绝不涉及任何外挂、内存篡改或反作弊对抗！

本脚本依次验证：
1. 在 tempfile.TemporaryDirectory() 构造含 libil2cpp.so + global-metadata.dat 的临时教学 APK，
   验证 toolkit.apk_inspector 检出 Unity 且 metadata_header_parser 解析出 0xFAB11BAF (v29)！
2. 启动本地随机端口公开排行榜二进制服务（POST /api/public/leaderboard）：
   - 帧格式（大端序）：[magic: 2B 'LB'][ver: 1B][page: 1B][ts: 8B >Q][body_len: 4B >I][utf8_json]
   - 请求头签名：X-Board-Sign = HMAC-SHA256(secret, binary_frame)
3. 验证无签名与 1-bit 篡改均返回 HTTP 403，合法客户端拉取并解包 2 页公开排行榜（HTTP 200，6 条记录）！
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from metadata_header_parser import (  # noqa: E402
    build_synthetic_metadata_bytes,
    parse_il2cpp_metadata_header,
)
from toolkit.apk_inspector import inspect_apk  # noqa: E402

BOARD_MAGIC = b"LB"
BOARD_HMAC_SECRET = "A28#PublicLeaderboardKey2026"

LEADERBOARD_PAGES = {
    1: [
        {"rank": 1, "team": "华东算法研究队", "score": 9850},
        {"rank": 2, "team": "零基础逆向公开赛A组", "score": 9420},
        {"rank": 3, "team": "跨平台协议学习小组", "score": 9100},
    ],
    2: [
        {"rank": 4, "team": "二进制帧结构解析队", "score": 8840},
        {"rank": 5, "team": "移动网络安全合规队", "score": 8590},
        {"rank": 6, "team": "Python自动化交付队", "score": 8310},
    ],
}


def build_synthetic_unity_apk(apk_path: Path) -> None:
    """构造含合法 ELF64 libil2cpp.so 与 global-metadata.dat 的临时教学 APK（零残留）。"""
    elf_hdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    )
    dex_hdr = b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<I", 64) + b"Lcom/unity3d/player/UnityPlayerActivity;\x00"
    manifest = b"\x03\x00\x08\x00\x20\x00\x00\x00" + "com.demo.publicboard".encode("utf-16le")
    metadata = build_synthetic_metadata_bytes(version=29)

    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_hdr)
        zf.writestr("lib/arm64-v8a/libil2cpp.so", elf_hdr + b"\x00il2cpp_init\x00")
        zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", metadata)


def pack_board_frame(version: int, page: int, ts: int, payload_obj: dict) -> bytes:
    body = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    header = struct.pack(">2sBBQI", BOARD_MAGIC, version, page, ts, len(body))
    return header + body


def unpack_board_frame(frame: bytes) -> dict[str, object]:
    if len(frame) < 16:
        raise ValueError("truncated leaderboard frame")
    magic, version, page, ts, body_len = struct.unpack_from(">2sBBQI", frame, 0)
    if magic != BOARD_MAGIC or 16 + body_len != len(frame):
        raise ValueError("invalid leaderboard frame header or length")
    body = json.loads(frame[16:].decode("utf-8"))
    return {"version": version, "page": page, "ts": ts, "body": body}


def sign_board_frame(frame: bytes) -> str:
    return hmac.new(BOARD_HMAC_SECRET.encode("utf-8"), frame, hashlib.sha256).hexdigest()


class PublicLeaderboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_raw(self, status: int, content_type: str, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/public/leaderboard":
            self._send_raw(404, "text/plain", b"not_found")
            return

        client_sig = self.headers.get("X-Board-Sign", "")
        length = int(self.headers.get("Content-Length", "0"))
        frame = self.rfile.read(length)

        expected = sign_board_frame(frame)
        if not hmac.compare_digest(expected, client_sig):
            self._send_raw(403, "text/plain", b"invalid_leaderboard_sign")
            return

        parsed = unpack_board_frame(frame)
        page = int(parsed["page"])
        entries = LEADERBOARD_PAGES.get(page, LEADERBOARD_PAGES[1])
        resp_frame = pack_board_frame(1, page, int(time.time()), {"code": 0, "page": page, "entries": entries})
        self._send_raw(200, "application/octet-stream", resp_frame)


def post_frame(opener: urllib.request.OpenerDirector, url: str, frame: bytes, sig: str) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=frame,
        method="POST",
        headers={"Content-Type": "application/octet-stream", "X-Board-Sign": sig},
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> None:
    # 1. 临时构造 Unity APK，验证 apk_inspector 识别 Unity + metadata_header_parser 解析 0xFAB11BAF
    with tempfile.TemporaryDirectory(prefix="a28_unity_apk_") as tmp_dir:
        apk_path = Path(tmp_dir) / "demo_unity_board.apk"
        build_synthetic_unity_apk(apk_path)
        triage = inspect_apk(str(apk_path))
        frameworks = triage.get("frameworks_detected", [])
        assert any("unity" in str(fw).lower() for fw in frameworks), f"Unity not detected: {frameworks}"
        with zipfile.ZipFile(apk_path, "r") as zf:
            meta_bytes = zf.read("assets/bin/Data/Managed/Metadata/global-metadata.dat")
        meta = parse_il2cpp_metadata_header(meta_bytes)
        assert meta["sanity_hex"] == "0xFAB11BAF" and meta["version"] == 29

    server = ThreadingHTTPServer(("127.0.0.1", 0), PublicLeaderboardHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/public/leaderboard"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = int(time.time())
        f1 = pack_board_frame(1, 1, ts, {"season": "2026-S1", "region": "cn"})

        # 2. 反例 1：无签名请求 -> HTTP 403
        st_un, b_un = post_frame(opener, api_url, f1, "")
        assert st_un == 403 and b_un == b"invalid_leaderboard_sign"

        # 3. 反例 2：篡改二进制帧任意 1 bit -> HTTP 403
        tampered = bytearray(f1)
        tampered[-1] ^= 0x01
        st_tamper, b_tamper = post_frame(opener, api_url, bytes(tampered), sign_board_frame(f1))
        assert st_tamper == 403 and b_tamper == b"invalid_leaderboard_sign"

        # 4. 正例：合法客户端拉取并解包 2 页公开排行榜 -> HTTP 200
        pages_out = []
        for page in (1, 2):
            frame = pack_board_frame(1, page, ts, {"season": "2026-S1", "region": "cn"})
            st, resp_raw = post_frame(opener, api_url, frame, sign_board_frame(frame))
            assert st == 200
            unpacked = unpack_board_frame(resp_raw)
            entries = unpacked["body"]["entries"]
            assert len(entries) == 3
            pages_out.append((page, st, len(entries), entries[0]["team"]))

        print("[A28 Unity IL2CPP Metadata Structure & Public Binary Leaderboard Lab] PASS")
        print(f"  1. APK & Metadata triage: frameworks={frameworks} | sanity={meta['sanity_hex']} | version={meta['version']}")
        print(f"  2. Traps: unsigned -> HTTP {st_un} ({b_un.decode()}); 1-bit frame tamper -> HTTP {st_tamper}")
        print(f"  3. Page 1 public leaderboard: HTTP {pages_out[0][1]} | entries={pages_out[0][2]} | top='{pages_out[0][3]}'")
        print(f"  4. Page 2 public leaderboard: HTTP {pages_out[1][1]} | entries={pages_out[1][2]} | top='{pages_out[1][3]}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
