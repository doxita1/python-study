"""
A21: Flutter (libflutter.so / libapp.so) APK 识别 + Dart Dio 规范 JSON 签名实战（零手机可运行）。

本脚本完成 3 步教学闭环：
1. 在 tempfile.TemporaryDirectory() 中构造包含 lib/arm64-v8a/libflutter.so 与 libapp.so 的迷你 APK，
   调用真实 05_android_reverse/toolkit/apk_inspector.py 验证自动识别出 Flutter 跨平台框架！
2. 启动本地随机端口服务端（POST /api/flutter/v1/feed），严格校验 Dart jsonEncode 紧凑 UTF-8 原文签名
   （X-Flutter-Sig = HMAC-SHA256），并返回 AES-128-CBC 加密的中文商品列表！
3. 现场复现高频坑点：
   - 反例 1：无签名请求 -> HTTP 403 (missing_flutter_sig)
   - 反例 2：Python 默认 json.dumps(payload)（ensure_ascii=True 把中文转义为 \\uXXXX 且带空格）-> HTTP 403 (flutter_json_sig_mismatch)
   - 正例：对齐 Dart jsonEncode（ensure_ascii=False, separators=(",", ":")）连拉并解密 2 页数据（HTTP 200，6 条商品）
"""

from __future__ import annotations

import base64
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
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.apk_inspector import inspect_apk  # noqa: E402

FLUTTER_HMAC_SECRET = "A21#FlutterDioHmacSecret2026"
RESP_AES_KEY = b"A21FlutterAesK16"
RESP_AES_IV = b"A21FlutterAesI16"

FLUTTER_PAGES = {
    1: [
        {"fid": "FL-101", "title": "Flutter libflutter.so 跨平台特征体检", "price": 88.0},
        {"fid": "FL-102", "title": "Dart jsonEncode 紧凑 UTF-8 签名对齐", "price": 68.0},
        {"fid": "FL-103", "title": "Dart HttpClient 系统代理行为原理解析", "price": 78.0},
    ],
    2: [
        {"fid": "FL-201", "title": "libapp.so AOT 快照字符串分析思路", "price": 98.0},
        {"fid": "FL-202", "title": "合规 VPN 层抓包与本地测试环境配置", "price": 58.0},
        {"fid": "FL-203", "title": "AES-128-CBC 响应密文自动解密闭环", "price": 108.0},
    ],
}


def build_synthetic_flutter_apk(apk_path: Path) -> None:
    """构造含合法 ELF64 ARM64 libflutter.so + libapp.so 的临时教学 APK（零二进制提交）。"""
    elf_hdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    )
    dex_hdr = b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<I", 64) + b"Lio/flutter/embedding/android/FlutterActivity;\x00"
    manifest = b"\x03\x00\x08\x00\x20\x00\x00\x00" + "com.demo.fluttershop".encode("utf-16le")

    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_hdr)
        zf.writestr("lib/arm64-v8a/libflutter.so", elf_hdr + b"\x00FlutterEngine\x00")
        zf.writestr("lib/arm64-v8a/libapp.so", elf_hdr + b"\x00_kDartVmSnapshotData\x00")


def dart_json_encode(obj: dict) -> str:
    """对齐 Dart jsonEncode：不转义 UTF-8 中文且无多余空格。"""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def compute_flutter_sig(method: str, path: str, ts: str, body_text: str) -> str:
    canonical = f"{method.upper()}\n{path}\n{ts}\n{body_text}"
    return hmac.new(
        FLUTTER_HMAC_SECRET.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def encrypt_resp_b64(plain_json: str) -> str:
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    return base64.b64encode(cipher.encrypt(pad(plain_json.encode("utf-8"), 16, style="pkcs7"))).decode("ascii")


def decrypt_resp_b64(cipher_b64: str) -> str:
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    return unpad(cipher.decrypt(base64.b64decode(cipher_b64, validate=True)), 16, style="pkcs7").decode("utf-8")


class FlutterApiHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/flutter/v1/feed":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-Flutter-Ts", "")
        client_sig = self.headers.get("X-Flutter-Sig", "")
        if not (ts and client_sig):
            self._send_json(403, {"error": "missing_flutter_sig"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")
        try:
            req_obj = json.loads(raw_body)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return

        # 服务端按 Dart jsonEncode 紧凑 UTF-8 规范重新计算签名（拒绝 \\uXXXX 转义或带空格的 JSON！）
        expected_body = dart_json_encode(req_obj)
        expected_sig = compute_flutter_sig("POST", self.path, ts, expected_body)
        if raw_body != expected_body or not hmac.compare_digest(expected_sig, client_sig):
            self._send_json(403, {"error": "flutter_json_sig_mismatch"})
            return

        page = int(req_obj.get("page", 1))
        items = FLUTTER_PAGES.get(page, FLUTTER_PAGES[1])
        resp_plain = dart_json_encode({"page": page, "count": len(items), "items": items})
        self._send_json(200, {"code": 0, "cipher_b64": encrypt_resp_b64(resp_plain)})


def post_raw(
    opener: urllib.request.OpenerDirector, url: str, body_text: str, headers: dict[str, str]
) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", **headers},
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    # 1. 验证 toolkit.apk_inspector 自动识别 Flutter 跨平台框架
    with tempfile.TemporaryDirectory(prefix="a21_flutter_apk_") as tmp_dir:
        apk_path = Path(tmp_dir) / "demo_flutter.apk"
        build_synthetic_flutter_apk(apk_path)
        triage = inspect_apk(str(apk_path))
        frameworks = triage.get("frameworks_detected", [])
        assert any("flutter" in str(fw).lower() for fw in frameworks), f"Flutter not detected: {frameworks}"

    server = ThreadingHTTPServer(("127.0.0.1", 0), FlutterApiHandler)
    port = server.server_address[1]
    api_path = "/api/flutter/v1/feed"
    api_url = f"http://127.0.0.1:{port}{api_path}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        payload1 = {"page": 1, "keyword": "Flutter跨平台采集", "lang": "zh"}

        # 2. 反例 1：无签名请求 -> HTTP 403
        st_un, r_un = post_raw(opener, api_url, dart_json_encode(payload1), {})
        assert st_un == 403 and r_un["error"] == "missing_flutter_sig"

        # 3. 反例 2：Python 默认 json.dumps（ensure_ascii=True + 空格）-> HTTP 403 flutter_json_sig_mismatch
        py_default_body = json.dumps(payload1)  # 含 \u8de8 与空格，与 Dart jsonEncode 不一致！
        assert "\\u" in py_default_body
        py_default_sig = compute_flutter_sig("POST", api_path, ts, py_default_body)
        st_ascii, r_ascii = post_raw(
            opener, api_url, py_default_body, {"X-Flutter-Ts": ts, "X-Flutter-Sig": py_default_sig}
        )
        assert st_ascii == 403 and r_ascii["error"] == "flutter_json_sig_mismatch"

        # 4. 正例：对齐 Dart jsonEncode（ensure_ascii=False, separators=(",", ":")）拉取并解密 2 页 -> HTTP 200
        pages_out = []
        for page, kw in ((1, "Flutter跨平台采集"), (2, "Dart_Dio拦截器")):
            body_text = dart_json_encode({"page": page, "keyword": kw, "lang": "zh"})
            sig = compute_flutter_sig("POST", api_path, ts, body_text)
            st, resp = post_raw(opener, api_url, body_text, {"X-Flutter-Ts": ts, "X-Flutter-Sig": sig})
            assert st == 200
            dec = json.loads(decrypt_resp_b64(resp["cipher_b64"]))
            assert dec["count"] == 3
            pages_out.append((page, st, dec["count"], dec["items"][0]["title"]))

        print("[A21 Flutter (libflutter.so) & Dart Dio Canonical JSON Lab] PASS")
        print(f"  1. APK triage: frameworks={frameworks} | so_count={triage['so_count']}")
        print(f"  2. Traps: unsigned -> HTTP {st_un} ({r_un['error']}); Python default json.dumps -> HTTP {st_ascii} ({r_ascii['error']})")
        print(f"  3. Page 1 (Dart compact UTF-8 JSON): HTTP {pages_out[0][1]} | items={pages_out[0][2]} | first='{pages_out[0][3]}'")
        print(f"  4. Page 2 (Dart compact UTF-8 JSON): HTTP {pages_out[1][1]} | items={pages_out[1][2]} | first='{pages_out[1][3]}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
