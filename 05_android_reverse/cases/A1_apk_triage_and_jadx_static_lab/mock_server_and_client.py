"""
A1: APK 静态体检 + JADX 反编译静态还原实战（对应课程第 1-7 讲，Windows 零手机可运行）。

本脚本在内存/临时目录中自动完成完整入门闭环（零残留文件）：
1. 在 tempfile.TemporaryDirectory() 内生成一个结构真实的教学迷你 APK（含 AXML Manifest、DEX 魔数头、ARM64 ELF64 .so）
2. 调用 05_android_reverse/toolkit/apk_inspector.py（若未就绪则优雅降级到内置标准库体检）完成 30 秒静态体检
3. 启动本地随机端口 App 后端服务（GET /api/v1/products），严格校验 decompiled_SignUtil.java 中的 TreeMap + APP_SALT + MD5 签名
4. 验证不带签名 / 错签名返回 HTTP 403，按 JADX 静态还原算法拉取 Page 1 与 Page 2（HTTP 200，6 条商品）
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
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

APP_SALT = "demo_android_salt_2026"

PRODUCT_PAGES = {
    1: [
        {"sku": "A1-101", "title": "安卓逆向入门 JADX 静态分析手册", "price": 59.0},
        {"sku": "A1-102", "title": "APK ZIP 结构与 DEX 魔数图解", "price": 39.0},
        {"sku": "A1-103", "title": "TreeMap 排序 + MD5 签名还原案例", "price": 49.0},
    ],
    2: [
        {"sku": "A1-201", "title": "ARM64 ELF64 动态库头解析卡片", "price": 69.0},
        {"sku": "A1-202", "title": "AndroidManifest 权限与包名提取", "price": 29.0},
        {"sku": "A1-203", "title": "Python 对齐 Java 有符号 byte 指南", "price": 45.0},
    ],
}


def build_synthetic_mini_apk(apk_path: Path) -> None:
    """构造一个包含标准 DEX 魔数、AXML 字符串池与 ARM64 ELF64 .so 的教学迷你 APK。"""
    # 1. 简化 AndroidManifest.xml（含 AXML 魔数与 UTF-16LE 包名/权限可读字符串）
    manifest_strings = "\x00".join(
        [
            "com.demo.shop",
            "com.demo.shop.MainActivity",
            "android.permission.INTERNET",
            "networkSecurityConfig",
        ]
    ).encode("utf-16le")
    manifest_bytes = b"\x03\x00\x08\x00" + struct.pack("<I", len(manifest_strings) + 8) + manifest_strings

    # 2. 合法 DEX 035 文件头（含精确 declared_file_size 字段）+ 模拟类/SDK 特征串
    dex_body = (
        b"Lcom/demo/shop/net/SignUtil;\x00"
        + b"okhttp3/OkHttpClient\x00"
        + b"demo_android_salt_2026\x00"
    )
    dex_total_len = 36 + len(dex_body)
    dex_payload = b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<I", dex_total_len) + dex_body

    # 3. 合法 64-bit ARM64 (EM_AARCH64=183) ELF 文件头（64 字节）+ 模拟符号表字符串
    elf_header = (
        b"\x7fELF"  # e_ident[0..3] Magic
        + bytes([2, 1, 1, 0])  # ELFCLASS64, ELFDATA2LSB, EV_CURRENT, OSABI
        + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    )
    so_bytes = elf_header + b"\x00JNI_OnLoad\x00Java_com_demo_shop_Sign_ping\x00"

    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", dex_payload)
        zf.writestr("lib/arm64-v8a/libshopcore.so", so_bytes)
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nCreated-By: A1Demo\n")


def triage_apk(apk_path: Path) -> dict[str, object]:
    """优先调用 toolkit.apk_inspector.inspect_apk；若并行开发期间尚未就绪则用纯标准库体检。"""
    try:
        from toolkit.apk_inspector import inspect_apk  # type: ignore

        report = inspect_apk(str(apk_path))
        return {
            "engine": "toolkit.apk_inspector",
            "dex_count": report.get("dex_count", len(report.get("dex_files", []))),
            "packers": report.get("packers_detected", report.get("packers", [])),
            "so_count": report.get("so_count", len(report.get("so_files", []))),
        }
    except Exception:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
            so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            dex_magic_ok = all(zf.read(n).startswith(b"dex\n") for n in dex_files)
            elf_arm64 = any(
                (data := zf.read(n)).startswith(b"\x7fELF") and struct.unpack_from("<H", data, 18)[0] == 183
                for n in so_files
            )
            return {
                "engine": "stdlib_triage",
                "dex_count": len(dex_files),
                "dex_magic_ok": dex_magic_ok,
                "packers": [],
                "so_count": len(so_files),
                "elf_arm64": elf_arm64,
            }


def build_sign(params: dict[str, str], salt: str = APP_SALT) -> str:
    """精确还原 decompiled_SignUtil.java 中的 TreeMap 排序 + salt + MD5 算法。"""
    pairs = [
        f"{k}={params[k]}"
        for k in sorted(params.keys())
        if k != "sign" and params[k] is not None
    ]
    raw = "&".join(pairs) + f"&salt={salt}"
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


class StaticSignAppHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/v1/products":
            self._send_json(404, {"error": "not_found"})
            return

        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        client_sign = qs.get("sign", "")
        if not client_sign or not qs.get("ts"):
            self._send_json(403, {"error": "missing_app_sign"})
            return

        expected = build_sign(qs, APP_SALT)
        if not hmac.compare_digest(expected, client_sign):
            self._send_json(403, {"error": "invalid_app_sign"})
            return

        page = int(qs.get("page", "1"))
        items = PRODUCT_PAGES.get(page, PRODUCT_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "items": items})


def fetch_json(opener: urllib.request.OpenerDirector, url: str) -> tuple[int, dict]:
    try:
        with opener.open(url, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    # 1. 临时构造迷你 APK 并执行 30 秒静态体检（自动清理，仓库零残留 .apk）
    with tempfile.TemporaryDirectory(prefix="a1_mini_apk_") as tmp_dir:
        apk_path = Path(tmp_dir) / "demo_shop_v1.apk"
        build_synthetic_mini_apk(apk_path)
        triage = triage_apk(apk_path)
        assert triage["dex_count"] == 1 and triage["so_count"] == 1 and not triage["packers"]

    # 2. 启动本地 App 模拟服务端
    server = ThreadingHTTPServer(("127.0.0.1", 0), StaticSignAppHandler)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}/api/v1/products"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        # 反例：无签名请求 -> HTTP 403
        st_unsigned, r_unsigned = fetch_json(opener, f"{base_url}?category=books&page=1&ts={ts}")
        assert st_unsigned == 403 and r_unsigned["error"] == "missing_app_sign"

        # 反例：错误盐值签名 -> HTTP 403
        bad_params = {"category": "books", "page": "1", "ts": ts}
        bad_params["sign"] = build_sign(bad_params, salt="wrong_salt")
        st_bad, r_bad = fetch_json(opener, f"{base_url}?{urllib.parse.urlencode(bad_params)}")
        assert st_bad == 403 and r_bad["error"] == "invalid_app_sign"

        # 正例：按 JADX 静态还原算法拉取 Page 1 与 Page 2 -> HTTP 200
        fetched = []
        for page in (1, 2):
            params = {"category": "books", "page": str(page), "ts": ts}
            params["sign"] = build_sign(params, APP_SALT)
            st, body = fetch_json(opener, f"{base_url}?{urllib.parse.urlencode(params)}")
            assert st == 200 and body["count"] == 3
            fetched.append((page, st, body["count"], body["items"][0]["title"]))

        print("[A1 APK Triage & JADX Static Sign Restoration Lab] PASS")
        print(f"  1. Synthetic APK triage ({triage['engine']}): dex={triage['dex_count']} | so={triage['so_count']} | packers=none (clean)")
        print(f"  2. Negative checks: unsigned -> HTTP {st_unsigned} ({r_unsigned['error']}); wrong salt -> HTTP {st_bad} ({r_bad['error']})")
        print(f"  3. Page 1 restored sign: HTTP {fetched[0][1]} | items={fetched[0][2]} | first='{fetched[0][3]}'")
        print(f"  4. Page 2 restored sign: HTTP {fetched[1][1]} | items={fetched[1][2]} | first='{fetched[1][3]}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
