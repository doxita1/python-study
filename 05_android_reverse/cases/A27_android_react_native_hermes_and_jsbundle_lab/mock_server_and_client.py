"""
A27: React Native (index.android.bundle / Hermes HBC 魔数 c6 1f bc 03) 识别 + JS+NativeModule 双签实战。

本脚本在零真机环境下验证完整 React Native 跨平台分析链路：
1. 在 tempfile.TemporaryDirectory() 构造含 assets/index.android.bundle（Hermes HBC 魔数 c6 1f bc 03 c1 03 19 1f + version 96）、
   libreactnativejni.so、libhermes.so 的教学迷你 APK，验证 toolkit.apk_inspector 自动检出 ReactNative 并识别 Hermes HBC 头！
2. 跨语言一致性：通过 Node 执行 rn_bundle_snippet.js，验证 Python quote(safe="-_.!~*'()") == JS encodeURIComponent 100% 字节一致！
3. 启动本地随机端口服务端（POST /api/rn/v1/feed）强制校验双层签名（X-Rn-Js-Token + X-Rn-Native-Sign）：
   - 反例 1：仅传 JS 层签名、缺失 NativeModule 层签名 -> HTTP 403 (missing_native_module_sign)
   - 反例 2：误用 urlencode 把空格编码成 '+' 而非 '%20' -> HTTP 403 (invalid_rn_js_token)
   - 正例：JS 层 + NativeModule 层完整双签连拉 2 页（HTTP 200，6 条商品）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import subprocess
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

from toolkit.apk_inspector import inspect_apk  # noqa: E402

HERMES_HBC_MAGIC = bytes.fromhex("c61fbc03c103191f")
RN_JS_SALT = "A27#RnJsLayerSalt2026"
RN_NATIVE_SECRET = "A27#RnNativeModuleSecret2026"

RN_FEED_PAGES = {
    1: [
        {"rid": "RN-101", "title": "React Native index.android.bundle 静态体检", "price": 78.0},
        {"rid": "RN-102", "title": "Hermes 字节码魔数 c61fbc03 识别指南", "price": 98.0},
        {"rid": "RN-103", "title": "encodeURIComponent %20 与 + 编码排坑", "price": 58.0},
    ],
    2: [
        {"rid": "RN-201", "title": "NativeModules @ReactMethod 跨端定位", "price": 88.0},
        {"rid": "RN-202", "title": "JS 层 + Java NativeModule 双签对齐", "price": 108.0},
        {"rid": "RN-203", "title": "Python 与 Node 双语一致性回归测试", "price": 68.0},
    ],
}


def build_synthetic_rn_apk(apk_path: Path) -> None:
    """构造含 Hermes 魔数 bundle 与 libreactnativejni.so / libhermes.so 的教学迷你 APK。"""
    elf_hdr = (
        b"\x7fELF"
        + bytes([2, 1, 1, 0])
        + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    )
    dex_hdr = b"dex\n035\x00" + b"\x00" * 24 + struct.pack("<I", 64) + b"Lcom/demo/rnshop/bridge/RnSignModule;\x00"
    manifest = b"\x03\x00\x08\x00\x20\x00\x00\x00" + "com.demo.rnshop".encode("utf-16le")
    # Hermes HBC 头：8 字节魔数 + uint32 小端版本号 (96) + 20 字节 SHA1 占位
    hermes_bundle = HERMES_HBC_MAGIC + struct.pack("<I", 96) + b"\x00" * 20

    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex_hdr)
        zf.writestr("assets/index.android.bundle", hermes_bundle)
        zf.writestr("lib/arm64-v8a/libreactnativejni.so", elf_hdr + b"\x00ReactNativeJNI\x00")
        zf.writestr("lib/arm64-v8a/libhermes.so", elf_hdr + b"\x00HermesRuntime\x00")


def inspect_hermes_bundle(bundle_bytes: bytes) -> dict[str, object]:
    is_hermes = bundle_bytes.startswith(HERMES_HBC_MAGIC)
    version = struct.unpack_from("<I", bundle_bytes, 8)[0] if is_hermes and len(bundle_bytes) >= 12 else None
    return {
        "is_hermes_hbc": is_hermes,
        "magic_hex": bundle_bytes[:8].hex(),
        "hbc_version": version,
    }


def js_encode_uri_component(val: str) -> str:
    """精确对齐 JS encodeURIComponent（空格编为 %20，保留 -_.!~*'()）。"""
    return urllib.parse.quote(val, safe="-_.!~*'()")


def build_rn_js_token_py(params: dict[str, object], ts: str) -> tuple[str, str]:
    canonical = "&".join(
        f"{js_encode_uri_component(k)}={js_encode_uri_component(str(params[k]))}"
        for k in sorted(params.keys())
    )
    js_token = hashlib.sha256(f"{canonical}|{ts}|{RN_JS_SALT}".encode("utf-8")).hexdigest()
    return canonical, js_token


def build_rn_js_token_buggy_plus(params: dict[str, object], ts: str) -> str:
    """反例：用 urllib.parse.urlencode 默认把空格编为 '+'，导致与 RN JS 层不一致！"""
    ordered = [(k, str(params[k])) for k in sorted(params.keys())]
    canonical = urllib.parse.urlencode(ordered)
    return hashlib.sha256(f"{canonical}|{ts}|{RN_JS_SALT}".encode("utf-8")).hexdigest()


def compute_native_module_sign(js_token: str, ts: str) -> str:
    return hmac.new(
        RN_NATIVE_SECRET.encode("utf-8"),
        f"{js_token}:{ts}:rn-native-v2".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class RnDualSignHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/rn/v1/feed":
            self._send_json(404, {"error": "not_found"})
            return

        ts = self.headers.get("X-Rn-Ts", "")
        client_js = self.headers.get("X-Rn-Js-Token", "")
        client_native = self.headers.get("X-Rn-Native-Sign", "")

        length = int(self.headers.get("Content-Length", "0"))
        params = json.loads(self.rfile.read(length).decode("utf-8"))

        _, expected_js = build_rn_js_token_py(params, ts)
        if not (ts and hmac.compare_digest(expected_js, client_js)):
            self._send_json(403, {"error": "invalid_rn_js_token"})
            return

        if not client_native:
            self._send_json(403, {"error": "missing_native_module_sign"})
            return

        expected_native = compute_native_module_sign(expected_js, ts)
        if not hmac.compare_digest(expected_native, client_native):
            self._send_json(403, {"error": "invalid_native_module_sign"})
            return

        page = int(params.get("page", 1))
        items = RN_FEED_PAGES.get(page, RN_FEED_PAGES[1])
        self._send_json(200, {"code": 0, "page": page, "count": len(items), "items": items})


def post_rn(
    opener: urllib.request.OpenerDirector, url: str, params: dict, headers: dict[str, str]
) -> tuple[int, dict]:
    data = json.dumps(params, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST", headers={"Content-Type": "application/json; charset=utf-8", **headers}
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    # 1. 构造临时 RN APK，验证 apk_inspector 识别 ReactNative + Hermes HBC 魔数
    with tempfile.TemporaryDirectory(prefix="a27_rn_apk_") as tmp_dir:
        apk_path = Path(tmp_dir) / "demo_rn_hermes.apk"
        build_synthetic_rn_apk(apk_path)
        triage = inspect_apk(str(apk_path))
        frameworks = triage.get("frameworks_detected", [])
        assert any("react" in str(fw).lower() for fw in frameworks), f"ReactNative not detected: {frameworks}"
        with zipfile.ZipFile(apk_path, "r") as zf:
            hbc_info = inspect_hermes_bundle(zf.read("assets/index.android.bundle"))
        assert hbc_info["is_hermes_hbc"] and hbc_info["hbc_version"] == 96

    # 2. 验证 Python == Node (rn_bundle_snippet.js) JS 层 100% 字节一致
    ts = str(int(time.time()))
    p1_params = {"page": 1, "keyword": "RN 跨平台双签"}
    py_canon, py_js_tok = build_rn_js_token_py(p1_params, ts)
    node_proc = subprocess.run(
        ["node", str(CASE_DIR / "rn_bundle_snippet.js"), json.dumps({"params": p1_params, "ts": ts}, ensure_ascii=False)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=10,
    )
    node_out = json.loads(node_proc.stdout)
    assert node_out["canonical"] == py_canon and node_out["js_token"] == py_js_tok

    server = ThreadingHTTPServer(("127.0.0.1", 0), RnDualSignHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/rn/v1/feed"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 3. 反例 1：仅传 JS 层签名（缺少 NativeModule 层签名）-> HTTP 403
        st_js_only, r_js_only = post_rn(
            opener, api_url, p1_params, {"X-Rn-Ts": ts, "X-Rn-Js-Token": py_js_tok}
        )
        assert st_js_only == 403 and r_js_only["error"] == "missing_native_module_sign"

        # 4. 反例 2：用 urlencode 把空格编码成 '+' 而非 '%20' -> HTTP 403
        bad_plus_tok = build_rn_js_token_buggy_plus(p1_params, ts)
        st_plus, r_plus = post_rn(
            opener,
            api_url,
            p1_params,
            {
                "X-Rn-Ts": ts,
                "X-Rn-Js-Token": bad_plus_tok,
                "X-Rn-Native-Sign": compute_native_module_sign(bad_plus_tok, ts),
            },
        )
        assert st_plus == 403 and r_plus["error"] == "invalid_rn_js_token"

        # 5. 正例：RN JS 层 + NativeModule 双签连拉 2 页 -> HTTP 200
        pages_out = []
        for page, kw in ((1, "RN 跨平台双签"), (2, "Hermes 魔数识别")):
            params = {"page": page, "keyword": kw}
            _, js_tok = build_rn_js_token_py(params, ts)
            nat_sig = compute_native_module_sign(js_tok, ts)
            st, resp = post_rn(
                opener,
                api_url,
                params,
                {"X-Rn-Ts": ts, "X-Rn-Js-Token": js_tok, "X-Rn-Native-Sign": nat_sig},
            )
            assert st == 200 and resp["count"] == 3
            pages_out.append((page, st, resp["count"], resp["items"][0]["title"]))

        print("[A27 React Native (Hermes HBC) + NativeModule Dual-Sign Lab] PASS")
        print(f"  1. APK & Hermes triage: frameworks={frameworks} | hbc_magic={hbc_info['magic_hex']} (v{hbc_info['hbc_version']})")
        print("  2. Python == Node (rn_bundle_snippet.js) encodeURIComponent parity: 100% MATCH")
        print(f"  3. Traps: JS-only -> HTTP {st_js_only} ({r_js_only['error']}); '+' vs '%20' -> HTTP {st_plus} ({r_plus['error']})")
        print(f"  4. Dual-sign crawl: P1 HTTP {pages_out[0][1]} (items={pages_out[0][2]}) | P2 HTTP {pages_out[1][1]} (items={pages_out[1][2]})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
