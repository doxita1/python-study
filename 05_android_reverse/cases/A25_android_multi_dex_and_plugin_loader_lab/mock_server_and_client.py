"""
A25 — 大型 App 第 25 关：MultiDex (`classes2.dex`) + 动态插件 `DexClassLoader` 加密类定位与协议还原实战

零手机、零外部依赖、零仓库二进制残留：
  1. 在 `tempfile.TemporaryDirectory()` 内构造一个真实 **2-DEX MultiDex APK**：
       - `classes.dex`（主 DEX）：仅包含普通 UI 引导类 (`Lcom/demo/MainActivity;`)，刻意藏着 0 个加密线索；
       - `classes2.dex`（副 DEX）：真实合法 DEX 035 二进制格式，包含 `Lcom/plugin/CryptoCore;`、`HmacSHA256`、`SecretKeySpec`、`X-Sign`、`DexClassLoader` 等加密字符串池与类定义；
  2. 直接调用 `toolkit.dex_and_elf_inspector.inspect_dex_bytes` 分别扫描主/副 DEX，
     精确证明：`classes.dex` 命中 0 个加密特征，而 `classes2.dex` 精准暴露 `Lcom/plugin/CryptoCore;` 与加密盐线索！
  3. 还原 `PluginCryptoCore.java` 签名算法并与本地临时端口服务端联调（无签名 `HTTP 403` -> 签名 2 页 6 条 `HTTP 200`）！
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
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.dex_and_elf_inspector import inspect_dex_bytes  # noqa: E402

PLUGIN_HMAC_SALT = b"multidex_plugin_salt_2026"

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"id": "PLG-101", "plugin": "sec_core_v2", "title": "动态插件商品列表项 A"},
        {"id": "PLG-102", "plugin": "sec_core_v2", "title": "MultiDex 副包业务项 B"},
        {"id": "PLG-103", "plugin": "sec_core_v2", "title": "DexClassLoader 热更项 C"},
    ],
    2: [
        {"id": "PLG-201", "plugin": "sec_core_v2", "title": "插件签名校验订单项 D"},
        {"id": "PLG-202", "plugin": "sec_core_v2", "title": "分包路由详情数据项 E"},
        {"id": "PLG-203", "plugin": "sec_core_v2", "title": "双 DEX 全链路验收项 F"},
    ],
}


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    v = value
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def build_valid_dex035(strings: list[str], class_names: list[str]) -> bytes:
    """按 Dalvik DEX 035 官方二进制规范构造可被 inspect_dex_bytes 完整解析的 DEX 字节流。"""
    raw_strings = sorted(set(strings + class_names + ["Ljava/lang/Object;"]))
    n_str = len(raw_strings)
    type_names = list(dict.fromkeys(class_names + ["Ljava/lang/Object;"]))
    n_type = len(type_names)
    n_cls = len(class_names)

    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + n_str * 4
    class_defs_off = type_ids_off + n_type * 4
    str_data_base = class_defs_off + n_cls * 32

    str_offsets: list[int] = []
    str_blob = bytearray()
    for s in raw_strings:
        str_offsets.append(str_data_base + len(str_blob))
        enc = s.encode("utf-8")
        str_blob += _encode_uleb128(len(s)) + enc + b"\x00"

    file_size = str_data_base + len(str_blob)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", header, 32, file_size, header_size, 0x12345678)
    struct.pack_into(
        "<12I",
        header,
        56,
        n_str,
        string_ids_off,
        n_type,
        type_ids_off,
        0,
        0,
        0,
        0,
        0,
        0,
        n_cls,
        class_defs_off,
    )

    string_ids = b"".join(struct.pack("<I", off) for off in str_offsets)
    str_idx_map = {s: i for i, s in enumerate(raw_strings)}
    type_ids = b"".join(struct.pack("<I", str_idx_map[t]) for t in type_names)
    super_idx = type_names.index("Ljava/lang/Object;")
    class_defs = b"".join(
        struct.pack("<8I", type_names.index(cls), 1, super_idx, 0, 0xFFFFFFFF, 0, 0, 0)
        for cls in class_names
    )
    return bytes(header) + string_ids + type_ids + class_defs + bytes(str_blob)


def sign_plugin_request(api_path: str, page: int, ts: int) -> str:
    base = f"plugin_v2|{api_path}|page={page}|ts={ts}".encode("utf-8")
    return "plg_" + hmac.new(PLUGIN_HMAC_SALT, base, hashlib.sha256).hexdigest()[:32]


class PluginApiHandler(BaseHTTPRequestHandler):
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
        if parsed.path != "/api/plugin/feed":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return
        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        ts_raw = self.headers.get("X-Plugin-Ts", "")
        sign = self.headers.get("X-Plugin-Sign", "")
        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_plugin_sign"})
            return

        expected = sign_plugin_request(parsed.path, page, ts)
        if not sign or not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_plugin_sign"})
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

    # 1. 在系统临时目录构造真实 2-DEX MultiDex APK 并用 toolkit.dex_and_elf_inspector 逐个深扫
    with tempfile.TemporaryDirectory(prefix="a25_multidex_") as tmp_dir:
        apk_path = Path(tmp_dir) / "multidex_plugin_demo.apk"
        dex1 = build_valid_dex035(
            strings=["WelcomeSplash", "ThemeHelper", "MainTabView"],
            class_names=["Lcom/demo/MainActivity;", "Lcom/demo/SplashView;"],
        )
        dex2 = build_valid_dex035(
            strings=["HmacSHA256", "SecretKeySpec", "DexClassLoader", "X-Sign", "multidex_plugin_salt_2026"],
            class_names=["Lcom/plugin/CryptoCore;"],
        )
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("classes.dex", dex1)
            zf.writestr("classes2.dex", dex2)

        with zipfile.ZipFile(apk_path, "r") as zf:
            rep1 = inspect_dex_bytes(zf.read("classes.dex"), name="classes.dex")
            rep2 = inspect_dex_bytes(zf.read("classes2.dex"), name="classes2.dex")

        assert len(rep1["suspect_hits"]) == 0, f"主 DEX 不应含加密特征: {rep1['suspect_hits']}"
        assert "Lcom/plugin/CryptoCore;" in rep2["class_descriptors"]
        assert "HmacSHA256" in rep2["suspect_hits"] and "SecretKeySpec" in rep2["suspect_hits"]
        assert "DexClassLoader" in rep2["suspect_hits"]

    # 2. 启动本地服务端验证从 classes2.dex 定位并还原的插件签名协议
    server = ThreadingHTTPServer(("127.0.0.1", 0), PluginApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"

    try:
        ts = int(time.time())
        st_unsigned, _ = http_get(opener, f"{base_url}/api/plugin/feed?page=1")
        assert st_unsigned == 403

        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            sig = sign_plugin_request("/api/plugin/feed", page, ts)
            st, body = http_get(
                opener,
                f"{base_url}/api/plugin/feed?page={page}",
                headers={"X-Plugin-Ts": str(ts), "X-Plugin-Sign": sig},
            )
            assert st == 200 and len(body["items"]) == 3
            collected.extend(body["items"])

        assert len(collected) == 6
        print("[A25 MultiDex & 动态插件 | classes2.dex 扫描定位 + DexClassLoader 插件签名还原] PASS")
        print(f"  MultiDex 对比扫描 : classes.dex 命中 0 加密特征 | classes2.dex 精准命中 Lcom/plugin/CryptoCore; ({','.join(sorted(rep2['suspect_hits'].keys()))})")
        print(f"  协议还原与采集    : 无签名 -> HTTP {st_unsigned} | 插件签名 -> 2 页共 {len(collected)} 条 ({collected[0]['id']}..{collected[-1]['id']})")
        print("  仓库卫生校验      : 临时 2-DEX MultiDex APK 已自动销毁 (仓库 0 二进制残留)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
