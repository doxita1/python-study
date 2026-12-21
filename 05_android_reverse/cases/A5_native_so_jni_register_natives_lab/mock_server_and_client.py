"""
A5 — 核心分水岭第 5 关：Native SO (`ELF64 ARM64` + `JNI_OnLoad` / `RegisterNatives` + 小端序 uint32 签名还原)

零手机、零外部依赖、零仓库二进制残留：
  1. 在系统临时目录动态构造一个最小合法 64 位 ARM64 ELF `.so` 文件（`\\x7fELF`, `EI_CLASS=2`, `EM_AARCH64=183`），
     包含 `JNI_OnLoad`、`RegisterNatives`、`nativeSign`、`com/demo/app/NativeSigner` 符号串；
  2. 用纯 Python `struct` 解析 ELF64 头部，验证架构（ARM64 小端序）并提取 JNI 动态注册线索；
  3. 还原 `native_sign_pseudo.c` 中的 SO 层算法（`SHA-256` + ARM64 小端序 `<I` uint32 XOR），
     并与本地临时端口 App API 联调：
       - 无签名 -> HTTP 403
       - 误用大端序 `>I` 移植 -> HTTP 403（直观演示 ARM64 端序深坑！）
       - 正确 ARM64 小端序 `<I` 签名 -> 拉取 2 页共 6 条数据 (HTTP 200)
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SO_SALT = "so_salt_v5"
XOR_MAGIC = 0x5A3C96F1

ELF_MACHINE_MAP = {
    40: "EM_ARM (armeabi-v7a)",
    62: "EM_X86_64 (x86_64)",
    183: "EM_AARCH64 (arm64-v8a)",
}

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"id": "SO-101", "title": "ARM64 设备状态上报", "score": 98.2},
        {"id": "SO-102", "title": "JNI 动态注册特征包", "score": 95.4},
        {"id": "SO-103", "title": "ELF 节头解析样本", "score": 91.0},
    ],
    2: [
        {"id": "SO-201", "title": "小端序位运算校验单", "score": 97.6},
        {"id": "SO-202", "title": "Native 日志回溯单", "score": 93.8},
        {"id": "SO-203", "title": "双端校验闭环样本", "score": 99.1},
    ],
}


def build_synthetic_arm64_elf_bytes() -> bytes:
    """构造最小合法 64 位 ARM64 小端序 ELF 共享库字节流（仅在临时目录用于教学解析）。"""
    # ELF64 Header (64 bytes):
    # e_ident(16B): \x7fELF, class=2(64-bit), data=1(little-endian), version=1, osabi=0 + 8B pad
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    # e_type=3 (ET_DYN), e_machine=183 (EM_AARCH64), e_version=1
    header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,    # e_type = ET_DYN (shared object .so)
        183,  # e_machine = EM_AARCH64
        1,    # e_version
        0,    # e_entry
        0,    # e_phoff
        0,    # e_shoff
        0,    # e_flags
        64,   # e_ehsize
        56,   # e_phentsize
        0,    # e_phnum
        64,   # e_shentsize
        0,    # e_shnum
        0,    # e_shstrndx
    )
    assert len(header) == 64
    symbol_blob = (
        b"\x00JNI_OnLoad\x00RegisterNatives\x00"
        b"com/demo/app/NativeSigner\x00nativeSign\x00"
        b"(Ljava/lang/String;J)Ljava/lang/String;\x00"
        b"so_salt_v5\x00"
    )
    return header + symbol_blob


def parse_elf64_so(so_path: Path) -> dict[str, Any]:
    """解析 ELF 头部并扫描关键 JNI 动态注册符号线索。"""
    raw = so_path.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        raise ValueError("不是合法的 ELF 文件")

    ei_class = raw[4]
    ei_data = raw[5]
    endian_prefix = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack(f"{endian_prefix}HH", raw[16:20])

    hints = [
        sym
        for sym in ("JNI_OnLoad", "RegisterNatives", "nativeSign", "com/demo/app/NativeSigner")
        if sym.encode("ascii") in raw
    ]
    return {
        "bits": 64 if ei_class == 2 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "e_type": "ET_DYN (.so)" if e_type == 3 else f"OTHER({e_type})",
        "e_machine_code": e_machine,
        "arch": ELF_MACHINE_MAP.get(e_machine, f"UNKNOWN({e_machine})"),
        "jni_hints": hints,
        "size_bytes": len(raw),
    }


def native_sign_python(payload: str, ts: int, *, big_endian_bug: bool = False) -> str:
    """
    还原 native_sign_pseudo.c 中的 SO 算法：
      digest  = SHA256(f"{payload}|ts={ts}|{SO_SALT}")
      head    = unpack("<I", digest[:4])  # ARM64 为小端序！
      mixed   = (head ^ 0x5A3C96F1 ^ (ts & 0xFFFFFFFF)) & 0xFFFFFFFF
      result  = f"so5_{mixed:08x}_{digest[:8].hex()}"
    """
    digest = hashlib.sha256(f"{payload}|ts={ts}|{SO_SALT}".encode("utf-8")).digest()
    fmt = ">I" if big_endian_bug else "<I"
    head_u32 = struct.unpack(fmt, digest[:4])[0]
    mixed = (head_u32 ^ XOR_MAGIC ^ (ts & 0xFFFFFFFF)) & 0xFFFFFFFF
    return f"so5_{mixed:08x}_{digest[:8].hex()}"


class NativeApiHandler(BaseHTTPRequestHandler):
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
        if parsed.path != "/api/native/feed":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        keyword = qs.get("kw", ["arm64"])[0]
        ts_raw = self.headers.get("X-Native-Ts", "")
        sign = self.headers.get("X-Native-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_or_invalid_ts"})
            return

        payload = f"kw={keyword}&page={page}"
        expected = native_sign_python(payload, ts, big_endian_bug=False)
        if not sign or not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_native_sign"})
            return

        items = MOCK_PAGES.get(page, [])
        self._send_json(200, {"code": 200, "page": page, "items": items})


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

    # 1. 在系统临时目录构造并解析合法的 64 位 ARM64 ELF .so（退出即销毁，不污染仓库）
    with tempfile.TemporaryDirectory(prefix="a5_arm64_so_") as tmp_dir:
        so_path = Path(tmp_dir) / "libnative_sign.so"
        so_path.write_bytes(build_synthetic_arm64_elf_bytes())
        elf_info = parse_elf64_so(so_path)
        assert elf_info["bits"] == 64 and elf_info["endian"] == "little"
        assert elf_info["e_machine_code"] == 183
        assert "JNI_OnLoad" in elf_info["jni_hints"] and "RegisterNatives" in elf_info["jni_hints"]

    # 2. 启动本地 App 服务端验证 SO 签名还原与 ARM64 小端序陷阱
    server = ThreadingHTTPServer(("127.0.0.1", 0), NativeApiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"

    try:
        ts = int(time.time())
        p1_url = f"{base_url}/api/native/feed?page=1&kw=arm64"

        # 反例 1: 无签名 -> HTTP 403
        st_unsigned, _ = http_get(opener, p1_url)
        assert st_unsigned == 403

        # 反例 2: 误用大端序 (>I) 移植 ARM64 SO 算法 -> HTTP 403
        bad_sign = native_sign_python("kw=arm64&page=1", ts, big_endian_bug=True)
        st_bad_endian, body_bad = http_get(
            opener,
            p1_url,
            headers={"X-Native-Ts": str(ts), "X-Native-Sign": bad_sign},
        )
        assert st_bad_endian == 403 and body_bad["error"] == "invalid_native_sign"

        # 正例: 正确小端序 (<I) 签名拉取 2 页数据 -> HTTP 200
        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            sig = native_sign_python(f"kw=arm64&page={page}", ts, big_endian_bug=False)
            st, body = http_get(
                opener,
                f"{base_url}/api/native/feed?page={page}&kw=arm64",
                headers={"X-Native-Ts": str(ts), "X-Native-Sign": sig},
            )
            assert st == 200 and len(body["items"]) == 3
            collected.extend(body["items"])

        assert len(collected) == 6
        print("[A5 Native SO 逆向 | ELF64 ARM64 + JNI_OnLoad/RegisterNatives + 小端序 uint32 还原] PASS")
        print(
            f"  临时 SO ELF 解析 : {elf_info['bits']}位 {elf_info['endian']}-endian | "
            f"{elf_info['arch']} | 符号线索={','.join(elf_info['jni_hints'][:3])}"
        )
        print(f"  端序对照拦截     : 无签名->{st_unsigned} | 误用大端序(>I)->{st_bad_endian} (验证 ARM64 小端序必要性)")
        print(f"  双页正向采回     : ARM64 小端序(<I) Python 还原 -> 2 页共 {len(collected)} 条 (首尾: {collected[0]['id']}..{collected[-1]['id']})")
        print("  仓库卫生校验     : 临时 .so 已在临时目录自动销毁 (仓库 0 二进制残留)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
