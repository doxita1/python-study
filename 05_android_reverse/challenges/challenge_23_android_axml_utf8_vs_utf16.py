"""
安卓闯关 AC23：二进制 AXML (`AndroidManifest.xml`) 字符串池 `UTF-8` 标志 (`0x0100`) 误按 `UTF-16LE` 解码乱码陷阱

【真实静态 APK 分析高频坑】
  解析 Android 二进制 `AndroidManifest.xml` 的 `RES_STRING_POOL_TYPE` (0x0001) 块时：
    - 头部 `flags` 字段的第 8 位（`flags & 0x0100`）决定了字符串编码格式：
      * `flags & 0x0100 == 0` -> **UTF-16LE**（`[u16 char_len][utf-16le bytes][0x00 0x00]`）
      * `flags & 0x0100 != 0` -> **UTF-8**（`[u8 char_len][u8 byte_len][utf-8 bytes][0x00]`）
  新手照抄只支持 UTF-16LE 的老教程代码，遇到现代 AAPT2 生成的 UTF-8 字符串池时，
  把 `"com.demo.payapp"` 解成一堆乱码汉字（如 `'潣⹭敤潭'`）！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 23 --mode=buggy --show-hint
"""

from __future__ import annotations

import struct
from typing import Any, Callable

CHALLENGE_ID = 23
TITLE = "二进制 AXML 字符串池 UTF-8 标志 (0x0100) 误按 UTF-16LE 解码乱码陷阱"
DIFFICULTY = "高阶"
RELATED_LAB = "../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md"

EXPECTED_STRINGS = ["com.demo.payapp", "android.permission.INTERNET"]


def _build_utf8_string_pool_chunk(strings: list[str]) -> bytes:
    """构造带 UTF8_FLAG (0x00000100) 的真实 AXML RES_STRING_POOL_TYPE 字节块。"""
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        raw = s.encode("utf-8")
        # 简化短串（<128）：1 字节字符数 + 1 字节字节数 + UTF-8 字节 + 0x00 结尾
        blob += bytes([len(s), len(raw)]) + raw + b"\x00"
    while len(blob) % 4 != 0:
        blob += b"\x00"

    hdr_size = 28
    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = hdr_size + len(offsets_bytes)
    chunk_size = strings_start + len(blob)
    return (
        struct.pack("<HHI", 0x0001, hdr_size, chunk_size)
        + struct.pack("<IIIII", len(strings), 0, 0x00000100, strings_start, 0)
        + offsets_bytes
        + bytes(blob)
    )


SAMPLE_UTF8_POOL = _build_utf8_string_pool_chunk(EXPECTED_STRINGS)

HINT = (
    "排查要点（对照 `toolkit/axml_manifest_reader.py`）：\n"
    "  1. 读取字符串池头部 `str_count, style_count, flags, strings_start, styles_start = struct.unpack_from('<IIIII', chunk, 8)`；\n"
    "  2. 必须判断 `is_utf8 = bool(flags & 0x00000100)`：\n"
    "     - 若为 UTF-8，前两项分别是 `char_len` 与 `byte_len`，取 `chunk[pos + 2 : pos + 2 + byte_len].decode('utf-8')`；\n"
    "     - 只有 `is_utf8 == False` 时才按 `<H` 长度与 `utf-16le` 解码！"
)


def buggy_parse_string_pool(chunk: bytes) -> list[str]:
    """[含 Bug 起手代码] 忽略 flags & 0x0100，强行按 UTF-16LE 解码 UTF-8 字符串池导致乱码！"""
    _ctype, hdr_size, _csize = struct.unpack_from("<HHI", chunk, 0)
    str_count, _sc, _flags, strings_start, _ss = struct.unpack_from("<IIIII", chunk, 8)
    out: list[str] = []
    for i in range(str_count):
        rel_off = struct.unpack_from("<I", chunk, hdr_size + i * 4)[0]
        pos = strings_start + rel_off
        # Bug: 未检查 flags & 0x0100，直接把 UTF-8 数据按 UTF-16LE 解码！
        u16_len = struct.unpack_from("<H", chunk, pos)[0] & 0x1F
        out.append(chunk[pos + 2 : pos + 2 + u16_len * 2].decode("utf-16le", errors="replace"))
    return out


def fixed_parse_string_pool(chunk: bytes) -> list[str]:
    """[参考答案] 根据 flags & 0x0100 正确区分 UTF-8 与 UTF-16LE 字符串池。"""
    _ctype, hdr_size, _csize = struct.unpack_from("<HHI", chunk, 0)
    str_count, _sc, flags, strings_start, _ss = struct.unpack_from("<IIIII", chunk, 8)
    is_utf8 = bool(flags & 0x00000100)
    out: list[str] = []
    for i in range(str_count):
        rel_off = struct.unpack_from("<I", chunk, hdr_size + i * 4)[0]
        pos = strings_start + rel_off
        if is_utf8:
            byte_len = chunk[pos + 1]
            out.append(chunk[pos + 2 : pos + 2 + byte_len].decode("utf-8"))
        else:
            u16_len = struct.unpack_from("<H", chunk, pos)[0]
            out.append(chunk[pos + 2 : pos + 2 + u16_len * 2].decode("utf-16le"))
    return out


def verify(fn: Callable[[bytes], list[str]]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_UTF8_POOL)
    except Exception as exc:
        return {
            "passed": False,
            "expected": str(EXPECTED_STRINGS),
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AXML 字符串池解析抛出异常: {type(exc).__name__}: {exc}",
        }

    if actual != EXPECTED_STRINGS:
        return {
            "passed": False,
            "expected": str(EXPECTED_STRINGS),
            "actual": str(actual),
            "error": None,
            "message": "忽略 UTF8_FLAG (0x0100) 错按 UTF-16LE 解码导致包名与权限全变乱码",
        }
    return {
        "passed": True,
        "expected": str(EXPECTED_STRINGS),
        "actual": str(actual),
        "error": None,
        "message": f"AXML UTF-8 字符串池 (flag=0x0100) 精确还原 ({actual[0]})",
    }
