"""
安卓闯关 AC15：Native JNI `jint` 有符号 32 位 CRC32 负数与小端序 `<I` 打包陷阱

【真实游戏 / 二进制协议 SO 高频坑】
  C/JNI 层计算出一个 IEEE CRC32（例如对 `b"android_frame_payload_15"` 的无符号 CRC32 最高位为 `1`，
  超过 `0x7FFFFFFF`！）：
    - 在 JNI 返回 `jint`（Java `int`）时它打印成**负数**，直接传给 `struct.pack("<I", signed_crc)` 会直接抛
      `struct.error: argument out of range`；
    - 即使改用 `struct.pack(">i", ...)` 也会因为大端序 `>` 与 ARM64 小端序 `<` 字节序完全颠倒而验帧失败！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 15 --mode=buggy --show-hint
"""

from __future__ import annotations

import struct
import zlib
from typing import Any, Callable

CHALLENGE_ID = 15
TITLE = "Native JNI 有符号 32 位 CRC32 负数与 ARM64 小端序 <I 打包陷阱"
DIFFICULTY = "高阶"
RELATED_LAB = "../cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md"

# 刻意挑选无符号 CRC32 最高位为 1 (>= 0x80000000) 的样本，在 JNI jint 中表现为负数
SAMPLE_DATA = b"android_frame_payload_15"
_UNSIGNED_CRC = zlib.crc32(SAMPLE_DATA) & 0xFFFFFFFF
assert _UNSIGNED_CRC >= 0x80000000, "样本 CRC32 需触发 32 位最高符号位为 1"
SAMPLE_JNI_SIGNED_INT = _UNSIGNED_CRC - 0x100000000  # 模拟 JNI jint 返回的负整数

_EXPECTED_LE_HEX = struct.pack("<I", _UNSIGNED_CRC).hex()

HINT = (
    "排查 2 个 Native CRC32 封包铁律：\n"
    "  1. 若上游/JNI 给你的是有符号 32 位 `jint`（负数），先按位与 `& 0xFFFFFFFF` 还原成无符号 32 位整数；\n"
    "  2. Android ARM64 网络封包校验尾采用**小端无符号 4 字节**：`struct.pack('<I', crc & 0xFFFFFFFF).hex()`\n"
    "     （绝不是大端 `'>i'` / `'>I'`，也不是直接把负数塞给 `'<I'`）！"
)


def buggy_pack_crc32_trailer(jni_signed_crc: int) -> str:
    """[含 Bug 起手代码] 未做 & 0xFFFFFFFF 转无符号，并误用大端序 >i 打包！"""
    # Bug: 大端序 >i 导致 4 字节端序与 ARM64 小端 <I 完全颠倒
    return struct.pack(">i", jni_signed_crc).hex()


def fixed_pack_crc32_trailer(jni_signed_crc: int) -> str:
    """[参考答案] 先 & 0xFFFFFFFF 转无符号 32 位，再按 ARM64 小端序 <I 打包。"""
    unsigned_u32 = jni_signed_crc & 0xFFFFFFFF
    return struct.pack("<I", unsigned_u32).hex()


def verify(fn: Callable[[int], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_JNI_SIGNED_INT)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_LE_HEX,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"CRC32 打包抛出异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED_LE_HEX:
        return {
            "passed": False,
            "expected": _EXPECTED_LE_HEX,
            "actual": actual,
            "error": None,
            "message": f"CRC32 4字节校验尾端序错误 (JNI signed={SAMPLE_JNI_SIGNED_INT} -> 需 & 0xFFFFFFFF + 小端 <I)",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_LE_HEX,
        "actual": actual,
        "error": None,
        "message": f"JNI 有符号 CRC32 ({SAMPLE_JNI_SIGNED_INT}) 转无符号小端 <I 100% 对齐 ({actual})",
    }
