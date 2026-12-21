"""
安卓闯关 AC05：ARM64 Native SO 小端序 (`<I` vs `>I`) 与 32 位无符号掩码 (`& 0xFFFFFFFF`) 陷阱

【真实安卓 SO 逆向高频坑】
  在 IDA 里看到一段 ARM64 `.so` 混淆混合代码：
    uint32_t v = *(uint32_t *)buf4;
    v = (v * 0x9E3779B1u) ^ 0xA5A55A5Au;
    v = (v << 13) | (v >> 19);
    return sprintf("%08x", v);

  新手把 C 伪代码翻译成 Python 时踩了两个致命深坑：
    1. 误用大端序 `struct.unpack(">I", buf4)`，但安卓 ARM64 / ARMv7 CPU 都是**小端序（Little-Endian `<I`）**；
    2. Python 整数是任意精度大整数，乘法 `v * 0x9E3779B1` 与左移 `v << 13` 不会自动按 32 位回绕，
       漏写 `& 0xFFFFFFFF` 导致结果溢出成十几位十六进制！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 5 --mode=buggy --show-hint
"""

from __future__ import annotations

import struct
from typing import Any, Callable

CHALLENGE_ID = 5
TITLE = "ARM64 Native SO 小端序 (<I vs >I) 与 32 位 uint32 截断掩码"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A5_native_so_jni_register_natives_lab/README.md"

SAMPLE_BUF4 = bytes.fromhex("78563412")  # ARM64 小端序读出的是 0x12345678！


def _arm64_reference_mix(buf4: bytes) -> str:
    v = struct.unpack("<I", buf4)[0]
    v = ((v * 0x9E3779B1) & 0xFFFFFFFF) ^ 0xA5A55A5A
    v = (((v << 13) & 0xFFFFFFFF) | (v >> 19)) & 0xFFFFFFFF
    return f"{v:08x}"


_EXPECTED = _arm64_reference_mix(SAMPLE_BUF4)

HINT = (
    "排查 2 个 Native SO -> Python 移植铁律：\n"
    "  1. 安卓 ARM64 (arm64-v8a) 与 ARMv7 (armeabi-v7a) 均采用小端序，读取 4 字节 uint32 必须用 `struct.unpack('<I', buf4)[0]`；\n"
    "     （例如字节 `78 56 34 12` 在小端序下是 `0x12345678`，大端序 `>I` 会错读成 `0x78563412`）\n"
    "  2. C 语言 `uint32_t` 的每次乘法、加法、左移都会自动丢弃高 32 位，\n"
    "     Python 必须在每一步可能超界的运算后紧跟 `& 0xFFFFFFFF`（尤其 `<< 13` 之前与之后）！"
)


def buggy_mix_u32(buf4: bytes) -> str:
    """[含 2 处典型 Bug 的起手代码] 误用大端序 >I 且漏掉 32 位 & 0xFFFFFFFF 截断。"""
    v = struct.unpack(">I", buf4)[0]  # Bug 1: 误用大端序
    v = (v * 0x9E3779B1) ^ 0xA5A55A5A  # Bug 2: 未做 32 位截断
    v = (v << 13) | (v >> 19)          # Bug 2: 左移溢出会保留超高位
    return f"{v:08x}"


def fixed_mix_u32(buf4: bytes) -> str:
    """[参考答案] ARM64 小端序 <I + 每步严格 & 0xFFFFFFFF 32 位截断。"""
    v = struct.unpack("<I", buf4)[0]
    v = ((v * 0x9E3779B1) & 0xFFFFFFFF) ^ 0xA5A55A5A
    v = (((v << 13) & 0xFFFFFFFF) | (v >> 19)) & 0xFFFFFFFF
    return f"{v:08x}"


def verify(fn: Callable[[bytes], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_BUF4)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED:
        return {
            "passed": False,
            "expected": _EXPECTED,
            "actual": actual,
            "error": None,
            "message": f"ARM64 uint32 混合结果不一致 (len={len(actual)} vs 8，检查 <I 端序与 & 0xFFFFFFFF)",
        }
    return {
        "passed": True,
        "expected": _EXPECTED,
        "actual": actual,
        "error": None,
        "message": f"ARM64 小端序与 32 位无符号运算 100% 对齐 ({actual})",
    }
