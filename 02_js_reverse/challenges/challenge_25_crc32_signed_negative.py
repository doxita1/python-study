"""
闯关 25：CRC32 有符号负数陷阱（`crc | 0` 负十六进制 vs `crc & 0xFFFFFFFF` 无符号 8 位 Hex）

【真实接单场景】
  私有二进制封包 / 游戏协议常在帧尾附带 4 字节 IEEE 802.3 CRC32 校验值（8 位无符号小写 Hex）。
  在 JS 中做完位运算 `crc ^ (-1)` 若忘记加 `>>> 0`（或写了 `crc | 0`），当最高位为 1 时就会变成**负数**，
  格式化成十六进制出现 `"-15d12a0c"` 而不是无符号 `"ea2ed5f4"`，服务端校验必报 `crc32_mismatch`！

【你的任务】
  修复 `buggy_crc32_hex()`，用 `zlib.crc32(payload) & 0xFFFFFFFF` 输出标准无符号 8 位补零 Hex。
"""

from __future__ import annotations

import zlib
from typing import Any, Callable

CHALLENGE_ID = 25
TITLE = "CRC32 有符号负数陷阱 (crc | 0 负数 vs & 0xFFFFFFFF 无符号 8 位 Hex)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L45_crc32_xor_custom_binary_frame_lab/README.md"

# 刻意选取一个 CRC32 最高位为 1 (>= 0x80000000) 的载荷，必然触发有符号负数坑！
SAMPLE_PAYLOAD = b"\xab\xcd\x01\x01\x00\x00\x03\xe9demo_crc32_2026"
_EXPECTED_U32 = zlib.crc32(SAMPLE_PAYLOAD) & 0xFFFFFFFF
assert _EXPECTED_U32 >= 0x80000000
_EXPECTED_HEX = f"{_EXPECTED_U32:08x}"

EXPECTED_SPEC: dict[str, Any] = {
    "expected_u32": _EXPECTED_U32,
    "expected_hex": _EXPECTED_HEX,
    "rule": "CRC32 必须按无符号 32 位格式化：Python `f'{zlib.crc32(data) & 0xFFFFFFFF:08x}'`；JS `(crc >>> 0).toString(16).padStart(8, '0')`。",
}

HINT = (
    "当 CRC32 最高位为 1（>= 0x80000000）时，有符号 32 位表示会变成负数，转 Hex 直接冒出负号 `'-...'`！\n"
    "  修复只需 1 行：`return f'{zlib.crc32(payload) & 0xFFFFFFFF:08x}'`（对应 JS 的 `(crc >>> 0).toString(16).padStart(8, '0')`）。"
)


def buggy_crc32_hex(payload: bytes) -> str:
    """[含典型 Bug 的起手代码] 模拟 JS 漏写 >>> 0（走了有符号 int32），输出带负号的错误 Hex！"""
    crc = zlib.crc32(payload)
    # Bug: 按有符号 32 位整数解释（等价 JS `crc | 0`），最高位为 1 时变成负数！
    signed_i32 = crc - 0x100000000 if crc >= 0x80000000 else crc
    return f"{signed_i32:08x}"


def fixed_crc32_hex(payload: bytes) -> str:
    """[参考答案] 使用 & 0xFFFFFFFF 强制无符号 32 位并补零为 8 位小写 Hex。"""
    return f"{zlib.crc32(payload) & 0xFFFFFFFF:08x}"


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_PAYLOAD))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_HEX,
            "actual": None,
            "diff_label": "crc32_hex",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"CRC32 计算异常: {type(exc).__name__}: {exc}",
        }

    passed = actual == _EXPECTED_HEX
    return {
        "passed": passed,
        "expected": _EXPECTED_HEX,
        "actual": actual,
        "diff_label": "crc32_hex",
        "error": None,
        "message": (
            f"无符号 32 位 CRC32 校验值 100% 匹配 (0x{actual})"
            if passed
            else f"CRC32 格式错误（收到有符号负数 Hex {actual!r}，预期无符号 {_EXPECTED_HEX!r}）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_crc32_hex:", verify(buggy_crc32_hex)["message"])
    print("fixed_crc32_hex:", verify(fixed_crc32_hex)["message"])
