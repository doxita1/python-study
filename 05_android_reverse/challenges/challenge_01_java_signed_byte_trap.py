"""
安卓闯关 AC01：Java 有符号 byte[] (-128..127) vs Python 无符号 bytes (0..255) 陷阱

【真实安卓逆向头号深坑】
  JADX 反编译出一个自定义字节累加/异或校验函数：
    int acc = 0x1357;
    for (byte b : text.getBytes(StandardCharsets.UTF_8)) {
        acc = (acc * 31 + b) ^ (b & 0xFF);
    }
    return String.format("%08x", acc);

  新手照搬到 Python 时直接 `for b in text.encode("utf-8")`。遇到纯英文（字节 0..127）完全对得上，
  一旦参数包含中文或哈希二进制（字节 >= 128，Java 里是负数 `b - 256`！），算出来的结果瞬间全错！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 1 --mode=buggy --show-hint
"""

from __future__ import annotations

from typing import Any, Callable

CHALLENGE_ID = 1
TITLE = "Java 有符号 byte[] (-128..127) vs Python 无符号 bytes (0..255)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A1_apk_triage_and_jadx_static_lab/README.md"

SAMPLE_TEXT = "order_2026_杭州咖啡"


def _java_reference_checksum(text: str) -> str:
    acc = 0x1357
    for b in text.encode("utf-8"):
        signed_b = b if b < 128 else b - 256
        acc = ((acc * 31 + signed_b) ^ (b & 0xFF)) & 0xFFFFFFFF
    return f"{acc:08x}"


_EXPECTED = _java_reference_checksum(SAMPLE_TEXT)

HINT = (
    "排查要点（安卓逆向排名第 1 的跨语言陷阱）：\n"
    "  1. Java 没有无符号 byte 类型，byte 取值范围是 -128..127；\n"
    "     例如 UTF-8 中文首字节 0xE6 (230) 在 Java 算术运算 `acc * 31 + b` 里实际参与计算的是 `-26` (230 - 256)！\n"
    "  2. 而在 Java 的 `(b & 0xFF)` 表达式里，位与操作把它重新转回无符号 `0..255`；\n"
    "  3. Python 修复公式：先算 `signed_b = b if b < 128 else b - 256`，\n"
    "     再用 `acc = ((acc * 31 + signed_b) ^ (b & 0xFF)) & 0xFFFFFFFF` 精确模拟 Java 32 位 int 溢出。"
)


def buggy_checksum(text: str) -> str:
    """[含典型新手 Bug 的起手代码] 直接把 Python 无符号字节 0..255 带入加法运算！"""
    acc = 0x1357
    for b in text.encode("utf-8"):
        # Bug: 当 b >= 128（例如中文 UTF-8 字节）时，Java 实际加的是负数 (b - 256)
        acc = ((acc * 31 + b) ^ (b & 0xFF)) & 0xFFFFFFFF
    return f"{acc:08x}"


def fixed_checksum(text: str) -> str:
    """[参考答案] 精确还原 Java 有符号 byte (-128..127) 与 32 位 int 截断。"""
    acc = 0x1357
    for b in text.encode("utf-8"):
        signed_b = b if b < 128 else b - 256
        acc = ((acc * 31 + signed_b) ^ (b & 0xFF)) & 0xFFFFFFFF
    return f"{acc:08x}"


def verify(fn: Callable[[str], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_TEXT)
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
            "message": "中文 UTF-8 字节 (>=128) 导致 Java 有符号 byte 与 Python 无符号字节校验和分叉",
        }
    return {
        "passed": True,
        "expected": _EXPECTED,
        "actual": actual,
        "error": None,
        "message": f"Java 有符号 byte[] 校验和 100% 对齐 ({actual})",
    }
