"""
安卓闯关 AC09：Java `String.hashCode()` 有符号 32 位整型溢出回绕陷阱

【真实安卓逆向高频坑】
  许多 App 把 `userId.hashCode()` 或 `deviceToken.hashCode()` 直接拼进签名参数或分桶因子。
  JDK 源码里的 `String.hashCode()` 只有 4 行：
    int h = 0;
    for (int i = 0; i < len; i++) {
        h = 31 * h + charAt(i);
    }
    return h;

  新手照搬到 Python 写成 `h = 31 * h + ord(c)`：
    - 短字符串（<= 6 个 ASCII 字符）不会溢出 32 位，看起来居然完全一样！
    - 一旦字符串长度 >= 7（如 `"android_sign_v9"`），Java 的 32 位 `int` 会发生**有符号整数溢出回绕**
      （甚至变成负数！），而 Python 任意精度大整数越乘越大，结果瞬间天差地别！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 9 --mode=buggy --show-hint
"""

from __future__ import annotations

from typing import Any, Callable

CHALLENGE_ID = 9
TITLE = "Java String.hashCode() 有符号 32 位整数溢出回绕陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A1_apk_triage_and_jadx_static_lab/README.md"

SAMPLE_INPUT = "android_sign_v9_token"


def _java_string_hashcode(text: str) -> int:
    raw = text.encode("utf-16-le")
    h = 0
    for i in range(0, len(raw), 2):
        code_unit = raw[i] | (raw[i + 1] << 8)
        h = (31 * h + code_unit) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h


_EXPECTED_INT = _java_string_hashcode(SAMPLE_INPUT)
_EXPECTED_STR = str(_EXPECTED_INT)

HINT = (
    "排查要点：\n"
    "  1. Java `int` 是 32 位有符号整数（范围 -2147483648 .. 2147483647），溢出后按 2^32 回绕；\n"
    "  2. Python 整数永不溢出，必须在每一步循环用 `& 0xFFFFFFFF` 截断低 32 位，\n"
    "     并在最后做有符号转换：`if h >= 0x80000000: h -= 0x100000000`；\n"
    "  3. 同时按 UTF-16 码元遍历（`text.encode('utf-16-le')`），还能一并兼容 Emoji 代理对！"
)


def buggy_java_hashcode(text: str) -> str:
    """[含 Bug 起手代码] 漏掉 32 位截断与有符号转换，长字符串算出天文数字。"""
    h = 0
    for ch in text:
        h = 31 * h + ord(ch)  # Bug: Python 大整数不会按 Java 32 位有符号 int 溢出回绕！
    return str(h)


def fixed_java_hashcode(text: str) -> str:
    """[参考答案] 严格按 UTF-16 码元 + 32 位有符号溢出回绕还原 JVM String.hashCode()。"""
    raw = text.encode("utf-16-le")
    h = 0
    for i in range(0, len(raw), 2):
        code_unit = raw[i] | (raw[i + 1] << 8)
        h = (31 * h + code_unit) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return str(h)


def verify(fn: Callable[[str], str]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_INPUT))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_STR,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED_STR:
        return {
            "passed": False,
            "expected": _EXPECTED_STR,
            "actual": actual,
            "error": None,
            "message": "长字符串触发 Java 32 位有符号整数溢出回绕，Python 未截断导致严重分叉",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_STR,
        "actual": actual,
        "error": None,
        "message": f"Java String.hashCode() 有符号 32 位结果 100% 对齐 ({actual})",
    }
