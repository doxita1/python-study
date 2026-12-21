"""
安卓闯关 AC20：Java / Dalvik 无符号右移 `>>>` (`ushr-int`) vs Python 算术右移 `>>` 陷阱

【真实 JADX / Smali 魔改哈希与位运算终极坑】
  JADX / Smali 中极其常见的一行混淆混合运算（对应 Smali 指令 `ushr-int/lit8`）：
    int x = -1412567295;  // 0xABCDE701（最高位符号位为 1 的 32 位负数）
    int y = (x >>> 7) ^ (x << 5);

  - 在 Java 中 `>>>` 是**逻辑无符号右移**：高位一律补 `0`，所以 `-1412567295 >>> 7 == 0x01579BCE`（正数）！
  - 而 Python 没有 `>>>` 运算符，直接写成 `x >> 7` 会做**算术右移（高位补 1 保持负数！）**，结果瞬间彻底分叉！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 20 --mode=buggy --show-hint
"""

from __future__ import annotations

from typing import Any, Callable

CHALLENGE_ID = 20
TITLE = "Java/Dalvik 无符号右移 >>> (ushr-int) vs Python 算术右移 >> 陷阱"
DIFFICULTY = "高阶"
RELATED_LAB = "../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md"

SAMPLE_SIGNED_INT32 = -1412567295  # 32-bit hex = 0xABCDE701


def _java_ushr_mix(x: int) -> str:
    u = x & 0xFFFFFFFF
    y = ((u >> 7) ^ ((u << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return f"{y:08x}"


_EXPECTED_HEX = _java_ushr_mix(SAMPLE_SIGNED_INT32)

HINT = (
    "排查要点：\n"
    "  1. Java `>>>`（Smali `ushr-int`）右移时高位补 `0`，Python 必须先把负数转成 32 位无符号：`u = x & 0xFFFFFFFF`，再做 `u >> 7`；\n"
    "  2. 同时左移 `u << 5` 也必须紧跟 `& 0xFFFFFFFF` 截断 32 位高位，否则 Python 大整数会保留溢出位！"
)


def buggy_ushr_mix(x: int) -> str:
    """[含 Bug 起手代码] 直接在负整数上用 Python `>>`（算术右移补 1），且未截断左移！"""
    y = (x >> 7) ^ (x << 5)  # Bug: Python 负数 `>>` 保持符号位为 1，不等价 Java `>>>`！
    return f"{y & 0xFFFFFFFF:08x}"


def fixed_ushr_mix(x: int) -> str:
    """[参考答案] 先用 `x & 0xFFFFFFFF` 转为 32 位无符号整数再右移，对齐 Java `>>>` (Smali `ushr-int`)。"""
    u = x & 0xFFFFFFFF
    y = ((u >> 7) ^ ((u << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return f"{y:08x}"


def verify(fn: Callable[[int], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_SIGNED_INT32)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_HEX,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"位运算执行异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED_HEX:
        return {
            "passed": False,
            "expected": _EXPECTED_HEX,
            "actual": actual,
            "error": None,
            "message": "负数上误用算术右移 >> 替代 Java 无符号右移 >>> 导致高位全错",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_HEX,
        "actual": actual,
        "error": None,
        "message": f"Java 无符号右移 >>> (ushr-int) 精确对齐 ({actual})",
    }
