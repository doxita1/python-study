"""
安卓闯关 AC18：Native SO 自定义 Base64 码表（魔改 Alphabet）直接用标准 `base64.b64decode` 乱码陷阱

【真实 SO 逆向高频坑】
  反编译 `.so` 时常在 `.rodata` 段发现一段长度恰好 64 字符、但顺序被打乱的字符串（如大小写互换或自定义打乱表）：
    STANDARD: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
    CUSTOM  : `zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210-_`

  新手把抓包到的密文直接丢进 `base64.b64decode()`，解出来全是不可读二进制乱码！
  正确解法只需 2 行：用 `str.maketrans(CUSTOM_TABLE, STANDARD_TABLE)` 先把字符映射回标准表，再解码！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 18 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
from typing import Any, Callable

CHALLENGE_ID = 18
TITLE = "Native SO 自定义 Base64 码表 (str.maketrans 映射) 陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md"

STD_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CUSTOM_TABLE = "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA9876543210-_"
SAMPLE_PLAIN = '{"so":"custom_b64_ok","page":2}'

_STD_B64 = base64.b64encode(SAMPLE_PLAIN.encode("utf-8")).decode("ascii")
SAMPLE_CUSTOM_B64 = _STD_B64.translate(str.maketrans(STD_TABLE, CUSTOM_TABLE))

HINT = (
    "排查要点：\n"
    "  1. SO 魔改 Base64 最常见手法就是替换 64 字符码表（`.rodata` 里一眼能搜出 64 字节字母数字串）；\n"
    "  2. 修复只需两步：`std_str = custom_b64.translate(str.maketrans(CUSTOM_TABLE, STD_TABLE))`，\n"
    "     再用 `base64.b64decode(std_str).decode('utf-8')` 还原明文！"
)


def buggy_decode_custom_b64(custom_b64: str) -> str:
    """[含 Bug 起手代码] 忽略自定义码表，直接按标准 Base64 解码得到乱码！"""
    return base64.b64decode(custom_b64.encode("ascii")).decode("utf-8", errors="replace")


def fixed_decode_custom_b64(custom_b64: str) -> str:
    """[参考答案] 先用 str.maketrans 把自定义码表映射回标准 Base64 码表，再解码。"""
    mapped = custom_b64.translate(str.maketrans(CUSTOM_TABLE, STD_TABLE))
    return base64.b64decode(mapped.encode("ascii")).decode("utf-8")


def verify(fn: Callable[[str], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_CUSTOM_B64)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"自定义 Base64 解码异常: {type(exc).__name__}: {exc}",
        }

    if actual != SAMPLE_PLAIN:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": actual,
            "error": None,
            "message": "直接用标准 Base64 解码自定义码表导致明文全乱码",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAIN,
        "actual": actual,
        "error": None,
        "message": "自定义 Base64 码表映射与解码 100% 通过",
    }
