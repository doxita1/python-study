"""
安卓闯关 AC06：Java `String.length()` UTF-16 码元计数 vs Python `len()` / UTF-8 字节长度陷阱

【真实安卓逆向隐蔽深坑】
  JADX 反编译出的签名代码把文本长度拼进待签字符串：
    String base = text.length() + ":" + text + "|salt_u16";

  遇到英文与普通中文（BMP 平面字符，UTF-16 占 1 个 char）时，Python `len(text)` 和 Java `text.length()` 完全一致；
  可一旦用户输入包含 **4 字节 Emoji（如 `"🔥"`、`"🚀"`）或生僻扩展汉字**，
  Java `String.length()` 返回的是 **UTF-16 代理对码元数（`"🔥"` 算 `2`！）**，
  而 Python `len("🔥")` 是 `1`、`len("🔥".encode("utf-8"))` 是 `4`——签名瞬间对不上！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 6 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable

CHALLENGE_ID = 6
TITLE = "Java String.length() (UTF-16码元) vs Python len() / UTF-8长度"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A11_smali_obfuscated_control_flow_lab/README.md"

SAMPLE_TEXT = "热卖🔥爆款🚀2026"
SALT = "salt_u16"


def _java_utf16_length(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


_EXPECTED_BASE = f"{_java_utf16_length(SAMPLE_TEXT)}:{SAMPLE_TEXT}|{SALT}"
_EXPECTED_SIGN = hashlib.sha256(_EXPECTED_BASE.encode("utf-8")).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. Java/Kotlin 的 `String` 内部以 UTF-16 存储，`String.length()` 返回的是 UTF-16 `char`（2 字节码元）个数；\n"
    "  2. 对于 Emoji（如 '🔥'、'🚀'，Unicode 码点 > U+FFFF），Java 会拆成高/低代理对，占用 **2 个 char**，\n"
    "     因此 `\"🔥\".length() == 2`，而 Python `len(\"🔥\") == 1`、`len(\"🔥\".encode('utf-8')) == 4`！\n"
    "  3. Python 精确对齐公式：`java_len = len(text.encode('utf-16-le')) // 2`。"
)


def buggy_sign(text: str) -> dict[str, Any]:
    """[含 Bug 起手代码] 直接用 Python len(text) 当作 Java String.length()。"""
    # Bug: 遇到 Emoji '🔥'/'🚀' 时 Python len() 计为 1，Java String.length() 计为 2！
    base = f"{len(text)}:{text}|{SALT}"
    sign = hashlib.sha256(base.encode("utf-8")).hexdigest()
    return {"length_used": len(text), "base": base, "sign": sign}


def fixed_sign(text: str) -> dict[str, Any]:
    """[参考答案] 使用 UTF-16LE 字节数除以 2 精确还原 Java String.length()。"""
    java_len = len(text.encode("utf-16-le")) // 2
    base = f"{java_len}:{text}|{SALT}"
    sign = hashlib.sha256(base.encode("utf-8")).hexdigest()
    return {"length_used": java_len, "base": base, "sign": sign}


def verify(fn: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_TEXT)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_BASE,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_base = str(out.get("base", ""))
    actual_sign = str(out.get("sign", ""))
    if actual_base != _EXPECTED_BASE:
        return {
            "passed": False,
            "expected": _EXPECTED_BASE,
            "actual": actual_base,
            "error": None,
            "message": f"含 Emoji 文本的长度前缀不匹配 (Java UTF-16 length={_java_utf16_length(SAMPLE_TEXT)}, 实际={out.get('length_used')})",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "长度前缀一致但 SHA-256 签名不匹配",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"UTF-16 长度 ({out.get('length_used')}) 与 SHA-256 签名 100% 对齐 ({actual_sign[:16]}...)",
    }
