"""
安卓闯关 AC24：Java `SecretKeySpec(hexKey.getBytes("UTF-8"))` (32B ASCII) vs `bytes.fromhex(hexKey)` (16B 原始字节) 陷阱

【真实 Android JADX 逆向高频坑】
  你在 JADX 里看到一个长得像 32 位十六进制的常量：
    String KEY_STR = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    SecretKeySpec keySpec = new SecretKeySpec(KEY_STR.getBytes(StandardCharsets.UTF_8), "HmacSHA256");

  注意！Java 代码调的是 **`.getBytes("UTF-8")`**（把 32 个 ASCII 字符原样当成 **32 字节密钥**），
  并没有调 `Hex.decodeHex(KEY_STR)`！
  新手一看它全是 `0-9a-f`，下意识写成 Python `bytes.fromhex(KEY_STR)`（变成 **16 字节**），HMAC 瞬间全错！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 24 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Callable

CHALLENGE_ID = 24
TITLE = "Java SecretKeySpec(hexStr.getBytes('UTF-8')) (32B) vs bytes.fromhex (16B)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A2_java_hmac_okhttp_interceptor_lab/README.md"

HEX_LOOKING_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
SAMPLE_MSG = "page=1&ts=1760000000"

# Java KEY_STR.getBytes("UTF-8") 产生 32 字节 ASCII 密钥，而非 16 字节 hex decode
_EXPECTED_SIGN = hmac.new(HEX_LOOKING_KEY.encode("utf-8"), SAMPLE_MSG.encode("utf-8"), hashlib.sha256).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. 不要凭「长得像 32 位十六进制」就盲目 `bytes.fromhex()`！一定要看清 JADX 里到底是 `key.getBytes(\"UTF-8\")` 还是 `hexToBytes(key)`；\n"
    "  2. 本题 Java 明确调用 `KEY_STR.getBytes(StandardCharsets.UTF_8)`，密钥长度是 **32 字节**，`Python` 必须用 `key_str.encode('utf-8')`！"
)


def buggy_hmac_sign(key_str: str, msg: str) -> str:
    """[含 Bug 起手代码] 看到 32 位 hex 字符就盲目 bytes.fromhex()（错成 16 字节密钥）！"""
    key_bytes = bytes.fromhex(key_str)  # Bug: Java 实际用的是 key_str.getBytes("UTF-8") (32B)！
    return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def fixed_hmac_sign(key_str: str, msg: str) -> str:
    """[参考答案] 严格忠实于 Java getBytes('UTF-8')，保留 32 字节 UTF-8 密钥字节。"""
    key_bytes = key_str.encode("utf-8")
    return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(fn: Callable[[str, str], str]) -> dict[str, Any]:
    try:
        actual = fn(HEX_LOOKING_KEY, SAMPLE_MSG)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual,
            "error": None,
            "message": "密钥编码方式错误（bytes.fromhex 16B vs UTF-8 ASCII 32B）导致 HMAC 完全不同",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual,
        "error": None,
        "message": f"UTF-8 32B 密钥字节与 Java SecretKeySpec 100% 对齐 ({actual[:16]}...)",
    }
