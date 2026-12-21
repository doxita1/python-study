"""
安卓闯关 AC02：Android `Base64.DEFAULT` (每 76 字符插入 \\n) vs `Base64.NO_WRAP` 陷阱

【真实安卓逆向高频坑】
  Android SDK 的 `android.util.Base64.encodeToString(bytes, Base64.NO_WRAP)` 会输出紧凑单行 Base64；
  但如果你不小心调用了 `Base64.DEFAULT`（或在 Python 里用了 `base64.encodebytes()`），
  每隔 76 个字符及末尾都会多出 `\\n` 换行符！一旦把这段密文放进 HTTP Header 或拿去做 HMAC 签名，
  就会直接触发 `HTTP 400 Invalid Header` 或 HMAC 校验失败！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 2 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any, Callable

CHALLENGE_ID = 2
TITLE = "Android Base64.DEFAULT (每76字符插入\\n) vs Base64.NO_WRAP"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md"

HMAC_KEY = b"android_b64_nowrap_key_2026"
# 构造 >57 字节原始数据，使 Base64 长度超过 76 字符，必然触发换行分叉
SAMPLE_RAW = b'{"page":2,"city":"hangzhou","sku":"ANDROID-BASE64-NO-WRAP-TEST-PAYLOAD-9981"}'

_EXPECTED_B64 = base64.b64encode(SAMPLE_RAW).decode("ascii")
_EXPECTED_SIGN = hmac.new(HMAC_KEY, _EXPECTED_B64.encode("ascii"), hashlib.sha256).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. Python `base64.encodebytes(data)`（类似 Android `Base64.DEFAULT`）会按 MIME 规范每 76 字符插入 `\\n` 并在末尾加 `\\n`；\n"
    "  2. 绝大多数 App 接口的 AES/RSA 密文和 Header 签名都对应 `Base64.NO_WRAP`（严格单行无任何换行符）；\n"
    "  3. 修复方法：改用 `base64.b64encode(raw).decode('ascii')`，确保 `'\\n' not in b64_str` 后再计算 HMAC。"
)


def buggy_encode_and_sign(raw: bytes) -> dict[str, str]:
    """[含 Bug 起手代码] 使用了带 76 字符自动换行的 base64.encodebytes（等价 Android Base64.DEFAULT）。"""
    b64_text = base64.encodebytes(raw).decode("ascii")  # Bug: 插入了 \n！
    sign = hmac.new(HMAC_KEY, b64_text.encode("ascii"), hashlib.sha256).hexdigest()
    return {"b64": b64_text, "sign": sign}


def fixed_encode_and_sign(raw: bytes) -> dict[str, str]:
    """[参考答案] 对齐 Android Base64.NO_WRAP（零换行单行 Base64）。"""
    b64_text = base64.b64encode(raw).decode("ascii")
    sign = hmac.new(HMAC_KEY, b64_text.encode("ascii"), hashlib.sha256).hexdigest()
    return {"b64": b64_text, "sign": sign}


def verify(fn: Callable[[bytes], dict[str, str]]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_RAW)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_B64,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_b64 = str(out.get("b64", ""))
    actual_sign = str(out.get("sign", ""))
    if "\n" in actual_b64 or "\r" in actual_b64 or actual_b64 != _EXPECTED_B64:
        return {
            "passed": False,
            "expected": _EXPECTED_B64,
            "actual": actual_b64,
            "error": None,
            "message": f"Base64 输出包含换行符或未对齐 NO_WRAP (含\\n数={actual_b64.count(chr(10))})",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "Base64 正确但 HMAC-SHA256 签名不匹配",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"NO_WRAP 单行 Base64 与 HMAC 100% 对齐 (len={len(actual_b64)}, \\n=0)",
    }
