"""
安卓闯关 AC25：iOS `NSData` 大写 Hex (`%02X`) 与无 `=` 填充 URL-Safe Base64 陷阱

【真实 iOS Objective-C / Swift 逆向收官坑】
  iOS App 常见的双重格式化签名：
    1. Objective-C 用 `[hex appendFormat:@"%02X", digest[i]]` 输出**大写** 64 位 SHA-256 Hex（注意 `%02X` 是大写！）；
    2. 再将大写 Hex 拼接时间后做 **URL-Safe Base64 且去掉末尾 `=` 填充**（`+` -> `-`, `/` -> `_`, 无 `=`）作为 `X-iOS-Token`！

  新手用 Python `hexdigest()`（小写！）+ 标准 `base64.b64encode()`（带 `+`/`/`/`=`），结果处处不对！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 25 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Callable

CHALLENGE_ID = 25
TITLE = "iOS NSData 大写 Hex (%02X) 与无 '=' URL-Safe Base64 陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md"

SAMPLE_SEED = "ios_vcsp_final_25"
SAMPLE_TS = 1760000999

_UPPER_HEX = hashlib.sha256(SAMPLE_SEED.encode("utf-8")).hexdigest().upper()
# 刻意加入产生 '+'/'/' 与 '=' 填充的组合（长度为 3k+1 必带 '=='，且字节 >0xFB 必触发 '/'）
_EXPECTED_TOKEN = base64.urlsafe_b64encode((f"{_UPPER_HEX}|{SAMPLE_TS}|>>?").encode("utf-8")).decode("ascii").rstrip("=")

HINT = (
    "排查 2 个 iOS 格式化细节：\n"
    "  1. Objective-C `%02X` 输出大写十六进制，Python 必须调用 `.hexdigest().upper()`；\n"
    "  2. URL-Safe 无填充 Base64 必须使用 `base64.urlsafe_b64encode(...).decode('ascii').rstrip('=')`（确保无 `+`/`/`/`=`）！"
)


def buggy_ios_token(seed: str, ts: int) -> str:
    """[含 2 处 Bug 起手代码] 用了小写 hexdigest 且用标准 b64encode 保留了 '=' 与 '/'。"""
    hex_str = hashlib.sha256(seed.encode("utf-8")).hexdigest()  # Bug 1: 小写而非 %02X 大写
    return base64.b64encode(f"{hex_str}|{ts}|>>?".encode("utf-8")).decode("ascii")  # Bug 2: 非 urlsafe 且保留 '='


def fixed_ios_token(seed: str, ts: int) -> str:
    """[参考答案] 大写 Hex (%02X) + 无 '=' 填充的 URL-Safe Base64。"""
    hex_str = hashlib.sha256(seed.encode("utf-8")).hexdigest().upper()
    return base64.urlsafe_b64encode(f"{hex_str}|{ts}|>>?".encode("utf-8")).decode("ascii").rstrip("=")


def verify(fn: Callable[[str, int], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_SEED, SAMPLE_TS)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_TOKEN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行异常: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED_TOKEN:
        return {
            "passed": False,
            "expected": _EXPECTED_TOKEN,
            "actual": actual,
            "error": None,
            "message": "Hex 大小写 (%02X vs %02x) 或 Base64 字符集/填充 (=, +, /) 与 iOS 端不一致",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_TOKEN,
        "actual": actual,
        "error": None,
        "message": f"iOS 大写 %02X Hex + 无填充 URL-Safe Base64 100% 对齐 ({actual[:20]}...)",
    }
