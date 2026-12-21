"""
安卓闯关 AC13：iOS `CCCrypt(kCCAlgorithmAES128, kCCOptionPKCS7Padding)` 漏传显式 IV 误用 16 字节全 0 IV 陷阱

【真实 iOS 逆向高频坑】
  Apple `CommonCrypto` 的 `CCCrypt` 有一个著名默认行为：
    - 当参数 `iv == NULL` 时，系统会自动用 **16 字节全 0 (`0x00 * 16`)** 充当 CBC IV；
    - 但若目标 App 实际传入了显式 16 字节 IV（比如通过 Frida `ios_cccrypt_observer.js` 打印出的 `args[5]` 非空指针！），
      新手漏看 `args[5]` 直接用全 0 IV 解密，会导致**第一个 16 字节分组全部解成乱码**（后面几块却神奇地能看清！）。

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 13 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CHALLENGE_ID = 13
TITLE = "iOS CommonCrypto CCCrypt 显式 IV vs 全 0 默认 IV 陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A8_app_capture_tls_and_ios_bridge_lab/README.md"

KEY16 = b"iOSCCCryptKey16B"
EXPLICIT_IV16 = b"iOSExplicitIv16B"
SAMPLE_PLAIN = '{"platform":"ios","order_id":"IOS-2026-9901","status":"paid"}'

SAMPLE_CIPHER_B64 = base64.b64encode(
    AES.new(KEY16, AES.MODE_CBC, iv=EXPLICIT_IV16).encrypt(pad(SAMPLE_PLAIN.encode("utf-8"), 16))
).decode("ascii")

HINT = (
    "排查要点（CBC 模式经典症状）：\n"
    "  1. 解密后如果发现「前 16 个字符全乱码，第 17 个字符起却突然变成合法 JSON」，99% 是 **CBC 的 IV 传错了**！\n"
    "  2. iOS `CCCrypt` 只有当 `args[5] (iv)` 是 `NULL` 时才等价 `b'\\x00' * 16`；\n"
    "     只要 App 显式传了 16 字节 IV，Python `AES.new(key16, AES.MODE_CBC, iv=iv16)` 必须原样传入该 `iv16`！"
)


def buggy_ios_decrypt(cipher_b64: str, key16: bytes, iv16: bytes) -> str:
    """[含 Bug 起手代码] 忽略显式 iv16，误按 CCCrypt(iv=NULL) 全 0 IV 解密！"""
    _ = iv16
    raw = base64.b64decode(cipher_b64.encode("ascii"))
    # Bug: 误用 16 字节全 0 IV，导致首块 16 字节解密全部错乱！
    plain = unpad(AES.new(key16, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(raw), 16)
    return plain.decode("utf-8", errors="replace")


def fixed_ios_decrypt(cipher_b64: str, key16: bytes, iv16: bytes) -> str:
    """[参考答案] 严格传入 Frida 观测到的显式 16 字节 IV + PKCS7 unpad。"""
    raw = base64.b64decode(cipher_b64.encode("ascii"))
    plain = unpad(AES.new(key16, AES.MODE_CBC, iv=iv16).decrypt(raw), 16)
    return plain.decode("utf-8")


def verify(fn: Callable[[str, bytes, bytes], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_CIPHER_B64, KEY16, EXPLICIT_IV16)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"iOS CCCrypt 解密异常: {type(exc).__name__}: {exc}",
        }

    if actual != SAMPLE_PLAIN:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": actual,
            "error": None,
            "message": "前 16 字节分组解密错乱（经典 CBC IV 错配：误用全 0 IV 而非显式 iv16）",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAIN,
        "actual": actual,
        "error": None,
        "message": "iOS CCCrypt (kCCAlgorithmAES128 + PKCS7 + 显式 IV) 解密 100% 对齐",
    }
