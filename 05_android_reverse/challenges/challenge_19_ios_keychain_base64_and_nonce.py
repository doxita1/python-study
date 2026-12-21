"""
安卓闯关 AC19：iOS Swift `CryptoKit` `AES.GCM.SealedBox.combined` (`nonce12 || ct || tag16`) 切片错位陷阱

【真实 iOS Swift App 高频坑】
  现代 Swift App 使用 `AES.GCM.seal(plain, using: key, authenticating: aad).combined`，
  把 3 部分一次性打包成单一 Base64 字符串：
    `combined = nonce(前 12B) || ciphertext(中间 NB) || tag(后 16B)`

  习惯了 Android/Web 把 IV 放单独字段的开发者，往往会忘记切出最前面的 12 字节 `nonce`，
  或把 `raw[:12]` 错当成密文一部分去解密，直接触发 `ValueError: MAC check failed`！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 19 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 19
TITLE = "iOS Swift CryptoKit SealedBox.combined (nonce12 || ct || tag16) 切片陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md"

KEY32 = b"SwiftCryptoKitKeychainKey_32Byte"
NONCE12 = b"SwiftNonce12"
AAD = b"ios_swift_session_aad"
SAMPLE_PLAIN = '{"platform":"ios_swift","ok":true}'


def _make_swift_sealedbox_b64() -> str:
    c = AES.new(KEY32, AES.MODE_GCM, nonce=NONCE12)
    c.update(AAD)
    ct, tag16 = c.encrypt_and_digest(SAMPLE_PLAIN.encode("utf-8"))
    # Apple CryptoKit SealedBox.combined 标准布局：nonce(12B) || ciphertext || tag(16B)
    return base64.b64encode(NONCE12 + ct + tag16).decode("ascii")


SAMPLE_COMBINED_B64 = _make_swift_sealedbox_b64()

HINT = (
    "排查要点：\n"
    "  1. Apple Swift `AES.GCM.SealedBox.combined` 固定把 12 字节 `nonce` 拼在**最前面**，16 字节 `tag` 拼在**最后面**；\n"
    "  2. 正确三段切片：`nonce12, ct, tag16 = raw[:12], raw[12:-16], raw[-16:]`，\n"
    "     再用 `AES.new(key32, AES.MODE_GCM, nonce=nonce12)` + `update(aad)` + `decrypt_and_verify(ct, tag16)`！"
)


def buggy_open_swift_sealedbox(combined_b64: str, key32: bytes, aad: bytes) -> str:
    """[含 Bug 起手代码] 忘记切出前 12 字节 nonce，错用全 0 nonce 解密整段 raw[:-16]！"""
    raw = base64.b64decode(combined_b64.encode("ascii"))
    ct, tag16 = raw[:-16], raw[-16:]  # Bug: raw[:12] 是 nonce 而不是密文！
    cipher = AES.new(key32, AES.MODE_GCM, nonce=b"\x00" * 12)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag16).decode("utf-8")


def fixed_open_swift_sealedbox(combined_b64: str, key32: bytes, aad: bytes) -> str:
    """[参考答案] 严格按 Swift SealedBox.combined 切分 nonce12 / ct / tag16。"""
    raw = base64.b64decode(combined_b64.encode("ascii"))
    nonce12, ct, tag16 = raw[:12], raw[12:-16], raw[-16:]
    cipher = AES.new(key32, AES.MODE_GCM, nonce=nonce12)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag16).decode("utf-8")


def verify(fn: Callable[[str, bytes, bytes], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_COMBINED_B64, KEY32, AAD)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"Swift SealedBox 解密失败: {type(exc).__name__}: {exc}",
        }

    if actual != SAMPLE_PLAIN:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": actual,
            "error": None,
            "message": "解密明文与预期不符",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAIN,
        "actual": actual,
        "error": None,
        "message": "Swift CryptoKit SealedBox.combined (nonce12||ct||tag16) 解包认证 100% 通过",
    }
