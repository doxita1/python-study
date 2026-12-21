"""
闯关 06：Web Crypto AES-GCM 尾部 16 字节 AuthTag 拆分坑（MAC check failed）

【真实接单场景】
  2026 年越来越多现代前端直接使用浏览器原生 `crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData })`。
  Web Crypto 会把 **16 字节认证标签（AuthTag）直接拼接在密文末尾** 返回一整段字节流，再做 Base64。
  新手用 Python `pycryptodome` 解密时，没有先切分 `ct, tag = raw[:-16], raw[-16:]`，
  直接把整段 `raw` 塞进 `decrypt_and_verify`，结果必报 `ValueError: MAC check failed`！

【你的任务】
  修复 `buggy_decrypt()`，正确切分尾部 16 字节 AuthTag 并传入 AAD 验证解密。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 6
TITLE = "Web Crypto AES-GCM 尾部 16 字节 AuthTag 拆分坑"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L20_webcrypto_aes_gcm_promise_lab/README.md"

DEMO_KEY = b"0123456789abcdef0123456789abcdef"  # 32 字节 -> AES-256-GCM
DEMO_IV = b"1234567890ab"  # 12 字节标准 GCM Nonce/IV
DEMO_AAD = b"api:v2:orders"
EXPECTED_PLAINTEXT = '{"sku":"BOOK-2026","title":"JS逆向实战","price":89.0}'

# 模拟浏览器 crypto.subtle.encrypt 输出：ciphertext || authTag(16B) 再统一 Base64
def _make_webcrypto_sample() -> str:
    enc = AES.new(DEMO_KEY, AES.MODE_GCM, nonce=DEMO_IV)
    enc.update(DEMO_AAD)
    ct, tag = enc.encrypt_and_digest(EXPECTED_PLAINTEXT.encode("utf-8"))
    return base64.b64encode(ct + tag).decode("ascii")


SAMPLE_CIPHER_B64 = _make_webcrypto_sample()

EXPECTED_SPEC: dict[str, Any] = {
    "cipher_b64": SAMPLE_CIPHER_B64,
    "iv_bytes_len": len(DEMO_IV),
    "tag_bytes_len": 16,
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "浏览器 Web Crypto AES-GCM 输出为 ciphertext + tag(最后16字节)；Python 需先拆出 ct, tag = raw[:-16], raw[-16:]，再 cipher.update(aad) + decrypt_and_verify(ct, tag)。",
}

HINT = (
    "浏览器 `crypto.subtle` (AES-GCM) 默认把 16 字节 AuthTag 拼在密文末尾：\n"
    "  1. 解开 Base64 后必须先切分：`ct, tag = raw[:-16], raw[-16:]`；\n"
    "  2. 若加密时带了 `additionalData (AAD)`，Python 需先调用 `cipher.update(aad)`；\n"
    "  3. 最后调用 `cipher.decrypt_and_verify(ct, tag).decode('utf-8')`（GCM 是流模式，不需要 PKCS7 unpad！）。"
)


def buggy_decrypt(cipher_b64: str, key: bytes, iv: bytes, aad: bytes) -> str:
    """[含典型 Bug 的起手代码] 忘记把末尾 16 字节 AuthTag 从密文中拆出来！"""
    raw = base64.b64decode(cipher_b64)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    # Bug: 把包含末尾 16 字节 tag 的整段 raw 当成密文送进 decrypt_and_verify！
    plain = cipher.decrypt_and_verify(raw, raw[-16:])
    return plain.decode("utf-8")


def fixed_decrypt(cipher_b64: str, key: bytes, iv: bytes, aad: bytes) -> str:
    """[参考答案] 正确拆分 ct, tag = raw[:-16], raw[-16:] 后认证解密。"""
    raw = base64.b64decode(cipher_b64)
    ct, tag = raw[:-16], raw[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_CIPHER_B64, DEMO_KEY, DEMO_IV, DEMO_AAD))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "aes_gcm_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AES-GCM 解密校验失败: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "aes_gcm_plaintext",
        "error": None,
        "message": (
            f"Web Crypto AES-256-GCM 拆 Tag 解密成功 ({actual[:36]}...)"
            if passed
            else "AES-GCM 解密输出与预期明文不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
