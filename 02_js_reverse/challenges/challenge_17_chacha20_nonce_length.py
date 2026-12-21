"""
闯关 17：ChaCha20-Poly1305 错传 16B AES 风格 IV + 漏传 AAD（ValueError / MAC 失败）

【真实接单场景】
  现代移动端与前沿 Web 接口常用 RFC-8439 `ChaCha20-Poly1305`（32B 密钥 + 12B Nonce + 16B Poly1305 Tag + AAD）。
  新手习惯了 AES-CBC 的 16 字节 IV，直接把 16 字节 buffer 当 `nonce=` 传入并忘了 `cipher.update(aad)`，
  立刻触发 `ValueError: Nonce must be 8, 12 or 24 bytes long`（或 Poly1305 认证校验失败）！

【你的任务】
  修复 `buggy_decrypt()`：使用标准 12 字节 Nonce (`raw_nonce[:12]`)、拆分尾部 16B Tag，并在解密前 `cipher.update(aad)`。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import ChaCha20_Poly1305

CHALLENGE_ID = 17
TITLE = "ChaCha20-Poly1305 错传 16B IV 与漏传 AAD"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L37_ecdh_chacha20_poly1305_lab/README.md"

DEMO_KEY32 = b"chacha20_poly1305_demo_key_32b!!"  # 32 bytes
DEMO_NONCE12 = b"nonce12bytes"  # RFC-8439 标准 12 字节 Nonce
DEMO_PADDED_16B = DEMO_NONCE12 + b"\x00\x00\x00\x00"  # 模拟误拼成 16 字节的缓冲区
DEMO_AAD = b"l37:stream:v1"
EXPECTED_PLAINTEXT = '{"symbol":"BTC-DEMO","price":88500.5,"ok":true}'


def _make_sample() -> str:
    enc = ChaCha20_Poly1305.new(key=DEMO_KEY32, nonce=DEMO_NONCE12)
    enc.update(DEMO_AAD)
    ct, tag = enc.encrypt_and_digest(EXPECTED_PLAINTEXT.encode("utf-8"))
    return base64.b64encode(ct + tag).decode("ascii")


SAMPLE_CIPHER_B64 = _make_sample()

EXPECTED_SPEC: dict[str, Any] = {
    "cipher_b64": SAMPLE_CIPHER_B64,
    "rfc8439_nonce_bytes": 12,
    "tag_bytes": 16,
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "RFC-8439 ChaCha20-Poly1305 必须使用 12 字节 nonce，拆出 ct, tag = raw[:-16], raw[-16:]，并先 cipher.update(aad)。",
}

HINT = (
    "修复 2 个 AEAD 细节：\n"
    "  1. RFC-8439 ChaCha20-Poly1305 使用 **12 字节 Nonce**（不是 AES-CBC 的 16 字节 IV），取 `nonce = raw_nonce[:12]`；\n"
    "  2. 拆分 `ct, tag = raw[:-16], raw[-16:]` 后先调 `cipher.update(aad)`，再 `cipher.decrypt_and_verify(ct, tag)`。"
)


def buggy_decrypt(cipher_b64: str, key32: bytes, raw_nonce: bytes, aad: bytes) -> str:
    """[含 2 处典型 Bug 的起手代码] 传入 16 字节 nonce 且漏了 cipher.update(aad)！"""
    _ = aad  # Bug 2: 漏传 AAD
    raw = base64.b64decode(cipher_b64)
    ct, tag = raw[:-16], raw[-16:]
    # Bug 1: raw_nonce 长 16 字节，ChaCha20_Poly1305 只接受 8/12/24 字节，立刻报 ValueError！
    cipher = ChaCha20_Poly1305.new(key=key32, nonce=raw_nonce)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def fixed_decrypt(cipher_b64: str, key32: bytes, raw_nonce: bytes, aad: bytes) -> str:
    """[参考答案] 取 12 字节 Nonce + cipher.update(aad) + decrypt_and_verify(ct, tag)。"""
    raw = base64.b64decode(cipher_b64)
    ct, tag = raw[:-16], raw[-16:]
    cipher = ChaCha20_Poly1305.new(key=key32, nonce=raw_nonce[:12])
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_CIPHER_B64, DEMO_KEY32, DEMO_PADDED_16B, DEMO_AAD))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "chacha20_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"ChaCha20-Poly1305 解密报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "chacha20_plaintext",
        "error": None,
        "message": (
            f"ChaCha20-Poly1305 (12B Nonce + AAD) 认证解密成功 ({actual[:36]}...)"
            if passed
            else "解密输出与预期明文不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
