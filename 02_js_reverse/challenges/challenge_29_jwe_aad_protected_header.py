"""
闯关 29：RFC 7516 5 段式 JWE AES-GCM 漏传 Protected Header AAD 坑（`ValueError: MAC check failed`）

【真实接单场景】
  遇到 5 段点分密文令牌 `protected.enc_key.iv.ciphertext.tag`（RFC 7516 JWE Compact Serialization）：
  新手把第 3/4/5 段解开喂给 `AES.new(cek, AES.MODE_GCM, nonce=iv).decrypt_and_verify(ct, tag)`，
  明明 CEK、IV、密文、Tag 全都 100% 正确，却死活报 **`ValueError: MAC check failed`**！
  原因：RFC 7516 §5.1 强制规定 AES-GCM 的 AAD 必须是 **第 1 段 `protected_header_b64url` 的 ASCII 原始字节**！

【你的任务】
  修复 `buggy_decrypt_jwe()`，在 `decrypt_and_verify` 之前调用 `cipher.update(protected_b64.encode("ascii"))`。
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 29
TITLE = "RFC 7516 JWE AES-GCM 漏传 Protected Header AAD (MAC check failed)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L56_jwe_compact_serialization_lab/README.md"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad_len = (-len(text)) % 4
    return base64.urlsafe_b64decode((text + "=" * pad_len).encode("ascii"))


SAMPLE_CEK = b"jwe_a256gcm_demo_cek_32bytes_key"  # 32 bytes (A256GCM)
EXPECTED_PLAINTEXT = '{"uid":"u_9001","order":"JWE-2026-01","status":"paid"}'


def _build_sample_jwe() -> str:
    protected_json = json.dumps({"alg": "dir", "enc": "A256GCM"}, separators=(",", ":")).encode("utf-8")
    protected_b64 = _b64url_encode(protected_json)
    iv = b"jwe_iv_12byt"
    cipher = AES.new(SAMPLE_CEK, AES.MODE_GCM, nonce=iv)
    cipher.update(protected_b64.encode("ascii"))
    ct, tag = cipher.encrypt_and_digest(EXPECTED_PLAINTEXT.encode("utf-8"))
    return ".".join([protected_b64, "", _b64url_encode(iv), _b64url_encode(ct), _b64url_encode(tag)])


SAMPLE_JWE_COMPACT = _build_sample_jwe()

EXPECTED_SPEC: dict[str, Any] = {
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "jwe_segments": 5,
    "rule": "RFC 7516 JWE 解密必须在 decrypt_and_verify 前执行 `cipher.update(segments[0].encode('ascii'))`。",
}

HINT = (
    "JWE 5 段格式为 `protected.enc_key.iv.ciphertext.tag`。\n"
    "  RFC 7516 要求把第 1 段（未解码的 Base64URL 字符串本身！）按 ASCII 字节作为 GCM 的 AAD：\n"
    "  `cipher.update(protected_b64.encode('ascii'))`，漏掉必报 `ValueError: MAC check failed`！"
)


def buggy_decrypt_jwe(jwe_compact: str, cek: bytes) -> str:
    """[含典型 Bug 的起手代码] 拆对了 5 段，但漏了 cipher.update(AAD) 导致 MAC check failed！"""
    protected_b64, _enc_key, iv_b64, ct_b64, tag_b64 = jwe_compact.split(".")
    _ = protected_b64
    iv = _b64url_decode(iv_b64)
    ct = _b64url_decode(ct_b64)
    tag = _b64url_decode(tag_b64)
    cipher = AES.new(cek, AES.MODE_GCM, nonce=iv)
    # Bug: 忘记传 AAD (protected_b64.encode("ascii"))！
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def fixed_decrypt_jwe(jwe_compact: str, cek: bytes) -> str:
    """[参考答案] 严格按 RFC 7516 把第 1 段 protected_b64 作为 ASCII AAD 传入 AES-GCM。"""
    protected_b64, _enc_key, iv_b64, ct_b64, tag_b64 = jwe_compact.split(".")
    iv = _b64url_decode(iv_b64)
    ct = _b64url_decode(ct_b64)
    tag = _b64url_decode(tag_b64)
    cipher = AES.new(cek, AES.MODE_GCM, nonce=iv)
    cipher.update(protected_b64.encode("ascii"))
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_JWE_COMPACT, SAMPLE_CEK))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "jwe_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"JWE AES-GCM 解密验签失败（疑似漏传 Protected Header AAD）: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "jwe_plaintext",
        "error": None,
        "message": (
            f"RFC 7516 JWE (Protected Header AAD + A256GCM) 解密验签 100% 通过 ({actual})"
            if passed
            else "JWE 解密明文不匹配"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt_jwe:", verify(buggy_decrypt_jwe)["message"])
    print("fixed_decrypt_jwe:", verify(fixed_decrypt_jwe)["message"])
