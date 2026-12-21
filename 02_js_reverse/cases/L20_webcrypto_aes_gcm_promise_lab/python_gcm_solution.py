"""
L20 实战案例：Python 纯协议还原浏览器 Web Crypto API (PBKDF2-SHA256 + AES-256-GCM)

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/python_gcm_solution.py

跨语言核心对齐要点（100% 对齐 Chrome/Node `crypto.subtle`）：
    1. 密钥派生：hashlib.pbkdf2_hmac("sha256", passphrase, salt, 10000, dklen=32)
    2. AES-GCM 免 PKCS7 填充（流式 CTR 内核 + GMAC 认证）；
    3. 尾部 16 字节 AuthTag 拼接/拆分：
       - 加密发给浏览器/JS：base64(ct + tag)
       - 解密来自浏览器/JS：ct, tag = raw[:-16], raw[-16:]，且先 cipher.update(aad) 再 decrypt_and_verify(ct, tag)！
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from Crypto.Cipher import AES

PASSPHRASE = b"WebCrypto_Lab20_Passphrase"
PBKDF2_SALT = b"L20_PBKDF2_SALT_2026"
PBKDF2_ITERATIONS = 10000
DEFAULT_AAD = "lab20:v1:webcrypto"
GCM_TAG_BYTES = 16


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def derive_aes256_key(
    passphrase: bytes = PASSPHRASE,
    salt: bytes = PBKDF2_SALT,
    iterations: int = PBKDF2_ITERATIONS,
) -> bytes:
    """PBKDF2-HMAC-SHA256 派生 32 字节 (256-bit) AES 密钥"""
    return hashlib.pbkdf2_hmac("sha256", passphrase, salt, iterations, dklen=32)


def gcm_encrypt_payload(
    plain_obj: dict[str, Any],
    iv_hex: str | None = None,
    aad_str: str = DEFAULT_AAD,
) -> dict[str, Any]:
    """AES-256-GCM 加密，并按 Web Crypto 规范把 16 字节 AuthTag 拼在密文末尾后再 Base64"""
    key = derive_aes256_key()
    iv = bytes.fromhex(iv_hex) if iv_hex is not None else os.urandom(12)
    if len(iv) != 12:
        raise ValueError("AES-GCM IV 必须为 12 字节")

    cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=GCM_TAG_BYTES)
    cipher.update(aad_str.encode("utf-8"))
    plain_bytes = canonical_json(plain_obj).encode("utf-8")
    ct, tag = cipher.encrypt_and_digest(plain_bytes)

    combined = ct + tag
    return {
        "iv": iv.hex(),
        "aad": aad_str,
        "data": base64.b64encode(combined).decode("ascii"),
        "cipher_len": len(ct),
        "tag_len": len(tag),
    }


def gcm_decrypt_payload(
    iv_hex: str,
    data_b64: str,
    aad_str: str = DEFAULT_AAD,
) -> Any:
    """按 Web Crypto 规范把尾部 16 字节拆成 AuthTag，再执行 AES-256-GCM 验签解密"""
    key = derive_aes256_key()
    iv = bytes.fromhex(iv_hex)
    raw = base64.b64decode(data_b64)
    if len(raw) < GCM_TAG_BYTES:
        raise ValueError("密文长度不足 16 字节，缺少 GCM AuthTag")

    ct, tag = raw[:-GCM_TAG_BYTES], raw[-GCM_TAG_BYTES:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=GCM_TAG_BYTES)
    cipher.update(aad_str.encode("utf-8"))
    plain_bytes = cipher.decrypt_and_verify(ct, tag)
    return json.loads(plain_bytes.decode("utf-8"))


if __name__ == "__main__":
    key_hex = derive_aes256_key().hex()
    fixed_iv = "00112233445566778899aabb"
    sample = {"page": 1, "page_size": 3, "query": "WebCrypto现代前端"}
    enc = gcm_encrypt_payload(sample, iv_hex=fixed_iv, aad_str=DEFAULT_AAD)
    dec = gcm_decrypt_payload(enc["iv"], enc["data"], enc["aad"])
    assert dec == sample

    # 校验防篡改：改坏 1 字节必触发 MAC check failed
    raw_bad = bytearray(base64.b64decode(enc["data"]))
    raw_bad[0] ^= 0x01
    tamper_caught = False
    try:
        gcm_decrypt_payload(enc["iv"], base64.b64encode(bytes(raw_bad)).decode("ascii"), enc["aad"])
    except ValueError:
        tamper_caught = True
    assert tamper_caught

    print("[L20 Web Crypto API | Python pycryptodome] PBKDF2 + AES-256-GCM 自测 PASS")
    print(f"  PBKDF2 密钥 : {key_hex[:32]}... (32 bytes / AES-256)")
    print(f"  密文结构    : iv=12B | ciphertext={enc['cipher_len']}B + 尾部AuthTag={enc['tag_len']}B | 篡改1字节拦截=PASS")
    print(f"  Base64 密文 : {enc['data'][:40]}... (len={len(enc['data'])})")
