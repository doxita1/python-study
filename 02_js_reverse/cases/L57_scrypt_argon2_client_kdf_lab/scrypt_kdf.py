"""
L57: scrypt (N/r/p) 内存困难型慢哈希 KDF + AES-256-GCM Python 实现。

使用标准库 hashlib.scrypt + pycryptodome AES-GCM（零额外依赖），
与 Node.js crypto.scryptSync 保持 100% 逐字节一致。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from Crypto.Cipher import AES

DEFAULT_MAXMEM = 64 * 1024 * 1024


def derive_key_bytes(
    passphrase: str,
    salt_bytes: bytes,
    n: int = 16384,
    r: int = 8,
    p: int = 1,
    dk_len: int = 32,
) -> bytes:
    """使用 Python 标准库 hashlib.scrypt 派生密钥（显式设置 maxmem=64MiB）。"""
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt_bytes,
        n=n,
        r=r,
        p=p,
        maxmem=DEFAULT_MAXMEM,
        dklen=dk_len,
    )


def derive_key_hex(
    passphrase: str,
    salt_hex: str,
    n: int = 16384,
    r: int = 8,
    p: int = 1,
    dk_len: int = 32,
) -> str:
    """正确写法：将十六进制盐解码为原始字节后送入 scrypt。"""
    return derive_key_bytes(passphrase, bytes.fromhex(salt_hex), n=n, r=r, p=p, dk_len=dk_len).hex()


def derive_key_bad_utf8_salt_hex(
    passphrase: str,
    salt_hex: str,
    n: int = 16384,
    r: int = 8,
    p: int = 1,
    dk_len: int = 32,
) -> str:
    """反例写法：误把十六进制盐字符串直接当 UTF-8 字节送入 scrypt，必然与服务端不匹配！"""
    return derive_key_bytes(passphrase, salt_hex.encode("utf-8"), n=n, r=r, p=p, dk_len=dk_len).hex()


def compute_kdf_proof(key_bytes: bytes, session_id: str, iv_hex: str) -> str:
    return hmac.new(key_bytes, f"{session_id}|{iv_hex}".encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt_vault_payload(
    key_bytes: bytes, session_id: str, plaintext: str
) -> dict[str, str]:
    iv = secrets.token_bytes(12)
    iv_hex = iv.hex()
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=iv)
    cipher.update(session_id.encode("ascii"))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    proof = compute_kdf_proof(key_bytes, session_id, iv_hex)
    return {
        "proof": proof,
        "iv_hex": iv_hex,
        "ciphertext_hex": ciphertext.hex(),
        "tag_hex": tag.hex(),
    }


def decrypt_vault_payload(
    key_bytes: bytes,
    session_id: str,
    iv_hex: str,
    ciphertext_hex: str,
    tag_hex: str,
) -> str:
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=bytes.fromhex(iv_hex))
    cipher.update(session_id.encode("ascii"))
    plain = cipher.decrypt_and_verify(bytes.fromhex(ciphertext_hex), bytes.fromhex(tag_hex))
    return plain.decode("utf-8")


def _self_test() -> None:
    # RFC 7914 Section 12 官方标准测试向量 2
    rfc_salt_hex = b"NaCl".hex()
    rfc_dk = derive_key_hex("password", rfc_salt_hex, n=1024, r=8, p=16, dk_len=64)
    rfc_expected = (
        "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
        "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
    )
    assert rfc_dk == rfc_expected, "RFC 7914 Vector 2 mismatch!"

    demo_salt = "00112233445566778899aabbccddeeff"
    key_ok = bytes.fromhex(derive_key_hex("demo-vault-passphrase", demo_salt))
    key_bad = bytes.fromhex(derive_key_bad_utf8_salt_hex("demo-vault-passphrase", demo_salt))
    assert key_ok != key_bad

    sample = json.dumps({"page": 1, "title": "scrypt 慢哈希测试"}, ensure_ascii=False, separators=(",", ":"))
    packed = encrypt_vault_payload(key_ok, "sess_demo_01", sample)
    plain = decrypt_vault_payload(
        key_ok, "sess_demo_01", packed["iv_hex"], packed["ciphertext_hex"], packed["tag_hex"]
    )
    assert plain == sample

    print("[L57 Python Self-Test] PASS")
    print("  RFC 7914 Vector 2 (N=1024, r=8, p=16, dkLen=64): MATCH")
    print(f"  Demo N=16384 AES-256-GCM round-trip: OK | hex-vs-utf8 salt differs: {key_ok != key_bad}")


if __name__ == "__main__":
    _self_test()
