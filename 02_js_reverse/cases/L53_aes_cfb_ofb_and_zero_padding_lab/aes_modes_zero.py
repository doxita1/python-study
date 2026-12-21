"""
L53: 冷门对称加密排坑（Python pycryptodome 实现，与 CryptoJS 100% 字节级对齐）。

覆盖三大真实逆向高发坑点：
1. AES-128-CFB: pycryptodome 默认 segment_size=8（8-bit CFB），而 CryptoJS / OpenSSL 默认 128-bit CFB！
   必须显式传 segment_size=128，否则从第 2 字节起全盘错乱。
2. AES-128-OFB: 流模式无需填充，与 CryptoJS.mode.OFB + NoPadding 100% 字节一致。
3. AES-128-CBC + ZeroPadding: 使用标准 unpad(..., 'pkcs7') 会直接抛 ValueError: Padding is incorrect；
   必须手写 0x00 填充与 rstrip(b"\\x00") 去填充（且与 CryptoJS.pad.ZeroPadding 在 16 字节整倍数边界完全一致）。
"""

from __future__ import annotations

import json
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

DEMO_KEY_UTF8 = "L53DemoAesKey128"  # 16 字节教学演示密钥
DEMO_IV_UTF8 = "L53InitVector016"  # 16 字节教学演示 IV


def zero_pad(raw: bytes, block_size: int = 16) -> bytes:
    """对齐 CryptoJS.pad.ZeroPadding：不足 16 字节整倍数时末尾补 0x00，整倍数补 0 字节。"""
    pad_len = (-len(raw)) % block_size
    return raw + (b"\x00" * pad_len)


def zero_unpad(raw: bytes) -> bytes:
    """移除 ZeroPadding 末尾的 0x00 字节（适用于 UTF-8 JSON / 文本载荷）。"""
    return raw.rstrip(b"\x00")


def encrypt_cfb128_hex(
    plaintext: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    """正确写法：显式指定 segment_size=128，与 CryptoJS.mode.CFB 100% 一致。"""
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_CFB,
        iv=iv_utf8.encode("utf-8"),
        segment_size=128,
    )
    return cipher.encrypt(plaintext.encode("utf-8")).hex()


def decrypt_cfb128_hex(
    cipher_hex: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_CFB,
        iv=iv_utf8.encode("utf-8"),
        segment_size=128,
    )
    return cipher.decrypt(bytes.fromhex(cipher_hex)).decode("utf-8")


def encrypt_cfb8_bad_hex(
    plaintext: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    """反例写法：省略 segment_size（pycryptodome 默认 8），第 2 字节起就与 CryptoJS 完全不同！"""
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_CFB,
        iv=iv_utf8.encode("utf-8"),
    )
    return cipher.encrypt(plaintext.encode("utf-8")).hex()


def encrypt_ofb_hex(
    plaintext: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    """AES-128-OFB 流模式（无需填充），与 CryptoJS.mode.OFB + NoPadding 100% 一致。"""
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_OFB,
        iv=iv_utf8.encode("utf-8"),
    )
    return cipher.encrypt(plaintext.encode("utf-8")).hex()


def decrypt_ofb_hex(
    cipher_hex: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_OFB,
        iv=iv_utf8.encode("utf-8"),
    )
    return cipher.decrypt(bytes.fromhex(cipher_hex)).decode("utf-8")


def encrypt_cbc_zero_hex(
    plaintext: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    """AES-128-CBC + ZeroPadding，与 CryptoJS.pad.ZeroPadding 100% 一致。"""
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_CBC,
        iv=iv_utf8.encode("utf-8"),
    )
    padded = zero_pad(plaintext.encode("utf-8"), 16)
    return cipher.encrypt(padded).hex()


def decrypt_cbc_zero_raw(
    cipher_hex: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> bytes:
    cipher = AES.new(
        key_utf8.encode("utf-8"),
        AES.MODE_CBC,
        iv=iv_utf8.encode("utf-8"),
    )
    return cipher.decrypt(bytes.fromhex(cipher_hex))


def decrypt_cbc_zero_hex(
    cipher_hex: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    raw = decrypt_cbc_zero_raw(cipher_hex, key_utf8, iv_utf8)
    return zero_unpad(raw).decode("utf-8")


def prove_pkcs7_unpad_fails_on_zero_padding(
    cipher_hex: str, key_utf8: str = DEMO_KEY_UTF8, iv_utf8: str = DEMO_IV_UTF8
) -> str:
    """反例验证：用标准 pkcs7 unpad 去解 ZeroPadding 密文必然抛出 ValueError。"""
    raw = decrypt_cbc_zero_raw(cipher_hex, key_utf8, iv_utf8)
    try:
        unpad(raw, 16, style="pkcs7")
    except ValueError as exc:
        return str(exc)
    raise AssertionError("Expected pkcs7 unpad to raise ValueError on ZeroPadding ciphertext")


def _self_test() -> None:
    sample = json.dumps(
        {"page": 1, "category": "冷门加密排坑-中文UTF8", "price": 128.5},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    cfb128 = encrypt_cfb128_hex(sample)
    cfb8 = encrypt_cfb8_bad_hex(sample)
    ofb = encrypt_ofb_hex(sample)
    cbc_zero = encrypt_cbc_zero_hex(sample)

    assert cfb128 != cfb8 and cfb128[:2] == cfb8[:2] and cfb128[2:4] != cfb8[2:4]
    assert decrypt_cfb128_hex(cfb128) == sample
    assert decrypt_ofb_hex(ofb) == sample
    assert decrypt_cbc_zero_hex(cbc_zero) == sample
    err_msg = prove_pkcs7_unpad_fails_on_zero_padding(cbc_zero)

    print("[L53 Python Self-Test] PASS")
    print(f"  CFB-128 vs default CFB-8: byte0 equal ({cfb128[:2]}), diverges from byte1 ({cfb128[2:4]} != {cfb8[2:4]})")
    print(f"  CBC+ZeroPadding -> pkcs7 unpad trapped: ValueError('{err_msg}')")
    print("  Round-trip decrypt (CFB-128 / OFB / CBC+ZeroPadding): 3/3 OK")


if __name__ == "__main__":
    _self_test()
