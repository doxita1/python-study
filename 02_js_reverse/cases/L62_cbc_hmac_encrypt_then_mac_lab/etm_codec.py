"""
L62: 单字段打包密文黑盒 —— Encrypt-then-MAC (Python pycryptodome + stdlib hmac 实现)。

二进制切片结构：
  raw = IV[0:16] || AES-128-CBC-PKCS7(CT)[16:-32] || HMAC-SHA256(mac_key, IV || CT)[-32:]
  payload = Base64(raw)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

DEMO_ENC_KEY_UTF8 = "L62DemoEncKey016"  # 16 字节教学加密密钥
DEMO_MAC_KEY_UTF8 = "L62DemoMacKeyForHmacSha256_32Chr"  # 32 字节教学 MAC 密钥


class EtmMacError(ValueError):
    """MAC 校验失败异常（在触发任何 AES 解密之前抛出）。"""


def seal_etm_b64(
    plaintext_utf8: str,
    iv_hex_override: str | None = None,
    enc_key_utf8: str = DEMO_ENC_KEY_UTF8,
    mac_key_utf8: str = DEMO_MAC_KEY_UTF8,
) -> str:
    enc_key = enc_key_utf8.encode("utf-8")
    mac_key = mac_key_utf8.encode("utf-8")
    iv = bytes.fromhex(iv_hex_override) if iv_hex_override else secrets.token_bytes(16)
    if len(iv) != 16:
        raise ValueError("IV must be exactly 16 bytes")

    cipher = AES.new(enc_key, AES.MODE_CBC, iv=iv)
    ct = cipher.encrypt(pad(plaintext_utf8.encode("utf-8"), 16, style="pkcs7"))

    iv_and_ct = iv + ct
    mac = hmac.new(mac_key, iv_and_ct, hashlib.sha256).digest()
    return base64.b64encode(iv_and_ct + mac).decode("ascii")


def open_etm_b64(
    blob_b64: str,
    enc_key_utf8: str = DEMO_ENC_KEY_UTF8,
    mac_key_utf8: str = DEMO_MAC_KEY_UTF8,
) -> str:
    try:
        raw = base64.b64decode(blob_b64, validate=True)
    except Exception as exc:
        raise EtmMacError("invalid_base64") from exc

    if len(raw) < 64 or (len(raw) - 48) % 16 != 0:
        raise EtmMacError(f"invalid_etm_length:{len(raw)}")

    iv = raw[:16]
    ct = raw[16:-32]
    tag = raw[-32:]
    iv_and_ct = raw[:-32]

    # 第 1 步：必须先用 hmac.compare_digest 常量时间验签，绝不提前触碰 AES 解密！
    expected_mac = hmac.new(mac_key_utf8.encode("utf-8"), iv_and_ct, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_mac, tag):
        raise EtmMacError("mac_verification_failed")

    # 第 2 步：MAC 验证通过后再安全解密并去 PKCS7 填充
    cipher = AES.new(enc_key_utf8.encode("utf-8"), AES.MODE_CBC, iv=iv)
    plain = unpad(cipher.decrypt(ct), 16, style="pkcs7")
    return plain.decode("utf-8")


def flip_one_bit_in_b64(blob_b64: str, byte_index: int) -> str:
    """工具函数：翻转打包密文指定字节的 1 个 bit，用于验证防篡改拦截。"""
    raw = bytearray(base64.b64decode(blob_b64))
    raw[byte_index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _self_test() -> None:
    sample = json.dumps({"page": 1, "account": "企业对公户-EtM", "amount": 8800.5}, ensure_ascii=False, separators=(",", ":"))
    blob = seal_etm_b64(sample)
    raw = base64.b64decode(blob)
    assert open_etm_b64(blob) == sample

    tampered_iv = flip_one_bit_in_b64(blob, 0)
    tampered_ct = flip_one_bit_in_b64(blob, 20)
    for bad in (tampered_iv, tampered_ct):
        try:
            open_etm_b64(bad)
            raise AssertionError("Tampered EtM blob MUST fail MAC verification!")
        except EtmMacError:
            pass

    print("[L62 Python Self-Test] PASS")
    print(f"  Packed blob raw_len={len(raw)} (16B IV + {len(raw) - 48}B CT + 32B MAC)")
    print("  Round-trip seal/open: OK | 1-bit IV & CT flips blocked before AES decrypt: True")


if __name__ == "__main__":
    _self_test()
