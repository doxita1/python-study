"""
L49 非标轻量密码实战（纯 Python 零依赖版）：RC4 流加密 & XXTEA (0x9E3779B9) 分组加密

特别注意 Python 移植 XXTEA 时的核心坑点：
    Python 整数是无限精度的，必须对每一处移位/加法/减法显式施加 `& 0xFFFFFFFF` 掩码，
    才能与 JS 的 32 位无符号运算 (`>>> 0`) 达到 100% 逐字节一致！

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/rc4_xxtea.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys

RC4_KEY = "L49_RC4_LEGACY_KEY"
XXTEA_KEY = "L49_XXTEA_KEY_26"
LEGACY_HMAC_SECRET = b"L49_LEGACY_HMAC_2026"
XXTEA_DELTA = 0x9E3779B9
MASK32 = 0xFFFFFFFF


# ========================= 1. RC4 (KSA + PRGA) =========================
def rc4_transform(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(len(data))
    i = 0
    j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def rc4_encrypt_hex(utf8_text: str, key: str = RC4_KEY) -> str:
    return rc4_transform(utf8_text.encode("utf-8"), key.encode("utf-8")).hex()


def rc4_decrypt_hex(cipher_hex: str, key: str = RC4_KEY) -> str:
    return rc4_transform(bytes.fromhex(cipher_hex), key.encode("utf-8")).decode("utf-8")


# ==================== 2. XXTEA (DELTA = 0x9E3779B9) ====================
def _to_uint32_list(data: bytes, include_length: bool) -> list[int]:
    length = len(data)
    padded_len = ((length + 3) // 4) * 4
    if not include_length and padded_len < 8:
        padded_len = 8
    padded = data.ljust(padded_len, b"\x00")
    words = list(struct.unpack(f"<{padded_len // 4}I", padded))
    if include_length:
        words.append(length & MASK32)
    return words


def _to_bytes(words: list[int], include_length: bool) -> bytes:
    raw = struct.pack(f"<{len(words)}I", *[w & MASK32 for w in words])
    if include_length:
        m = words[-1]
        max_len = (len(words) - 1) * 4
        if m < max_len - 3 or m > max_len:
            raise ValueError(f"XXTEA 尾部长度字段非法: {m} (max={max_len})")
        return raw[:m]
    return raw


def _fix_key_16(key: str) -> list[int]:
    raw = key.encode("utf-8")[:16].ljust(16, b"\x00")
    return list(struct.unpack("<4I", raw))


def _xxtea_mx(total: int, y: int, z: int, p: int, e: int, k: list[int]) -> int:
    part1 = (((z >> 5) ^ ((y << 2) & MASK32)) + ((y >> 3) ^ ((z << 4) & MASK32))) & MASK32
    part2 = (((total ^ y) & MASK32) + ((k[(p & 3) ^ e] ^ z) & MASK32)) & MASK32
    return (part1 ^ part2) & MASK32


def xxtea_encrypt_hex(utf8_text: str, key: str = XXTEA_KEY) -> str:
    data = utf8_text.encode("utf-8")
    if not data:
        return ""
    v = _to_uint32_list(data, include_length=True)
    k = _fix_key_16(key)
    n = len(v) - 1
    q = 6 + 52 // (n + 1)

    z = v[n]
    total = 0
    for _ in range(q):
        total = (total + XXTEA_DELTA) & MASK32
        e = (total >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            v[p] = (v[p] + _xxtea_mx(total, y, z, p, e, k)) & MASK32
            z = v[p]
        y = v[0]
        v[n] = (v[n] + _xxtea_mx(total, y, z, n, e, k)) & MASK32
        z = v[n]
    return _to_bytes(v, include_length=False).hex()


def xxtea_decrypt_hex(cipher_hex: str, key: str = XXTEA_KEY) -> str:
    data = bytes.fromhex(cipher_hex)
    if not data:
        return ""
    v = _to_uint32_list(data, include_length=False)
    k = _fix_key_16(key)
    n = len(v) - 1
    q = 6 + 52 // (n + 1)

    y = v[0]
    total = (q * XXTEA_DELTA) & MASK32
    while total != 0:
        e = (total >> 2) & 3
        for p in range(n, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(total, y, z, p, e, k)) & MASK32
            y = v[p]
        z = v[n]
        v[0] = (v[0] - _xxtea_mx(total, y, z, 0, e, k)) & MASK32
        y = v[0]
        total = (total - XXTEA_DELTA) & MASK32
    return _to_bytes(v, include_length=True).decode("utf-8")


def sign_legacy_payload(algo: str, cipher_hex: str, ts: int) -> str:
    return hmac.new(
        LEGACY_HMAC_SECRET, f"{algo}|{cipher_hex}|{ts}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample = json.dumps({"page": 1, "keyword": "非标算法RC4与XXTEA测试"}, ensure_ascii=False, separators=(",", ":"))
    rc4_hex = rc4_encrypt_hex(sample)
    xx_hex = xxtea_encrypt_hex(sample)
    assert rc4_decrypt_hex(rc4_hex) == sample and xxtea_decrypt_hex(xx_hex) == sample
    print("[L49 rc4_xxtea.py] Python RC4 + XXTEA(0x9E3779B9) 自测 PASS")
    print(f"  RC4   Hex : {rc4_hex[:36]}... (len={len(rc4_hex)})")
    print(f"  XXTEA Hex : {xx_hex[:36]}... (len={len(xx_hex)})")
