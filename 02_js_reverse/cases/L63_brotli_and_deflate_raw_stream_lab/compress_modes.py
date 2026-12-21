"""
L63: 现代二进制压缩三连坑（Python 标准库 zlib + pycryptodome AES-128-CBC 实现）。

三大 wbits 终极口诀：
- wbits =  15 : 标准 Zlib（2 字节头 78 9c + 尾部 Adler-32）<-> Node zlib.deflateSync
- wbits =  31 : 标准 Gzip（10 字节头 1f 8b + 尾部 CRC32）   <-> Node zlib.gzipSync
- wbits = -15 : Raw Deflate（无任何头部魔数与校验尾！）     <-> Node zlib.deflateRawSync / 前端 pako.deflateRaw
"""

from __future__ import annotations

import base64
import json
import zlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

DEMO_AES_KEY = "L63CompressKey16"  # 16 字节教学密钥
DEMO_AES_IV = "L63CompressIv016"  # 16 字节教学 IV

MODE_TO_WBITS = {
    "raw-deflate": -15,
    "zlib": 15,
    "gzip": 31,
}


def compress_bytes(mode: str, plain_bytes: bytes) -> bytes:
    if mode not in MODE_TO_WBITS:
        raise ValueError(f"Unsupported mode: {mode}")
    wbits = MODE_TO_WBITS[mode]
    comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=wbits)
    return comp.compress(plain_bytes) + comp.flush()


def decompress_bytes(mode: str, compressed_bytes: bytes) -> bytes:
    if mode not in MODE_TO_WBITS:
        raise ValueError(f"Unsupported mode: {mode}")
    return zlib.decompress(compressed_bytes, MODE_TO_WBITS[mode])


def aes_cbc_encrypt_b64(
    raw_bytes: bytes, key_utf8: str = DEMO_AES_KEY, iv_utf8: str = DEMO_AES_IV
) -> str:
    cipher = AES.new(key_utf8.encode("utf-8"), AES.MODE_CBC, iv=iv_utf8.encode("utf-8"))
    ct = cipher.encrypt(pad(raw_bytes, 16, style="pkcs7"))
    return base64.b64encode(ct).decode("ascii")


def aes_cbc_decrypt_b64(
    cipher_b64: str, key_utf8: str = DEMO_AES_KEY, iv_utf8: str = DEMO_AES_IV
) -> bytes:
    cipher = AES.new(key_utf8.encode("utf-8"), AES.MODE_CBC, iv=iv_utf8.encode("utf-8"))
    return unpad(cipher.decrypt(base64.b64decode(cipher_b64)), 16, style="pkcs7")


def compress_and_encrypt_b64(mode: str, plaintext_utf8: str) -> dict[str, str | int]:
    compressed = compress_bytes(mode, plaintext_utf8.encode("utf-8"))
    return {
        "mode": mode,
        "compressed_len": len(compressed),
        "magic_hex": compressed[:2].hex(),
        "cipher_b64": aes_cbc_encrypt_b64(compressed),
    }


def decrypt_and_decompress_b64(mode: str, cipher_b64: str) -> str:
    compressed = aes_cbc_decrypt_b64(cipher_b64)
    return decompress_bytes(mode, compressed).decode("utf-8")


def prove_default_wbits_fails_on_raw_deflate(raw_deflate_bytes: bytes) -> str:
    """反例验证：用默认 zlib.decompress(data) (wbits=15) 解 Raw Deflate 必然抛出 incorrect header check！"""
    try:
        zlib.decompress(raw_deflate_bytes)
    except zlib.error as exc:
        return str(exc)
    raise AssertionError("Expected default zlib.decompress() to raise zlib.error on raw deflate bytes!")


def _self_test() -> None:
    sample = json.dumps(
        {
            "topic": "压缩三连坑-中文UTF8测试",
            "items": ["pako.deflateRaw 无头裸流", "zlib 78 9c 头", "gzip 1f 8b 头"],
            "repeat": "AAAAABBBBBCCCCCDDDDDEEEEE",
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )

    raw_bytes = compress_bytes("raw-deflate", sample.encode("utf-8"))
    err_msg = prove_default_wbits_fails_on_raw_deflate(raw_bytes)
    assert decompress_bytes("raw-deflate", raw_bytes).decode("utf-8") == sample

    summary = []
    for mode in ("raw-deflate", "zlib", "gzip"):
        enc = compress_and_encrypt_b64(mode, sample)
        dec = decrypt_and_decompress_b64(mode, str(enc["cipher_b64"]))
        assert dec == sample
        summary.append(f"{mode}(magic={enc['magic_hex']},len={enc['compressed_len']})")

    print("[L63 Python Self-Test] PASS")
    print(f"  Default wbits=15 on Raw Deflate trapped: zlib.error('{err_msg}')")
    print(f"  Modes round-trip (3/3 OK): {' | '.join(summary)}")


if __name__ == "__main__":
    _self_test()
