"""
L21 实战编解码器（Python 纯标准库 + pycryptodome 版）：AES-128-CBC + Gzip(1f 8b) / Zlib(78 9c)

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L21_gzip_binary_response_lab/binary_codec.py
"""

from __future__ import annotations

import base64
import gzip
import json
import sys
import zlib
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

AES_KEY = b"L21_BIN_KEY_2026"
FIXED_IV = b"L21_BIN_IV__2026"


def detect_magic(raw: bytes) -> str:
    """根据前 2~4 字节魔数 3 秒识别二进制压缩/容器格式。"""
    hex_head = raw[:4].hex().lower()
    if hex_head.startswith("1f8b"):
        return "GZIP (1f 8b)"
    if hex_head.startswith(("789c", "7801", "78da")):
        return f"ZLIB ({hex_head[:4]})"
    if hex_head.startswith("504b0304"):
        return "ZIP (50 4b 03 04)"
    if hex_head.startswith(("7b", "5b")):
        return "Plain JSON UTF-8"
    return f"Binary/Encrypted ({hex_head})"


def encode_enc_gzip(obj: dict[str, Any], iv: bytes | None = None) -> bytes:
    """模式 A 编码：JSON -> Gzip(1f 8b) -> AES-128-CBC -> IV(16B) + Ciphertext。"""
    iv_bytes = iv if iv is not None else bytes.fromhex("00112233445566778899aabbccddeeff")
    if len(iv_bytes) != 16:
        raise ValueError("IV 必须为 16 字节")
    json_bytes = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    gz_bytes = gzip.compress(json_bytes, mtime=0)
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv_bytes)
    ct = cipher.encrypt(pad(gz_bytes, 16))
    return iv_bytes + ct


def decode_enc_gzip(raw_stream: bytes) -> dict[str, Any]:
    """模式 A 解码：拆前 16B IV -> AES 解密 -> 确认 1f 8b 魔数 -> gunzip -> JSON。"""
    iv_bytes = raw_stream[:16]
    ct = raw_stream[16:]
    decipher = AES.new(AES_KEY, AES.MODE_CBC, iv_bytes)
    gz_bytes = unpad(decipher.decrypt(ct), 16)
    magic_hex = gz_bytes[:2].hex()
    plain_json = gzip.decompress(gz_bytes).decode("utf-8")
    return {
        "magic_hex": magic_hex,
        "magic_label": detect_magic(gz_bytes),
        "decrypted_bytes": gz_bytes,
        "data": json.loads(plain_json),
    }


def encode_b64_zlib(obj: dict[str, Any]) -> str:
    """模式 B 编码：JSON -> AES-128-CBC -> Zlib(78 9c) -> Base64。"""
    json_bytes = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(AES_KEY, AES.MODE_CBC, FIXED_IV)
    ct = cipher.encrypt(pad(json_bytes, 16))
    z_bytes = zlib.compress(ct)
    return base64.b64encode(z_bytes).decode("ascii")


def decode_b64_zlib(payload_b64: str) -> dict[str, Any]:
    """模式 B 解码：Base64 -> 确认 78 9c 魔数 -> zlib.decompress -> AES 解密 -> JSON。"""
    z_bytes = base64.b64decode(payload_b64)
    magic_hex = z_bytes[:2].hex()
    ct = zlib.decompress(z_bytes)
    decipher = AES.new(AES_KEY, AES.MODE_CBC, FIXED_IV)
    plain_json = unpad(decipher.decrypt(ct), 16).decode("utf-8")
    return {
        "magic_hex": magic_hex,
        "magic_label": detect_magic(z_bytes),
        "ct_len": len(ct),
        "data": json.loads(plain_json),
    }


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample = {"page": 1, "tag": "二进制嵌套测试", "items": [{"id": "BIN-01", "price": 199}]}
    raw_a = encode_enc_gzip(sample)
    res_a = decode_enc_gzip(raw_a)
    b64_b = encode_b64_zlib(sample)
    res_b = decode_b64_zlib(b64_b)
    assert res_a["data"] == sample and res_b["data"] == sample
    print("[L21 binary_codec.py] Python AES + Gzip/Zlib 双模式编解码自测 PASS")
    print(f"  模式 A 解密魔数 : {res_a['magic_hex']} ({res_a['magic_label']}) | raw={len(raw_a)}B")
    print(f"  模式 B 外层魔数 : {res_b['magic_hex']} ({res_b['magic_label']}) | ct={res_b['ct_len']}B")
