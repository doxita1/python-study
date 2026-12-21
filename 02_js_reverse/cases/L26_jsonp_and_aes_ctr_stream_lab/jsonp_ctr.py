"""
L26 实战案例：电商 / H5 经典 JSONP 回调加签 (`mtopjsonp`) + AES-128-CTR 流模式无填充加解密
Python pycryptodome 实现

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/jsonp_ctr.py

【pycryptodome AES-CTR 对齐 Node OpenSSL 的头号坑】：
    Node `crypto.createCipheriv("aes-128-ctr", key, iv16)` 把 16 字节 IV 当作完整 128 位大端初始计数器！
    在 pycryptodome 里不能写 `AES.new(key, AES.MODE_CTR, nonce=iv16)`（会报 Nonce 太长错），
    正确写法必须是：`AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv16)`！
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any

from Crypto.Cipher import AES

JSONP_SIGN_SALT = "H5_MTOP_SALT_2026"
AES_CTR_KEY = b"H5StreamKey16B!!"  # 16 字节 -> AES-128-CTR


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sign_jsonp_query(callback_name: str, ts: int | str, keyword: str) -> str:
    """计算 JSONP 请求签名：MD5(callback + '&' + ts + '&' + keyword + '&' + salt)"""
    raw = f"{callback_name}&{ts}&{keyword}&{JSONP_SIGN_SALT}".encode("utf-8")
    return hashlib.md5(raw).hexdigest()


def aes128_ctr_encrypt(
    plain_obj: dict[str, Any],
    nonce_hex32: str | None = None,
) -> dict[str, Any]:
    """AES-128-CTR 加密（128 位大端计数器，无 PKCS7 填充，明密文等长！）"""
    iv_bytes = bytes.fromhex(nonce_hex32) if nonce_hex32 is not None else os.urandom(16)
    if len(iv_bytes) != 16:
        raise ValueError("AES-128-CTR 初始计数器 nonce 必须为 16 字节（32 位 Hex）")

    plain_bytes = canonical_json(plain_obj).encode("utf-8")
    cipher = AES.new(AES_CTR_KEY, AES.MODE_CTR, nonce=b"", initial_value=iv_bytes)
    enc_bytes = cipher.encrypt(plain_bytes)
    return {
        "nonce": iv_bytes.hex(),
        "cipher_b64": base64.b64encode(enc_bytes).decode("ascii"),
        "plain_byte_len": len(plain_bytes),
        "cipher_byte_len": len(enc_bytes),
    }


def aes128_ctr_decrypt(cipher_b64: str, nonce_hex32: str) -> Any:
    """AES-128-CTR 解密（无去填充，严格与 Node aes-128-ctr 逐字节对齐）"""
    iv_bytes = bytes.fromhex(nonce_hex32)
    enc_bytes = base64.b64decode(cipher_b64)
    decipher = AES.new(AES_CTR_KEY, AES.MODE_CTR, nonce=b"", initial_value=iv_bytes)
    plain_bytes = decipher.decrypt(enc_bytes)
    return json.loads(plain_bytes.decode("utf-8"))


def extract_jsonp_payload(
    jsonp_text: str,
    expected_callback: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """安全剥离 JSONP 外壳（使用正则提取 + json.loads，严禁 eval()！）"""
    match = re.match(r"^\s*([A-Za-z_$][\w$]*)\s*\((.*)\)\s*;?\s*$", jsonp_text, re.S)
    if not match:
        raise ValueError("非标准 JSONP 响应格式")
    cb_name, inner_json = match.group(1), match.group(2)
    if expected_callback is not None and cb_name != expected_callback:
        raise ValueError(f"JSONP 回调名不匹配: got={cb_name}, expected={expected_callback}")
    return cb_name, json.loads(inner_json)


if __name__ == "__main__":
    sign = sign_jsonp_query("mtopjsonp1", "1700000000", "蓝牙耳机")
    sample = {"ok": True, "tip": "非16倍长明文测试", "total": 9}
    enc = aes128_ctr_encrypt(sample, nonce_hex32="000102030405060708090a0b0c0d0e0f")
    assert enc["plain_byte_len"] % 16 != 0 and enc["plain_byte_len"] == enc["cipher_byte_len"]

    wrapped = f'mtopjsonp1({json.dumps({"ret": "SUCCESS", "nonce": enc["nonce"], "cipher": enc["cipher_b64"]})});'
    cb, inner = extract_jsonp_payload(wrapped, expected_callback="mtopjsonp1")
    dec = aes128_ctr_decrypt(inner["cipher"], inner["nonce"])
    assert dec == sample

    print("[L26 JSONP + AES-128-CTR | Python pycryptodome] 流模式无填充加解密自测 PASS")
    print(f"  JSONP 签名 : mtopjsonp1 -> MD5={sign}")
    print(f"  流模式长度 : 明文={enc['plain_byte_len']}B == 密文={enc['cipher_byte_len']}B (非16倍数且0填充!)")
    print(f"  安全解包   : {cb}(...) -> {dec['tip']}")
