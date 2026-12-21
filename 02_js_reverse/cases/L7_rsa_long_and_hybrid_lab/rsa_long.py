"""
L7 实战案例：动态公钥 + MD5 签名 + RSA encryptLong 分段加密（Python pycryptodome 版）

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/rsa_long.py

核心知识点：
    1. 1024-bit RSA (PKCS#1 v1.5) 单块明文最大字节数 = 1024 // 8 - 11 = 117 bytes；
    2. 含中文的业务 JSON 很容易超过 200 字节，直接 encrypt() 会报 ValueError: Plaintext is too long；
    3. 按 UTF-8 字节每 117 字节切片加密，拼接全部 128 字节密文块后再整体 Base64，即可与前端 node-forge/JSEncrypt 100% 互通！
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sign_with_md5(params_obj: dict[str, Any]) -> str:
    clean = {
        k: v
        for k, v in params_obj.items()
        if k != "sign" and v is not None
    }
    return hashlib.md5(canonical_json(clean).encode("utf-8")).hexdigest()


def rsa_encrypt_single_naive(plaintext_utf8: str, public_key_pem: str) -> str:
    """反面教材：直接单块加密。明文超过 key_bytes - 11 字节时会立刻抛出 ValueError！"""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_v1_5.new(pub_key)
    encrypted = cipher.encrypt(plaintext_utf8.encode("utf-8"))
    return base64.b64encode(encrypted).decode("ascii")


def rsa_encrypt_long(plaintext_utf8: str, public_key_pem: str) -> dict[str, Any]:
    """正确实现：按 UTF-8 字节流分段 RSA-PKCS1-v1.5 加密，拼接原始密文块后一次 Base64"""
    pub_key = RSA.import_key(public_key_pem)
    key_bytes = pub_key.size_in_bytes()       # 1024-bit -> 128
    max_chunk_bytes = key_bytes - 11          # PKCS#1 v1.5 -> 117
    cipher = PKCS1_v1_5.new(pub_key)

    raw_bytes = plaintext_utf8.encode("utf-8")
    encrypted_blocks: list[bytes] = []
    for offset in range(0, len(raw_bytes), max_chunk_bytes):
        chunk = raw_bytes[offset : offset + max_chunk_bytes]
        encrypted_blocks.append(cipher.encrypt(chunk))

    combined = b"".join(encrypted_blocks)
    return {
        "cipher_b64": base64.b64encode(combined).decode("ascii"),
        "plain_byte_len": len(raw_bytes),
        "max_chunk_bytes": max_chunk_bytes,
        "chunk_count": len(encrypted_blocks),
    }


def rsa_decrypt_long(cipher_b64: str, private_key_pem: str) -> str:
    """按 key_bytes (128B) 逐块解密并拼接回原始 UTF-8 字符串"""
    priv_key = RSA.import_key(private_key_pem)
    key_bytes = priv_key.size_in_bytes()
    cipher = PKCS1_v1_5.new(priv_key)

    cipher_bytes = base64.b64decode(cipher_b64)
    if len(cipher_bytes) == 0 or len(cipher_bytes) % key_bytes != 0:
        raise ValueError(f"密文总字节长度({len(cipher_bytes)})不是块大小({key_bytes})的整数倍")

    plain_blocks: list[bytes] = []
    sentinel = b"__RSA_DECRYPT_ERROR__"
    for offset in range(0, len(cipher_bytes), key_bytes):
        block = cipher_bytes[offset : offset + key_bytes]
        decrypted = cipher.decrypt(block, sentinel)
        if decrypted == sentinel:
            raise ValueError("RSA 分段解密失败：密钥不匹配或密文被破坏")
        plain_blocks.append(decrypted)

    return b"".join(plain_blocks).decode("utf-8")


def build_encrypted_tender_param(
    query_params: dict[str, Any],
    public_key_pem: str,
    timestamp: int | None = None,
) -> dict[str, Any]:
    """构造招标列表加密请求：注入 13 位 timeStamp + MD5 sign -> 分段 RSA 加密"""
    ts = int(timestamp if timestamp is not None else round(time.time() * 1000))
    body_with_ts = {**query_params, "timeStamp": ts}
    md5_sign = sign_with_md5(body_with_ts)
    full_payload = {**body_with_ts, "sign": md5_sign}
    plain_json = canonical_json(full_payload)
    enc = rsa_encrypt_long(plain_json, public_key_pem)
    return {
        "param": enc["cipher_b64"],
        "sign": md5_sign,
        "timeStamp": ts,
        "plain_byte_len": enc["plain_byte_len"],
        "max_chunk_bytes": enc["max_chunk_bytes"],
        "chunk_count": enc["chunk_count"],
    }


if __name__ == "__main__":
    key_pair = RSA.generate(1024)
    priv_pem = key_pair.export_key("PEM").decode("ascii")
    pub_pem = key_pair.publickey().export_key("PEM").decode("ascii")

    sample_query = {
        "page": 1,
        "pageSize": 5,
        "keyword": "智能电网配电设备采购项目",
        "region": "北京市海淀区",
        "department": "公开招标采购中心",
        "noticeType": "INVITATION_FOR_BIDS",
        "categoryPath": "engineering/power/equipment/2026",
    }
    plain_sample = canonical_json({**sample_query, "timeStamp": 1700000000000})

    # 1) 验证单块加密必定报错
    naive_err = ""
    try:
        rsa_encrypt_single_naive(plain_sample, pub_pem)
    except ValueError as exc:
        naive_err = str(exc)
    assert naive_err, "预期单块加密超长报错，但未触发"

    # 2) 验证分段 encryptLong 正常往返
    built = build_encrypted_tender_param(sample_query, pub_pem, timestamp=1700000000000)
    recovered = json.loads(rsa_decrypt_long(built["param"], priv_pem))
    assert recovered["sign"] == built["sign"] and recovered["keyword"] == sample_query["keyword"]

    print("[L7 RSA encryptLong | Python pycryptodome] 长明文分段加解密自测 PASS")
    print(f"  单块反面验证 : 触发预期报错 -> {naive_err}")
    print(f"  明文字节长度 : {built['plain_byte_len']} bytes (> 单块上限 {built['max_chunk_bytes']} bytes)")
    print(f"  切分加密块数 : {built['chunk_count']} 块 | 内部 MD5={built['sign']}")
    print(f"  加密param预览: {built['param'][:36]}... (len={len(built['param'])})")
