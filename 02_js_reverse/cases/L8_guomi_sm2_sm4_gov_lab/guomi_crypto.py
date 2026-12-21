"""
L8 实战案例：政企高频国密全链路（SM3 摘要 + SM2 C1C3C2 信封加密 + SM4-CBC 业务加解密）
Python gmssl 实现

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/guomi_crypto.py

跨语言核心对齐清单（Python gmssl <-> Node sm-crypto）：
    1. SM3：gmssl.sm3.sm3_hash(func.bytes_to_list(utf8_bytes)) == sm-crypto sm3(str)
    2. SM4-CBC：gmssl set_key/crypt_cbc 默认 PKCS7，与 sm-crypto {mode:'cbc', iv:ivHex} 逐字节一致
    3. SM2：
       - gmssl 必须设 mode=1（国标 C1C3C2），且内部 public_key/密文不带 "04" 前缀；
       - 真实政企 Java 后端（BouncyCastle）与前端常在 SM2 密文头拼 "04"，发送前补 "04"、解密前剥离 "04" 即可 100% 互通！
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from gmssl import func, sm2, sm3, sm4

# 本地教学演示 SM2 密钥对与加签盐（与 guomi_crypto.js 一致，严禁用于生产环境！）
DEMO_SM2_PUBLIC_KEY = (
    "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb"
    "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8"
)
DEMO_SM2_PRIVATE_KEY = (
    "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508"
)
GOV_SIGN_SALT = "GOV_GUOMI_SALT_2026"


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def ensure_04(hex_str: str) -> str:
    clean = hex_str.strip().lower()
    return clean if clean.startswith("04") else f"04{clean}"


def strip_04(hex_str: str) -> str:
    clean = hex_str.strip().lower()
    return clean[2:] if clean.startswith("04") else clean


def sm3_sign(canonical_body_str: str, timestamp: int | str, salt: str = GOV_SIGN_SALT) -> str:
    """SM3 摘要签名（64 位小写 Hex）"""
    raw = f"{canonical_body_str}|{timestamp}|{salt}".encode("utf-8")
    return sm3.sm3_hash(func.bytes_to_list(raw))


def sm4_cbc_encrypt_hex(plain_utf8: str, key_hex32: str, iv_hex32: str) -> str:
    """SM4-CBC 加密（gmssl 默认自动执行 PKCS7 填充）-> 返回小写 Hex 密文"""
    cipher = sm4.CryptSM4()
    cipher.set_key(bytes.fromhex(key_hex32), sm4.SM4_ENCRYPT)
    encrypted = cipher.crypt_cbc(bytes.fromhex(iv_hex32), plain_utf8.encode("utf-8"))
    return encrypted.hex()


def sm4_cbc_decrypt_hex(cipher_hex: str, key_hex32: str, iv_hex32: str) -> str:
    """SM4-CBC 解密 -> 返回原始 UTF-8 字符串"""
    cipher = sm4.CryptSM4()
    cipher.set_key(bytes.fromhex(key_hex32), sm4.SM4_DECRYPT)
    plain_bytes = cipher.crypt_cbc(bytes.fromhex(iv_hex32), bytes.fromhex(cipher_hex))
    return plain_bytes.decode("utf-8")


def sm2_encrypt_c1c3c2(
    plain_utf8: str,
    pub_key_hex: str = DEMO_SM2_PUBLIC_KEY,
    with_04_prefix: bool = True,
) -> str:
    """SM2 公钥加密（mode=1 即国标 C1C3C2），默认补 "04" 前缀对齐 Java/前端规范"""
    cli = sm2.CryptSM2(public_key=strip_04(pub_key_hex), private_key="", mode=1)
    ct_hex = cli.encrypt(plain_utf8.encode("utf-8")).hex()
    return ensure_04(ct_hex) if with_04_prefix else strip_04(ct_hex)


def sm2_decrypt_c1c3c2(
    cipher_hex: str,
    priv_key_hex: str = DEMO_SM2_PRIVATE_KEY,
) -> str:
    """SM2 私钥解密（自动剥离头部 "04" 前缀，按国标 C1C3C2 mode=1 解密）"""
    cli = sm2.CryptSM2(public_key="", private_key=priv_key_hex.strip().lower(), mode=1)
    plain_bytes = cli.decrypt(bytes.fromhex(strip_04(cipher_hex)))
    if not plain_bytes:
        raise ValueError("SM2 C1C3C2 解密返回空结果，请检查私钥、04 前缀或 mode=1")
    return plain_bytes.decode("utf-8")


def build_gov_request(
    business_params: dict[str, Any],
    sm2_pub_key_hex: str = DEMO_SM2_PUBLIC_KEY,
    timestamp: int | str | None = None,
    session_key_hex: str | None = None,
    session_iv_hex: str | None = None,
) -> dict[str, Any]:
    """一键构造政企国密信封请求"""
    ts = str(timestamp if timestamp is not None else int(time.time()))
    key_hex = session_key_hex or os.urandom(16).hex()
    iv_hex = session_iv_hex or os.urandom(16).hex()

    session_envelope = canonical_json({"iv": iv_hex, "key": key_hex})
    enc_key = sm2_encrypt_c1c3c2(session_envelope, sm2_pub_key_hex, with_04_prefix=True)
    enc_data = sm4_cbc_encrypt_hex(canonical_json(business_params), key_hex, iv_hex)

    body = {"encData": enc_data, "encKey": enc_key}
    sm3_sig = sm3_sign(canonical_json(body), ts, GOV_SIGN_SALT)
    return {
        "headers": {
            "X-Timestamp": ts,
            "X-Sm3-Sign": sm3_sig,
        },
        "body": body,
        "sessionKeyHex": key_hex,
        "sessionIvHex": iv_hex,
        "sm3Sign": sm3_sig,
    }


def decrypt_gov_response(enc_resp_hex: str, session_key_hex: str, session_iv_hex: str) -> Any:
    return json.loads(sm4_cbc_decrypt_hex(enc_resp_hex, session_key_hex, session_iv_hex))


if __name__ == "__main__":
    sample_query = {"page": 1, "page_size": 3, "province": "四川"}
    req = build_gov_request(sample_query, timestamp=1700000000)
    dec_session = json.loads(sm2_decrypt_c1c3c2(req["body"]["encKey"]))
    dec_body = json.loads(
        sm4_cbc_decrypt_hex(req["body"]["encData"], dec_session["key"], dec_session["iv"])
    )
    assert dec_body == sample_query and req["body"]["encKey"].startswith("04")

    print("[L8 国密 SM2+SM3+SM4 | Python gmssl] 政企信封加密自测 PASS")
    print(f"  X-Sm3-Sign (64Hex) : {req['sm3Sign']}")
    print(f"  encKey (04+C1C3C2) : {req['body']['encKey'][:34]}... (len={len(req['body']['encKey'])})")
    print(f"  encData (SM4-CBC)  : {req['body']['encData'][:34]}... (len={len(req['body']['encData'])})")
    print(f"  往返解密校验       : province={dec_body['province']}, page={dec_body['page']} -> OK")
