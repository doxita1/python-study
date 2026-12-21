"""
L29 毕业压轴靶场 B（Python gmssl 版）：4 字段联动政企双国密全链路
（Header X-Uuid + Query sign(SM3) + Body encKey(SM2 04/C1C3C2) & parameter(SM4-CBC) + SM4-CBC 响应解密）

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/guomi_capstone.py
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from typing import Any

from gmssl import func, sm2, sm3, sm4

CAPSTONE_SM2_PUBLIC_KEY = (
    "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb"
    "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8"
)
CAPSTONE_SM2_PRIVATE_KEY = (
    "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508"
)
CAPSTONE_SM3_SALT = "L29_GUOMI_CAPSTONE_SALT_2026"


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def ensure_04(hex_str: str) -> str:
    clean = hex_str.strip().lower()
    return clean if clean.startswith("04") else f"04{clean}"


def strip_04(hex_str: str) -> str:
    clean = hex_str.strip().lower()
    return clean[2:] if clean.startswith("04") else clean


def sm3_hex(text: str) -> str:
    return sm3.sm3_hash(func.bytes_to_list(text.encode("utf-8")))


def sm4_cbc_encrypt_hex(plain_utf8: str, key_hex32: str, iv_hex32: str) -> str:
    cipher = sm4.CryptSM4()
    cipher.set_key(bytes.fromhex(key_hex32), sm4.SM4_ENCRYPT)
    return cipher.crypt_cbc(bytes.fromhex(iv_hex32), plain_utf8.encode("utf-8")).hex()


def sm4_cbc_decrypt_hex(cipher_hex: str, key_hex32: str, iv_hex32: str) -> str:
    cipher = sm4.CryptSM4()
    cipher.set_key(bytes.fromhex(key_hex32), sm4.SM4_DECRYPT)
    return cipher.crypt_cbc(bytes.fromhex(iv_hex32), bytes.fromhex(cipher_hex)).decode("utf-8")


def sm2_encrypt_c1c3c2(plain_utf8: str, pub_key_hex: str = CAPSTONE_SM2_PUBLIC_KEY) -> str:
    cli = sm2.CryptSM2(public_key=strip_04(pub_key_hex), private_key="", mode=1)
    return ensure_04(cli.encrypt(plain_utf8.encode("utf-8")).hex())


def sm2_decrypt_c1c3c2(cipher_hex: str, priv_key_hex: str = CAPSTONE_SM2_PRIVATE_KEY) -> str:
    cli = sm2.CryptSM2(public_key="", private_key=priv_key_hex.strip().lower(), mode=1)
    plain = cli.decrypt(bytes.fromhex(strip_04(cipher_hex)))
    if not plain:
        raise ValueError("SM2 C1C3C2 解密失败")
    return plain.decode("utf-8")


def compute_query_sign(uuid_str: str, ts: int, page: int, parameter_hex: str) -> str:
    param_hash = sm3_hex(parameter_hex)
    return sm3_hex(f"{uuid_str}|{ts}|{page}|{param_hash}|{CAPSTONE_SM3_SALT}")


def build_capstone_request(
    filter_params: dict[str, Any],
    page: int,
    ts: int,
    *,
    uuid_str: str | None = None,
    session_key_hex: str | None = None,
    session_iv_hex: str | None = None,
) -> dict[str, Any]:
    req_uuid = uuid_str or uuid.uuid4().hex
    key_hex = session_key_hex or os.urandom(16).hex()
    iv_hex = session_iv_hex or os.urandom(16).hex()

    enc_key = sm2_encrypt_c1c3c2(canonical_json({"iv": iv_hex, "key": key_hex}), CAPSTONE_SM2_PUBLIC_KEY)
    parameter = sm4_cbc_encrypt_hex(canonical_json(filter_params), key_hex, iv_hex)
    query_sign = compute_query_sign(req_uuid, ts, page, parameter)

    return {
        "headers": {
            "X-Uuid": req_uuid,
            "X-Ts": str(ts),
        },
        "query": {
            "page": page,
            "sign": query_sign,
        },
        "body": {
            "encKey": enc_key,
            "parameter": parameter,
        },
        "sessionKeyHex": key_hex,
        "sessionIvHex": iv_hex,
    }


def decrypt_capstone_response(enc_data_hex: str, session_key_hex: str, session_iv_hex: str) -> Any:
    return json.loads(sm4_cbc_decrypt_hex(enc_data_hex, session_key_hex, session_iv_hex))


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample_filter = {"page": 1, "pageSize": 5, "province": "四川", "year": 2026}
    built = build_capstone_request(sample_filter, 1, 1700000000)
    unwrapped = json.loads(sm2_decrypt_c1c3c2(built["body"]["encKey"]))
    decoded = json.loads(sm4_cbc_decrypt_hex(built["body"]["parameter"], unwrapped["key"], unwrapped["iv"]))
    assert decoded == sample_filter and built["body"]["encKey"].startswith("04")
    print("[L29 guomi_capstone.py] 4字段联动国密 SM2+SM3+SM4 (Python gmssl) 自测 PASS")
    print(f"  X-Uuid / sign : uuid={built['headers']['X-Uuid'][:16]}... | sign={built['query']['sign'][:24]}...")
    print(f"  往返解密校验  : province={decoded['province']}, year={decoded['year']} -> OK")
