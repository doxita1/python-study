"""
03 — 对称加密算法对照（Python pycryptodome 版）：AES-128/256 (CBC/ECB) / DES / 3DES

【F12 逆向抓 AES/DES 必查 5 要素】
  1. Key（密钥）：AES 支持 16 / 24 / 32 字节（AES-128/192/256），DES 为 8 字节，3DES 为 24 字节；
     ★ 最常见翻车点：看清前端是 `Utf8.parse(key)` 还是 `Hex.parse(key)` 还是 `Base64.parse(key)`！
  2. Mode（工作模式）：CBC（需要 IV）还是 ECB（不需要 IV）；
  3. IV（初始向量）：AES 固定 16 字节，DES/3DES 固定 8 字节；
  4. Padding（填充方式）：最常见是 PKCS7（与 PKCS5 在块加密下等价）；
  5. 输出编码：密文是 Base64（`encrypted.toString()` 默认）还是 Hex（`encrypted.ciphertext.toString()`）。

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/03_symmetric_aes_des.py
  .venv/Scripts/python.exe 02_js_reverse/algorithms/03_symmetric_aes_des.py --json
"""

from __future__ import annotations

import base64
import json
import sys

from Crypto.Cipher import AES, DES, DES3
from Crypto.Util.Padding import pad, unpad

SAMPLE_PLAINTEXT = '{"user":"student","course":"JS逆向","page":1}'

# 教学演示密钥与 IV（严禁用于真实生产环境）
AES_128_KEY = b"1234567890abcdef"  # 16 bytes -> AES-128
AES_256_KEY = b"1234567890abcdef1234567890abcdef"  # 32 bytes -> AES-256
AES_IV = b"abcdef1234567890"  # 16 bytes

DES_KEY = b"8bytekey"  # 8 bytes
DES_IV = b"12345678"  # 8 bytes

DES3_KEY = b"12345678abcdefgh87654321"  # 24 bytes (3 * 8)
DES3_IV = b"87654321"  # 8 bytes


def aes_cbc_encrypt(plaintext: str, key: bytes, iv: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


def aes_ecb_encrypt(plaintext: str, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))


def aes_ecb_decrypt(ciphertext: bytes, key: bytes) -> str:
    cipher = AES.new(key, AES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), AES.block_size).decode("utf-8")


def des_cbc_encrypt(plaintext: str, key: bytes, iv: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext.encode("utf-8"), DES.block_size))


def des_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), DES.block_size).decode("utf-8")


def des3_cbc_encrypt(plaintext: str, key: bytes, iv: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext.encode("utf-8"), DES3.block_size))


def des3_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> str:
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), DES3.block_size).decode("utf-8")


def run_all() -> dict[str, str]:
    # 1. AES-128-CBC
    ct_aes128_cbc = aes_cbc_encrypt(SAMPLE_PLAINTEXT, AES_128_KEY, AES_IV)
    pt_aes128_cbc = aes_cbc_decrypt(ct_aes128_cbc, AES_128_KEY, AES_IV)

    # 2. AES-128-ECB
    ct_aes128_ecb = aes_ecb_encrypt(SAMPLE_PLAINTEXT, AES_128_KEY)
    pt_aes128_ecb = aes_ecb_decrypt(ct_aes128_ecb, AES_128_KEY)

    # 3. AES-256-CBC
    ct_aes256_cbc = aes_cbc_encrypt(SAMPLE_PLAINTEXT, AES_256_KEY, AES_IV)
    pt_aes256_cbc = aes_cbc_decrypt(ct_aes256_cbc, AES_256_KEY, AES_IV)

    # 4. DES-CBC
    ct_des = des_cbc_encrypt(SAMPLE_PLAINTEXT, DES_KEY, DES_IV)
    pt_des = des_cbc_decrypt(ct_des, DES_KEY, DES_IV)

    # 5. TripleDES (3DES-CBC)
    ct_des3 = des3_cbc_encrypt(SAMPLE_PLAINTEXT, DES3_KEY, DES3_IV)
    pt_des3 = des3_cbc_decrypt(ct_des3, DES3_KEY, DES3_IV)

    return {
        "aes_128_cbc_b64": base64.b64encode(ct_aes128_cbc).decode("ascii"),
        "aes_128_cbc_hex": ct_aes128_cbc.hex(),
        "aes_128_cbc_decrypted": pt_aes128_cbc,
        "aes_128_ecb_b64": base64.b64encode(ct_aes128_ecb).decode("ascii"),
        "aes_128_ecb_decrypted": pt_aes128_ecb,
        "aes_256_cbc_hex": ct_aes256_cbc.hex(),
        "aes_256_cbc_decrypted": pt_aes256_cbc,
        "des_cbc_b64": base64.b64encode(ct_des).decode("ascii"),
        "des_cbc_decrypted": pt_des,
        "triple_des_cbc_b64": base64.b64encode(ct_des3).decode("ascii"),
        "triple_des_cbc_decrypted": pt_des3,
    }


def main() -> None:
    result = run_all()
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False))
        return

    print("=== 03 对称加密对照（Python pycryptodome）===")
    for k, v in result.items():
        print(f"  {k:<25}: {v}")


if __name__ == "__main__":
    main()
