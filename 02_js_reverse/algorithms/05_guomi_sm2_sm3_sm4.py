"""
05 — 国密算法对照（Python gmssl 版）：SM2（非对称）/ SM3（哈希）/ SM4（对称 ECB & CBC）

【政务 / 金融 / 企查 / 招标站高频考点】
  1. SM3（国密哈希，类似 SHA-256）：输出 64 位十六进制字符串，常见魔数 `0x7380166f`、`0x4914b2b9`；
  2. SM4（国密对称分组加密，类似 AES-128）：密钥固定 16 字节，CBC 需 16 字节 IV，默认 PKCS7 填充；
  3. SM2（国密椭圆曲线非对称加密，类似 RSA/ECC）：
     ★ 三大经典踩坑点（跨 Python gmssl <-> JS sm-crypto 必看！）：
       (1) 密文拼接顺序：`mode=1` 为国标 C1C3C2（现代站点默认），`mode=0` 为旧版 C1C2C3；
       (2) 公钥前缀：`sm-crypto` 习惯带 `"04"`（130 位 Hex），`gmssl` 内部去掉 `"04"`（128 位 Hex）；
       (3) 密文前缀：部分 Java 后端/老前端会在 SM2 密文头部手动拼 `"04"`，交叉解密前需按需剥离 `"04"`！

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py
  .venv/Scripts/python.exe 02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py --json
"""

from __future__ import annotations

import json
import sys

from gmssl import func, sm2, sm3, sm4

SAMPLE_PLAINTEXT = "guomi_demo_国密算法教学_2026"

# 教学演示密钥与 IV（严禁用于真实生产环境）
SM4_KEY = b"1234567890abcdef"  # 16 字节
SM4_IV = b"fedcba0987654321"  # 16 字节

# 本地教学演示 SM2 密钥对（公钥 130 位含 04 前缀；私钥 64 位 Hex）
SM2_PUBLIC_KEY_HEX = (
    "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb"
    "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8"
)
SM2_PRIVATE_KEY_HEX = (
    "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508"
)


def _strip_04(hex_str: str) -> str:
    return hex_str[2:] if hex_str.lower().startswith("04") else hex_str


def build_sm2_client() -> sm2.CryptSM2:
    """构造国标 C1C3C2 (mode=1) 的 gmssl SM2 实例。"""
    return sm2.CryptSM2(
        public_key=_strip_04(SM2_PUBLIC_KEY_HEX),
        private_key=SM2_PRIVATE_KEY_HEX,
        mode=1,  # 1 = C1C3C2（国标默认，与 sm-crypto cipherMode=1 一致）
    )


def run_all() -> dict[str, str]:
    raw_bytes = SAMPLE_PLAINTEXT.encode("utf-8")

    # 1. SM3 哈希（与 sm-crypto sm3() 逐字节一致）
    sm3_hex = sm3.sm3_hash(func.bytes_to_list(raw_bytes))

    # 2. SM4-ECB（gmssl 默认自动执行 PKCS7 填充）
    enc_ecb = sm4.CryptSM4()
    enc_ecb.set_key(SM4_KEY, sm4.SM4_ENCRYPT)
    sm4_ecb_ct = enc_ecb.crypt_ecb(raw_bytes)
    dec_ecb = sm4.CryptSM4()
    dec_ecb.set_key(SM4_KEY, sm4.SM4_DECRYPT)
    sm4_ecb_pt = dec_ecb.crypt_ecb(sm4_ecb_ct).decode("utf-8")

    # 3. SM4-CBC（gmssl 默认自动执行 PKCS7 填充）
    enc_cbc = sm4.CryptSM4()
    enc_cbc.set_key(SM4_KEY, sm4.SM4_ENCRYPT)
    sm4_cbc_ct = enc_cbc.crypt_cbc(SM4_IV, raw_bytes)
    dec_cbc = sm4.CryptSM4()
    dec_cbc.set_key(SM4_KEY, sm4.SM4_DECRYPT)
    sm4_cbc_pt = dec_cbc.crypt_cbc(SM4_IV, sm4_cbc_ct).decode("utf-8")

    # 4. SM2 加解密（C1C3C2，不含 04 前缀，随机临时数 k 导致每次密文不同，需通过交叉解密验算）
    sm2_cli = build_sm2_client()
    sm2_ct_hex = sm2_cli.encrypt(raw_bytes).hex()
    sm2_pt = sm2_cli.decrypt(bytes.fromhex(sm2_ct_hex)).decode("utf-8")

    return {
        "sm3_hex": sm3_hex,
        "sm4_ecb_hex": sm4_ecb_ct.hex(),
        "sm4_ecb_decrypted": sm4_ecb_pt,
        "sm4_cbc_hex": sm4_cbc_ct.hex(),
        "sm4_cbc_decrypted": sm4_cbc_pt,
        "sm2_cipher_c1c3c2_hex": sm2_ct_hex,
        "sm2_self_decrypted": sm2_pt,
    }


def verify_cross(peer_data: dict[str, str]) -> dict[str, str]:
    """用 Python gmssl 解密 Node.js sm-crypto 生成的 SM2 C1C3C2 密文。"""
    sm2_cli = build_sm2_client()
    ct_hex = _strip_04(peer_data["sm2_cipher_c1c3c2_hex"])
    plain = sm2_cli.decrypt(bytes.fromhex(ct_hex)).decode("utf-8")
    return {"sm2_cross_decrypted": plain}


def main() -> None:
    if "--verify-cross" in sys.argv:
        peer = json.load(sys.stdin)
        print(json.dumps(verify_cross(peer), ensure_ascii=False))
        return

    result = run_all()
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False))
        return

    print("=== 05 国密算法 SM2/SM3/SM4 对照（Python gmssl）===")
    for k, v in result.items():
        preview = v if len(v) <= 72 else f"{v[:68]}...({len(v)})"
        print(f"  {k:<24}: {preview}")


if __name__ == "__main__":
    main()
