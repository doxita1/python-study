"""
04 — 非对称加密与签名对照（Python pycryptodome 版）：RSA PKCS#1 v1.5 / RSA-OAEP / RSA-SHA256 签名

【F12 逆向实战高频场景】
  1. 登录密码 / 敏感参数加密：前端只有「公钥」（常见库：JSEncrypt、node-forge、RSAUtils），
     密文长度常见 128 字节（1024 位 RSA，Base64 约 172 字符）或 256 字节（2048 位 RSA，Base64 约 344 字符）；
  2. 为什么两次 RSA 加密同一段明文结果不同？
     —— PKCS#1 v1.5 和 OAEP 都会在加密时混入随机填充字节（这是安全设计），
        所以验算 RSA 加密不能比对密文字符串是否相等，而要验证「交叉解密是否还原出同一段明文」！
  3. 相反，RSASSA-PKCS1-v1_5 + SHA-256 签名是 100% 确定性的，Python 与 Node.js 输出可逐字节完全一致！

【说明】
  本文件使用数学参数 (n, e, d, p, q) 构造本地教学演示密钥对，既展示了老站点常见的
  「十六进制模数 modulus + 指数 exponent」导入方式，也在运行时导出标准 PEM 格式供参考。
  （严禁将此教学密钥用于任何生产环境！）

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/04_asymmetric_rsa.py
  .venv/Scripts/python.exe 02_js_reverse/algorithms/04_asymmetric_rsa.py --json
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys

from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

SAMPLE_PLAINTEXT = "pwd=demo123456&ts=1700000000&tag=逆向教学"

# 本地教学演示用 1024-bit RSA 参数（仅用于算法对照学习，非任何真实服务密钥）
DEMO_RSA_HEX = {
    "n": (
        "b87a1f1ef81b7b532540a3387d77f3896940b171687663578bc621aa6270953f"
        "44a92e1c9773537ae5c1e11e2e5f759656649b5d4a596df04ef809f0e72f45fb"
        "80d9a8e0e52c1a970ffe841bc8f969dab9250a786800e32d1b5dcd9bee8d9544"
        "7097941181a3c5e19958e5ea125c445b6dbea8dcdc3f5de4c604348eedf31dc5"
    ),
    "e": "10001",
    "d": (
        "1aecfe9f75c26d1ce1abe18d5c6fa66b7408947749e59dbf28a9fb718d7b1c74"
        "00672784a3399ace7aef58b0530c6d72e4ce08d5a76ba7c445e8d96a9a7a27eb"
        "bbd1bb9fd1023844868f3fd710bfdfca59527207afda1e8292ea6f152f4f9cd9"
        "b3ede552970d78f9234401d3bccd3c0d6f5302b86df33f4c6c4a69dbd3afa71"
    ),
    "p": (
        "d8ea51d22321a41b09f7fe2694bba22f9a68ea735bd38f74b93169e37eda5f96"
        "55acbb3d3fd7218e08d6ea74087dd560c0db1669f6bf0e8c54c3be96c4a4b055"
    ),
    "q": (
        "d9b7847dbb12285f10d279b6abc25ba357002982f3d9877325e60682e3d406e8"
        "207ea65fc14072bc30638782d5ec69af0766136aa2bb5e46f0a1432ae79767b1"
    ),
}


def load_demo_keys() -> tuple[RSA.RsaKey, RSA.RsaKey]:
    """根据十六进制参数构造演示用私钥和公钥对象。"""
    priv_key = RSA.construct(
        (
            int(DEMO_RSA_HEX["n"], 16),
            int(DEMO_RSA_HEX["e"], 16),
            int(DEMO_RSA_HEX["d"], 16),
            int(DEMO_RSA_HEX["p"], 16),
            int(DEMO_RSA_HEX["q"], 16),
        )
    )
    pub_key = priv_key.publickey()
    return priv_key, pub_key


def run_all() -> dict[str, object]:
    priv_key, pub_key = load_demo_keys()

    # 演示导出标准 SPKI 公钥 PEM（实战中浏览器常直接给这段文本）
    pub_pem_norm = pub_key.export_key("PEM").decode("ascii").replace("\r\n", "\n").strip()
    pub_pem_sha256 = hashlib.sha256(pub_pem_norm.encode("ascii")).hexdigest()

    # 演示从 PEM 重新导入公钥（最常见实战写法）
    reimported_pub = RSA.import_key(pub_pem_norm)
    raw_msg = SAMPLE_PLAINTEXT.encode("utf-8")

    # 1. RSASSA-PKCS1-v1_5 + SHA-256 确定性签名（Python 与 Node 逐字节一致）
    digest = SHA256.new(raw_msg)
    sig_bytes = pkcs1_15.new(priv_key).sign(digest)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    sig_hex = sig_bytes.hex()
    pkcs1_15.new(reimported_pub).verify(SHA256.new(raw_msg), sig_bytes)

    # 2. RSAES-PKCS1-v1_5 加解密（与前端 JSEncrypt 默认格式完全一致）
    pkcs1_cipher = PKCS1_v1_5.new(reimported_pub).encrypt(raw_msg)
    pkcs1_plain = PKCS1_v1_5.new(priv_key).decrypt(pkcs1_cipher, sentinel=b"").decode("utf-8")

    # 3. RSA-OAEP (SHA-256 + MGF1-SHA256) 加解密
    oaep_cipher = PKCS1_OAEP.new(reimported_pub, hashAlgo=SHA256).encrypt(raw_msg)
    oaep_plain = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256).decrypt(oaep_cipher).decode("utf-8")

    return {
        "modulus_hex": DEMO_RSA_HEX["n"],
        "exponent_hex": DEMO_RSA_HEX["e"],
        "public_key_pem_sha256": pub_pem_sha256,
        "rsa_sha256_sign_b64": sig_b64,
        "rsa_sha256_sign_hex": sig_hex,
        "rsa_sha256_self_verify": True,
        "rsa_pkcs1v15_cipher_b64": base64.b64encode(pkcs1_cipher).decode("ascii"),
        "rsa_pkcs1v15_self_decrypted": pkcs1_plain,
        "rsa_oaep_sha256_cipher_b64": base64.b64encode(oaep_cipher).decode("ascii"),
        "rsa_oaep_sha256_self_decrypted": oaep_plain,
    }


def verify_cross(peer_data: dict[str, str]) -> dict[str, object]:
    """用 Python 私钥/公钥交叉验证对端（Node.js）生成的签名与密文。"""
    priv_key, pub_key = load_demo_keys()

    peer_sig = base64.b64decode(peer_data["rsa_sha256_sign_b64"])
    try:
        pkcs1_15.new(pub_key).verify(SHA256.new(SAMPLE_PLAINTEXT.encode("utf-8")), peer_sig)
        sign_valid = True
    except (ValueError, TypeError):
        sign_valid = False

    peer_pkcs1_ct = base64.b64decode(peer_data["rsa_pkcs1v15_cipher_b64"])
    pkcs1_dec = PKCS1_v1_5.new(priv_key).decrypt(peer_pkcs1_ct, sentinel=b"").decode("utf-8")

    peer_oaep_ct = base64.b64decode(peer_data["rsa_oaep_sha256_cipher_b64"])
    oaep_dec = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256).decrypt(peer_oaep_ct).decode("utf-8")

    return {
        "sign_valid": sign_valid,
        "pkcs1v15_decrypted": pkcs1_dec,
        "oaep_decrypted": oaep_dec,
    }


def main() -> None:
    if "--verify-cross" in sys.argv:
        peer = json.load(sys.stdin)
        print(json.dumps(verify_cross(peer), ensure_ascii=False))
        return

    result = run_all()
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False))
        return

    print("=== 04 非对称加密 RSA 对照（Python pycryptodome）===")
    for k, v in result.items():
        val_str = str(v)
        preview = val_str if len(val_str) <= 72 else f"{val_str[:68]}...({len(val_str)})"
        print(f"  {k:<30}: {preview}")


if __name__ == "__main__":
    main()
