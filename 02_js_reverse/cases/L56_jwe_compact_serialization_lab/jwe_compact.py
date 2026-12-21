"""
L56: RFC 7516 JWE Compact Serialization（5 段式密文令牌）Python 实现（pycryptodome）。

算法组合：
- Key Management: alg = "RSA-OAEP-256"（RSA-2048 OAEP + SHA-256 + MGF1-SHA-256）
- Content Encryption: enc = "A256GCM"（AES-256-GCM，12 字节 IV，16 字节 Tag）
- AAD: ASCII(Base64URL(protected_header)) —— 篡改第 1 段头部的任何 1 字节都会令 GCM MAC 校验失败！
"""

from __future__ import annotations

import base64
import json
import secrets
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    pad_len = (-len(text)) % 4
    return base64.urlsafe_b64decode(text + ("=" * pad_len))


def int_to_b64url(val: int) -> str:
    byte_len = max(1, (val.bit_length() + 7) // 8)
    return b64url_encode(val.to_bytes(byte_len, "big"))


def b64url_to_int(text: str) -> int:
    return int.from_bytes(b64url_decode(text), "big")


def generate_rsa_jwk_pair(kid: str = "demo-rsa-2026") -> dict:
    """生成临时 2048-bit RSA 密钥对（内存中运行，不落盘，不硬编码私钥）。"""
    key = RSA.generate(2048)
    pub = key.publickey()
    jwk_pub = {
        "kty": "RSA",
        "kid": kid,
        "alg": "RSA-OAEP-256",
        "use": "enc",
        "n": int_to_b64url(pub.n),
        "e": int_to_b64url(pub.e),
    }
    return {
        "kid": kid,
        "jwk_public": jwk_pub,
        "public_pem": pub.export_key(format="PEM").decode("ascii"),
        "private_pem": key.export_key(format="PEM", pkcs=8).decode("ascii"),
    }


def load_rsa_public_key(pub_input: dict | str) -> RSA.RsaKey:
    """支持标准 RFC 7517 JWK 字典或 PEM 公钥字符串。"""
    if isinstance(pub_input, str):
        return RSA.import_key(pub_input)
    n = b64url_to_int(pub_input["n"])
    e = b64url_to_int(pub_input["e"])
    return RSA.construct((n, e))


def encrypt_jwe_compact(
    plaintext_utf8: str,
    pub_input: dict | str,
    kid: str = "demo-rsa-2026",
) -> str:
    """按 RFC 7516 生成 5 段式 JWE Compact 字符串。"""
    rsa_pub = load_rsa_public_key(pub_input)
    protected_header = {
        "alg": "RSA-OAEP-256",
        "enc": "A256GCM",
        "kid": kid,
    }
    protected_json = json.dumps(protected_header, separators=(",", ":")).encode("utf-8")
    protected_b64 = b64url_encode(protected_json)
    aad = protected_b64.encode("ascii")

    # 1. 随机 32 字节 CEK 与 12 字节 GCM IV
    cek = secrets.token_bytes(32)
    iv = secrets.token_bytes(12)

    # 2. RSA-OAEP-256（hashAlgo=SHA256 默认配套 MGF1-SHA256）加密 CEK
    rsa_cipher = PKCS1_OAEP.new(rsa_pub, hashAlgo=SHA256)
    encrypted_cek = rsa_cipher.encrypt(cek)

    # 3. AES-256-GCM 加密载荷并绑定 protected_b64 作为 AAD
    aes_cipher = AES.new(cek, AES.MODE_GCM, nonce=iv)
    aes_cipher.update(aad)
    ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext_utf8.encode("utf-8"))

    return ".".join(
        [
            protected_b64,
            b64url_encode(encrypted_cek),
            b64url_encode(iv),
            b64url_encode(ciphertext),
            b64url_encode(tag),
        ]
    )


class JweFormatError(ValueError):
    pass


class JweAadError(ValueError):
    pass


def decrypt_jwe_compact(jwe_token: str, private_pem: str) -> tuple[dict, str]:
    """按 RFC 7516 解密 5 段式 JWE 并严格验证 Protected Header AAD 与 GCM Tag。"""
    parts = jwe_token.split(".")
    if len(parts) != 5:
        raise JweFormatError(f"Expected 5 JWE segments, got {len(parts)}")

    protected_b64, enc_cek_b64, iv_b64, ct_b64, tag_b64 = parts
    try:
        header = json.loads(b64url_decode(protected_b64).decode("utf-8"))
    except Exception as exc:
        raise JweFormatError("Malformed protected header") from exc

    if header.get("alg") != "RSA-OAEP-256" or header.get("enc") != "A256GCM":
        raise JweFormatError(f"Unsupported JWE alg/enc: {header.get('alg')}/{header.get('enc')}")

    rsa_priv = RSA.import_key(private_pem)
    rsa_cipher = PKCS1_OAEP.new(rsa_priv, hashAlgo=SHA256)
    try:
        cek = rsa_cipher.decrypt(b64url_decode(enc_cek_b64))
    except ValueError as exc:
        raise JweAadError("RSA-OAEP-256 CEK unwrap failed") from exc

    iv = b64url_decode(iv_b64)
    ciphertext = b64url_decode(ct_b64)
    tag = b64url_decode(tag_b64)
    aad = protected_b64.encode("ascii")

    aes_cipher = AES.new(cek, AES.MODE_GCM, nonce=iv)
    aes_cipher.update(aad)
    try:
        plaintext_bytes = aes_cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise JweAadError("AES-256-GCM AAD or AuthTag verification failed") from exc

    return header, plaintext_bytes.decode("utf-8")


def _self_test() -> None:
    kp = generate_rsa_jwk_pair()
    sample = json.dumps({"page": 1, "product": "RFC7516-五段式JWE测试", "price": 299.0}, ensure_ascii=False, separators=(",", ":"))
    jwe = encrypt_jwe_compact(sample, kp["jwk_public"], kp["kid"])
    parts = jwe.split(".")
    assert len(parts) == 5

    header, plain = decrypt_jwe_compact(jwe, kp["private_pem"])
    assert plain == sample and header["alg"] == "RSA-OAEP-256"

    # 篡改第 1 段 Protected Header -> 必然破坏 AAD 校验
    bad_hdr = b64url_encode(json.dumps({"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "tampered"}, separators=(",", ":")).encode("utf-8"))
    tampered = ".".join([bad_hdr, *parts[1:]])
    try:
        decrypt_jwe_compact(tampered, kp["private_pem"])
        raise AssertionError("Tampered JWE header must fail AAD verification!")
    except JweAadError:
        pass

    print("[L56 Python Self-Test] PASS")
    print(f"  JWE compact segments={len(parts)} | alg={header['alg']} | enc={header['enc']}")
    print("  Round-trip encrypt/decrypt: OK | Tampered protected header AAD check: BLOCKED")


if __name__ == "__main__":
    _self_test()
