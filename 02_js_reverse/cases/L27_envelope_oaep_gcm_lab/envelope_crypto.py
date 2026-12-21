"""
L27 企业级信封加密（Python pycryptodome 版）：RSA-OAEP-SHA256 + AES-256-GCM 双向加解密

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/envelope_crypto.py
"""

from __future__ import annotations

import base64
import json
import os
import sys
from typing import Any

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import RSA

REQ_AAD = "L27|POST|/api/secure/orders"
RESP_AAD = "L27|RESP|/api/secure/orders"


def generate_rsa_keypair_pem(bits: int = 2048) -> tuple[str, str]:
    key = RSA.generate(bits)
    return (
        key.publickey().export_key("PEM").decode("ascii"),
        key.export_key("PEM").decode("ascii"),
    )


def rsa_oaep_encrypt(raw_bytes: bytes, public_key_pem: str, *, use_sha1: bool = False) -> str:
    """
    RSA-OAEP 加密（默认显式指定 SHA-256，与 Node `oaepHash: 'sha256'` 完全互通）。
    坑点提示：pycryptodome 的 `PKCS1_OAEP.new(key)` 不传 `hashAlgo` 时默认用 SHA-1！
    """
    pub = RSA.import_key(public_key_pem)
    hash_mod = SHA1 if use_sha1 else SHA256
    cipher = PKCS1_OAEP.new(pub, hashAlgo=hash_mod)
    return base64.b64encode(cipher.encrypt(raw_bytes)).decode("ascii")


def rsa_oaep_sha256_decrypt(cipher_b64: str, private_key_pem: str) -> bytes:
    priv = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(priv, hashAlgo=SHA256)
    return cipher.decrypt(base64.b64decode(cipher_b64))


def aes256_gcm_encrypt(obj: dict[str, Any], session_key: bytes, iv: bytes, aad: str) -> str:
    """AES-256-GCM 加密并按 WebCrypto/Node 约定把 16 字节 AuthTag 拼在密文末尾。"""
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(session_key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad.encode("utf-8"))
    ct, tag = cipher.encrypt_and_digest(plain)
    return base64.b64encode(ct + tag).decode("ascii")


def aes256_gcm_decrypt(cipher_with_tag_b64: str, session_key: bytes, iv: bytes, aad: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_with_tag_b64)
    if len(raw) < 16:
        raise ValueError("AES-GCM 密文长度不足 16 字节 AuthTag")
    ct, tag = raw[:-16], raw[-16:]
    decipher = AES.new(session_key, AES.MODE_GCM, nonce=iv)
    decipher.update(aad.encode("utf-8"))
    plain = decipher.decrypt_and_verify(ct, tag)
    return json.loads(plain.decode("utf-8"))


def build_envelope_request(
    payload_obj: dict[str, Any],
    public_key_pem: str,
    *,
    session_key: bytes | None = None,
    iv: bytes | None = None,
    use_sha1_bug: bool = False,
) -> dict[str, Any]:
    key_bytes = session_key if session_key is not None else os.urandom(32)
    iv_bytes = iv if iv is not None else os.urandom(12)
    enc_key = rsa_oaep_encrypt(key_bytes, public_key_pem, use_sha1=use_sha1_bug)
    cipher_b64 = aes256_gcm_encrypt(payload_obj, key_bytes, iv_bytes, REQ_AAD)
    return {
        "body": {
            "encKey": enc_key,
            "iv": base64.b64encode(iv_bytes).decode("ascii"),
            "aad": REQ_AAD,
            "cipher": cipher_b64,
        },
        "sessionKeyHex": key_bytes.hex(),
    }


def decrypt_envelope_response(resp_obj: dict[str, Any], session_key_hex: str) -> dict[str, Any]:
    key_bytes = bytes.fromhex(session_key_hex)
    iv_bytes = base64.b64decode(resp_obj["iv"])
    aad = str(resp_obj.get("aad") or RESP_AAD)
    return aes256_gcm_decrypt(resp_obj["cipher"], key_bytes, iv_bytes, aad)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    pub_pem, priv_pem = generate_rsa_keypair_pem(2048)
    sample = {"page": 1, "category": "enterprise_orders", "ts": 1700000000}
    built = build_envelope_request(sample, pub_pem)
    unwrapped = rsa_oaep_sha256_decrypt(built["body"]["encKey"], priv_pem)
    decoded = aes256_gcm_decrypt(
        built["body"]["cipher"],
        unwrapped,
        base64.b64decode(built["body"]["iv"]),
        built["body"]["aad"],
    )
    assert decoded == sample
    print("[L27 envelope_crypto.py] Python RSA-OAEP-SHA256 + AES-256-GCM 自测 PASS")
    print(f"  encKey len={len(built['body']['encKey'])} | 往返解密 category={decoded['category']} -> OK")
