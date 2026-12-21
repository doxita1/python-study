"""
L37 实战案例：2026 前沿现代密码套件 —— ECDH (P-256) + HKDF-SHA256 + ChaCha20-Poly1305
Python 实现（cryptography ECDH/HKDF + pycryptodome ChaCha20_Poly1305）

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/ecdh_chacha.py
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any

from Crypto.Cipher import ChaCha20_Poly1305
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HKDF_SALT = b"L37_ECDH_HKDF_SALT_2026"
HKDF_INFO = b"lab37:ecdh-p256:chacha20-poly1305:v1"
DEFAULT_AAD = "lab37:stream:v1"
TAG_BYTES = 16


def canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def generate_ecdh_keypair() -> dict[str, str]:
    """生成 P-256 (SECP256R1) 临时密钥对，导出 32B 私钥 Hex 与 65B (04...) 未压缩公钥 Hex"""
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_hex = f"{priv.private_numbers().private_value:064x}"
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    ).hex()
    return {"private_hex": priv_hex, "public_hex": pub_hex}


def derive_session_key_hex(my_private_hex: str, peer_public_hex: str) -> str:
    """ECDH 密钥协商 + RFC 5869 HKDF-SHA256 派生 32 字节会话密钥（与 Node hkdfSync 100% 一致）"""
    priv = ec.derive_private_key(int(my_private_hex, 16), ec.SECP256R1())
    peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(peer_public_hex)
    )
    shared_secret = priv.exchange(ec.ECDH(), peer_pub)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=HKDF_INFO,
    ).derive(shared_secret)
    return derived.hex()


def chacha_encrypt(
    plain_obj: dict[str, Any],
    key_hex32: str,
    nonce_hex24: str | None = None,
    aad_str: str = DEFAULT_AAD,
) -> dict[str, Any]:
    """RFC 8439 ChaCha20-Poly1305 加密：12 字节 Nonce + AAD + 尾部 16 字节 Tag 拼接后 Base64"""
    key_bytes = bytes.fromhex(key_hex32)
    nonce_bytes = bytes.fromhex(nonce_hex24) if nonce_hex24 is not None else os.urandom(12)
    if len(key_bytes) != 32:
        raise ValueError("ChaCha20-Poly1305 密钥必须为 32 字节")
    if len(nonce_bytes) != 12:
        raise ValueError("ChaCha20-Poly1305 Nonce 必须为 12 字节（24 位 Hex）")

    cipher = ChaCha20_Poly1305.new(key=key_bytes, nonce=nonce_bytes)
    cipher.update(aad_str.encode("utf-8"))
    ct, tag = cipher.encrypt_and_digest(canonical_json(plain_obj).encode("utf-8"))
    combined = ct + tag
    return {
        "nonce": nonce_bytes.hex(),
        "aad": aad_str,
        "data": base64.b64encode(combined).decode("ascii"),
        "cipher_len": len(ct),
        "tag_len": len(tag),
    }


def chacha_decrypt(
    data_b64: str,
    key_hex32: str,
    nonce_hex24: str,
    aad_str: str = DEFAULT_AAD,
) -> Any:
    """RFC 8439 ChaCha20-Poly1305 验签解密（先拆分末尾 16 字节 AuthTag）"""
    key_bytes = bytes.fromhex(key_hex32)
    nonce_bytes = bytes.fromhex(nonce_hex24)
    combined = base64.b64decode(data_b64)
    if len(combined) < TAG_BYTES:
        raise ValueError("密文长度不足 16 字节，缺少 Poly1305 Tag")

    ct, tag = combined[:-TAG_BYTES], combined[-TAG_BYTES:]
    cipher = ChaCha20_Poly1305.new(key=key_bytes, nonce=nonce_bytes)
    cipher.update(aad_str.encode("utf-8"))
    plain = cipher.decrypt_and_verify(ct, tag)
    return json.loads(plain.decode("utf-8"))


if __name__ == "__main__":
    alice = generate_ecdh_keypair()
    bob = generate_ecdh_keypair()
    key_a = derive_session_key_hex(alice["private_hex"], bob["public_hex"])
    key_b = derive_session_key_hex(bob["private_hex"], alice["public_hex"])
    assert key_a == key_b

    sample = {"page": 1, "suite": "ECDH-P256+ChaCha20-Poly1305"}
    enc = chacha_encrypt(sample, key_a, nonce_hex24="11223344556677889900aabb")
    dec = chacha_decrypt(enc["data"], key_b, enc["nonce"], enc["aad"])
    assert dec == sample

    print("[L37 ECDH-P256 + HKDF + ChaCha20-Poly1305 | Python] 自测 PASS")
    print(f"  公钥格式 : {alice['public_hex'][:26]}... (len={len(alice['public_hex'])}, 04 未压缩点)")
    print(f"  HKDF密钥 : {key_a[:32]}... (双方独立协商一致, 32B)")
    print(f"  密文封装 : nonce=12B | ct={enc['cipher_len']}B + Poly1305 tag={enc['tag_len']}B")
