"""
L52: Ed25519 确定性非对称签名（Python cryptography 实现，零额外依赖）。

使用 RFC 8032 Section 7.1 公开标准测试向量种子作为教学密钥，
与 ed25519_sign.js 产出 100% 逐字节相同的 64 字节签名，无任何 DER/P1363 格式差异。
"""

from __future__ import annotations

import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# RFC 8032 Section 7.1 Test Vector 1 公开教学种子（非真实密钥）
RFC8032_DEMO_SEED_HEX = (
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
RFC8032_EMPTY_MSG_EXPECTED_SIG = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def keypair_from_seed_hex(seed_hex: str = RFC8032_DEMO_SEED_HEX) -> dict[str, str]:
    """从 32 字节原始种子派生 PKCS#8 私钥 PEM、SPKI 公钥 PEM 及 32 字节原始公钥十六进制。"""
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")

    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key()

    private_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    public_raw_hex = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()

    return {
        "private_pem": private_pem,
        "public_pem": public_pem,
        "public_raw_hex": public_raw_hex,
    }


def sign_message_hex(message: str, private_pem: str) -> str:
    """使用 PKCS#8 PEM 私钥执行 Ed25519 确定性签名，返回 128 位十六进制（64 字节）。"""
    priv = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    return priv.sign(message.encode("utf-8")).hex()


def verify_message_hex(message: str, sig_hex: str, public_pem: str) -> bool:
    """使用 SPKI PEM 公钥校验 Ed25519 十六进制签名。"""
    pub = serialization.load_pem_public_key(public_pem.encode("ascii"))
    assert isinstance(pub, Ed25519PublicKey)
    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(sig_bytes) != 64:
        return False
    try:
        pub.verify(sig_bytes, message.encode("utf-8"))
        return True
    except InvalidSignature:
        return False


def build_canonical_string(
    method: str, path: str, timestamp: str, nonce: str, body_text: str
) -> tuple[str, str]:
    """组装规范待签串：METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(BODY)。"""
    body_sha256 = hashlib.sha256(body_text.encode("utf-8")).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_sha256}"
    return canonical, body_sha256


def sign_api_request(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    body_text: str,
    private_pem: str,
) -> dict[str, str | int]:
    """为 API 请求生成 Detached Ed25519 签名。"""
    canonical, body_sha256 = build_canonical_string(method, path, timestamp, nonce, body_text)
    sig_hex = sign_message_hex(canonical, private_pem)
    return {
        "canonical": canonical,
        "body_sha256": body_sha256,
        "signature_hex": sig_hex,
        "sig_bytes": len(sig_hex) // 2,
    }


def _self_test() -> None:
    kp = keypair_from_seed_hex(RFC8032_DEMO_SEED_HEX)
    empty_sig = sign_message_hex("", kp["private_pem"])
    assert empty_sig == RFC8032_EMPTY_MSG_EXPECTED_SIG, "RFC 8032 Vector 1 mismatch!"

    sig1 = sign_message_hex("order=5201&amount=199", kp["private_pem"])
    sig2 = sign_message_hex("order=5201&amount=199", kp["private_pem"])
    assert sig1 == sig2 and len(sig1) == 128

    ok_verify = verify_message_hex("order=5201&amount=199", sig1, kp["public_pem"])
    tamper_verify = verify_message_hex("order=5201&amount=999", sig1, kp["public_pem"])
    assert ok_verify and not tamper_verify

    print("[L52 Python Self-Test] PASS")
    print(f"  RFC 8032 Vector 1 match: true (sig_bytes={len(empty_sig) // 2})")
    print(f"  Deterministic double-sign equal: {sig1 == sig2}")
    print(f"  Verify valid={ok_verify}, tampered={tamper_verify}")


if __name__ == "__main__":
    _self_test()
