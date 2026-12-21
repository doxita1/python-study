"""
L42 实战案例：客户端 ECDSA (P-256 / SHA-256) + ASN.1 DER <-> IEEE P1363 (64B r||s) 格式互转
Python cryptography 实现

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/ecdsa_sign.py
"""

from __future__ import annotations

import base64

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


def der_to_p1363(der_bytes: bytes, coord_size: int = 32) -> bytes:
    """将 OpenSSL / cryptography 默认输出的 ASN.1 DER (70~72B) 转为浏览器 Web Crypto 标准的 64B P1363 (r||s)"""
    r, s = decode_dss_signature(der_bytes)
    return r.to_bytes(coord_size, "big") + s.to_bytes(coord_size, "big")


def p1363_to_der(p1363_bytes: bytes, coord_size: int = 32) -> bytes:
    """将浏览器 Web Crypto 输出的 64B IEEE P1363 (r||s) 转为 Python cryptography 验签所需的 ASN.1 DER"""
    if len(p1363_bytes) != coord_size * 2:
        raise ValueError(f"IEEE P1363 签名必须严格为 {coord_size * 2} 字节，实际收到 {len(p1363_bytes)} 字节")
    r = int.from_bytes(p1363_bytes[:coord_size], "big")
    s = int.from_bytes(p1363_bytes[coord_size:], "big")
    return encode_dss_signature(r, s)


def generate_p256_keypair() -> dict[str, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_spki_b64 = base64.b64encode(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    return {"private_pem": priv_pem, "public_spki_b64": pub_spki_b64}


def sign_der_b64(message_utf8: str, private_pem: str) -> str:
    """原始 ASN.1 DER 签名（70~72B 变长，发给只认 64B P1363 的 Web Crypto 后端会被拒！）"""
    priv = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    assert isinstance(priv, ec.EllipticCurvePrivateKey)
    der_sig = priv.sign(message_utf8.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(der_sig).decode("ascii")


def sign_p1363_b64(message_utf8: str, private_pem: str) -> str:
    """转换为 64B IEEE P1363 (r||s) 签名，与 Chrome/Node crypto.subtle 100% 互通！"""
    der_bytes = base64.b64decode(sign_der_b64(message_utf8, private_pem))
    return base64.b64encode(der_to_p1363(der_bytes)).decode("ascii")


def verify_p1363_b64(message_utf8: str, sig_p1363_b64: str, public_spki_b64: str) -> bool:
    pub = serialization.load_der_public_key(base64.b64decode(public_spki_b64))
    assert isinstance(pub, ec.EllipticCurvePublicKey)
    der_sig = p1363_to_der(base64.b64decode(sig_p1363_b64))
    try:
        pub.verify(der_sig, message_utf8.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    kp = generate_p256_keypair()
    msg = '/api/v5/signed-tx|1700000000|{"page":1}'
    raw_der_b64 = sign_der_b64(msg, kp["private_pem"])
    der_len = len(base64.b64decode(raw_der_b64))
    p1363_b64 = sign_p1363_b64(msg, kp["private_pem"])
    p1363_len = len(base64.b64decode(p1363_b64))
    assert p1363_len == 64 and der_len >= 70
    assert verify_p1363_b64(msg, p1363_b64, kp["public_spki_b64"])

    print("[L42 ECDSA-P256 DER <-> P1363 | Python cryptography] 自测 PASS")
    print(f"  格式长度对比 : OpenSSL ASN.1 DER={der_len}B (变长) <-> WebCrypto P1363={p1363_len}B (固定 r||s)")
    print(f"  P1363 验签   : True | 签名预览={p1363_b64[:44]}...")
