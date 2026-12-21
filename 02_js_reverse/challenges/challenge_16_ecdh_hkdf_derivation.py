"""
闯关 16：ECDH (P-256) 密钥协商漏走 HKDF-SHA256 派生（直接拿原始共享点当对称密钥）

【真实接单场景】
  2026 年前沿 App/Web 使用 `ECDH (P-256)` 协商共享密钥后，必须再经过 `HKDF-SHA256(shared_secret, salt, info)`
  派生出最终 32 字节对称加密密钥（既统一熵分布，又绑定业务上下文 `info`）。
  新手直接把 `client_priv.exchange(ec.ECDH(), server_pub)` 返回的原始 32 字节共享密钥拿去加密，
  和服务端 HKDF 派生密钥完全对不上，请求永远 403！

【你的任务】
  修复 `buggy_derive()`，对 ECDH 共享密钥执行 `HKDF(SHA256, length=32, salt=salt, info=info)`。
"""

from __future__ import annotations

from typing import Any, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHALLENGE_ID = 16
TITLE = "ECDH (P-256) 漏走 HKDF-SHA256 密钥派生"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L37_ecdh_chacha20_poly1305_lab/README.md"

# 本地教学演示用确定性 P-256 私钥整数（仅用于本地算法教学，绝非生产密钥）
_CLIENT_PRIV = ec.derive_private_key(0x112233445566778899AABBCCDDEEFF01, ec.SECP256R1())
_SERVER_PRIV = ec.derive_private_key(0x99887766554433221100FFEEDDCCBBAA, ec.SECP256R1())
_SERVER_PUB = _SERVER_PRIV.public_key()
_CLIENT_PUB = _CLIENT_PRIV.public_key()

HKDF_SALT = b"ecdh_demo_salt_2026"
HKDF_INFO = b"study-python:l37:session-key:v1"

# 服务端独立计算的参考派生密钥
_SERVER_SHARED = _SERVER_PRIV.exchange(ec.ECDH(), _CLIENT_PUB)
_EXPECTED_KEY_HEX = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=HKDF_SALT,
    info=HKDF_INFO,
).derive(_SERVER_SHARED).hex()

EXPECTED_SPEC: dict[str, Any] = {
    "curve": "SECP256R1 (prime256v1 / P-256)",
    "hkdf_hash": "SHA-256",
    "salt": HKDF_SALT.decode("ascii"),
    "info": HKDF_INFO.decode("ascii"),
    "expected_derived_key_hex": _EXPECTED_KEY_HEX,
    "rule": "ECDH 交换得到 shared_secret 后，必须用 HKDF(SHA256, length=32, salt=salt, info=info).derive(shared_secret) 派生最终会话密钥。",
}

HINT = (
    "ECDH 原始共享密钥（椭圆曲线点 X 坐标）通常不直接当对称密钥，前端/服务端会统一再走一层 HKDF-SHA256：\n"
    "    shared = client_priv.exchange(ec.ECDH(), server_pub)\n"
    "    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)"
)


def buggy_derive(
    client_priv: ec.EllipticCurvePrivateKey,
    server_pub: ec.EllipticCurvePublicKey,
    salt: bytes,
    info: bytes,
) -> bytes:
    """[含典型 Bug 的起手代码] 直接返回原始 ECDH shared_secret，忘了跑 HKDF-SHA256！"""
    _ = (salt, info)  # Bug: 未使用 salt 和 info 走 HKDF 派生
    return client_priv.exchange(ec.ECDH(), server_pub)


def fixed_derive(
    client_priv: ec.EllipticCurvePrivateKey,
    server_pub: ec.EllipticCurvePublicKey,
    salt: bytes,
    info: bytes,
) -> bytes:
    """[参考答案] ECDH (P-256) + HKDF-SHA256 正确派生 32 字节会话密钥。"""
    shared_secret = client_priv.exchange(ec.ECDH(), server_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(shared_secret)


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        derived = fn(_CLIENT_PRIV, _SERVER_PUB, HKDF_SALT, HKDF_INFO)
        actual_hex = derived.hex() if isinstance(derived, (bytes, bytearray)) else str(derived)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_KEY_HEX,
            "actual": None,
            "diff_label": "ecdh_hkdf_key",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"密钥派生执行异常: {type(exc).__name__}: {exc}",
        }

    passed = actual_hex == _EXPECTED_KEY_HEX
    return {
        "passed": passed,
        "expected": _EXPECTED_KEY_HEX,
        "actual": actual_hex,
        "diff_label": "ecdh_hkdf_key",
        "error": None,
        "message": (
            f"ECDH(P-256) + HKDF-SHA256 会话密钥与服务端 100% 一致 ({actual_hex[:16]}...)"
            if passed
            else "派生密钥与服务端不一致（疑似直接使用了原始 ECDH 共享密钥，漏跑 HKDF）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_derive:", verify(buggy_derive)["message"])
    print("fixed_derive:", verify(fixed_derive)["message"])
