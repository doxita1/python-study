"""
闯关 22：ECDSA (P-256) ASN.1 DER (70–72B) vs IEEE P1363 (64B r||s) 格式错配

【真实接单场景】
  浏览器 Web Crypto `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ...)` 输出的是
  **定长 64 字节 IEEE P1363 格式（32B r || 32B s）**。
  新手用 Python `cryptography` 调 `priv.sign(msg, ec.ECDSA(hashes.SHA256()))` 后直接 Base64 发给接口——
  但 `cryptography` 默认输出 **70~72 字节 ASN.1 DER 编码**，服务端严格验长直接拒收 `HTTP 400 invalid_sig_format`！

【你的任务】
  修复 `buggy_sign()`，用 `decode_dss_signature(der_sig)` 拆出 `(r, s)` 并拼成定长 64 字节 `r(32B) + s(32B)`。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

CHALLENGE_ID = 22
TITLE = "ECDSA (P-256) ASN.1 DER (70-72B) vs IEEE P1363 (64B r||s)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L42_ecdsa_p256_client_sign_lab/README.md"

# 本地教学演示确定性 P-256 私钥整数（严禁用于真实生产环境）
_DEMO_PRIV = ec.derive_private_key(0x55AA1234567890ABCDEF112233445566, ec.SECP256R1())
_DEMO_PUB = _DEMO_PRIV.public_key()
SAMPLE_MESSAGE = b"POST|/api/v2/trade|page=1|ts=1700000000"

EXPECTED_SPEC: dict[str, Any] = {
    "curve": "P-256 (SECP256R1)",
    "required_sig_bytes": 64,
    "format": "IEEE P1363 raw r(32B big-endian) || s(32B big-endian)",
    "rule": "先用 utils.decode_dss_signature(der_sig) 解出 (r, s)，再转为 r.to_bytes(32, 'big') + s.to_bytes(32, 'big')。",
}

HINT = (
    "浏览器 `crypto.subtle` 的 ECDSA P-256 签名固定为 64 字节 (`r || s`)，而 Python `cryptography` 默认输出 ASN.1 DER (~70-72 字节)：\n"
    "    der_sig = priv.sign(message, ec.ECDSA(hashes.SHA256()))\n"
    "    r, s = utils.decode_dss_signature(der_sig)\n"
    "    p1363 = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')\n"
    "    return base64.b64encode(p1363).decode('ascii')"
)


def buggy_sign(message: bytes) -> str:
    """[含典型 Bug 的起手代码] 直接把 70-72 字节 ASN.1 DER 签名发给了要求 64 字节 P1363 的服务端！"""
    der_sig = _DEMO_PRIV.sign(message, ec.ECDSA(hashes.SHA256()))
    # Bug: 未转换成定长 64 字节 IEEE P1363 格式
    return base64.b64encode(der_sig).decode("ascii")


def fixed_sign(message: bytes) -> str:
    """[参考答案] 将 ASN.1 DER 转换为定长 64 字节 IEEE P1363 (r || s) 再 Base64。"""
    der_sig = _DEMO_PRIV.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    p1363 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(p1363).decode("ascii")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        sig_b64 = str(fn(SAMPLE_MESSAGE))
        raw_sig = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        return {
            "passed": False,
            "expected": "64-byte IEEE P1363 Base64",
            "actual": None,
            "diff_label": "ecdsa_p1363",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"签名生成或 Base64 解码异常: {type(exc).__name__}: {exc}",
        }

    if len(raw_sig) != 64:
        return {
            "passed": False,
            "expected": "64_bytes_p1363",
            "actual": f"{len(raw_sig)}_bytes_der",
            "diff_label": "ecdsa_sig_len",
            "error": f"HTTP 400 invalid_sig_format: 服务端要求 64 字节 P1363，收到 {len(raw_sig)} 字节（疑似直接发了 ASN.1 DER！）",
            "message": f"HTTP 400 invalid_sig_format (收到 {len(raw_sig)}B ASN.1 DER，要求 64B IEEE P1363)",
        }

    try:
        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_back = utils.encode_dss_signature(r, s)
        _DEMO_PUB.verify(der_back, SAMPLE_MESSAGE, ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        return {
            "passed": False,
            "expected": "valid P-256 signature",
            "actual": sig_b64[:24],
            "diff_label": "ecdsa_verify",
            "error": f"{type(exc).__name__}: {exc}",
            "message": "64 字节签名验签未通过",
        }

    return {
        "passed": True,
        "expected": "64B IEEE P1363 valid",
        "actual": f"64B ({sig_b64[:16]}...)",
        "diff_label": "ecdsa_p1363",
        "error": None,
        "message": f"ECDSA P-256 64 字节 IEEE P1363 转换与服务端验签 100% 通过！",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
