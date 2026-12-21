"""
L61: 64 位神秘哈希排坑 —— SHA3-256 / HMAC-SHA3-256 & BLAKE2s-256（Python 标准库，零依赖）。

与 Node.js 内置 crypto.createHash('sha3-256') / crypto.createHash('blake2s256')
产出 100% 逐字节相同的 64 位十六进制结果。
"""

from __future__ import annotations

import hashlib
import hmac
import json

DEMO_SHA3_SECRET = "L61#ModernHashSecret2026"


def sha3_256_hex(text: str) -> str:
    return hashlib.sha3_256(text.encode("utf-8")).hexdigest()


def hmac_sha3_256_hex(text: str, secret: str = DEMO_SHA3_SECRET) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        text.encode("utf-8"),
        hashlib.sha3_256,
    ).hexdigest()


def blake2s256_hex(text: str) -> str:
    """BLAKE2s 默认 digest_size=32 字节（64 位十六进制），等价于 Node 的 blake2s256。"""
    return hashlib.blake2s(text.encode("utf-8"), digest_size=32).hexdigest()


def bad_standard_hmac_sha256_hex(text: str, secret: str = DEMO_SHA3_SECRET) -> str:
    """反例：误用标准 HMAC-SHA256（同样是 64 位十六进制，但会被 SHA3 服务端拒绝）。"""
    return hmac.new(
        secret.encode("utf-8"),
        text.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_modern_request(
    method: str,
    path: str,
    timestamp: str,
    body_text: str,
    secret: str = DEMO_SHA3_SECRET,
) -> dict[str, str]:
    blake2_digest = blake2s256_hex(body_text)
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{blake2_digest}"
    sha3_sign = hmac_sha3_256_hex(canonical, secret)
    return {
        "blake2_digest": blake2_digest,
        "sha3_sign": sha3_sign,
        "sha3_body_hash": sha3_256_hex(body_text),
    }


def _self_test() -> None:
    assert sha3_256_hex("123456") == "d7190eb194ff9494625514b6d178c87f99c5973e28c398969d2233f2960a573e"
    assert blake2s256_hex("123456") == "ba2649757ec72ed0b9bd8b3063687767946145f13abcb38e2718fdaad6c771e0"

    body = json.dumps({"page": 1, "symbol": "黄金现货-CNY"}, ensure_ascii=False, separators=(",", ":"))
    res = sign_modern_request("POST", "/api/v1/quotes", "1760000000", body)
    bad = bad_standard_hmac_sha256_hex(f"POST\n/api/v1/quotes\n1760000000\n{res['blake2_digest']}")
    assert len(res["sha3_sign"]) == len(bad) == 64 and res["sha3_sign"] != bad

    print("[L61 Python Self-Test] PASS")
    print("  Vector '123456' SHA3-256 & BLAKE2s-256: MATCH (64 hex chars each)")
    print(f"  HMAC-SHA3-256 vs HMAC-SHA256: same len=64, values differ={res['sha3_sign'] != bad}")


if __name__ == "__main__":
    _self_test()
