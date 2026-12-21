"""
02 — 摘要哈希与 HMAC 算法对照（Python 版）：MD5 / SHA-1 / SHA-256 / SHA-512 / HMAC

【F12 逆向一眼识别长度速查表】
  - 32 位 Hex  (16 字节) -> 90% 是 MD5（常见变体：取中间 16 位 `[8:24]` 或转大写）
  - 40 位 Hex  (20 字节) -> 90% 是 SHA-1
  - 64 位 Hex  (32 字节) -> 可能是 SHA-256、HMAC-SHA256 或国密 SM3
  - 128 位 Hex (64 字节) -> 可能是 SHA-512 或 HMAC-SHA512

【魔数识别技巧（在混淆 JS 中搜索十六进制常量）】
  - MD5    初始常量：0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
  - SHA-1  初始常量：同上 + 0xc3d2e1f0
  - SHA256 初始常量：0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/02_hash_md5_sha_hmac.py
  .venv/Scripts/python.exe 02_js_reverse/algorithms/02_hash_md5_sha_hmac.py --json
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys

SAMPLE_TEXT = "page=1&ts=1700000000&word=爬虫逆向"
SECRET_KEY = "my_hmac_secret_key_2026"
SAMPLE_PARAMS = {
    "page": 1,
    "limit": 10,
    "keyword": "python逆向",
    "ts": 1700000000,
}


def build_sorted_query(params: dict) -> str:
    """接口签名最常见套路：按键名 ASCII 升序拼接 k1=v1&k2=v2。"""
    return "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))


def run_all() -> dict[str, str]:
    msg_bytes = SAMPLE_TEXT.encode("utf-8")
    key_bytes = SECRET_KEY.encode("utf-8")

    # 1. MD5（32 位小写 / 16 位中间截取 / Base64 摘要）
    md5_digest = hashlib.md5(msg_bytes).digest()
    md5_hex_32 = md5_digest.hex()
    md5_hex_16 = md5_hex_32[8:24]
    md5_b64 = base64.b64encode(md5_digest).decode("ascii")

    # 2. SHA 家族
    sha1_hex = hashlib.sha1(msg_bytes).hexdigest()
    sha256_hex = hashlib.sha256(msg_bytes).hexdigest()
    sha512_hex = hashlib.sha512(msg_bytes).hexdigest()

    # 3. HMAC（带密钥的消息认证码）
    hmac_md5_hex = hmac.new(key_bytes, msg_bytes, hashlib.md5).hexdigest()
    hmac_sha256_raw = hmac.new(key_bytes, msg_bytes, hashlib.sha256).digest()
    hmac_sha256_hex = hmac_sha256_raw.hex()
    hmac_sha256_b64 = base64.b64encode(hmac_sha256_raw).decode("ascii")

    # 4. 商业接口高频实战套路：参数排序 + HMAC-SHA256
    sorted_payload = build_sorted_query(SAMPLE_PARAMS)
    api_sign = hmac.new(
        key_bytes, sorted_payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    return {
        "md5_hex_32": md5_hex_32,
        "md5_hex_16": md5_hex_16,
        "md5_b64": md5_b64,
        "sha1_hex": sha1_hex,
        "sha256_hex": sha256_hex,
        "sha512_hex": sha512_hex,
        "hmac_md5_hex": hmac_md5_hex,
        "hmac_sha256_hex": hmac_sha256_hex,
        "hmac_sha256_b64": hmac_sha256_b64,
        "api_sorted_payload": sorted_payload,
        "api_hmac_sha256_sign": api_sign,
    }


def main() -> None:
    result = run_all()
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False))
        return

    print("=== 02 哈希与 HMAC 对照（Python hashlib / hmac）===")
    for k, v in result.items():
        print(f"  {k:<22}: {v}")


if __name__ == "__main__":
    main()
