"""
L3 实战案例：AES-128-CBC 请求加密 + SHA256 签名 + AES 响应解密（Python 实现）

独立自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.py

接单复用：
    可直接复制到 01_crawler_starter/spiders/ 中，配合 BaseOrderSpider / BaseAsyncOrderSpider 调用。
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# 教学演示密钥（真实接单时请从目标站点前端 JS 中逆向定位并填入）
AES_KEY = b"StudyPy2026Key16"  # 16 字节 -> AES-128
AES_IV = b"InitVector16Byte"   # 16 字节 -> CBC 初始向量
SIGN_SALT = "ORDER_LAB_SALT_2026"


def canonical_json(data: dict[str, Any]) -> str:
    """规范化 JSON 序列化（按 key 排序、无多余空格），确保 Python 与 JS 密文逐字节一致"""
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def aes_encrypt_json(
    data: dict[str, Any],
    key: bytes = AES_KEY,
    iv: bytes = AES_IV,
) -> str:
    """AES-128-CBC + PKCS7 填充加密 JSON -> 返回 Base64 密文字符串"""
    raw_bytes = canonical_json(data).encode("utf-8")
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(raw_bytes, AES.block_size))
    return base64.b64encode(encrypted).decode("utf-8")


def aes_decrypt_json(
    cipher_b64: str,
    key: bytes = AES_KEY,
    iv: bytes = AES_IV,
) -> Any:
    """Base64 解码 + AES-128-CBC 解密 + PKCS7 去填充 -> 返回原始 Python 对象"""
    cipher_bytes = base64.b64decode(cipher_b64)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plain_bytes = unpad(cipher.decrypt(cipher_bytes), AES.block_size)
    return json.loads(plain_bytes.decode("utf-8"))


def sign_request(
    encrypted_payload: str,
    timestamp: int | str,
    salt: str = SIGN_SALT,
) -> str:
    """SHA256 签名防篡改：SHA256(payload + '.' + ts + '.' + salt)"""
    raw = f"{encrypted_payload}.{timestamp}.{salt}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_signed_request(
    business_params: dict[str, Any],
    timestamp: int | None = None,
) -> dict[str, Any]:
    """一键构造发往目标接口的加密请求体：{payload, ts, sign}"""
    ts = int(timestamp if timestamp is not None else time.time())
    payload = aes_encrypt_json(business_params)
    sign = sign_request(payload, ts)
    return {"payload": payload, "ts": ts, "sign": sign}


def parse_encrypted_response(resp_json: dict[str, Any]) -> Any:
    """一键解密目标接口返回的加密 data 字段"""
    if resp_json.get("code") != 0:
        raise ValueError(f"服务端返回业务异常: code={resp_json.get('code')}, msg={resp_json.get('msg')}")
    encrypted_data = resp_json.get("data", "")
    if not isinstance(encrypted_data, str) or not encrypted_data:
        raise ValueError("响应中缺少加密 data 字段")
    return aes_decrypt_json(encrypted_data)


if __name__ == "__main__":
    sample = {"category": "python_freelance", "page": 1, "page_size": 3}
    req_body = build_signed_request(sample, timestamp=1700000000)
    recovered = aes_decrypt_json(req_body["payload"])
    assert recovered == sample, "AES 往返加解密不一致"

    print("[L3 AES-CBC | Python] 加密签名与解密模块自测 PASS")
    print(f"  明文参数 : {canonical_json(sample)}")
    print(f"  AES密文  : {req_body['payload'][:36]}... (len={len(req_body['payload'])})")
    print(f"  SHA256签 : {req_body['sign'][:32]}... (len={len(req_body['sign'])})")
