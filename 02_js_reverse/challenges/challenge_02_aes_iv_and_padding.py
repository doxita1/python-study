"""
闯关 02：AES-128-CBC 密钥 Hex 解码与工作模式混用（Padding is incorrect）

【真实接单场景】
  抓包拿到接口返回的 Base64 密文，前端 JS 写着：
    const key = CryptoJS.enc.Hex.parse("31323334353637383930616263646566");
    const iv  = CryptoJS.enc.Hex.parse("61626364656631323334353637383930");
    CryptoJS.AES.decrypt(cipherB64, key, { iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 });
  新手直接把 key 字符串 `.encode("utf-8")` 喂给 `AES.new(..., AES.MODE_ECB)`，结果直接报错 `Padding is incorrect`！

【你的任务】
  修复 `buggy_decrypt()` 中的 2 处错误，使其正确解密出原始 JSON 字符串。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CHALLENGE_ID = 2
TITLE = "AES-128-CBC 密钥 Hex.parse 解码与 ECB/CBC 模式混用"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L3_aes_request_response_lab/README.md"

# 教学演示密钥与 IV（32 位 Hex 字符串 = 16 字节二进制密钥）
KEY_HEX = "31323334353637383930616263646566"
IV_HEX = "61626364656631323334353637383930"
EXPECTED_PLAINTEXT = '{"order_id":"ORD-2026-088","amount":199.5,"status":"paid"}'

# 预生成服务端标准 AES-128-CBC + PKCS7 密文（Base64）
_SAMPLE_CIPHER_B64 = base64.b64encode(
    AES.new(bytes.fromhex(KEY_HEX), AES.MODE_CBC, bytes.fromhex(IV_HEX)).encrypt(
        pad(EXPECTED_PLAINTEXT.encode("utf-8"), AES.block_size)
    )
).decode("ascii")

EXPECTED_SPEC: dict[str, Any] = {
    "cipher_b64": _SAMPLE_CIPHER_B64,
    "key_hex": KEY_HEX,
    "iv_hex": IV_HEX,
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "1) Hex 字符串密钥/IV 必须用 bytes.fromhex() 转为 16 字节；2) 使用 AES.MODE_CBC 并传入 16 字节 iv。",
}

HINT = (
    "排查 2 个高频加密坑：\n"
    "  1. `CryptoJS.enc.Hex.parse(keyHex)` 对应 Python 的 `bytes.fromhex(key_hex)`（16 字节 -> AES-128），\n"
    "     若误用 `key_hex.encode('utf-8')` 会变成 32 字节导致意外走 AES-256，必然解密失败！\n"
    "  2. 服务端用的是 `AES.MODE_CBC` + `iv = bytes.fromhex(iv_hex)`，误用 `AES.MODE_ECB` 会丢弃 IV 导致块解密出错。"
)


def buggy_decrypt(cipher_b64: str, key_hex: str, iv_hex: str) -> str:
    """[含 2 处典型 Bug 的起手代码] 请修复密钥解析与加密模式！"""
    raw_ct = base64.b64decode(cipher_b64)
    # Bug 1: 直接把 32 位 Hex 文本按 UTF-8 编码，得到了 32 字节（误走 AES-256）
    key_bytes = key_hex.encode("utf-8")
    # Bug 2: 误用了 MODE_ECB 且忽略了 iv_hex
    cipher = AES.new(key_bytes, AES.MODE_ECB)
    plain_padded = cipher.decrypt(raw_ct)
    return unpad(plain_padded, AES.block_size).decode("utf-8")


def fixed_decrypt(cipher_b64: str, key_hex: str, iv_hex: str) -> str:
    """[参考答案] 正确使用 bytes.fromhex() + AES.MODE_CBC + PKCS7 unpad。"""
    raw_ct = base64.b64decode(cipher_b64)
    key_bytes = bytes.fromhex(key_hex)
    iv_bytes = bytes.fromhex(iv_hex)
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
    plain_padded = cipher.decrypt(raw_ct)
    return unpad(plain_padded, AES.block_size).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    """验证解密结果是否与预期明文 JSON 100% 一致。"""
    try:
        actual = str(fn(_SAMPLE_CIPHER_B64, KEY_HEX, IV_HEX))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "aes_decrypted_json",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AES 解密报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "aes_decrypted_json",
        "error": None,
        "message": (
            f"AES-128-CBC 解密成功 ({actual[:36]}...)"
            if passed
            else "解密输出与预期明文不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
