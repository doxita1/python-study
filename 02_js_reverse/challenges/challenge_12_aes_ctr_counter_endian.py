"""
闯关 12：AES-128-CTR 计数器大端对齐坑（pycryptodome 传 16B IV 当 nonce 直接报错）

【真实接单场景】
  电商 H5 / 流式接口常用 `AES-128-CTR` 加密响应（流密码模式、无 PKCS7 填充，密文字节数 == 明文字节数）。
  Node.js / CryptoJS 直接把 16 字节 IV 当作大端 128 位初始计数器传入：
    `crypto.createCipheriv("aes-128-ctr", key16, iv16)`
  新手在 Python `pycryptodome` 里写成 `AES.new(key, AES.MODE_CTR, nonce=iv16)`，
  结果直接炸出 `ValueError: Length of nonce must be in range(0, 16)`（或计数器错位解出乱码）！

【你的任务】
  修复 `buggy_decrypt()`，使用 `nonce=b"", initial_value=int.from_bytes(iv16, "big")` 与 Node/CryptoJS 100% 对齐！
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 12
TITLE = "AES-128-CTR 16 字节 IV 当 nonce 传入报错与大端 Counter 对齐"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L26_jsonp_and_aes_ctr_stream_lab/README.md"

DEMO_KEY = b"ctr_secret_key16"  # 16 bytes -> AES-128
DEMO_IV16 = bytes.fromhex("00112233445566778899aabbccddeeff")  # 16 字节大端初始计数器
# 刻意设计为非 16 字节整数倍长度（53 bytes），体现 CTR 流模式无填充特性
EXPECTED_PLAINTEXT = '{"sku":"H5-998","title":"无线降噪耳机","price":299}'


def _make_ctr_ciphertext() -> str:
    cipher = AES.new(
        DEMO_KEY,
        AES.MODE_CTR,
        nonce=b"",
        initial_value=int.from_bytes(DEMO_IV16, "big"),
    )
    raw_ct = cipher.encrypt(EXPECTED_PLAINTEXT.encode("utf-8"))
    return base64.b64encode(raw_ct).decode("ascii")


SAMPLE_CIPHER_B64 = _make_ctr_ciphertext()

EXPECTED_SPEC: dict[str, Any] = {
    "cipher_b64": SAMPLE_CIPHER_B64,
    "iv16_hex": DEMO_IV16.hex(),
    "plaintext_bytes_len": len(EXPECTED_PLAINTEXT.encode("utf-8")),
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "pycryptodome 对齐 Node aes-128-ctr / CryptoJS CTR 必须传 nonce=b'' 且 initial_value=int.from_bytes(iv16, 'big')，且不需要 unpad！",
}

HINT = (
    "`pycryptodome` 的 `AES.MODE_CTR` 规定 `nonce` 长度最多 15 字节（留位给内部计数器），\n"
    "  当浏览器/Node 把整段 16 字节 IV 作为 128 位大端计数器使用时，Python 必须写：\n"
    "    cipher = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=int.from_bytes(iv16, 'big'))\n"
    "    return cipher.decrypt(raw_ct).decode('utf-8')  # CTR 模式无填充，严禁 unpad！"
)


def buggy_decrypt(cipher_b64: str, key: bytes, iv16: bytes) -> str:
    """[含典型 Bug 的起手代码] 直接把 16 字节 IV 当成 nonce 传给 AES.MODE_CTR！"""
    raw_ct = base64.b64decode(cipher_b64)
    # Bug: pycryptodome 要求 nonce 长度 < 16，直接传 16 字节 iv16 会立即抛出 ValueError！
    cipher = AES.new(key, AES.MODE_CTR, nonce=iv16)
    return cipher.decrypt(raw_ct).decode("utf-8")


def fixed_decrypt(cipher_b64: str, key: bytes, iv16: bytes) -> str:
    """[参考答案] nonce=b'' + 128 位大端 initial_value，无需 unpad 直接解码 UTF-8。"""
    raw_ct = base64.b64decode(cipher_b64)
    cipher = AES.new(
        key,
        AES.MODE_CTR,
        nonce=b"",
        initial_value=int.from_bytes(iv16, "big"),
    )
    return cipher.decrypt(raw_ct).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_CIPHER_B64, DEMO_KEY, DEMO_IV16))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "aes_ctr_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AES-CTR 解密报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "aes_ctr_plaintext",
        "error": None,
        "message": (
            f"AES-128-CTR 无填充流解密成功 ({len(actual.encode('utf-8'))}B == 密文长度)"
            if passed
            else "AES-CTR 解密结果与预期明文不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
