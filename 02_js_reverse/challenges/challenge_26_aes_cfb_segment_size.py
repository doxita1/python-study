"""
闯关 26：AES-128-CFB 隐藏默认参数坑（pycryptodome 默认 `segment_size=8` vs CryptoJS/OpenSSL `segment_size=128`）

【真实接单场景】
  前端用 `CryptoJS.AES.encrypt(..., { mode: CryptoJS.mode.CFB })` 加密响应体，
  新手翻译成 Python `AES.new(key, AES.MODE_CFB, iv=iv)`，代码不报错却解出一整屏乱码！
  罪魁祸首：`pycryptodome` 的 `MODE_CFB` 默认 `segment_size=8`（CFB-8），而 CryptoJS / OpenSSL / Java 默认都是 **CFB-128**（`segment_size=128`）！

【你的任务】
  修复 `buggy_decrypt()`，显式传入 `segment_size=128`，让密文 100% 还原为目标 JSON 明文。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 26
TITLE = "AES-128-CFB 隐藏坑 (pycryptodome 默认 segment_size=8 vs CryptoJS segment_size=128)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md"

SAMPLE_KEY = b"cfb128_demo_key!"  # 16 bytes
SAMPLE_IV = b"cfb128_demo_iv!!"  # 16 bytes
EXPECTED_PLAINTEXT = '{"channel":"cfb128","item":"冷门对称模式排坑样本","price":299.5}'
SAMPLE_CIPHER_B64 = base64.b64encode(
    AES.new(SAMPLE_KEY, AES.MODE_CFB, iv=SAMPLE_IV, segment_size=128).encrypt(EXPECTED_PLAINTEXT.encode("utf-8"))
).decode("ascii")

EXPECTED_SPEC: dict[str, Any] = {
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "Python pycryptodome 对接 CryptoJS/OpenSSL 的 AES-CFB 必须传 `segment_size=128`！",
}

HINT = (
    "pycryptodome 的 `AES.new(key, AES.MODE_CFB, iv=iv)` 默认 `segment_size=8`（逐字节反馈），\n"
    "  与浏览器 CryptoJS / OpenSSL 的 `CFB-128`（整块 128 位反馈）从第 2 字节起完全分歧！\n"
    "  修复只需加上 1 个关键字参数：`AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)`。"
)


def buggy_decrypt(cipher_b64: str, key: bytes, iv: bytes) -> str:
    """[含典型 Bug 的起手代码] 忘记传 segment_size=128，走默认 CFB-8 解出乱码！"""
    raw = base64.b64decode(cipher_b64)
    plain_bytes = AES.new(key, AES.MODE_CFB, iv=iv).decrypt(raw)
    return plain_bytes.decode("utf-8")


def fixed_decrypt(cipher_b64: str, key: bytes, iv: bytes) -> str:
    """[参考答案] 显式指定 segment_size=128 对齐 CryptoJS.mode.CFB / OpenSSL。"""
    raw = base64.b64decode(cipher_b64)
    plain_bytes = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(raw)
    return plain_bytes.decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_CIPHER_B64, SAMPLE_KEY, SAMPLE_IV))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "aes_cfb128_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AES-CFB 解密解码失败（疑似走了默认 segment_size=8 导致乱码）: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "aes_cfb128_plaintext",
        "error": None,
        "message": (
            f"AES-128-CFB (segment_size=128) 还原成功 ({actual[:36]}...)"
            if passed
            else "AES-CFB 解密明文不匹配（请检查 segment_size=128！）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
