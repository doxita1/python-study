"""
安卓闯关 AC07：Android `assets/*.der` 二进制 X.509 公钥直接 `.decode("utf-8")` 崩溃陷阱

【真实金融/招标 App 高频坑】
  反编译 APK 后，从 `assets/server_pub.der` 提取出了后端 RSA 公钥文件。
  新手习惯按 Web 端 PEM 文本的思路写 `pub_bytes.decode("utf-8")`，结果立刻抛出
  `UnicodeDecodeError: 'utf-8' codec can't decode byte 0x81 in position 1`！
  因为 `.der` 是原生 ASN.1 二进制编码（首字节 `0x30`），根本不是 UTF-8 文本，
  直接把原始 `bytes` 交给 `Crypto.PublicKey.RSA.import_key(der_bytes)` 即可！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 7 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

CHALLENGE_ID = 7
TITLE = "Android assets/*.der 二进制 X.509 公钥 vs PEM 文本解码陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A10_android_rsa_encrypt_long_and_keystore_lab/README.md"

# 运行时动态生成临时教学密钥对（不向仓库硬编码任何静态私钥）
_EPHEMERAL_RSA = RSA.generate(1024)
SAMPLE_PUB_DER: bytes = _EPHEMERAL_RSA.publickey().export_key("DER")
SAMPLE_PLAIN = "android_der_rsa_order_2026"

HINT = (
    "排查要点：\n"
    "  1. Android `assets/*.der` 是 ASN.1 DER **二进制字节流**（通常以 `0x30 0x81` 或 `0x30 0x82` 开头），\n"
    "     绝对不能调用 `.decode('utf-8')` 当成 `-----BEGIN PUBLIC KEY-----` PEM 文本处理！\n"
    "  2. 修复方法：直接把原始二进制 `bytes` 传入 `RSA.import_key(pub_der_bytes)`，\n"
    "     再用 `PKCS1_v1_5.new(pub_key).encrypt(plain.encode('utf-8'))` 完成加密。"
)


def buggy_load_and_encrypt(pub_der: bytes, plaintext: str) -> str:
    """[含 Bug 起手代码] 误把二进制 DER 公钥当 UTF-8 PEM 文本 decode，直接触发 UnicodeDecodeError。"""
    pem_text = pub_der.decode("utf-8")  # Bug: DER 是二进制文件，decode("utf-8") 必然崩溃！
    pub_key = RSA.import_key(pem_text)
    cipher = PKCS1_v1_5.new(pub_key)
    return base64.b64encode(cipher.encrypt(plaintext.encode("utf-8"))).decode("ascii")


def fixed_load_and_encrypt(pub_der: bytes, plaintext: str) -> str:
    """[参考答案] 直接将原始 DER 字节流交给 RSA.import_key() 并用 PKCS1_v1_5 加密。"""
    pub_key = RSA.import_key(pub_der)
    cipher = PKCS1_v1_5.new(pub_key)
    return base64.b64encode(cipher.encrypt(plaintext.encode("utf-8"))).decode("ascii")


def verify(fn: Callable[[bytes, str], str]) -> dict[str, Any]:
    try:
        cipher_b64 = fn(SAMPLE_PUB_DER, SAMPLE_PLAIN)
        raw_ct = base64.b64decode(cipher_b64.encode("ascii"))
        dec = PKCS1_v1_5.new(_EPHEMERAL_RSA).decrypt(raw_ct, None)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"加载 DER 公钥或加密失败: {type(exc).__name__}: {exc}",
        }

    if dec is None or dec.decode("utf-8", errors="replace") != SAMPLE_PLAIN:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": repr(dec),
            "error": None,
            "message": "RSA 私钥解密后的明文与预期不一致",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAIN,
        "actual": SAMPLE_PLAIN,
        "error": None,
        "message": f"二进制 DER 公钥 ({len(SAMPLE_PUB_DER)}B) 加载加密与私钥解密验证 100% 通过",
    }
