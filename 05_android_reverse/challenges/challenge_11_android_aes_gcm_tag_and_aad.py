"""
安卓闯关 AC11：Java `AES/GCM/NoPadding` 忘记切分尾部 16B AuthTag 与漏传 AAD 陷阱

【真实现代 Kotlin/Java App 高频坑】
  Android 端使用 `Cipher.getInstance("AES/GCM/NoPadding")` 加密时：
    - `cipher.updateAAD(aad)` 绑定了额外认证数据（如 `"dev01|page=2"`）；
    - `cipher.doFinal(plain)` 返回的单个字节数组 = `密文 || 16字节 AuthTag`（AuthTag 紧贴在末尾！）。

  新手移植到 Python `pycryptodome` 时踩了两个经典坑：
    1. 直接把整个 `raw_bytes` 传给 `cipher.decrypt(raw_bytes)`，忘记把最后 16 字节切出来作为 `tag`；
    2. 漏调 `cipher.update(aad)` 绑定 AAD，导致 `decrypt_and_verify` 必抛 `MAC check failed`（或明文末尾多出 16 字节乱码！）

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 11 --mode=buggy --show-hint
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import AES

CHALLENGE_ID = 11
TITLE = "Java AES/GCM/NoPadding 尾部 16B AuthTag 切分与 AAD 认证陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md"

KEY32 = b"AndroidGcmChallengeKey_32Bytes!!"
IV12 = b"GcmNonce12By"
AAD = b"device=pixel6|page=2"
SAMPLE_PLAIN = '{"ok":true,"title":"Kotlin GCM 实战样本"}'


def _make_java_gcm_blob() -> str:
    c = AES.new(KEY32, AES.MODE_GCM, nonce=IV12)
    c.update(AAD)
    ct, tag = c.encrypt_and_digest(SAMPLE_PLAIN.encode("utf-8"))
    # Java Cipher.doFinal() 默认返回 ct || tag16
    return base64.b64encode(ct + tag).decode("ascii")


SAMPLE_ENC_B64 = _make_java_gcm_blob()

HINT = (
    "排查 2 个 Android `AES/GCM/NoPadding` 移植铁律：\n"
    "  1. Java `doFinal()` 把 128-bit (16 字节) AuthTag 拼在密文末尾，Python 必须先切分：`ct, tag = raw[:-16], raw[-16:]`；\n"
    "  2. 必须在 `decrypt_and_verify(ct, tag)` 之前调用 `cipher.update(aad)` 绑定相同的 AAD 字节流！"
)


def buggy_gcm_decrypt(enc_b64: str, key32: bytes, iv12: bytes, aad: bytes) -> str:
    """[含 2 处 Bug 起手代码] 未切分尾部 16B AuthTag 且漏传 AAD。"""
    raw = base64.b64decode(enc_b64.encode("ascii"))
    cipher = AES.new(key32, AES.MODE_GCM, nonce=iv12)
    # Bug 1: 漏调 cipher.update(aad)；Bug 2: 直接 decrypt(raw) 把 16B Tag 也当密文解了（乱码+未验真）
    return cipher.decrypt(raw).decode("utf-8", errors="replace")


def fixed_gcm_decrypt(enc_b64: str, key32: bytes, iv12: bytes, aad: bytes) -> str:
    """[参考答案] 切分尾部 16B AuthTag + 绑定 AAD 并调用 decrypt_and_verify。"""
    raw = base64.b64decode(enc_b64.encode("ascii"))
    ct, tag = raw[:-16], raw[-16:]
    cipher = AES.new(key32, AES.MODE_GCM, nonce=iv12)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


def verify(fn: Callable[[str, bytes, bytes, bytes], str]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_ENC_B64, KEY32, IV12, AAD)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"AES-GCM 解密抛出异常: {type(exc).__name__}: {exc}",
        }

    if actual != SAMPLE_PLAIN:
        return {
            "passed": False,
            "expected": SAMPLE_PLAIN,
            "actual": actual,
            "error": None,
            "message": "解密结果尾部多出 16 字节 AuthTag 乱码或未校验 AAD",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAIN,
        "actual": actual,
        "error": None,
        "message": "AES-256-GCM 尾部 16B AuthTag 切分与 AAD 认证 100% 通过",
    }
