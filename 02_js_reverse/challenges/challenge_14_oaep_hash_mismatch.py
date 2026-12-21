"""
闯关 14：RSA-OAEP 默认 SHA-1 vs 服务端要求 SHA-256 错配（Incorrect decryption）

【真实接单场景】
  企业级信封加密中，前端用 Web Crypto `RSA-OAEP (hash: "SHA-256")` 或 Node
  `crypto.publicEncrypt({ padding: RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" })` 包装 32 字节会话密钥。
  新手在 Python 中写成 `PKCS1_OAEP.new(pub_key)` 忘了传 `hashAlgo=SHA256`——
  `pycryptodome` 静默走老掉牙的 **SHA-1**，服务端解密直接拒绝 `ValueError: Incorrect decryption.`！

【你的任务】
  修复 `buggy_encrypt()`，显式传入 `hashAlgo=SHA256` 对齐服务端 RSA-OAEP-SHA256！
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

CHALLENGE_ID = 14
TITLE = "RSA-OAEP 默认 SHA-1 与服务端 SHA-256 错配 (Incorrect decryption)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L27_envelope_oaep_gcm_lab/README.md"

# 本地教学演示 1024-bit RSA 数学参数（仅用于算法教学，绝非任何生产密钥）
_DEMO_RSA_HEX = {
    "n": (
        "b87a1f1ef81b7b532540a3387d77f3896940b171687663578bc621aa6270953f"
        "44a92e1c9773537ae5c1e11e2e5f759656649b5d4a596df04ef809f0e72f45fb"
        "80d9a8e0e52c1a970ffe841bc8f969dab9250a786800e32d1b5dcd9bee8d9544"
        "7097941181a3c5e19958e5ea125c445b6dbea8dcdc3f5de4c604348eedf31dc5"
    ),
    "e": "10001",
    "d": (
        "1aecfe9f75c26d1ce1abe18d5c6fa66b7408947749e59dbf28a9fb718d7b1c74"
        "00672784a3399ace7aef58b0530c6d72e4ce08d5a76ba7c445e8d96a9a7a27eb"
        "bbd1bb9fd1023844868f3fd710bfdfca59527207afda1e8292ea6f152f4f9cd9"
        "b3ede552970d78f9234401d3bccd3c0d6f5302b86df33f4c6c4a69dbd3afa71"
    ),
    "p": (
        "d8ea51d22321a41b09f7fe2694bba22f9a68ea735bd38f74b93169e37eda5f96"
        "55acbb3d3fd7218e08d6ea74087dd560c0db1669f6bf0e8c54c3be96c4a4b055"
    ),
    "q": (
        "d9b7847dbb12285f10d279b6abc25ba357002982f3d9877325e60682e3d406e8"
        "207ea65fc14072bc30638782d5ec69af0766136aa2bb5e46f0a1432ae79767b1"
    ),
}

_PRIV_KEY = RSA.construct(
    (
        int(_DEMO_RSA_HEX["n"], 16),
        int(_DEMO_RSA_HEX["e"], 16),
        int(_DEMO_RSA_HEX["d"], 16),
        int(_DEMO_RSA_HEX["p"], 16),
        int(_DEMO_RSA_HEX["q"], 16),
    )
)
PUBLIC_KEY_PEM = _PRIV_KEY.publickey().export_key("PEM").decode("ascii")
SAMPLE_SESSION_KEY = b"ephemeral_aes256_session_key_32b"  # 32 字节临时会话密钥

EXPECTED_SPEC: dict[str, Any] = {
    "session_key_len": len(SAMPLE_SESSION_KEY),
    "oaep_hash": "SHA-256 (MGF1-SHA256)",
    "expected_session_key_hex": SAMPLE_SESSION_KEY.hex(),
    "rule": "pycryptodome 的 PKCS1_OAEP.new(pub_key) 默认用 SHA-1，必须显式传 hashAlgo=SHA256 对齐现代 Web Crypto / Node oaepHash='sha256'。",
}

HINT = (
    "`pycryptodome` 中 `PKCS1_OAEP.new(pub_key)` 默认哈希算法是 SHA-1，\n"
    "  而现代前端 Web Crypto 与 Node 信封加密普遍使用 SHA-256！\n"
    "  只需改成：`cipher = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)`（MGF1 也会自动跟随 SHA-256）。"
)


def buggy_encrypt(secret_bytes: bytes, public_key_pem: str) -> str:
    """[含典型 Bug 的起手代码] 漏传 hashAlgo=SHA256，默认走了 SHA-1！"""
    pub_key = RSA.import_key(public_key_pem)
    # Bug: PKCS1_OAEP 默认使用 SHA-1，与服务端 SHA-256 不匹配，服务端解包必报 Incorrect decryption
    cipher = PKCS1_OAEP.new(pub_key)
    return base64.b64encode(cipher.encrypt(secret_bytes)).decode("ascii")


def fixed_encrypt(secret_bytes: bytes, public_key_pem: str) -> str:
    """[参考答案] 显式指定 hashAlgo=SHA256 对齐服务端 RSA-OAEP-SHA256。"""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)
    return base64.b64encode(cipher.encrypt(secret_bytes)).decode("ascii")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    server_dec = PKCS1_OAEP.new(_PRIV_KEY, hashAlgo=SHA256)
    try:
        cipher_b64 = str(fn(SAMPLE_SESSION_KEY, PUBLIC_KEY_PEM))
        raw_ct = base64.b64decode(cipher_b64)
        recovered = server_dec.decrypt(raw_ct)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_SESSION_KEY.hex(),
            "actual": None,
            "diff_label": "oaep_session_key",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"服务端 OAEP-SHA256 解包失败: {type(exc).__name__}: {exc}",
        }

    passed = recovered == SAMPLE_SESSION_KEY
    return {
        "passed": passed,
        "expected": SAMPLE_SESSION_KEY.hex(),
        "actual": recovered.hex(),
        "diff_label": "oaep_session_key",
        "error": None,
        "message": (
            f"RSA-OAEP-SHA256 包装 32B 会话密钥并经服务端解包 100% 还原！"
            if passed
            else "解包出的会话密钥与原文不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_encrypt:", verify(buggy_encrypt)["message"])
    print("fixed_encrypt:", verify(fixed_encrypt)["message"])
