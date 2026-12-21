"""
闯关 03：RSA encryptLong 中文 UTF-8 字节膨胀越界（ValueError: Plaintext is too long）

【真实接单场景】
  招标/采购接口要求用 1024-bit RSA 公钥分段加密查询条件 JSON。
  1024 位 RSA PKCS#1 v1.5 单块最大明文上限为 `128 - 11 = 117 字节`。
  新手写了一个按 `plaintext[i : i + 117]` 切片的循环——纯英文测试居然过了，
  一换真实中文查询词（字符数 80 < 117，但 UTF-8 字节数 > 160！）立刻炸出 `ValueError: Plaintext is too long.`！

【你的任务】
  修复 `buggy_encrypt()`，让它按 **UTF-8 字节流** 切片分段加密，支持任意长度中文 JSON。
"""

from __future__ import annotations

import base64
from typing import Any, Callable

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

CHALLENGE_ID = 3
TITLE = "RSA encryptLong 中文 UTF-8 字节膨胀越界"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L7_rsa_long_and_hybrid_lab/README.md"

# 本地教学演示用 1024-bit RSA 参数（通过数学参数构造，仅用于本地算法教学，绝非生产密钥）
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

# 刻意设计：字符数 89 (< 117)，但含大量中文导致 UTF-8 字节数达 181 (> 117)！
SAMPLE_CHINESE_JSON = (
    '{"province":"福建省","category":"公共资源工程招标采购公告",'
    '"keyword":"智慧城市信息化数据平台建设与运维服务项目",'
    '"page":1,"pageSize":20,"sign":"a1b2c3d4e5f6"}'
)

EXPECTED_SPEC: dict[str, Any] = {
    "char_length": len(SAMPLE_CHINESE_JSON),
    "utf8_byte_length": len(SAMPLE_CHINESE_JSON.encode("utf-8")),
    "rsa_max_chunk_bytes": _PRIV_KEY.size_in_bytes() - 11,
    "expected_plaintext": SAMPLE_CHINESE_JSON,
    "rule": "先将 str 编码为 raw = plaintext.encode('utf-8')，再按 max_chunk = key.size_in_bytes() - 11 切字节块分别加密，拼接裸字节后统一 Base64。",
}

HINT = (
    "中文在 UTF-8 中每个汉字占 3 字节！本例字符数只有 89 (< 117)，但 UTF-8 字节数高达 181 (> 117)。\n"
    "  正确写法：\n"
    "    raw = plaintext.encode('utf-8')\n"
    "    max_chunk = pub_key.size_in_bytes() - 11  # 1024位 = 117 字节\n"
    "    blocks = [cipher.encrypt(raw[i:i + max_chunk]) for i in range(0, len(raw), max_chunk)]\n"
    "    return base64.b64encode(b''.join(blocks)).decode('ascii')"
)


def buggy_encrypt(plaintext: str, public_key_pem: str) -> str:
    """[含典型 Bug 的起手代码] 错把字符切片当成字节切片！"""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_v1_5.new(pub_key)
    max_len = pub_key.size_in_bytes() - 11  # 117
    encrypted_parts: list[bytes] = []
    # Bug: 按 Python str 字符长度切 117，遇到中文 encode('utf-8') 后立刻超 117 字节！
    for i in range(0, len(plaintext), max_len):
        chunk_bytes = plaintext[i : i + max_len].encode("utf-8")
        encrypted_parts.append(cipher.encrypt(chunk_bytes))
    return base64.b64encode(b"".join(encrypted_parts)).decode("ascii")


def fixed_encrypt(plaintext: str, public_key_pem: str) -> str:
    """[参考答案] 先转 UTF-8 字节流再按 max_chunk 字节分块加密。"""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_v1_5.new(pub_key)
    max_chunk = pub_key.size_in_bytes() - 11
    raw_bytes = plaintext.encode("utf-8")
    encrypted_parts = [
        cipher.encrypt(raw_bytes[i : i + max_chunk])
        for i in range(0, len(raw_bytes), max_chunk)
    ]
    return base64.b64encode(b"".join(encrypted_parts)).decode("ascii")


def _server_decrypt_long(cipher_b64: str) -> str:
    raw_ct = base64.b64decode(cipher_b64)
    block_size = _PRIV_KEY.size_in_bytes()
    if len(raw_ct) == 0 or len(raw_ct) % block_size != 0:
        raise ValueError(f"密文字节长度 {len(raw_ct)} 不是 RSA 模长 {block_size} 的整数倍")
    dec = PKCS1_v1_5.new(_PRIV_KEY)
    plain_parts = [
        dec.decrypt(raw_ct[i : i + block_size], sentinel=b"")
        for i in range(0, len(raw_ct), block_size)
    ]
    return b"".join(plain_parts).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    """用服务端私钥分段解密，验证是否完整还原原始中文 JSON。"""
    try:
        cipher_b64 = str(fn(SAMPLE_CHINESE_JSON, PUBLIC_KEY_PEM))
        decrypted = _server_decrypt_long(cipher_b64)
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_CHINESE_JSON,
            "actual": None,
            "diff_label": "rsa_long_decrypted",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"RSA 分段加密/验算失败: {type(exc).__name__}: {exc}",
        }

    passed = decrypted == SAMPLE_CHINESE_JSON
    return {
        "passed": passed,
        "expected": SAMPLE_CHINESE_JSON,
        "actual": decrypted,
        "diff_label": "rsa_long_decrypted",
        "error": None,
        "message": (
            f"RSA encryptLong 中文 181 字节分段加解密成功 (2 chunks -> 256B)"
            if passed
            else "服务端解密后的明文与原中文 JSON 不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_encrypt:", verify(buggy_encrypt)["message"])
    print("fixed_encrypt:", verify(fixed_encrypt)["message"])
