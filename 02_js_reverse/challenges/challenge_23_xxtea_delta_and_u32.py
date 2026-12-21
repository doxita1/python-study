"""
闯关 23：非标密码 XXTEA (`0x9E3779B9`) Python 移植漏 32 位无符号掩码坑

【真实接单场景】
  老牌资讯站 / 游戏 / 政企前端常内嵌极短的 `XXTEA` 加密函数（一眼识别特征：黄金分割魔数 **`0x9E3779B9`**）。
  JS 的 `<<` / `>>>` 全部自动截断在 32 位无符号整数内，而 Python 整数永不溢出！
  新手逐行照抄 `_mx` 与 `v[p] = v[p] + mx` 忘了套 `& 0xFFFFFFFF`，打包时直接炸 `struct.error` 或算出完全错乱的密文！

【你的任务】
  修复 `buggy_xxtea_encrypt()`，在每处 32 位位移、加法和更新 `v[p]` 时套上 `& 0xFFFFFFFF`。
"""

from __future__ import annotations

import struct
from typing import Any, Callable

CHALLENGE_ID = 23
TITLE = "XXTEA (0x9E3779B9) Python 移植漏 32 位无符号掩码 (& 0xFFFFFFFF)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md"

DELTA = 0x9E3779B9
U32 = 0xFFFFFFFF

DEMO_KEY16 = b"xxtea_demo_key16"
SAMPLE_DATA = b'{"page":1,"tag":"xxtea"}'


def _to_uint32_list(data: bytes, include_len: bool) -> list[int]:
    n = len(data)
    padded_len = ((n + 3) // 4) * 4
    padded = data + b"\x00" * (padded_len - n)
    words = list(struct.unpack(f"<{padded_len // 4}I", padded))
    if include_len:
        words.append(n)
    return words


def _to_bytes(words: list[int]) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


def _ref_xxtea_encrypt(data: bytes, key16: bytes) -> bytes:
    v = _to_uint32_list(data, include_len=True)
    k = _to_uint32_list(key16, include_len=False)
    n = len(v) - 1
    z = v[n]
    total = 0
    q = 6 + 52 // (n + 1)
    while q > 0:
        q -= 1
        total = (total + DELTA) & U32
        e = (total >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            mx = ((((z >> 5) ^ ((y << 2) & U32)) + ((y >> 3) ^ ((z << 4) & U32))) & U32) ^ (
                (((total ^ y) + (k[(p & 3) ^ e] ^ z)) & U32)
            )
            v[p] = (v[p] + mx) & U32
            z = v[p]
        y = v[0]
        mx = ((((z >> 5) ^ ((y << 2) & U32)) + ((y >> 3) ^ ((z << 4) & U32))) & U32) ^ (
            (((total ^ y) + (k[(n & 3) ^ e] ^ z)) & U32)
        )
        v[n] = (v[n] + mx) & U32
        z = v[n]
    return _to_bytes(v)


_EXPECTED_HEX = _ref_xxtea_encrypt(SAMPLE_DATA, DEMO_KEY16).hex()

EXPECTED_SPEC: dict[str, Any] = {
    "magic_delta": hex(DELTA),
    "expected_cipher_hex": _EXPECTED_HEX,
    "rule": "XXTEA 所有 << 2、<< 4、sum += DELTA、mx 求和与 v[p] += mx 必须严格套用 & 0xFFFFFFFF 保持 32 位无符号溢出语义。",
}

HINT = (
    "XXTEA 核心特征是魔数 `0x9E3779B9`，在 Python 移植时每一步 32 位运算都要加 `& 0xFFFFFFFF`：\n"
    "  - `total = (total + DELTA) & 0xFFFFFFFF`\n"
    "  - `(y << 2) & 0xFFFFFFFF` 与 `(z << 4) & 0xFFFFFFFF`\n"
    "  - `v[p] = (v[p] + mx) & 0xFFFFFFFF`"
)


def buggy_xxtea_encrypt(data: bytes, key16: bytes) -> bytes:
    """[含典型 Bug 的起手代码] 照搬 JS XXTEA 公式却忘了 & 0xFFFFFFFF 32 位截断！"""
    v = _to_uint32_list(data, include_len=True)
    k = _to_uint32_list(key16, include_len=False)
    n = len(v) - 1
    z = v[n]
    total = 0
    q = 6 + 52 // (n + 1)
    while q > 0:
        q -= 1
        # Bug: 未加 & 0xFFFFFFFF，整数迅速超过 32 位上限，最终 struct.pack("<I") 报错！
        total = total + DELTA
        e = (total >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            mx = ((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (k[(p & 3) ^ e] ^ z))
            v[p] = v[p] + mx
            z = v[p]
        y = v[0]
        mx = ((z >> 5 ^ y << 2) + (y >> 3 ^ z << 4)) ^ ((total ^ y) + (k[(n & 3) ^ e] ^ z))
        v[n] = v[n] + mx
        z = v[n]
    return _to_bytes(v)


def fixed_xxtea_encrypt(data: bytes, key16: bytes) -> bytes:
    """[参考答案] 严格按 32 位无符号语义 (& 0xFFFFFFFF) 实现标准 XXTEA 加密。"""
    return _ref_xxtea_encrypt(data, key16)


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        ct = fn(SAMPLE_DATA, DEMO_KEY16)
        actual_hex = ct.hex() if isinstance(ct, (bytes, bytearray)) else str(ct)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_HEX,
            "actual": None,
            "diff_label": "xxtea_hex",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"XXTEA 加密崩溃（32位整数溢出）: {type(exc).__name__}: {exc}",
        }

    passed = actual_hex == _EXPECTED_HEX
    return {
        "passed": passed,
        "expected": _EXPECTED_HEX,
        "actual": actual_hex,
        "diff_label": "xxtea_hex",
        "error": None,
        "message": (
            f"标准 XXTEA (0x9E3779B9) 密文 100% 匹配 ({actual_hex[:20]}...)"
            if passed
            else "XXTEA 密文与标准输出不匹配"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_xxtea_encrypt:", verify(buggy_xxtea_encrypt)["message"])
    print("fixed_xxtea_encrypt:", verify(fixed_xxtea_encrypt)["message"])
