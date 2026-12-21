"""
安卓闯关 AC10：政务/国密 App BouncyCastle SM2 密文顺序 (`C1C3C2` vs `C1C2C3`) 与 `04` 前缀陷阱

【真实政务 / 民生 App 高频坑】
  在 Android App 里反编译 BouncyCastle 国密封装类，常见两处让新手调一下午都解不开的坑：
    1. 现代国标（GM/T 0003.4-2012）统一要求 **C1C3C2 (`mode=1`)**，
       而 `gmssl.sm2.CryptSM2` 默认 `mode=0` 是旧标准 **C1C2C3**！
    2. Android BouncyCastle 导出的非压缩公钥与密文通常带 `04` 前缀（公钥 130 位 Hex），
       但 `gmssl` 内部要求去掉公钥和密文头部的 `04`（128 位 Hex）！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 10 --mode=buggy --show-hint
"""

from __future__ import annotations

import secrets
from typing import Any, Callable

from gmssl import sm2

CHALLENGE_ID = 10
TITLE = "政务国密 App SM2 密文顺序 (C1C3C2 vs C1C2C3) 与 04 前缀处理"
DIFFICULTY = "高阶"
RELATED_LAB = "../cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md"


def _generate_ephemeral_sm2_keypair() -> tuple[str, str]:
    """运行时动态生成一对合法 SM2 教学密钥（不向仓库硬编码任何静态私钥）。"""
    helper = sm2.CryptSM2(public_key="", private_key="", mode=1)
    n_int = int(sm2.default_ecc_table["n"], 16)
    priv_int = secrets.randbelow(n_int - 2) + 1
    priv_hex = f"{priv_int:064x}"
    pub_raw_128 = helper._kg(priv_int, sm2.default_ecc_table["g"])
    return priv_hex, "04" + pub_raw_128


_SERVER_PRIV_HEX, SAMPLE_PUB_HEX_WITH_04 = _generate_ephemeral_sm2_keypair()
SAMPLE_PLAINTEXT = "gov_sm4_session_key_16B"

HINT = (
    "排查 2 个国密 SM2 (Android BouncyCastle <-> Python gmssl) 核心坑：\n"
    "  1. 传入 `gmssl.sm2.CryptSM2` 的 `public_key` 必须是 128 位 Hex：若 App 里提取的是 130 位 `04...`，必须先剥离头部 `'04'`；\n"
    "  2. 现代国标要求 `C1C3C2` 顺序，初始化 `CryptSM2` 时必须显式传 `mode=1`（gmssl 默认 `mode=0` 是旧版 C1C2C3！），\n"
    "     并且发给后端的密文按 BouncyCastle 约定在头部补 `'04'`（服务端校验 `04` 前缀后按 `mode=1` 解密）。"
)


def buggy_sm2_encrypt(pub_hex_with_04: str, plaintext: str) -> str:
    """[含 2 处典型 Bug 的起手代码] 忘记传 mode=1 (默认 C1C2C3) 且直接把 130 位 04 公钥喂给 gmssl。"""
    # Bug 1: 未剥离 04 前缀；Bug 2: 漏写 mode=1，默认为旧标准 C1C2C3 (mode=0)
    client = sm2.CryptSM2(public_key=pub_hex_with_04, private_key="", mode=0)
    ct = client.encrypt(plaintext.encode("utf-8"))
    return ct.hex()


def fixed_sm2_encrypt(pub_hex_with_04: str, plaintext: str) -> str:
    """[参考答案] 剥离公钥 04 前缀，使用国标 C1C3C2 (mode=1) 加密并附加标准 04 非压缩点前缀。"""
    pub_128 = pub_hex_with_04[2:] if pub_hex_with_04.lower().startswith("04") and len(pub_hex_with_04) == 130 else pub_hex_with_04
    client = sm2.CryptSM2(public_key=pub_128, private_key="", mode=1)
    ct = client.encrypt(plaintext.encode("utf-8"))
    return "04" + ct.hex()


def verify(fn: Callable[[str, str], str]) -> dict[str, Any]:
    server_pub_128 = SAMPLE_PUB_HEX_WITH_04[2:]
    server = sm2.CryptSM2(public_key=server_pub_128, private_key=_SERVER_PRIV_HEX, mode=1)
    try:
        ct_hex = fn(SAMPLE_PUB_HEX_WITH_04, SAMPLE_PLAINTEXT)
        if not isinstance(ct_hex, str) or not ct_hex.lower().startswith("04"):
            return {
                "passed": False,
                "expected": "04 + C1C3C2_hex",
                "actual": str(ct_hex)[:32],
                "error": None,
                "message": "SM2 密文缺少 BouncyCastle 标准 04 前缀（或采用了错误 mode=0 C1C2C3）",
            }
        decrypted = server.decrypt(bytes.fromhex(ct_hex[2:]))
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAINTEXT,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"服务端国标 C1C3C2 解密失败: {type(exc).__name__}: {exc}",
        }

    if not decrypted or decrypted.decode("utf-8", errors="replace") != SAMPLE_PLAINTEXT:
        return {
            "passed": False,
            "expected": SAMPLE_PLAINTEXT,
            "actual": repr(decrypted),
            "error": None,
            "message": "SM2 密文顺序错误（C1C2C3 vs C1C3C2），服务端解密结果不匹配",
        }
    return {
        "passed": True,
        "expected": SAMPLE_PLAINTEXT,
        "actual": SAMPLE_PLAINTEXT,
        "error": None,
        "message": f"SM2 04前缀 + 国标 C1C3C2 (mode=1) 加密与服务端解密 100% 通过",
    }
