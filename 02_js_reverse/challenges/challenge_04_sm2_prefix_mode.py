"""
闯关 04：国密 SM2 公钥 `04` 前缀与 `C1C3C2 (mode=1)` 模式不匹配

【真实接单场景】
  政务/医保/招标网站前端用 `sm-crypto` 写着：
    sm2.doEncrypt(msg, "04422c0b...", 1)  // 1 = C1C3C2，公钥带 04 前缀共 130 位 Hex
  新手改用 Python `gmssl` 复现时，直接把 130 位公钥原样传给 `CryptSM2(public_key=pub, private_key="")`
  并且忘了传 `mode=1`——结果程序不报错，但发给服务端永远解出一堆乱码或验签失败！

【你的任务】
  修复 `buggy_encrypt()` 中的 2 处经典国密坑：剥离公钥头部 `"04"` + 显式指定 `mode=1` (C1C3C2)。
"""

from __future__ import annotations

from typing import Any, Callable

from gmssl import sm2

CHALLENGE_ID = 4
TITLE = "国密 SM2 公钥 04 前缀与 C1C3C2 (mode=1) 错配"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L8_guomi_sm2_sm4_gov_lab/README.md"

# 本地教学演示 SM2 密钥对（公钥 130 位含 04 未压缩前缀；私钥 64 位 Hex；绝非生产密钥）
SM2_PUBLIC_KEY_04 = (
    "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb"
    "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8"
)
_SM2_PRIVATE_KEY = (
    "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508"
)

SAMPLE_PLAINTEXT = '{"dept":"政采中心","item":"SM2国密实测","ts":1700000000}'

EXPECTED_SPEC: dict[str, Any] = {
    "public_key_hex": SM2_PUBLIC_KEY_04,
    "cipher_mode": "C1C3C2 (gmssl mode=1, sm-crypto cipherMode=1)",
    "expected_plaintext": SAMPLE_PLAINTEXT,
    "rule": "1) gmssl 的 public_key 必须是去掉 '04' 后的 128 位 Hex；2) 必须显式传 mode=1 对齐国标 C1C3C2。",
}

HINT = (
    "排查 Python gmssl <-> 前端 sm-crypto 两大经典差异：\n"
    "  1. `sm-crypto` 公钥常带 '04' 前缀（130 位 Hex），而 `gmssl.sm2.CryptSM2` 需要去掉 '04'（128 位 Hex）：\n"
    "       clean_pub = public_key_hex[2:] if public_key_hex.lower().startswith('04') else public_key_hex\n"
    "  2. `gmssl.sm2.CryptSM2` 默认 `mode=0`（旧版 C1C2C3），必须显式指定 `mode=1`（国标 C1C3C2）！"
)


def buggy_encrypt(plaintext: str, public_key_hex: str) -> str:
    """[含 2 处典型国密坑的起手代码] 既未剥离 '04'，也用了错误的默认 mode=0！"""
    # Bug 1: 直接把 130 位带 '04' 前缀的公钥传给 gmssl
    # Bug 2: 漏传 mode=1，默认走了旧版 C1C2C3 (mode=0)
    client = sm2.CryptSM2(public_key=public_key_hex, private_key="")
    return client.encrypt(plaintext.encode("utf-8")).hex()


def fixed_encrypt(plaintext: str, public_key_hex: str) -> str:
    """[参考答案] 剥离公钥 '04' 前缀并显式使用国标 C1C3C2 (mode=1)。"""
    clean_pub = (
        public_key_hex[2:]
        if len(public_key_hex) == 130 and public_key_hex.lower().startswith("04")
        else public_key_hex
    )
    client = sm2.CryptSM2(public_key=clean_pub, private_key="", mode=1)
    return client.encrypt(plaintext.encode("utf-8")).hex()


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    """用国标 C1C3C2 (mode=1) 服务端私钥解密，验证能否完整还原原文。"""
    server = sm2.CryptSM2(
        public_key=SM2_PUBLIC_KEY_04[2:],
        private_key=_SM2_PRIVATE_KEY,
        mode=1,
    )
    try:
        cipher_hex = str(fn(SAMPLE_PLAINTEXT, SM2_PUBLIC_KEY_04)).strip()
        if cipher_hex.lower().startswith("04"):
            cipher_hex = cipher_hex[2:]
        raw_plain = server.decrypt(bytes.fromhex(cipher_hex))
        if raw_plain is None:
            return {
                "passed": False,
                "expected": SAMPLE_PLAINTEXT,
                "actual": None,
                "diff_label": "sm2_decrypted",
                "error": "服务端 mode=1 解密返回 None（C3 校验未通过或公钥错位）",
                "message": "SM2 服务端解密失败（返回 None，疑似 04 前缀或 C1C3C2 模式不匹配）",
            }
        actual_text = raw_plain.decode("utf-8", errors="replace")
    except Exception as exc:
        return {
            "passed": False,
            "expected": SAMPLE_PLAINTEXT,
            "actual": None,
            "diff_label": "sm2_decrypted",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"SM2 加解密异常: {type(exc).__name__}: {exc}",
        }

    passed = actual_text == SAMPLE_PLAINTEXT
    return {
        "passed": passed,
        "expected": SAMPLE_PLAINTEXT,
        "actual": actual_text,
        "diff_label": "sm2_decrypted",
        "error": None,
        "message": (
            "国密 SM2 (C1C3C2 mode=1) 加密并经服务端解密 100% 还原！"
            if passed
            else "服务端解密出乱码（公钥 04 前缀未剥离或 mode=0/1 错配）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_encrypt:", verify(buggy_encrypt)["message"])
    print("fixed_encrypt:", verify(fixed_encrypt)["message"])
