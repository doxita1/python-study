"""
闯关 20：localStorage 动态密钥 Hex vs UTF-8 错配（32 位 Hex 错当 AES-256 密钥）

【真实接单场景】
  用 `Storage.prototype.setItem` Hook 抓到网站初始化接口写入 `localStorage` 的动态密钥 JSON：
    `{"keyHex": "00112233445566778899aabbccddeeff", "ivHex": "ffeeddccbbaa99887766554433221100"}`
  前端用 `CryptoJS.enc.Hex.parse(ctx.keyHex)` 解成 **16 字节 AES-128 密钥**。
  新手读出 JSON 后直接 `ctx["keyHex"].encode("utf-8")`——变成了 32 字节（悄悄走 AES-256！），
  解密立刻报 `ValueError: Padding is incorrect.`！

【你的任务】
  修复 `buggy_decrypt()`，把 `localStorage` JSON 中的 `keyHex` 与 `ivHex` 用 `bytes.fromhex()` 转为 16 字节！
"""

from __future__ import annotations

import base64
import json
from typing import Any, Callable

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CHALLENGE_ID = 20
TITLE = "localStorage 动态密钥 Hex vs UTF-8 错配 (AES-128 变 AES-256)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L35_storage_stateful_key_lab/README.md"

SAMPLE_STORAGE_JSON = json.dumps(
    {
        "sessionId": "sess_demo_2026",
        "keyHex": "00112233445566778899aabbccddeeff",
        "ivHex": "ffeeddccbbaa99887766554433221100",
    },
    separators=(",", ":"),
)
EXPECTED_PLAINTEXT = '{"orders":[{"id":"SO-1001","total":520.0}],"page":1}'


def _make_cipher() -> str:
    ctx = json.loads(SAMPLE_STORAGE_JSON)
    enc = AES.new(bytes.fromhex(ctx["keyHex"]), AES.MODE_CBC, bytes.fromhex(ctx["ivHex"]))
    return base64.b64encode(enc.encrypt(pad(EXPECTED_PLAINTEXT.encode("utf-8"), 16))).decode("ascii")


SAMPLE_CIPHER_B64 = _make_cipher()

EXPECTED_SPEC: dict[str, Any] = {
    "storage_json": SAMPLE_STORAGE_JSON,
    "cipher_b64": SAMPLE_CIPHER_B64,
    "expected_plaintext": EXPECTED_PLAINTEXT,
    "rule": "localStorage 中的 32 位十六进制 keyHex / ivHex 对应 16 字节二进制，必须用 bytes.fromhex() 解码而非 .encode('utf-8')。",
}

HINT = (
    "`keyHex` 是 32 个十六进制字符，代表 **16 字节二进制密钥（AES-128）**：\n"
    "  - 错误：`ctx['keyHex'].encode('utf-8')` -> 得到 32 字节 ASCII，pycryptodome 会静默切换成 AES-256！\n"
    "  - 正确：`key = bytes.fromhex(ctx['keyHex'])`、`iv = bytes.fromhex(ctx['ivHex'])`。"
)


def buggy_decrypt(storage_json: str, cipher_b64: str) -> str:
    """[含典型 Bug 的起手代码] 把 32 位 Hex 字符串直接按 UTF-8 编码当成了 AES-256 密钥！"""
    ctx = json.loads(storage_json)
    # Bug: .encode("utf-8") 产生 32 字节（误走 AES-256）且 iv 截断前 16 个 ASCII 字符也完全错位
    key = ctx["keyHex"].encode("utf-8")
    iv = ctx["ivHex"][:16].encode("utf-8")
    raw_ct = base64.b64decode(cipher_b64)
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw_ct), AES.block_size).decode("utf-8")


def fixed_decrypt(storage_json: str, cipher_b64: str) -> str:
    """[参考答案] 使用 bytes.fromhex() 正确还原 16 字节 AES-128 密钥与 IV。"""
    ctx = json.loads(storage_json)
    key = bytes.fromhex(ctx["keyHex"])
    iv = bytes.fromhex(ctx["ivHex"])
    raw_ct = base64.b64decode(cipher_b64)
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw_ct), AES.block_size).decode("utf-8")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_STORAGE_JSON, SAMPLE_CIPHER_B64))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_PLAINTEXT,
            "actual": None,
            "diff_label": "storage_aes_plaintext",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"localStorage 动态密钥解密报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_PLAINTEXT
    return {
        "passed": passed,
        "expected": EXPECTED_PLAINTEXT,
        "actual": actual,
        "diff_label": "storage_aes_plaintext",
        "error": None,
        "message": (
            f"localStorage 16B Hex 密钥 AES-128-CBC 解密成功 ({actual[:36]}...)"
            if passed
            else "解密结果与预期明文不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decrypt:", verify(buggy_decrypt)["message"])
    print("fixed_decrypt:", verify(fixed_decrypt)["message"])
