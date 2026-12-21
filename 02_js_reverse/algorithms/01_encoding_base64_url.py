"""
01 — 常见编码算法对照（Python 版）：Base64 / URL-Safe Base64 / 魔改码表 Base64 / Hex / URL 编码

【F12 逆向识别特征】
  1. 标准 Base64：字符集 `A-Za-z0-9+/`，长度通常为 4 的倍数，末尾常见 0~2 个 `=`；
  2. URL-Safe Base64：把 `+` 换成 `-`、`/` 换成 `_`，常去掉末尾 `=`（JWT、URL 参数高频出现）；
  3. 魔改码表 Base64：如果解码标准 Base64 乱码，优先检查源码里是否有长度为 64 的自定义字符串表；
  4. Hex（十六进制）：纯 `0-9a-f`（或大写 `A-F`），长度一定是偶数；
  5. URL 编码（百分号编码）：中文或特殊符号变成 `%E4%B8%AD...`。
     ★ 高频踩坑：JS 的 `encodeURIComponent` 不编码 `-_.!~*'()`，Python 必须传
        `urllib.parse.quote(text, safe="-_.!~*'()")` 才能与 JS 输出 100% 一致！

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/01_encoding_base64_url.py
  .venv/Scripts/python.exe 02_js_reverse/algorithms/01_encoding_base64_url.py --json
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.parse

SAMPLE_TEXT = "hello JS逆向 & Python 2026! +/=?#"
HEX_SAMPLE = "study_python_02_js_reverse"

# 教学示例：64 字符自定义码表（与 01_encoding_base64_url.js 保持一致）
STANDARD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CUSTOM_ALPHABET = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_"


def custom_base64_encode(data: bytes, alphabet: str = CUSTOM_ALPHABET) -> str:
    """用自定义 64 字符码表执行 Base64 编码（先标准编码，再做一对一字符映射）。"""
    std_b64 = base64.b64encode(data).decode("ascii")
    trans = str.maketrans(STANDARD_ALPHABET, alphabet)
    return std_b64.translate(trans)


def custom_base64_decode(encoded: str, alphabet: str = CUSTOM_ALPHABET) -> bytes:
    """用自定义 64 字符码表执行 Base64 解码。"""
    trans = str.maketrans(alphabet, STANDARD_ALPHABET)
    std_b64 = encoded.translate(trans)
    return base64.b64decode(std_b64)


def run_all() -> dict[str, str]:
    raw_bytes = SAMPLE_TEXT.encode("utf-8")

    # 1. 标准 Base64
    b64_enc = base64.b64encode(raw_bytes).decode("ascii")
    b64_dec = base64.b64decode(b64_enc).decode("utf-8")

    # 2. URL-Safe Base64（去掉末尾 '='，常见于 JWT / Token）
    b64_url_enc = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    pad = "=" * (-len(b64_url_enc) % 4)
    b64_url_dec = base64.urlsafe_b64decode(b64_url_enc + pad).decode("utf-8")

    # 3. 魔改码表 Base64
    custom_enc = custom_base64_encode(raw_bytes)
    custom_dec = custom_base64_decode(custom_enc).decode("utf-8")

    # 4. Hex 十六进制编码
    hex_enc = HEX_SAMPLE.encode("utf-8").hex()
    hex_dec = bytes.fromhex(hex_enc).decode("utf-8")

    # 5. 与 JS encodeURIComponent 100% 对齐的 URL 编码
    url_enc = urllib.parse.quote(SAMPLE_TEXT, safe="-_.!~*'()")
    url_dec = urllib.parse.unquote(url_enc)

    return {
        "base64_encode": b64_enc,
        "base64_decode": b64_dec,
        "base64_url_encode": b64_url_enc,
        "base64_url_decode": b64_url_dec,
        "custom_base64_encode": custom_enc,
        "custom_base64_decode": custom_dec,
        "hex_encode": hex_enc,
        "hex_decode": hex_dec,
        "url_encode_component": url_enc,
        "url_decode_component": url_dec,
    }


def main() -> None:
    result = run_all()
    if "--json" in sys.argv:
        print(json.dumps(result, ensure_ascii=False))
        return

    print("=== 01 编码算法对照（Python）===")
    for k, v in result.items():
        print(f"  {k:<22}: {v}")


if __name__ == "__main__":
    main()
