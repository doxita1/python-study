"""
Android 跨语言排坑神器：Java 有符号 byte[] 互转 & 8 大安卓逆向差异自动诊断 CLI（java_byte_diff.py）

解决安卓逆向移植 Python 时最浪费时间的 8 大「代码能跑但签名死活对不上」难题：
  1. Java 有符号 `byte[] (-128..127)` 与 Python 无符号 `bytes (0..255)` 算术差异（校验和/XOR 偏移 256 倍数）；
  2. Android `Base64.DEFAULT`（含 `\\n` 换行）与 `Base64.NO_WRAP`（无换行）差异；
  3. MD5 / SHA / HMAC 十六进制大小写不一致；
  4. 同一份底层原始字节分别按 Hex 与 Base64 输出；
  5. 10 位秒级时间戳 vs 13 位 `System.currentTimeMillis()` 毫秒级时间戳；
  6. OkHttp `FormBody` 空格编成 `+` vs `urllib.parse.quote` 空格编成 `%20`；
  7. 国密 SM2 公钥/密文首部 `04` 前缀多/少 2 位；
  8. ARM64 Native SO 小端序 (`<I`) 与大端序 (`>I`) 4 字节序反转！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/java_byte_diff.py --java-bytes "-12,45,-99,0"
  .venv/Scripts/python.exe 05_android_reverse/toolkit/java_byte_diff.py --expected "ab+cd" --actual "ab%20cd"
  .venv/Scripts/python.exe 05_android_reverse/toolkit/java_byte_diff.py --self-test

Python 导入调用：
  from toolkit.java_byte_diff import java_signed_bytes_to_bytes, bytes_to_java_signed_list, diagnose_android_diff
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from typing import Any, Sequence

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
TS10_RE = re.compile(r"(?<!\d)(1\d{9})(?!\d)")
TS13_RE = re.compile(r"(?<!\d)(1\d{12})(?!\d)")
INT_RE = re.compile(r"^-?\d+$")


def java_signed_bytes_to_bytes(values: str | Sequence[int]) -> bytes:
    """
    将 Frida / Java 打印的有符号 byte 数组（如 `"-12,45,-99,0"` 或 `[-12, 45, -99, 0]`）
    无损转换为 Python `bytes`（每个字节按 `v & 0xFF` 映射到 `0..255`）。
    """
    if isinstance(values, str):
        cleaned = values.strip().strip("[]()")
        if not cleaned:
            return b""
        nums = [int(tok.strip()) for tok in re.split(r"[\s,]+", cleaned) if tok.strip()]
    else:
        nums = [int(v) for v in values]

    out = bytearray()
    for n in nums:
        if not (-128 <= n <= 255):
            raise ValueError(f"字节值超出合法范围 (-128..255): {n}")
        out.append(n & 0xFF)
    return bytes(out)


def bytes_to_java_signed_list(data: bytes) -> list[int]:
    """将 Python `bytes` 转换为 Java 有符号 `byte[]` 整数列表（`-128..127`）。"""
    return [b if b < 128 else b - 256 for b in data]


def inspect_java_bytes(values: str | Sequence[int]) -> dict[str, Any]:
    """一次输出 Java 有符号 byte[] 对应的无符号字节、Hex、Base64、UTF-8 预览与有/无符号和。"""
    raw = java_signed_bytes_to_bytes(values)
    signed = bytes_to_java_signed_list(raw)
    unsigned = list(raw)
    try:
        utf8_preview = raw.decode("utf-8")
    except UnicodeDecodeError:
        utf8_preview = "<非纯 UTF-8 二进制>"
    return {
        "length": len(raw),
        "java_signed": signed,
        "python_unsigned": unsigned,
        "has_negative_bytes": any(v < 0 for v in signed),
        "signed_sum": sum(signed),
        "unsigned_sum": sum(unsigned),
        "hex": raw.hex(),
        "base64": base64.b64encode(raw).decode("ascii"),
        "utf8_preview": utf8_preview,
    }


def _try_decode_bytes(text: str) -> tuple[str, bytes] | None:
    s = "".join(text.split())
    if not s:
        return None
    if len(s) >= 8 and len(s) % 2 == 0 and HEX_RE.match(s):
        try:
            return "hex", bytes.fromhex(s)
        except ValueError:
            pass
    if len(s) >= 8 and B64_RE.match(s):
        pad_len = (-len(s)) % 4
        if pad_len != 3:
            padded = s + ("=" * pad_len)
            try:
                raw = (
                    base64.urlsafe_b64decode(padded.encode("ascii"))
                    if ("-" in s or "_" in s)
                    else base64.b64decode(padded.encode("ascii"), validate=True)
                )
                return "base64", raw
            except Exception:
                pass
    return None


def _swap_u32_chunks_hex(hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    swapped = bytearray()
    for i in range(0, len(raw), 4):
        swapped.extend(raw[i : i + 4][::-1])
    return swapped.hex()


def diagnose_android_diff(expected: str, actual: str) -> dict[str, Any]:
    """
    自动对比 App (expected) 与本地 Python (actual) 输出，诊断 8 大安卓逆向最高频跨语言差异。
    """
    issues: list[dict[str, str]] = []
    if expected == actual:
        return {
            "equal": True,
            "first_divergence_index": -1,
            "issues": [],
            "summary": "两者完全一致（100% 匹配）！",
        }

    # 计算首分歧索引
    first_idx = 0
    for a, b in zip(expected, actual):
        if a != b:
            break
        first_idx += 1

    # 规则 1: Java 有符号 byte[] vs Python 无符号 bytes 差异
    if INT_RE.match(expected.strip()) and INT_RE.match(actual.strip()):
        e_int, a_int = int(expected.strip()), int(actual.strip())
        delta = abs(e_int - a_int)
        if delta > 0 and delta % 256 == 0:
            issues.append(
                {
                    "code": "java_signed_byte_mismatch",
                    "title": "Java 有符号 byte[] (-128..127) 与 Python 无符号 bytes (0..255) 算术偏差",
                    "fix": "在 Python 移植 Java byte 算术前，先把字节转换为有符号值 `b if b < 128 else b - 256`（或对位运算统一 `& 0xFF`）。",
                }
            )
    elif "," in expected and "," in actual:
        try:
            b1 = java_signed_bytes_to_bytes(expected)
            b2 = java_signed_bytes_to_bytes(actual)
            if b1 == b2:
                issues.append(
                    {
                        "code": "java_signed_byte_mismatch",
                        "title": "两组字节数组底层完全一致，仅表现形式为有符号 (-128..127) vs 无符号 (0..255)",
                        "fix": "使用 `java_signed_bytes_to_bytes()` 统一转为 Python `bytes` 即可 100% 对齐。",
                    }
                )
        except Exception:
            pass

    # 规则 2: Android Base64.DEFAULT (\n 换行) vs Base64.NO_WRAP
    if ("\n" in expected or "\n" in actual or "\r" in expected or "\r" in actual) and (
        "".join(expected.split()) == "".join(actual.split())
    ):
        issues.append(
            {
                "code": "android_base64_nowrap_newline",
                "title": "Android Base64.DEFAULT (含 \\n 换行) 与 Base64.NO_WRAP 冲突",
                "fix": "Python 端请用 `base64.b64encode(...)`（不要用 `encodebytes`），或在比对前去除 `\\r\\n`。",
            }
        )

    # 规则 3: Hex 大小写差异
    if expected.lower() == actual.lower() and HEX_RE.match(expected.strip()):
        issues.append(
            {
                "code": "hex_case_mismatch",
                "title": "十六进制摘要大小写不一致 (MD5 / SHA / HMAC)",
                "fix": "根据 App 实际规范统一调用 `.lower()` 或 `.upper()`。",
            }
        )

    # 规则 4: Hex vs Base64 同一份底层字节
    dec_e = _try_decode_bytes(expected)
    dec_a = _try_decode_bytes(actual)
    if dec_e and dec_a and dec_e[0] != dec_a[0] and dec_e[1] == dec_a[1]:
        issues.append(
            {
                "code": "hex_vs_base64_same_bytes",
                "title": f"底层字节完全相同，但外层编码混用了 {dec_e[0]} 与 {dec_a[0]}",
                "fix": "检查 App 是输出 `.hex()` 还是 `Base64.encodeToString(..., Base64.NO_WRAP)`。",
            }
        )

    # 规则 5: 10 位秒级 vs 13 位 System.currentTimeMillis()
    e_has_10, e_has_13 = bool(TS10_RE.search(expected)), bool(TS13_RE.search(expected))
    a_has_10, a_has_13 = bool(TS10_RE.search(actual)), bool(TS13_RE.search(actual))
    if (e_has_13 and a_has_10 and not a_has_13) or (e_has_10 and a_has_13 and not e_has_13):
        issues.append(
            {
                "code": "timestamp_sec_vs_millis",
                "title": "时间戳精度不一致（10 位秒 vs Android System.currentTimeMillis() 13 位毫秒）",
                "fix": "核对 App 传的是 `int(time.time())` 还是 `int(time.time() * 1000)`。",
            }
        )

    # 规则 6: OkHttp FormBody '+' vs '%20'
    if ("+" in expected or "%20" in expected or "+" in actual or "%20" in actual) and (
        expected.replace("+", "%20") == actual.replace("+", "%20")
    ):
        issues.append(
            {
                "code": "okhttp_form_plus_vs_percent20",
                "title": "URL 表单空格编码差异（OkHttp FormBody `+` vs `%20`）",
                "fix": "OkHttp `FormBody` 对应 Python `urllib.parse.quote_plus`（空格变 `+`），Query/JS 则常用 `quote`（空格变 `%20`）。",
            }
        )

    # 规则 7: 国密 SM2 04 前缀差异
    e_low, a_low = expected.strip().lower(), actual.strip().lower()
    if HEX_RE.match(e_low) and HEX_RE.match(a_low) and (e_low == "04" + a_low or a_low == "04" + e_low):
        issues.append(
            {
                "code": "sm2_04_prefix_mismatch",
                "title": "国密 SM2 首部 `04` 未压缩标识前缀多/少 2 位",
                "fix": "Python `gmssl` 内部不带 `04`（128 位公钥），而 Java BouncyCastle/前端常带 `04`（130 位），按需剥离或补齐 `04`。",
            }
        )

    # 规则 8: ARM64 小端序 (<I) vs 大端序 (>I) 4 字节反转
    if (
        len(e_low) == len(a_low)
        and len(e_low) >= 8
        and len(e_low) % 8 == 0
        and HEX_RE.match(e_low)
        and HEX_RE.match(a_low)
        and _swap_u32_chunks_hex(e_low) == a_low
    ):
        issues.append(
            {
                "code": "arm64_endian_swap_u32",
                "title": "ARM64 小端序 (`<I`) 与大端序 (`>I`) 4 字节序反转",
                "fix": "Android ARM64 / ARM32 Native SO 默认使用小端序，Python `struct.pack`/`unpack` 请改用 `<I` 而非 `>I`！",
            }
        )

    if not issues:
        issues.append(
            {
                "code": "general_mismatch",
                "title": f"内容从第 {first_idx} 位开始分歧（expected len={len(expected)} vs actual len={len(actual)}）",
                "fix": "建议在 Frida Hook 中打印签名前最后一步明文，确认盐值、编码或参数排序。",
            }
        )

    return {
        "equal": False,
        "first_divergence_index": first_idx,
        "issues": issues,
        "summary": "; ".join(f"[{it['code']}] {it['title']}" for it in issues),
    }


def run_self_test() -> None:
    """校验 Java 有符号 byte[] 互转与全部 8 条安卓跨语言差异诊断规则。"""
    raw = java_signed_bytes_to_bytes("[-12, 45, -99, 0]")
    assert raw == bytes([244, 45, 157, 0]) and raw.hex() == "f42d9d00"
    assert bytes_to_java_signed_list(raw) == [-12, 45, -99, 0]
    info = inspect_java_bytes("-12,45,-99,0")
    assert info["has_negative_bytes"] is True and info["signed_sum"] == -66 and info["unsigned_sum"] == 446

    cases = [
        ("1. Java 有符号 byte[] 偏差", "-66", "446", "java_signed_byte_mismatch"),
        ("2. Android Base64.DEFAULT \\n", "YWJjZGVm\nZ2hpamts\n", "YWJjZGVmZ2hpamts", "android_base64_nowrap_newline"),
        ("3. 十六进制大小写差异", "E10ADC3949BA59ABBE56E057F20F883E", "e10adc3949ba59abbe56e057f20f883e", "hex_case_mismatch"),
        ("4. Hex vs Base64 同字节", "0102030405060708", "AQIDBAUGBwg=", "hex_vs_base64_same_bytes"),
        ("5. 10位秒 vs 13位毫秒", "ts=1700000000123&p=1", "ts=1700000000&p=1", "timestamp_sec_vs_millis"),
        ("6. OkHttp FormBody + vs %20", "q=android+reverse&p=1", "q=android%20reverse&p=1", "okhttp_form_plus_vs_percent20"),
        ("7. SM2 04 前缀差异", "04a1b2c3d4e5f60708", "a1b2c3d4e5f60708", "sm2_04_prefix_mismatch"),
        ("8. ARM64 小端 vs 大端序", "78563412", "12345678", "arm64_endian_swap_u32"),
    ]

    print("=" * 78)
    print("java_byte_diff.py — Java byte[] 转换 & 8 大安卓跨语言差异诊断内置自测")
    print("=" * 78)
    print(f"  [PASS] Java byte[] 往返互转  : [-12,45,-99,0] <-> hex={info['hex']} (signed_sum={info['signed_sum']} vs unsigned={info['unsigned_sum']})")
    for label, exp, act, expected_code in cases:
        diag = diagnose_android_diff(exp, act)
        codes = [it["code"] for it in diag["issues"]]
        assert expected_code in codes, f"[{label}] 预期命中 {expected_code}，实际 {codes}"
        print(f"  [PASS] {label:<28} -> [{expected_code}]")
    print("=" * 78)
    print("java_byte_diff.py 全部 8/8 项安卓差异诊断与 byte[] 转换自测通过！")


def _normalize_argv(raw_argv: Sequence[str]) -> list[str]:
    """
    修复 Python argparse 将以 '-' 开头的负数参数（如 `--java-bytes "-12,45,-99,0"` 或 `--expected "-66"`）
    误判为新选项标志的问题：自动把 `--opt <val>` 规范化为 `--opt=<val>`。
    """
    value_opts = {"--java-bytes", "--expected", "--actual"}
    out: list[str] = []
    i = 0
    n = len(raw_argv)
    while i < n:
        tok = raw_argv[i]
        if tok in value_opts and i + 1 < n:
            out.append(f"{tok}={raw_argv[i + 1]}")
            i += 2
        else:
            out.append(tok)
            i += 1
    return out


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Android Java byte[] 互转 & 8 大跨语言差异诊断工具")
    parser.add_argument("--java-bytes", help="Java/Frida 打印的有符号字节串（如 '-12,45,-99,0'）")
    parser.add_argument("--expected", help="App/抓包预期值")
    parser.add_argument("--actual", help="Python 本地实际值")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    parser.add_argument("--self-test", action="store_true", help="运行全部 8 条规则全自动自测")
    raw_args = sys.argv[1:] if argv is None else list(argv)
    args = parser.parse_args(_normalize_argv(raw_args))

    if args.self_test:
        run_self_test()
        return

    if args.java_bytes is not None:
        res = inspect_java_bytes(args.java_bytes)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else json.dumps(res, ensure_ascii=False, indent=2))
        return

    if args.expected is not None and args.actual is not None:
        res = diagnose_android_diff(args.expected, args.actual)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"结果: {res['summary']}")
            for it in res["issues"]:
                print(f"  - [{it['code']}] {it['title']}\n    修复建议: {it['fix']}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
