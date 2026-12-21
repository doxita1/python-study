"""
安卓逆向交互式排错闯关自动判分器（grade_android_challenges.py）

功能：
  - `--mode=buggy`    : 运行 25 道安卓/iOS 高频踩坑题的 `buggy_*` 起手代码，验证每道题准确触发预期 Bug，
                        并自动定位首个字符分叉位置（First Divergence）给出排错线索！
  - `--mode=solution` : 运行 25 道题的 `fixed_*` 参考答案（默认模式），校验 25/25 全部通过！
  - `--challenge N`   : 只运行第 N 关（1~25），适合动手改写 `buggy_*` 时反复即时验证；
  - `--show-hint`     : 显示对应关卡的排错提示与修复要点。

用法示例（Windows PowerShell）：
  .\\.venv\\Scripts\\python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=buggy
  .\\.venv\\Scripts\\python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=solution
  .\\.venv\\Scripts\\python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 21 --mode=buggy --show-hint
"""

from __future__ import annotations

import argparse
import importlib
import sys
from pathlib import Path
from typing import Any

CHALLENGE_DIR = Path(__file__).resolve().parent
if str(CHALLENGE_DIR) not in sys.path:
    sys.path.insert(0, str(CHALLENGE_DIR))

CHALLENGE_SPECS: list[tuple[int, str, str, str]] = [
    (1, "challenge_01_java_signed_byte_trap", "buggy_checksum", "fixed_checksum"),
    (2, "challenge_02_android_base64_nowrap_trap", "buggy_encode_and_sign", "fixed_encode_and_sign"),
    (3, "challenge_03_smali_jni_descriptor_trap", "buggy_descriptors", "fixed_descriptors"),
    (4, "challenge_04_okhttp_canonical_form_trap", "buggy_sign_form", "fixed_sign_form"),
    (5, "challenge_05_native_so_endian_u32_trap", "buggy_mix_u32", "fixed_mix_u32"),
    (6, "challenge_06_java_utf16_vs_utf8_len", "buggy_sign", "fixed_sign"),
    (7, "challenge_07_android_der_vs_pem_pubkey", "buggy_load_and_encrypt", "fixed_load_and_encrypt"),
    (8, "challenge_08_unidbg_jni_method_sig", "buggy_jni_sig", "fixed_jni_sig"),
    (9, "challenge_09_java_int32_overflow_hash", "buggy_java_hashcode", "fixed_java_hashcode"),
    (10, "challenge_10_xposed_classloader_and_guomi", "buggy_sm2_encrypt", "fixed_sm2_encrypt"),
    (11, "challenge_11_android_aes_gcm_tag_and_aad", "buggy_gcm_decrypt", "fixed_gcm_decrypt"),
    (12, "challenge_12_okhttp_gzip_before_vs_after_sign", "buggy_build_signed_gzip", "fixed_build_signed_gzip"),
    (13, "challenge_13_ios_cccrypt_pkcs7_and_iv", "buggy_ios_decrypt", "fixed_ios_decrypt"),
    (14, "challenge_14_kotlin_null_and_enum_serialize", "buggy_kotlin_sign", "fixed_kotlin_sign"),
    (15, "challenge_15_native_crc32_signed_int_trap", "buggy_pack_crc32_trailer", "fixed_pack_crc32_trailer"),
    (16, "challenge_16_flutter_dio_canonical_json", "buggy_flutter_sign", "fixed_flutter_sign"),
    (17, "challenge_17_android_grpc_5byte_prefix", "buggy_decode_grpc", "fixed_decode_grpc"),
    (18, "challenge_18_native_custom_b64_table", "buggy_decode_custom_b64", "fixed_decode_custom_b64"),
    (19, "challenge_19_ios_keychain_base64_and_nonce", "buggy_open_swift_sealedbox", "fixed_open_swift_sealedbox"),
    (20, "challenge_20_dex_uleb128_and_signed_shift", "buggy_ushr_mix", "fixed_ushr_mix"),
    (21, "challenge_21_hermes_and_rn_unicode_escape", "buggy_rn_sign", "fixed_rn_sign"),
    (22, "challenge_22_okhttp_clock_skew_and_nonce", "buggy_build_two_requests", "fixed_build_two_requests"),
    (23, "challenge_23_android_axml_utf8_vs_utf16", "buggy_parse_string_pool", "fixed_parse_string_pool"),
    (24, "challenge_24_java_hmac_key_charset_trap", "buggy_hmac_sign", "fixed_hmac_sign"),
    (25, "challenge_25_ios_nsdata_hex_and_url_safe", "buggy_ios_token", "fixed_ios_token"),
]


def _first_divergence(expected: str, actual: str) -> int:
    limit = min(len(expected), len(actual))
    for idx in range(limit):
        if expected[idx] != actual[idx]:
            return idx
    return limit if len(expected) != len(actual) else -1


def _preview(val: str, max_len: int = 58) -> str:
    return val if len(val) <= max_len else f"{val[: max_len - 3]}..."


def _run_one(
    cid: int,
    mod_name: str,
    buggy_attr: str,
    fixed_attr: str,
    mode: str,
    show_hint: bool,
) -> tuple[bool, str]:
    mod = importlib.import_module(mod_name)
    fn_name = buggy_attr if mode == "buggy" else fixed_attr
    fn = getattr(mod, fn_name)
    res: dict[str, Any] = mod.verify(fn)

    title = getattr(mod, "TITLE", mod_name)
    difficulty = getattr(mod, "DIFFICULTY", "入门")
    passed = bool(res.get("passed"))
    message = str(res.get("message", ""))

    if mode == "solution":
        tag = "PASS" if passed else "FAIL"
        print(f"  [{tag}] AC{cid:02d} ({difficulty}) {title}")
        print(f"         函数={fn_name} | 结果: {message}")
        if show_hint:
            print("         提示:")
            for line in mod.HINT.splitlines():
                print(f"           {line}")
        return passed, message

    # mode == "buggy"
    if passed:
        print(f"  [PASS*] AC{cid:02d} ({difficulty}) {title}")
        print(f"          你的 `{fn_name}` 已修复通过！({message})")
        return True, "user_fixed"

    print(f"  [BUG]   AC{cid:02d} ({difficulty}) {title}")
    print(f"          现象: {message}")
    exp = res.get("expected")
    act = res.get("actual")
    if isinstance(exp, str) and isinstance(act, str):
        div_idx = _first_divergence(exp, act)
        print(f"          首次分叉位置: index={div_idx} | len(expected)={len(exp)} vs len(actual)={len(act)}")
        print(f"          对比预览: expected={_preview(exp)!r} vs actual={_preview(act)!r}")
    elif res.get("error"):
        print(f"          异常线索: {res['error']}")

    if show_hint:
        print("          闯关提示:")
        for line in mod.HINT.splitlines():
            print(f"            {line}")
    return False, message


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="安卓逆向交互式排错闯关自动判分器 (AC01-AC25)")
    parser.add_argument(
        "--mode",
        choices=["solution", "buggy"],
        default="solution",
        help="solution（默认，校验 25/25 参考答案通过）| buggy（运行含 Bug 起手代码并打印分叉定位）",
    )
    parser.add_argument(
        "--challenge",
        type=int,
        choices=list(range(1, 26)),
        default=None,
        help="只运行指定关卡编号（1~25）",
    )
    parser.add_argument(
        "--show-hint",
        action="store_true",
        help="显示对应关卡的排错提示与修复要点",
    )
    args = parser.parse_args()

    targets = [spec for spec in CHALLENGE_SPECS if args.challenge is None or spec[0] == args.challenge]

    print("=" * 84)
    print(f"05_android_reverse 交互式排错闯关判分器 | 模式: {args.mode} | 关卡数: {len(targets)}")
    print("=" * 84)

    passed_count = 0
    buggy_triggered = 0

    for cid, mod_name, buggy_attr, fixed_attr in targets:
        ok, _ = _run_one(cid, mod_name, buggy_attr, fixed_attr, args.mode, args.show_hint)
        if ok:
            passed_count += 1
        else:
            buggy_triggered += 1

    print("=" * 84)
    if args.mode == "solution":
        print(f"参考答案判分汇总: {passed_count}/{len(targets)} PASS")
        if passed_count != len(targets):
            sys.exit(1)
        print("全部安卓闯关参考答案 100% 通过！闯关题库运行健康。")
    else:
        print(f"起手代码检测汇总: {buggy_triggered} 关待修复 (BUG) | {passed_count} 关已修通 (PASS*)")
        print("提示：加 `--show-hint` 查看修复要点，改完对应文件的 `buggy_*` 函数再跑一遍即可实时判分！")


if __name__ == "__main__":
    main()
