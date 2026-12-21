"""
JS 逆向交互式排错闯关自动判分器（grade_challenges.py）

功能：
  - `--mode=buggy`    : 运行 30 道题的 `buggy_*` 起手代码，验证每道题确实按设计触发真实 Bug，
                        并自动调用 `toolkit/diff_debugger.py` 打印直观诊断提示！
  - `--mode=solution` : 运行 30 道题的 `fixed_*` 参考答案（默认模式），校验 30/30 全部通过！
  - `--challenge N`   : 只运行第 N 关（1~30），适合自己改代码时反复调试；
  - `--show-hint`     : 显示对应关卡的排错提示与修复要点。

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=buggy
  .venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=solution
  .venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --challenge 1 --mode=buggy --show-hint
"""

from __future__ import annotations

import argparse
import importlib
import sys
from pathlib import Path
from typing import Any

CHALLENGE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CHALLENGE_DIR.parent
for p in (str(MODULE_ROOT), str(CHALLENGE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from toolkit.diff_debugger import diagnose_diff  # noqa: E402

CHALLENGE_SPECS: list[tuple[int, str, str, str]] = [
    (1, "challenge_01_timestamp_and_json", "buggy_sign", "fixed_sign"),
    (2, "challenge_02_aes_iv_and_padding", "buggy_decrypt", "fixed_decrypt"),
    (3, "challenge_03_rsa_utf8_chunk", "buggy_encrypt", "fixed_encrypt"),
    (4, "challenge_04_sm2_prefix_mode", "buggy_encrypt", "fixed_encrypt"),
    (5, "challenge_05_webpack_this_binding", "buggy_sign", "fixed_sign"),
    (6, "challenge_06_aes_gcm_tag_split", "buggy_decrypt", "fixed_decrypt"),
    (7, "challenge_07_gzip_order_and_magic", "buggy_parse", "fixed_parse"),
    (8, "challenge_08_canonical_query_encoding", "buggy_sign", "fixed_sign"),
    (9, "challenge_09_js_int32_bitwise_trap", "buggy_hash", "fixed_hash"),
    (10, "challenge_10_async_promise_and_nonce", "buggy_fetch_two_pages", "fixed_fetch_two_pages"),
    (11, "challenge_11_clock_skew_and_window", "buggy_sign", "fixed_sign"),
    (12, "challenge_12_aes_ctr_counter_endian", "buggy_decrypt", "fixed_decrypt"),
    (13, "challenge_13_jsonp_unsafe_slice", "buggy_extract", "fixed_extract"),
    (14, "challenge_14_oaep_hash_mismatch", "buggy_encrypt", "fixed_encrypt"),
    (15, "challenge_15_msgpack_and_binary_sign", "buggy_sign", "fixed_sign"),
    (16, "challenge_16_ecdh_hkdf_derivation", "buggy_derive", "fixed_derive"),
    (17, "challenge_17_chacha20_nonce_length", "buggy_decrypt", "fixed_decrypt"),
    (18, "challenge_18_vite_esm_require_error", "buggy_sign", "fixed_sign"),
    (19, "challenge_19_cursor_tamper_and_dedup", "buggy_prepare_and_merge", "fixed_prepare_and_merge"),
    (20, "challenge_20_storage_key_hex_vs_utf8", "buggy_decrypt", "fixed_decrypt"),
    (21, "challenge_21_sigv4_header_order", "buggy_sign", "fixed_sign"),
    (22, "challenge_22_ecdsa_der_vs_p1363", "buggy_sign", "fixed_sign"),
    (23, "challenge_23_xxtea_delta_and_u32", "buggy_xxtea_encrypt", "fixed_xxtea_encrypt"),
    (24, "challenge_24_grpc_web_frame_header", "buggy_decode", "fixed_decode"),
    (25, "challenge_25_crc32_signed_negative", "buggy_crc32_hex", "fixed_crc32_hex"),
    (26, "challenge_26_aes_cfb_segment_size", "buggy_decrypt", "fixed_decrypt"),
    (27, "challenge_27_pkce_base64url_padding", "buggy_code_challenge", "fixed_code_challenge"),
    (28, "challenge_28_protobuf_zigzag_signed", "buggy_decode_sint32", "fixed_decode_sint32"),
    (29, "challenge_29_jwe_aad_protected_header", "buggy_decrypt_jwe", "fixed_decrypt_jwe"),
    (30, "challenge_30_nested_json_canonical_sort", "buggy_sign", "fixed_sign"),
]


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
        print(f"  [{tag}] C{cid:02d} ({difficulty}) {title}")
        print(f"         函数={fn_name} | 结果: {message}")
        if not passed and res.get("expected") and res.get("actual"):
            diag = diagnose_diff(res["expected"], res["actual"], label=res.get("diff_label", "output"))
            if diag["issues"]:
                top = diag["issues"][0]
                print(f"         Diff诊断: [{top['code']}] {top['title']}")
        if show_hint:
            print(f"         提示:\n           " + mod.HINT.replace("\n", "\n           "))
        return passed, message

    # mode == "buggy": 期望起手代码触发预期 Bug（即 passed == False），同时调用 diff_debugger 展示线索
    if passed:
        print(f"  [PASS*] C{cid:02d} ({difficulty}) {title}")
        print(f"          你的 `{fn_name}` 已修复通过！({message})")
        return True, "user_fixed"

    print(f"  [BUG]   C{cid:02d} ({difficulty}) {title}")
    print(f"          现象: {message}")

    exp = res.get("expected")
    act = res.get("actual")
    if isinstance(exp, str) and isinstance(act, str):
        diag = diagnose_diff(exp, act, label=res.get("diff_label", "output"))
        codes = ", ".join(f"[{i['code']}] {i['title']}" for i in diag["issues"][:2])
        idx = diag["first_divergence"]["index"] if diag["first_divergence"] else -1
        print(f"          Diff助手自动诊断 (index={idx}): {codes}")
        exp_p = exp if len(exp) <= 56 else f"{exp[:53]}..."
        act_p = act if len(act) <= 56 else f"{act[:53]}..."
        print(f"          对比预览: expected={exp_p!r} vs actual={act_p!r}")
    elif res.get("error"):
        print(f"          异常线索: {res['error']}")

    if show_hint:
        print("          闯关提示:")
        for line in mod.HINT.splitlines():
            print(f"            {line}")
    return False, message


def main() -> None:
    parser = argparse.ArgumentParser(description="JS 逆向交互式排错闯关自动判分器")
    parser.add_argument(
        "--mode",
        choices=["solution", "buggy"],
        default="solution",
        help="solution（默认，校验参考答案 5/5 通过）| buggy（运行含 Bug 起手代码并显示 Diff 诊断）",
    )
    parser.add_argument(
        "--challenge",
        type=int,
        choices=list(range(1, 31)),
        default=None,
        help="只运行指定关卡编号（1~30）",
    )
    parser.add_argument(
        "--show-hint",
        action="store_true",
        help="显示关卡排错提示与修复要点",
    )
    args = parser.parse_args()

    targets = [
        spec for spec in CHALLENGE_SPECS if args.challenge is None or spec[0] == args.challenge
    ]

    print("=" * 82)
    print(f"02_js_reverse 交互式排错闯关判分器 | 模式: {args.mode} | 关卡数: {len(targets)}")
    print("=" * 82)

    passed_count = 0
    buggy_triggered = 0

    for cid, mod_name, buggy_attr, fixed_attr in targets:
        ok, _ = _run_one(cid, mod_name, buggy_attr, fixed_attr, args.mode, args.show_hint)
        if ok:
            passed_count += 1
        else:
            buggy_triggered += 1

    print("=" * 82)
    if args.mode == "solution":
        print(f"参考答案判分汇总: {passed_count}/{len(targets)} PASS")
        if passed_count != len(targets):
            sys.exit(1)
        print("全部参考答案 100% 通过！闯关题库运行健康。")
    else:
        print(
            f"起手代码检测汇总: {buggy_triggered} 关待修复 (BUG) | {passed_count} 关已修通 (PASS*)"
        )
        print("提示：加 `--show-hint` 查看修复线索，修改 `buggy_*` 后重新运行本命令即可实时判分！")


if __name__ == "__main__":
    main()
