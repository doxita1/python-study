"""
3 分钟 First Divergence 联调排错助手（diff_debugger.py）

解决 JS 逆向新手最常见痛点：
  「明明算法一样，为什么我 Python 算出的 sign 和浏览器里的不一样？」

本工具自动排查 10 大高频差异原因（大小写、首尾空格/换行、URL 编码/URL-Safe Base64、
Base64 `=` 填充、Hex vs Base64 同字节异编码、10位秒 vs 13位毫秒时间戳、JSON.stringify 空格与键顺序、
SM2 `04` 前缀、长度/分组对齐/MD5 16位截断、首分歧字符位置可视化），并支持对比浏览器与本地入参字典！

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/diff_debugger.py --expected "abc123" --actual "ABC123"
  .venv/Scripts/python.exe 02_js_reverse/toolkit/diff_debugger.py --browser-json '{"ts":1700000000123}' --local-json '{"ts":1700000000}'
  .venv/Scripts/python.exe 02_js_reverse/toolkit/diff_debugger.py --self-test

Python 导入调用：
  from toolkit.diff_debugger import diagnose_diff, compare_inputs
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import urllib.parse
from typing import Any

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_ANY_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
TS_10_RE = re.compile(r"\b1\d{9}\b")
TS_13_RE = re.compile(r"\b1\d{12}\b")


def _try_decode_hex(text: str) -> bytes | None:
    if len(text) >= 2 and len(text) % 2 == 0 and HEX_RE.match(text):
        try:
            return bytes.fromhex(text)
        except ValueError:
            return None
    return None


def _try_decode_b64(text: str) -> bytes | None:
    if len(text) < 4 or not B64_ANY_RE.match(text):
        return None
    normalized = text.replace("-", "+").replace("_", "/")
    pad = (-len(normalized)) % 4
    if pad == 3:
        return None
    try:
        return base64.b64decode(normalized + ("=" * pad), validate=True)
    except Exception:
        return None


def _try_parse_json(text: str) -> tuple[bool, Any]:
    stripped = text.strip()
    if not (stripped.startswith(("{", "[")) and stripped.endswith(("}", "]"))):
        return False, None
    try:
        return True, json.loads(stripped)
    except json.JSONDecodeError:
        return False, None


def _first_divergence_snippet(expected: str, actual: str, window: int = 24) -> dict[str, Any]:
    min_len = min(len(expected), len(actual))
    idx = min_len
    for i in range(min_len):
        if expected[i] != actual[i]:
            idx = i
            break

    start = max(0, idx - window)
    end = idx + window
    exp_slice = expected[start:end].replace("\n", "\\n").replace("\r", "\\r")
    act_slice = actual[start:end].replace("\n", "\\n").replace("\r", "\\r")
    caret_pos = idx - start
    prefix = "..." if start > 0 else ""
    pointer = " " * (len(prefix) + caret_pos) + "^"

    return {
        "index": idx,
        "expected_char": repr(expected[idx]) if idx < len(expected) else "<EOF>",
        "actual_char": repr(actual[idx]) if idx < len(actual) else "<EOF>",
        "visual": (
            f"expected: {prefix}{exp_slice}\n"
            f"actual  : {prefix}{act_slice}\n"
            f"diff    : {pointer} (index={idx})"
        ),
    }


def _issue(code: str, title: str, detail: str, fix: str) -> dict[str, str]:
    return {"code": code, "title": title, "detail": detail, "fix": fix}


def diagnose_diff(expected: str, actual: str, *, label: str = "sign") -> dict[str, Any]:
    """
    对比浏览器预期值 `expected` 与本地计算值 `actual`，返回结构化排错诊断报告。
    """
    exp = str(expected)
    act = str(actual)

    if exp == act:
        return {
            "label": label,
            "matched": True,
            "expected_len": len(exp),
            "actual_len": len(act),
            "issues": [],
            "first_divergence": None,
        }

    issues: list[dict[str, str]] = []

    # 1. 首尾空格 / 换行符差异
    if exp.strip() == act.strip():
        issues.append(
            _issue(
                "whitespace",
                "首尾空白或换行符差异",
                f"去除首尾空白后两者完全一致（expected_len={len(exp)}, actual_len={len(act)}）。",
                "检查本地输出是否多带了 '\\n' / '\\r' 或空格，对结果执行 .strip()。",
            )
        )

    # 2. 大小写差异
    if exp.lower() == act.lower():
        issues.append(
            _issue(
                "case",
                "仅大小写不同（Hex 常见坑）",
                "忽略大小写后两者 100% 一致。",
                "若浏览器要大写请用 .upper()，要小写请用 .lower()（Python hashlib 默认小写）。",
            )
        )

    # 3. URL 编码 (%2B/%2F/%3D) 或 URL-Safe Base64 (-/_ vs +//)
    exp_unq = urllib.parse.unquote(exp)
    act_unq = urllib.parse.unquote(act)
    if (exp_unq != exp or act_unq != act) and exp_unq == act_unq:
        issues.append(
            _issue(
                "url_encoding",
                "URL 百分号编码差异",
                "对双方执行 urllib.parse.unquote() 后 100% 一致（常见于 + / = 被编码为 %2B %2F %3D）。",
                "检查是否重复/遗漏 URL 编码；对接 JS encodeURIComponent 请用 urllib.parse.quote(s, safe=\"-_.!~*'()\")。",
            )
        )
    else:
        exp_std = exp.replace("-", "+").replace("_", "/")
        act_std = act.replace("-", "+").replace("_", "/")
        if (exp_std != exp or act_std != act) and exp_std.rstrip("=") == act_std.rstrip("="):
            issues.append(
                _issue(
                    "urlsafe_base64",
                    "标准 Base64 与 URL-Safe Base64 混用",
                    "把 '-'/'_' 与 '+'/'/' 统一转换后内容一致。",
                    "Python 改用 base64.urlsafe_b64encode(...)（或标准 b64encode），并与浏览器确认是否保留末尾 '='。",
                )
            )

    # 4. Base64 末尾 '=' 填充差异
    if exp.rstrip("=") == act.rstrip("=") and (exp.endswith("=") or act.endswith("=")):
        issues.append(
            _issue(
                "base64_padding",
                "Base64 末尾 '=' 填充符号不一致",
                f"去掉末尾 '=' 后两者完全一致（长度差 {abs(len(exp) - len(act))}）。",
                "根据浏览器格式统一加上或去掉 .rstrip('=')。",
            )
        )

    # 5. Hex vs Base64 同字节异编码（极高频神坑！）
    exp_hex_b = _try_decode_hex(exp)
    act_b64_b = _try_decode_b64(act)
    act_hex_b = _try_decode_hex(act)
    exp_b64_b = _try_decode_b64(exp)
    if (exp_hex_b is not None and act_b64_b is not None and exp_hex_b == act_b64_b) or (
        act_hex_b is not None and exp_b64_b is not None and act_hex_b == exp_b64_b
    ):
        issues.append(
            _issue(
                "hex_vs_base64",
                "底层原始字节 100% 相同，仅输出编码一个是 Hex、一个是 Base64！",
                "恭喜：你的核心加密算法已经完全正确，只是最后一步转字符串时选错了编码方式。",
                "CryptoJS 中 `.toString()` 默认 Base64，`.ciphertext.toString()` 是 Hex；Python 对应切 `.hex()` 或 `base64.b64encode()`。",
            )
        )

    # 6. 10 位秒级 vs 13 位毫秒级时间戳差异
    exp_is_10 = bool(re.fullmatch(r"1\d{9}", exp))
    act_is_10 = bool(re.fullmatch(r"1\d{9}", act))
    exp_is_13 = bool(re.fullmatch(r"1\d{12}", exp))
    act_is_13 = bool(re.fullmatch(r"1\d{12}", act))
    embedded_ts_mismatch = (
        (bool(TS_13_RE.search(exp)) and bool(TS_10_RE.search(act)) and not TS_13_RE.search(act))
        or (bool(TS_10_RE.search(exp)) and bool(TS_13_RE.search(act)) and not TS_13_RE.search(exp))
    )
    if (exp_is_10 and act_is_13) or (exp_is_13 and act_is_10) or embedded_ts_mismatch:
        issues.append(
            _issue(
                "timestamp_unit",
                "时间戳精度不一致（10 位秒级 vs 13 位毫秒级）",
                "一方为 10 位秒级时间戳（如 int(time.time())），另一方为 13 位毫秒级（如 Date.now()）。",
                "JS Date.now() 对应 Python `int(time.time() * 1000)`；秒级对应 `int(time.time())`。",
            )
        )

    # 7. JSON.stringify 空格差异（": " / ", "）或键顺序差异
    exp_is_json, exp_obj = _try_parse_json(exp)
    act_is_json, act_obj = _try_parse_json(act)
    if exp_is_json and act_is_json and exp_obj == act_obj:
        exp_compact = json.dumps(exp_obj, ensure_ascii=False, separators=(",", ":"))
        act_compact = json.dumps(act_obj, ensure_ascii=False, separators=(",", ":"))
        if exp_compact == act_compact and re.sub(r"\s+", "", exp) == re.sub(r"\s+", "", act):
            issues.append(
                _issue(
                    "json_spacing",
                    "JSON 序列化空格差异（Python json.dumps 默认多空格！）",
                    "解析后 JSON 内容与键顺序完全一致，仅差在冒号/逗号后的空格（': ' vs ':'）。",
                    "Python 必须传 `json.dumps(obj, ensure_ascii=False, separators=(',', ':'))` 才能对齐 JS `JSON.stringify`！",
                )
            )
        else:
            issues.append(
                _issue(
                    "json_key_order",
                    "JSON 字段内容相同但键顺序不同",
                    "两者解析成对象后完全相等，但序列化时的键排列顺序不一致，导致下游哈希/加密结果完全不同。",
                    "核对前端是按字母排序（sort_keys=True）还是按字段插入顺序组装 JSON。",
                )
            )
    elif (": " in act or ", " in act) and re.sub(r"\s+", "", exp) == re.sub(r"\s+", "", act):
        issues.append(
            _issue(
                "json_spacing",
                "字符串内部空格差异（疑似 json.dumps 默认分隔符）",
                "去掉空白字符后两者完全一致。",
                "检查 Python `json.dumps(..., separators=(',', ':'))` 或数组 `','.join(...)` 中是否多了空格。",
            )
        )

    # 8. 国密 SM2 `04` 前缀有/无差异
    if (
        len(exp) >= 64
        and len(act) >= 64
        and HEX_RE.match(exp)
        and HEX_RE.match(act)
        and (exp.lower() == "04" + act.lower() or act.lower() == "04" + exp.lower())
    ):
        issues.append(
            _issue(
                "sm2_04_prefix",
                "国密 SM2 头部 '04' 前缀有无不一致",
                "一方带 '04' 未压缩标识前缀，另一方未带，其余十六进制内容 100% 一致。",
                "sm-crypto 与 gmssl 对公钥/密文 '04' 前缀约定不同，请按需补上或剥离头部 '04'（见 algorithms/05_guomi_sm2_sm3_sm4.py）。",
            )
        )

    # 9. 长度 / 块对齐 / MD5 16位截取差异
    if len(exp) != len(act):
        # 顺手检查 MD5 32 位 vs 中间 16 位截取
        if (len(exp) == 16 and len(act) == 32 and act[8:24].lower() == exp.lower()) or (
            len(act) == 16 and len(exp) == 32 and exp[8:24].lower() == act.lower()
        ):
            issues.append(
                _issue(
                    "md5_16_slice",
                    "MD5 32 位全长与 16 位中间截取差异",
                    "短的一方正好等于长的一方切片 `[8:24]`。",
                    "确认接口需要完整 32 位 MD5 还是 16 位截取 `md5_hex[8:24]`。",
                )
            )
        else:
            block_note = ""
            if exp_hex_b and act_hex_b:
                block_note = f"（Hex 字节长: expected={len(exp_hex_b)}B, actual={len(act_hex_b)}B）"
            elif exp_b64_b and act_b64_b:
                block_note = f"（Base64 解码字节长: expected={len(exp_b64_b)}B, actual={len(act_b64_b)}B）"
            issues.append(
                _issue(
                    "length_mismatch",
                    f"输出长度不一致（expected={len(exp)} vs actual={len(act)}）",
                    f"字符串长度不同{block_note}，常见原因：选错哈希算法（32/40/64/128）、Padding 模式不匹配（PKCS7 vs ZeroPadding）或明文编码长度不同。",
                    "先确认双方原始待加密入参（明文+Key+IV）字节长度是否完全一致，再核对算法与 Padding。",
                )
            )

    # 10. 始终附带首分歧字符位置与可视化切片
    first_div = _first_divergence_snippet(exp, act)
    if not issues:
        issues.append(
            _issue(
                "content_mismatch",
                "相同长度下内容从首位/中间分歧（高度疑似入参/Key/IV/Salt 不一致）",
                f"双方长度均为 {len(exp)}，首个分歧出现在第 {first_div['index']} 位（{first_div['expected_char']} vs {first_div['actual_char']}）。",
                "回退到加密函数入口，逐项对比明文串、时间戳、Key/IV 编码方式（Utf8 vs Hex vs Base64）与模式（CBC vs ECB）。",
            )
        )

    return {
        "label": label,
        "matched": False,
        "expected_len": len(exp),
        "actual_len": len(act),
        "issues": issues,
        "first_divergence": first_div,
    }


def compare_inputs(browser_params: dict[str, Any], local_params: dict[str, Any]) -> list[str]:
    """
    对比浏览器抓包入参字典与本地构造入参字典，返回清晰中文差异清单。
    """
    findings: list[str] = []
    b_keys = list(browser_params.keys())
    l_keys = list(local_params.keys())
    b_set = set(b_keys)
    l_set = set(l_keys)

    missing = sorted(b_set - l_set)
    extra = sorted(l_set - b_set)
    if missing:
        findings.append(f"[缺失字段] 本地入参缺少浏览器字段: {', '.join(missing)}")
    if extra:
        findings.append(f"[多余字段] 本地入参多出未在浏览器出现的字段: {', '.join(extra)}")

    common_b_order = [k for k in b_keys if k in l_set]
    common_l_order = [k for k in l_keys if k in b_set]
    if common_b_order != common_l_order:
        findings.append(
            f"[键顺序不同] 浏览器顺序={common_b_order} vs 本地顺序={common_l_order}（若前端未 sort 键名直接拼接会改变签名）"
        )

    for key in common_b_order:
        bv = browser_params[key]
        lv = local_params[key]
        if bv == lv and type(bv) is type(lv):
            continue

        # 类型不同但字符串等价（如 int 1 vs str "1"，bool True vs "true"）
        if str(bv) == str(lv) and type(bv) is not type(lv):
            findings.append(
                f"[类型差异] 字段 `{key}`: 浏览器={bv!r} ({type(bv).__name__}) vs 本地={lv!r} ({type(lv).__name__})"
            )
            continue

        # 10 位秒 vs 13 位毫秒时间戳
        bs, ls = str(bv), str(lv)
        if (re.fullmatch(r"1\d{9}", bs) and re.fullmatch(r"1\d{12}", ls)) or (
            re.fullmatch(r"1\d{12}", bs) and re.fullmatch(r"1\d{9}", ls)
        ):
            findings.append(
                f"[时间戳单位差异] 字段 `{key}`: 浏览器={bs}({len(bs)}位) vs 本地={ls}({len(ls)}位)，请注意秒级/毫秒级换算！"
            )
            continue

        # 复用字符串诊断给出更细的线索
        sub = diagnose_diff(bs, ls, label=key)
        top_reason = sub["issues"][0]["title"] if sub["issues"] else "值不同"
        findings.append(f"[值差异] 字段 `{key}` ({top_reason}): 浏览器={bv!r} vs 本地={lv!r}")

    return findings


def format_diff_report(report: dict[str, Any]) -> str:
    lines = [
        "=" * 74,
        f"Diff Debugger — First Divergence 联调诊断 ({report['label']})",
        "=" * 74,
    ]
    if report["matched"]:
        lines.append(f"[OK] 完全一致！(长度={report['expected_len']})")
        lines.append("=" * 74)
        return "\n".join(lines)

    lines.append(f"状态: 不一致 | expected_len={report['expected_len']} vs actual_len={report['actual_len']}")
    lines.append("\n[自动诊断命中原因]")
    for idx, item in enumerate(report["issues"], 1):
        lines.append(f"  {idx}. [{item['code']}] {item['title']}")
        lines.append(f"     现象: {item['detail']}")
        lines.append(f"     修复: {item['fix']}")

    if report["first_divergence"]:
        lines.append("\n[首分歧字符位置]")
        for ln in report["first_divergence"]["visual"].splitlines():
            lines.append(f"  {ln}")
    lines.append("=" * 74)
    return "\n".join(lines)


def run_self_test() -> None:
    """内置自测：验证全部 10 大排错规则 + compare_inputs。"""
    raw_bytes = bytes.fromhex("0123456789abcdef0123456789abcdef")
    b64_same = base64.b64encode(raw_bytes).decode()
    hex_same = raw_bytes.hex()

    tests: list[tuple[str, str, str, str]] = [
        ("1. 大小写差异", "e10adc3949ba59abbe56e057f20f883e", "E10ADC3949BA59ABBE56E057F20F883E", "case"),
        ("2. 首尾换行空格", "token_abc_123", "token_abc_123\n", "whitespace"),
        ("3a. URL编码差异", "abc%2B123%2F%3D", "abc+123/=", "url_encoding"),
        ("3b. URLSafe-Base64", "ab+cd/ef==", "ab-cd_ef", "urlsafe_base64"),
        ("4. Base64填充差异", "YWJjZA==", "YWJjZA", "base64_padding"),
        ("5. Hex与Base64同字节", hex_same, b64_same, "hex_vs_base64"),
        ("6. 10位秒vs13位毫秒", "1700000000123", "1700000000", "timestamp_unit"),
        ("7a. JSON空格差异", '{"a":1,"b":"x"}', '{"a": 1, "b": "x"}', "json_spacing"),
        ("7b. JSON键顺序差异", '{"a":1,"b":2}', '{"b":2,"a":1}', "json_key_order"),
        ("8. SM2的04前缀差异", "04" + "ab" * 40, "ab" * 40, "sm2_04_prefix"),
        ("9a. MD5-16位截断", "e10adc3949ba59abbe56e057f20f883e"[8:24], "e10adc3949ba59abbe56e057f20f883e", "md5_16_slice"),
        ("9b. 长度对齐差异", "ab" * 16, "ab" * 24, "length_mismatch"),
        ("10. 同长首分歧定位", "abcdef123456", "abcXef123456", "content_mismatch"),
    ]

    print("=" * 72)
    print("diff_debugger.py — 10 大联调排错规则 + 入参对比内置自测")
    print("=" * 72)
    for title, exp, act, expect_code in tests:
        res = diagnose_diff(exp, act, label=title)
        codes = [i["code"] for i in res["issues"]]
        assert not res["matched"], f"{title}: 期望 matched=False"
        assert expect_code in codes, f"{title}: 期望命中 {expect_code!r}，实际={codes}"
        assert res["first_divergence"] is not None, f"{title}: 缺少 first_divergence"
        print(f"  [PASS] {title:<20} -> 命中 {expect_code:<18} (idx={res['first_divergence']['index']})")

    # 完全一致验证
    ok_res = diagnose_diff("same_token", "same_token")
    assert ok_res["matched"] is True and ok_res["issues"] == []
    print("  [PASS] 完全一致检测          -> matched=True")

    # compare_inputs 验证
    diffs = compare_inputs(
        {"page": 1, "ts": 1700000000123, "sign_type": "v2"},
        {"ts": 1700000000, "page": "1", "extra": True},
    )
    joined = "\n".join(diffs)
    assert "缺失字段" in joined and "多余字段" in joined and "键顺序不同" in joined
    assert "类型差异" in joined and "时间戳单位差异" in joined
    print(f"  [PASS] compare_inputs 对比  -> 精准检出 {len(diffs)} 项入参差异")
    print("=" * 72)
    print(f"全部 {len(tests) + 2}/{len(tests) + 2} 项 Diff 诊断自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="3 分钟 First Divergence 联调排错助手")
    parser.add_argument("--expected", "-e", help="浏览器抓包得到的预期结果")
    parser.add_argument("--actual", "-a", help="本地 Python / Node 算出的实际结果")
    parser.add_argument("--label", default="sign", help="字段标签名称（默认 sign）")
    parser.add_argument("--browser-json", help="浏览器入参 JSON 字符串（与 --local-json 配对对比）")
    parser.add_argument("--local-json", help="本地入参 JSON 字符串")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    parser.add_argument("--self-test", action="store_true", help="运行内置排错规则自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.browser_json and args.local_json:
        b_dict = json.loads(args.browser_json)
        l_dict = json.loads(args.local_json)
        findings = compare_inputs(b_dict, l_dict)
        if args.json:
            print(json.dumps({"findings": findings}, ensure_ascii=False, indent=2))
        elif not findings:
            print("[OK] 浏览器与本地入参字典 100% 一致！")
        else:
            print("=== 入参字典差异清单 ===")
            for item in findings:
                print(f"  - {item}")
        return

    if args.expected is not None and args.actual is not None:
        report = diagnose_diff(args.expected, args.actual, label=args.label)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(format_diff_report(report))
        return

    parser.print_help()
    print("\n快速体验: python 02_js_reverse/toolkit/diff_debugger.py --self-test")


if __name__ == "__main__":
    main()
