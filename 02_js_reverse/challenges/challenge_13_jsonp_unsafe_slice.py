"""
闯关 13：JSONP 安全剥壳坑：`str.strip("mtopjsonp1();")` 误删字符与换回调名崩盘

【真实接单场景】
  电商 H5 / 传统接口返回 `text/javascript` 格式的 JSONP：
    `cb_2026({"callback":"mtopjsonp1","price":"199.00","tags":["a","b"],"note":"ok(v1)"});`
  新手图省事写成 `text.strip("mtopjsonp1();")`——既把硬编码回调名写死了（换个 `cb_2026` 就全崩），
  而且根本没意识到 Python `str.strip(chars)` 是按「字符集合」两端狂删而非删除前缀！
  更不能图省事写 `eval()`（有远程代码执行安全风险）！

【你的任务】
  修复 `buggy_extract()`，用最外层 `find("(")` 与 `rfind(")")` 精准截取纯 JSON 字符串并 `json.loads()`。
"""

from __future__ import annotations

import json
from typing import Any, Callable

CHALLENGE_ID = 13
TITLE = "JSONP 安全剥壳：str.strip() 误删字符与硬编码回调名坑"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L26_jsonp_and_aes_ctr_stream_lab/README.md"

EXPECTED_OBJ: dict[str, Any] = {
    "callback": "mtopjsonp1",
    "price": "199.00",
    "tags": ["a", "b"],
    "note": "ok(v1)",  # 刻意在 JSON 值内部放括号，测试正则/切片是否写得不够健壮
}
_EXPECTED_JSON = json.dumps(EXPECTED_OBJ, ensure_ascii=False, separators=(",", ":"))
SAMPLE_JSONP = f"  cb_2026({_EXPECTED_JSON});  "

EXPECTED_SPEC: dict[str, Any] = {
    "sample_jsonp": SAMPLE_JSONP,
    "expected_obj": EXPECTED_OBJ,
    "rule": "定位最外层第一个 '(' 与最后一个 ')'，切片 jsonp_text[left + 1 : right] 后交给 json.loads()（严禁使用 eval()）。",
}

HINT = (
    "Python 的 `str.strip('mtopjsonp1();')` 既不会按前缀删除，也会在回调名变成 `cb_2026` 时彻底失效！\n"
    "  安全通用的 JSONP 剥壳写法（兼容任意回调名，且不受值内部括号 `ok(v1)` 干扰）：\n"
    "    left = jsonp_text.find('(')\n"
    "    right = jsonp_text.rfind(')')\n"
    "    return json.loads(jsonp_text[left + 1 : right])"
)


def buggy_extract(jsonp_text: str) -> dict[str, Any]:
    """[含典型 Bug 的起手代码] 用 str.strip 硬编码删回调名，换个回调名直接解析崩盘！"""
    # Bug: strip() 是字符集合剥除，且把回调名写死为 mtopjsonp1，遇到 cb_2026(...) 必抛 JSONDecodeError
    cleaned = jsonp_text.strip().strip("mtopjsonp1();")
    return json.loads(cleaned)


def fixed_extract(jsonp_text: str) -> dict[str, Any]:
    """[参考答案] 按最外层 '(' 与 ')' 精准提取 JSON 体并安全解析（零 eval）。"""
    left = jsonp_text.find("(")
    right = jsonp_text.rfind(")")
    if left == -1 or right == -1 or right <= left:
        raise ValueError("输入不是合法的 JSONP 包装格式")
    return json.loads(jsonp_text[left + 1 : right])


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_JSONP)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": None,
            "diff_label": "jsonp_payload",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"JSONP 剥壳解析失败: {type(exc).__name__}: {exc}",
        }

    actual_json = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    passed = out == EXPECTED_OBJ
    return {
        "passed": passed,
        "expected": _EXPECTED_JSON,
        "actual": actual_json,
        "diff_label": "jsonp_payload",
        "error": None,
        "message": (
            f"JSONP 安全剥壳解析成功（含内部括号 note={out.get('note')!r}）"
            if passed
            else "剥壳后解析出的 JSON 与预期不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_extract:", verify(buggy_extract)["message"])
    print("fixed_extract:", verify(fixed_extract)["message"])
