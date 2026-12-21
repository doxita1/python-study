"""
安卓闯关 AC21：React Native `encodeURIComponent` (`%20`) + UTF-8 JSON vs Python `urlencode` (`+`) / `\\uXXXX` 陷阱

【真实 React Native / Hermes App 高频坑】
  RN 页面层 JS 用 `encodeURIComponent(val)` 拼接查询参数并用 `JSON.stringify(meta)` 拼进签名：
    - `encodeURIComponent("hot sale 杭州")` 把空格编成 **`%20`**，保留 `~!*()'`；
    - `JSON.stringify({tag:"新品"})` 保留原始 UTF-8 中文且无空格；
  新手用 Python `urllib.parse.urlencode`（把空格编成 `+`！）叠加默认 `json.dumps`（带空格 + `\\u65b0\\u54c1`），
  导致 RN JS 层签名始终与 App 对不上！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 21 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.parse
from typing import Any, Callable

CHALLENGE_ID = 21
TITLE = "React Native encodeURIComponent (%20) + UTF-8 JSON vs urlencode (+) / \\uXXXX"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md"

HMAC_KEY = b"rn_hermes_sign_secret_2026"
SAMPLE_QUERY = "hot sale 杭州"
SAMPLE_META = {"tag": "新品", "page": 1}

_EXPECTED_BASE = (
    "q="
    + urllib.parse.quote(SAMPLE_QUERY, safe="-_.!~*'()")
    + "|meta="
    + json.dumps(SAMPLE_META, ensure_ascii=False, separators=(",", ":"))
)
_EXPECTED_SIGN = hmac.new(HMAC_KEY, _EXPECTED_BASE.encode("utf-8"), hashlib.sha256).hexdigest()

HINT = (
    "排查 2 个 React Native JS -> Python 细节：\n"
    "  1. JS `encodeURIComponent()` 把空格编码为 `%20`（绝不是 `urlencode` 的 `+`），Python 应写 `urllib.parse.quote(s, safe=\"-_.!~*'()\")`；\n"
    "  2. JS `JSON.stringify()` 不会转义中文也不会加空格，Python 必须写 `json.dumps(obj, ensure_ascii=False, separators=(',', ':'))`！"
)


def buggy_rn_sign(query: str, meta: dict[str, Any]) -> dict[str, str]:
    """[含 2 处 Bug 起手代码] 误用 urlencode (+ 空格) 与默认 json.dumps (\\uXXXX + 空格)。"""
    base = urllib.parse.urlencode({"q": query}) + "|meta=" + json.dumps(meta)
    sign = hmac.new(HMAC_KEY, base.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"base": base, "sign": sign}


def fixed_rn_sign(query: str, meta: dict[str, Any]) -> dict[str, str]:
    """[参考答案] 精确对齐 RN encodeURIComponent (%20) + JSON.stringify (UTF-8 紧凑)。"""
    encoded_q = urllib.parse.quote(query, safe="-_.!~*'()")
    meta_json = json.dumps(meta, ensure_ascii=False, separators=(",", ":"))
    base = f"q={encoded_q}|meta={meta_json}"
    sign = hmac.new(HMAC_KEY, base.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"base": base, "sign": sign}


def verify(fn: Callable[[str, dict[str, Any]], dict[str, str]]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_QUERY, dict(SAMPLE_META))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_BASE,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行异常: {type(exc).__name__}: {exc}",
        }

    actual_base = str(out.get("base", ""))
    actual_sign = str(out.get("sign", ""))
    if actual_base != _EXPECTED_BASE:
        return {
            "passed": False,
            "expected": _EXPECTED_BASE,
            "actual": actual_base,
            "error": None,
            "message": "待签名串空格编码 (+ vs %20) 或 JSON 中文转义与 React Native 不一致",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "待签名串一致但 HMAC-SHA256 签名不匹配",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"React Native encodeURIComponent + JSON.stringify 100% 对齐 ({actual_sign[:16]}...)",
    }
