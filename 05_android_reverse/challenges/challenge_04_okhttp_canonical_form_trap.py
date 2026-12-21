"""
安卓闯关 AC04：OkHttp `FormBody` URL 编码空格（`+` vs `%20`）与排序时机陷阱

【真实安卓逆向高频坑】
  Android App 使用 `OkHttp3` 的 `FormBody.Builder().add(k, v)` 提交表单，并在拦截器里对参数做规范化 HMAC 签名：
    规则：先按**原始键名 ASCII 字典序**排序，再对键和值做表单编码（空格编成 `+`，对齐 `application/x-www-form-urlencoded`），
    用 `&` 拼接后做 HMAC-SHA256！

  新手写 Python 时踩了两个经典坑：
    1. 用了 `urllib.parse.quote`（把空格编成 `%20`），而 OkHttp `FormBody` 把空格编成 `+`（对应 `quote_plus`）；
    2. 先把键做 URL 编码再排序（含 `_` / `[` / `%` 的键排序顺序会被彻底打乱）！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 4 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import hmac
import urllib.parse
from typing import Any, Callable

CHALLENGE_ID = 4
TITLE = "OkHttp FormBody 空格编码 (+ vs %20) 与参数排序时机"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A2_java_hmac_okhttp_interceptor_lab/README.md"

HMAC_SECRET = b"okhttp_form_canonical_2026"
SAMPLE_PARAMS = {
    "q": "coffee bean 2026",
    "filter[0]": "hot sale",
    "filter_tag": "vip",
    "city": "杭州 西湖",
}


def _expected_canonical(params: dict[str, str]) -> tuple[str, str]:
    pairs = [
        f"{urllib.parse.quote_plus(k)}={urllib.parse.quote_plus(str(params[k]))}"
        for k in sorted(params.keys())
    ]
    canonical = "&".join(pairs)
    sign = hmac.new(HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return canonical, sign


_EXPECTED_CANONICAL, _EXPECTED_SIGN = _expected_canonical(SAMPLE_PARAMS)

HINT = (
    "排查 2 个 OkHttp FormBody 规范化细节：\n"
    "  1. OkHttp `FormBody.Builder().add()` 遵循 `application/x-www-form-urlencoded`，空格编码为 `+` 而非 `%20`，\n"
    "     Python 必须使用 `urllib.parse.quote_plus()` 而不是 `urllib.parse.quote()`；\n"
    "  2. 排序必须针对**原始键名**进行 `sorted(params.keys())`：注意 ASCII 中 `'[' (91)` 排在 `'_' (95)` 前面，\n"
    "     若先编码成 `'%5B' ('%'=37)` 再排序，`'filter[0]'` 与 `'filter_tag'` 等键序可能因场景彻底错位！"
)


def buggy_sign_form(params: dict[str, str]) -> dict[str, str]:
    """[含 2 处典型 Bug 的起手代码] 误用 quote (%20) 且先编码后排序。"""
    encoded_pairs = [
        (urllib.parse.quote(k, safe=""), urllib.parse.quote(str(v), safe=""))
        for k, v in params.items()
    ]
    encoded_pairs.sort(key=lambda kv: kv[0])  # Bug 2: 编码后排序
    canonical = "&".join(f"{k}={v}" for k, v in encoded_pairs)  # Bug 1: 空格成了 %20
    sign = hmac.new(HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"canonical": canonical, "sign": sign}


def fixed_sign_form(params: dict[str, str]) -> dict[str, str]:
    """[参考答案] 先按原始键名排序，再使用 quote_plus 对齐 OkHttp FormBody。"""
    pairs = [
        f"{urllib.parse.quote_plus(k)}={urllib.parse.quote_plus(str(params[k]))}"
        for k in sorted(params.keys())
    ]
    canonical = "&".join(pairs)
    sign = hmac.new(HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"canonical": canonical, "sign": sign}


def verify(fn: Callable[[dict[str, str]], dict[str, str]]) -> dict[str, Any]:
    try:
        out = fn(dict(SAMPLE_PARAMS))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_CANONICAL,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_canonical = str(out.get("canonical", ""))
    actual_sign = str(out.get("sign", ""))
    if actual_canonical != _EXPECTED_CANONICAL:
        return {
            "passed": False,
            "expected": _EXPECTED_CANONICAL,
            "actual": actual_canonical,
            "error": None,
            "message": "规范化表单串与 OkHttp FormBody 不一致（检查 +/%20 与排序时机）",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "规范化串一致但 HMAC-SHA256 签名不匹配",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"OkHttp FormBody 规范化串与 HMAC 100% 对齐 ({actual_sign[:16]}...)",
    }
