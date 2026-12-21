"""
闯关 08：Canonical Query HMAC 签名：空格 `+` vs `%20` 与参数键未排序

【真实接单场景】
  商业 API 常见规范串（Canonical String）签名规则：
    Object.keys(params).sort().map(k => `${k}=${encodeURIComponent(params[k])}`).join("&")
  新手在 Python 里直接用 `urllib.parse.urlencode(params)`——踩了 2 个隐形大坑：
    1) `urlencode` 默认把空格编码成 `+`（表单规则），而 JS `encodeURIComponent` 编码成 `%20`！
    2) 没有按参数名 ASCII 字母顺序 `sorted()` 排序！

【你的任务】
  修复 `buggy_sign()`，按参数键升序排序并用 `quote_via=urllib.parse.quote`（对齐 `%20`）生成规范串。
"""

from __future__ import annotations

import hashlib
import hmac
import urllib.parse
from typing import Any, Callable

CHALLENGE_ID = 8
TITLE = "Canonical Query HMAC：urlencode 空格(+) vs %20 与键未排序"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L6_dynamic_header_hmac_lab/README.md"

SECRET_KEY = "canonical_hmac_secret_2026"
# 刻意打乱插入顺序，且 keyword 含空格与中文
SAMPLE_PARAMS: dict[str, Any] = {
    "ts": 1700000000,
    "keyword": "python js逆向",
    "page": 1,
}

_EXPECTED_CANONICAL = "keyword=python%20js%E9%80%86%E5%90%91&page=1&ts=1700000000"
_EXPECTED_SIGN = hmac.new(
    SECRET_KEY.encode("utf-8"),
    _EXPECTED_CANONICAL.encode("utf-8"),
    hashlib.sha256,
).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "params": SAMPLE_PARAMS,
    "expected_canonical": _EXPECTED_CANONICAL,
    "expected_sign": _EXPECTED_SIGN,
    "rule": "1) 按键名 ASCII 升序排序 sorted(params.items())；2) 空格必须编码为 %20（对齐 JS encodeURIComponent），不能是 '+'。",
}

HINT = (
    "排查 2 个 Query 规范串高频坑：\n"
    "  1. `urllib.parse.urlencode(params)` 默认把空格变成 `+`（quote_plus），而浏览器 JS `encodeURIComponent` 把空格变成 `%20`！\n"
    "  2. 前端签名常先 `Object.keys(params).sort()` 再拼接，Python 应写：\n"
    "       canonical = '&'.join(f\"{k}={urllib.parse.quote(str(v), safe=\\\"-_.!~*'()\\\")}\" for k, v in sorted(params.items()))"
)


def buggy_sign(params: dict[str, Any], secret: str) -> dict[str, str]:
    """[含 2 处典型 Bug 的起手代码] 未排序 + urlencode 把空格编成了 '+'！"""
    # Bug 1: 未对 params 按键名排序
    # Bug 2: urlencode 默认用 quote_plus，空格变成 '+' 而不是 '%20'
    canonical = urllib.parse.urlencode(params)
    sign = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"canonical": canonical, "sign": sign}


JS_SAFE_CHARS = "-_.!~*'()"


def fixed_sign(params: dict[str, Any], secret: str) -> dict[str, str]:
    """[参考答案] 按键升序 + 对齐 JS encodeURIComponent (%20) 构造规范串。"""
    canonical = "&".join(
        f"{k}={urllib.parse.quote(str(v), safe=JS_SAFE_CHARS)}"
        for k, v in sorted(params.items())
    )
    sign = hmac.new(
        secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"canonical": canonical, "sign": sign}


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_PARAMS, SECRET_KEY)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "diff_label": "canonical_hmac",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"签名函数异常: {type(exc).__name__}: {exc}",
        }

    if isinstance(out, dict):
        actual_canon = str(out.get("canonical", ""))
        actual_sign = str(out.get("sign", ""))
        if actual_canon != _EXPECTED_CANONICAL:
            return {
                "passed": False,
                "expected": _EXPECTED_CANONICAL,
                "actual": actual_canon,
                "diff_label": "canonical_query",
                "error": None,
                "message": "规范化查询串不一致（检查键排序与空格 +/%20 编码）",
            }
        passed = actual_sign == _EXPECTED_SIGN
        return {
            "passed": passed,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "diff_label": "hmac_sha256",
            "error": None,
            "message": (
                f"Canonical Query + HMAC-SHA256 100% 匹配 ({actual_sign[:16]}...)"
                if passed
                else "HMAC-SHA256 签名不匹配"
            ),
        }

    actual_sign = str(out)
    passed = actual_sign == _EXPECTED_SIGN
    return {
        "passed": passed,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "hmac_sha256",
        "error": None,
        "message": "签名匹配" if passed else "签名不匹配",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
