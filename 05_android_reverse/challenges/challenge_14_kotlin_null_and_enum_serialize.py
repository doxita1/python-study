"""
安卓闯关 AC14：Kotlin + Gson 默认忽略 `null` 字段 vs Python `json.dumps` 保留 `"remark":null` 陷阱

【真实 2026 现代 Kotlin App 高频坑】
  Kotlin 数据类 `data class QueryReq(val page: Int, val status: String, val remark: String? = null)`
  使用 Android 最常见的 `Gson().toJson(req)` 序列化后再做 HMAC-SHA256 签名：
    - **Gson 默认会直接丢弃所有值为 `null` 的字段**，序列化结果是 `{"page":2,"status":"ACTIVE"}`！
    - 而新手在 Python 里构造 `{"page": 2, "status": "ACTIVE", "remark": None}` 后直接 `json.dumps(...)`，
      输出了 `{"page":2,"status":"ACTIVE","remark":null}`，HMAC-SHA256 瞬间雪崩对不上！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 14 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Callable

CHALLENGE_ID = 14
TITLE = "Kotlin Gson 默认省略 null 字段 vs Python json.dumps 保留 null 陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md"

HMAC_KEY = b"kotlin_gson_null_secret_2026"
SAMPLE_REQ: dict[str, Any] = {
    "page": 2,
    "status": "ACTIVE",
    "remark": None,
    "coupon": None,
}

_EXPECTED_JSON = '{"page":2,"status":"ACTIVE"}'
_EXPECTED_SIGN = hmac.new(HMAC_KEY, _EXPECTED_JSON.encode("utf-8"), hashlib.sha256).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. Android Gson 默认不开启 `serializeNulls()`，所以任何值为 `null` 的字段根本不会出现在 JSON 字符串里；\n"
    "  2. Python 修复方法：序列化前过滤掉 `v is None` 的键：`filtered = {k: v for k, v in req.items() if v is not None}`，\n"
    "     再用 `json.dumps(filtered, ensure_ascii=False, separators=(',', ':'))` 对齐 Gson 紧凑输出！"
)


def buggy_kotlin_sign(req: dict[str, Any]) -> dict[str, str]:
    """[含 Bug 起手代码] 直接 json.dumps 保留了 remark=null / coupon=null，违背 Gson 默认行为！"""
    body = json.dumps(req, ensure_ascii=False, separators=(",", ":"))
    sign = hmac.new(HMAC_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"json": body, "sign": sign}


def fixed_kotlin_sign(req: dict[str, Any]) -> dict[str, str]:
    """[参考答案] 过滤 None 字段对齐 Kotlin Gson 默认序列化规则。"""
    filtered = {k: v for k, v in req.items() if v is not None}
    body = json.dumps(filtered, ensure_ascii=False, separators=(",", ":"))
    sign = hmac.new(HMAC_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"json": body, "sign": sign}


def verify(fn: Callable[[dict[str, Any]], dict[str, str]]) -> dict[str, Any]:
    try:
        out = fn(dict(SAMPLE_REQ))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_json = str(out.get("json", ""))
    actual_sign = str(out.get("sign", ""))
    if actual_json != _EXPECTED_JSON:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": actual_json,
            "error": None,
            "message": "待签名 JSON 保留了 null 字段（未对齐 Android Gson 默认省略 null 的行为）",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "JSON 一致但 HMAC-SHA256 签名不匹配",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"Kotlin Gson 省略 null 序列化与 HMAC 100% 对齐 ({actual_sign[:16]}...)",
    }
