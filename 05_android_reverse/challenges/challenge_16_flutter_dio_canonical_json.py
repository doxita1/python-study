"""
安卓闯关 AC16：Flutter Dart `jsonEncode` 紧凑 UTF-8 中文 JSON vs Python 默认 `json.dumps` (`\\uXXXX` + 空格) 陷阱

【真实 Flutter App 高频坑】
  Flutter App 的 Dart `Dio` 拦截器对请求体做 `jsonEncode(body)` 再算 `HMAC-SHA256`：
    - Dart `jsonEncode` 默认输出**无空格且直接保留 UTF-8 中文**的紧凑 JSON：`{"city":"杭州","kw":"咖啡豆","page":1}`；
    - 新手在 Python 里直接写 `json.dumps(body)`，不仅塞进了 `: ` / `, ` 空格，还因为 `ensure_ascii=True`
      把中文全部转义成了 `\\u676d\\u5dde`，签名瞬间全挂！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 16 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Callable

CHALLENGE_ID = 16
TITLE = "Flutter Dart jsonEncode 紧凑 UTF-8 中文 vs Python 默认 json.dumps 陷阱"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/A21_android_flutter_dart_and_native_http_lab/README.md"

HMAC_KEY = b"flutter_dio_sign_secret_2026"
SAMPLE_BODY = {"city": "杭州", "kw": "咖啡豆", "page": 1}

_EXPECTED_JSON = '{"city":"杭州","kw":"咖啡豆","page":1}'
_EXPECTED_SIGN = hmac.new(HMAC_KEY, _EXPECTED_JSON.encode("utf-8"), hashlib.sha256).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. Dart `jsonEncode(map)` 既不加多余空格，也不会把中文转义成 `\\uXXXX`；\n"
    "  2. Python 必须显式传 `json.dumps(body, ensure_ascii=False, separators=(',', ':'))` 才能与 Dart 100% 逐字节对齐！"
)


def buggy_flutter_sign(body: dict[str, Any]) -> dict[str, str]:
    """[含 Bug 起手代码] 使用 Python 默认 json.dumps（带空格且转义中文为 \\uXXXX）。"""
    payload = json.dumps(body)  # Bug: ensure_ascii=True 且带 ": " / ", " 空格！
    sign = hmac.new(HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"payload": payload, "sign": sign}


def fixed_flutter_sign(body: dict[str, Any]) -> dict[str, str]:
    """[参考答案] 对齐 Dart jsonEncode：ensure_ascii=False + separators=(',', ':')。"""
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    sign = hmac.new(HMAC_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"payload": payload, "sign": sign}


def verify(fn: Callable[[dict[str, Any]], dict[str, str]]) -> dict[str, Any]:
    try:
        out = fn(dict(SAMPLE_BODY))
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_payload = str(out.get("payload", ""))
    actual_sign = str(out.get("sign", ""))
    if actual_payload != _EXPECTED_JSON:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": actual_payload,
            "error": None,
            "message": "待签名 JSON 含空格或 \\uXXXX 转义（未对齐 Dart jsonEncode）",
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
        "message": f"Dart jsonEncode 紧凑 UTF-8 与 HMAC 100% 对齐 ({actual_sign[:16]}...)",
    }
