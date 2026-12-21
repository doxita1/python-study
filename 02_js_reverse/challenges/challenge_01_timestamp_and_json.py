"""
闯关 01：时间戳精度（10 位秒 vs 13 位毫秒）+ Python json.dumps 空格踩坑

【真实接单场景】
  某网站前端 JS 用 `JSON.stringify({ page, keyword, ts })` 序列化参数后再拼盐做 SHA-256 签名，
  其中 `ts` 是 10 位秒级时间戳。新手照抄写成 Python 后，怎么算签名都和浏览器对不上！

【你的任务】
  找出 `buggy_sign()` 里的 2 个经典 Bug 并修复它（可先运行判分器查看 diff_debugger 自动诊断提示）：
    .venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --challenge 1 --mode=buggy --show-hint
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable

CHALLENGE_ID = 1
TITLE = "时间戳单位（10位秒 vs 13位毫秒）+ json.dumps 空格差异"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L6_dynamic_header_hmac_lab/README.md"

SALT = "order_api_salt_v1"
SAMPLE_INPUT = {
    "page": 2,
    "keyword": "爬虫逆向",
    "ts_ms": 1700000000456,  # 注意：上游传入的是 13 位毫秒级时间戳
}

_EXPECTED_PAYLOAD = '{"page":2,"keyword":"爬虫逆向","ts":1700000000}'
_EXPECTED_SIGN = hashlib.sha256(f"{_EXPECTED_PAYLOAD}|{SALT}".encode("utf-8")).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "input": SAMPLE_INPUT,
    "salt": SALT,
    "expected_payload": _EXPECTED_PAYLOAD,
    "expected_sign": _EXPECTED_SIGN,
    "rule": "1) 将 ts_ms 转为 10 位整数秒 (ts_ms // 1000)；2) json.dumps 使用 separators=(',', ':') 且 ensure_ascii=False 对齐 JS JSON.stringify。",
}

HINT = (
    "排查 2 个高频细节：\n"
    "  1. 上游传入的是 13 位毫秒时间戳 ts_ms，而接口签名要求 10 位秒级时间戳：`ts = ts_ms // 1000`；\n"
    "  2. Python 默认 `json.dumps(obj)` 会在冒号和逗号后加空格（'{\"a\": 1, \"b\": 2}'），且默认转义中文为 \\uXXXX，\n"
    "     必须显式传 `separators=(',', ':'), ensure_ascii=False` 才能与浏览器 `JSON.stringify` 100% 对齐！"
)


def buggy_sign(page: int, keyword: str, ts_ms: int) -> dict[str, str]:
    """[含 2 处典型新手 Bug 的起手代码] 请尝试找出问题并修复！"""
    body = {
        "page": page,
        "keyword": keyword,
        "ts": ts_ms,  # Bug 1: 直接用了 13 位毫秒，未转为 10 位秒
    }
    # Bug 2: Python 默认 json.dumps 带 ": " / ", " 空格（且未关 ensure_ascii）
    payload = json.dumps(body, ensure_ascii=False)
    sign = hashlib.sha256(f"{payload}|{SALT}".encode("utf-8")).hexdigest()
    return {"payload": payload, "sign": sign}


def fixed_sign(page: int, keyword: str, ts_ms: int) -> dict[str, str]:
    """[参考答案] 10 位秒级时间戳 + 紧凑 JSON 序列化。"""
    body = {
        "page": page,
        "keyword": keyword,
        "ts": ts_ms // 1000,
    }
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    sign = hashlib.sha256(f"{payload}|{SALT}".encode("utf-8")).hexdigest()
    return {"payload": payload, "sign": sign}


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    """校验传入的签名函数是否与浏览器预期 100% 一致。"""
    try:
        out = fn(
            SAMPLE_INPUT["page"],
            SAMPLE_INPUT["keyword"],
            SAMPLE_INPUT["ts_ms"],
        )
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "diff_label": "sign",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"函数执行抛出异常: {type(exc).__name__}: {exc}",
        }

    if isinstance(out, dict):
        actual_payload = str(out.get("payload", ""))
        actual_sign = str(out.get("sign", ""))
        if actual_payload != _EXPECTED_PAYLOAD:
            return {
                "passed": False,
                "expected": _EXPECTED_PAYLOAD,
                "actual": actual_payload,
                "diff_label": "pre_hash_payload",
                "error": None,
                "message": "待签名 JSON 明文与浏览器不一致（将触发下游 SHA-256 雪崩差异）",
            }
        if actual_sign != _EXPECTED_SIGN:
            return {
                "passed": False,
                "expected": _EXPECTED_SIGN,
                "actual": actual_sign,
                "diff_label": "sha256_sign",
                "error": None,
                "message": "SHA-256 签名值与预期不一致",
            }
        return {
            "passed": True,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "diff_label": "sha256_sign",
            "error": None,
            "message": f"payload 与 SHA-256 签名 100% 匹配 ({actual_sign[:16]}...)",
        }

    actual_sign = str(out)
    passed = actual_sign == _EXPECTED_SIGN
    return {
        "passed": passed,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "sha256_sign",
        "error": None,
        "message": "签名匹配" if passed else "签名与浏览器预期不一致",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign :", verify(buggy_sign)["message"])
    print("fixed_sign :", verify(fixed_sign)["message"])
