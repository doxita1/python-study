"""
闯关 30：嵌套 JSON 递归规范化签名坑（只排顶层键却漏排内层 dict / 数组对象键！）

【真实接单场景】
  复杂筛选/批量查询接口提交多层嵌套 JSON（如 `filters` 数组里包对象、`range` 里包 `max/min`），
  前端签名逻辑会递归把每一层对象的键名按字母升序排列再序列化计算 HMAC-SHA256。
  新手只写了 `dict(sorted(payload.items()))` 排了最外层，结果内层对象键序与浏览器不一致，签名雪崩全错！

【你的任务】
  修复 `buggy_sign()`，对嵌套 dict 及 list 中的所有 dict 做递归键排序（或传入 `sort_keys=True`）后再算 HMAC-SHA256。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Callable

CHALLENGE_ID = 30
TITLE = "嵌套 JSON 递归规范化签名坑 (只排顶层键 vs 深度递归排所有嵌套对象)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md"

SECRET_KEY = b"batch_canonical_hmac_2026"
SAMPLE_PAYLOAD: dict[str, Any] = {
    "ts": 1700000000,
    "filters": [
        {"value": "机械键盘", "field": "category"},
        {"range": {"max": 500, "min": 100}, "field": "price"},
    ],
    "meta": {"region": "cn", "client": "web"},
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


EXPECTED_CANONICAL = _canonical_json(SAMPLE_PAYLOAD)
EXPECTED_SIGN = hmac.new(SECRET_KEY, EXPECTED_CANONICAL.encode("utf-8"), hashlib.sha256).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "expected_canonical": EXPECTED_CANONICAL,
    "expected_sign": EXPECTED_SIGN,
    "rule": "嵌套 JSON 规范化签名必须深度递归排序所有内层 dict（Python 可直接用 `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`）。",
}

HINT = (
    "`dict(sorted(payload.items()))` 只排了最外层键，`filters[0]` 的 `value/field` 与 `range` 的 `max/min` 都没排！\n"
    "  Python 修复只需把 `json.dumps` 加上 `sort_keys=True`（或在 JS/Python 统一写递归排序函数），即可 100% 对齐。"
)


def buggy_sign(payload: dict[str, Any], secret: bytes) -> tuple[str, str]:
    """[含典型 Bug 的起手代码] 只对顶层键排序，内层对象与数组内对象仍按插入顺序排列！"""
    shallow_sorted = dict(sorted(payload.items()))
    canonical = json.dumps(shallow_sorted, separators=(",", ":"), ensure_ascii=False)
    sig = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return canonical, sig


def fixed_sign(payload: dict[str, Any], secret: bytes) -> tuple[str, str]:
    """[参考答案] 深度递归排序全部嵌套 dict 后紧凑序列化并计算 HMAC-SHA256。"""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sig = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return canonical, sig


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual_canonical, actual_sig = fn(SAMPLE_PAYLOAD, SECRET_KEY)
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_CANONICAL,
            "actual": None,
            "diff_label": "nested_canonical_json",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"嵌套规范化签名异常: {type(exc).__name__}: {exc}",
        }

    passed = (actual_canonical == EXPECTED_CANONICAL) and (actual_sig == EXPECTED_SIGN)
    return {
        "passed": passed,
        "expected": EXPECTED_CANONICAL,
        "actual": actual_canonical,
        "diff_label": "nested_canonical_json",
        "error": None,
        "message": (
            f"嵌套 JSON 递归规范化 HMAC-SHA256 100% 匹配 ({actual_sig[:16]}...)"
            if passed
            else "嵌套对象/数组内字典键未递归排序，导致规范化明文与 HMAC-SHA256 不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
