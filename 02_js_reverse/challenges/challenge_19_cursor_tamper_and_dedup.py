"""
闯关 19：加密不透明游标 `next_cursor` 误删 `=` 填充 + 跨页边界重复去重坑

【真实接单场景】
  瀑布流 / 社媒 / B2B 接口返回标准 Base64 加密不透明游标 `next_cursor`（末尾带 `==` 填充），
  并在下一页开头可能包含 1 条与上一页重叠的边界记录（如 `REC-005`）。
  新手犯了 2 个经典错：
    1) 误把 `next_cursor` 当成 URL-Safe JWT 顺手写了 `.rstrip("=")` -> 服务端 `base64.b64decode(..., validate=True)` 立刻拒收 `HTTP 400 invalid_cursor`！
    2) 合并第 2 页数据时没按 `seen_ids` 去重，交付的 Excel 里出现重复脏行！

【你的任务】
  修复 `buggy_prepare_and_merge()`：原样保留 `next_cursor`（含末尾 `==`）并用 `quote(cursor, safe="")` 编码，
  合并数据时按 `id` 严格去重。
"""

from __future__ import annotations

import base64
import urllib.parse
from typing import Any, Callable

CHALLENGE_ID = 19
TITLE = "加密不透明游标 next_cursor 误删 '=' 填充与跨页边界去重"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L39_encrypted_cursor_checkpoint_lab/README.md"

# 16 字节模拟 AES 加密游标 -> 标准 Base64 恰好 24 字符且末尾带 "=="
SAMPLE_CURSOR = base64.b64encode(b"\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0\xff").decode("ascii")
PAGE1_IDS = ["REC-001", "REC-002", "REC-003", "REC-004", "REC-005"]
PAGE2_ROWS = [
    {"id": "REC-005", "title": "边界重复记录"},  # 故意与第 1 页末尾重复
    {"id": "REC-006", "title": "第2页新记录A"},
    {"id": "REC-007", "title": "第2页新记录B"},
]
_EXPECTED_NEW_IDS = ["REC-006", "REC-007"]

EXPECTED_SPEC: dict[str, Any] = {
    "sample_cursor": SAMPLE_CURSOR,
    "expected_query_cursor": urllib.parse.quote(SAMPLE_CURSOR, safe=""),
    "expected_new_ids": _EXPECTED_NEW_IDS,
    "rule": "1) 严禁修改/截断服务端返回的不透明游标（禁止 .rstrip('=')）；2) 拼入 URL 时用 urllib.parse.quote(cursor, safe='')；3) 合并结果按已见 ID 集合去重。",
}

HINT = (
    "排查 2 个瀑布流游标采集高频坑：\n"
    "  1. 服务端下发的 `next_cursor` 是不透明加密令牌，**绝不能 `.rstrip('=')`**，原样保留并用 `urllib.parse.quote(next_cursor, safe='')` 放入查询串；\n"
    "  2. 翻页交界处常有重叠记录，用 `seen = set(page1_ids)` 过滤 `[r for r in page2_rows if r['id'] not in seen]`。"
)


def buggy_prepare_and_merge(
    next_cursor: str,
    page1_ids: list[str],
    page2_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """[含 2 处典型 Bug 的起手代码] 误删末尾 '=' 且漏做跨页去重！"""
    _ = page1_ids
    # Bug 1: 删掉了 Base64 末尾的 '==' 填充，服务端严格解码必报 HTTP 400 invalid_cursor！
    broken_cursor = next_cursor.rstrip("=")
    # Bug 2: 直接返回全部 page2_rows，导致 REC-005 重复入库！
    return {
        "cursor_sent": broken_cursor,
        "query_param": urllib.parse.quote(broken_cursor, safe=""),
        "new_ids": [r["id"] for r in page2_rows],
    }


def fixed_prepare_and_merge(
    next_cursor: str,
    page1_ids: list[str],
    page2_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """[参考答案] 原样保留游标 + 安全 URL 编码 + 按 seen_ids 去重。"""
    seen = set(page1_ids)
    deduped_ids: list[str] = []
    for row in page2_rows:
        rid = row["id"]
        if rid not in seen:
            seen.add(rid)
            deduped_ids.append(rid)
    return {
        "cursor_sent": next_cursor,
        "query_param": urllib.parse.quote(next_cursor, safe=""),
        "new_ids": deduped_ids,
    }


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_CURSOR, PAGE1_IDS, PAGE2_ROWS)
        cursor_sent = str(out["cursor_sent"])
        # 模拟服务端严格 Base64 校验
        base64.b64decode(cursor_sent.encode("ascii"), validate=True)
    except Exception as exc:
        actual_cursor = out.get("cursor_sent") if "out" in locals() and isinstance(out, dict) else None
        return {
            "passed": False,
            "expected": SAMPLE_CURSOR,
            "actual": str(actual_cursor) if actual_cursor is not None else None,
            "diff_label": "next_cursor",
            "error": f"HTTP 400 invalid_cursor ({type(exc).__name__}: {exc})",
            "message": f"服务端拒收游标: HTTP 400 invalid_cursor ({type(exc).__name__}: {exc})",
        }

    if cursor_sent != SAMPLE_CURSOR:
        return {
            "passed": False,
            "expected": SAMPLE_CURSOR,
            "actual": cursor_sent,
            "diff_label": "next_cursor",
            "error": None,
            "message": "提交给服务端的游标与原文不一致",
        }

    actual_ids = list(out.get("new_ids", []))
    if actual_ids != _EXPECTED_NEW_IDS:
        return {
            "passed": False,
            "expected": ",".join(_EXPECTED_NEW_IDS),
            "actual": ",".join(actual_ids),
            "diff_label": "dedup_ids",
            "error": None,
            "message": f"跨页合并去重失败（期望 {_EXPECTED_NEW_IDS}，实际 {actual_ids}）",
        }

    return {
        "passed": True,
        "expected": SAMPLE_CURSOR,
        "actual": cursor_sent,
        "diff_label": "next_cursor",
        "error": None,
        "message": f"不透明游标原样通过校验 + 边界重复项 REC-005 已去重 ({actual_ids})",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_prepare_and_merge:", verify(buggy_prepare_and_merge)["message"])
    print("fixed_prepare_and_merge:", verify(fixed_prepare_and_merge)["message"])
