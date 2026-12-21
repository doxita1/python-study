"""
安卓闯关 AC22：移动端 `+35s` 时钟漂移 (`401 clock_skew`) 与重试复用 `X-Nonce` (`409 replay_detected`) 陷阱

【真实 OkHttp 弹性认证高频坑】
  服务端校验两条铁律：
    1. `abs(server_ts_ms - client_ts_ms) <= 15000`（远端时钟快 +35,000ms，未加 `server_offset_ms` 必报 `401 clock_skew`）；
    2. 每次请求（含重试请求！）必须携带从未出现过的全新 `X-Nonce`，复用上一次的 `X-Nonce` 必报 `409 replay_detected`！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 22 --mode=buggy --show-hint
"""

from __future__ import annotations

import secrets
from typing import Any, Callable

CHALLENGE_ID = 22
TITLE = "OkHttp +35s 时钟漂移校准与重试复用 X-Nonce (409 防重放) 陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md"

LOCAL_TS_MS = 1760000000000
SERVER_OFFSET_MS = 35_000
SERVER_TS_MS = LOCAL_TS_MS + SERVER_OFFSET_MS
MAX_SKEW_MS = 15_000

HINT = (
    "排查 2 个移动端时间窗 & 防重放铁律：\n"
    "  1. 客户端必须把 `calibrated_ts = local_ts_ms + server_offset_ms` 放入 `X-App-Ts`，否则 ±15s 窗口内必报 `401 clock_skew`；\n"
    "  2. 第一次请求与重试请求必须生成**彼此不同**的 `X-Nonce`（如 `secrets.token_hex(8)`），复用旧 Nonce 必报 `409 replay_detected`！"
)


def buggy_build_two_requests(local_ts_ms: int, server_offset_ms: int) -> list[dict[str, Any]]:
    """[含 2 处 Bug 起手代码] 忽略 server_offset_ms 且两次请求复用了同一个 X-Nonce！"""
    _ = server_offset_ms
    shared_nonce = "fixed_reused_nonce_01"  # Bug 2: 重试复用了同一个 Nonce！
    return [
        {"ts_ms": local_ts_ms, "nonce": shared_nonce},          # Bug 1: 未加 server_offset_ms
        {"ts_ms": local_ts_ms + 200, "nonce": shared_nonce},    # Bug 1 & 2
    ]


def fixed_build_two_requests(local_ts_ms: int, server_offset_ms: int) -> list[dict[str, Any]]:
    """[参考答案] 加上 server_offset_ms 校准时间，且每次请求生成独立随机 X-Nonce。"""
    return [
        {"ts_ms": local_ts_ms + server_offset_ms, "nonce": secrets.token_hex(8)},
        {"ts_ms": local_ts_ms + server_offset_ms + 200, "nonce": secrets.token_hex(8)},
    ]


def verify(fn: Callable[[int, int], list[dict[str, Any]]]) -> dict[str, Any]:
    try:
        reqs = fn(LOCAL_TS_MS, SERVER_OFFSET_MS)
    except Exception as exc:
        return {
            "passed": False,
            "expected": "2 calibrated requests with unique nonces",
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行异常: {type(exc).__name__}: {exc}",
        }

    if len(reqs) != 2:
        return {
            "passed": False,
            "expected": "2 requests",
            "actual": str(len(reqs)),
            "error": None,
            "message": "需返回包含首包与重试包的 2 组请求头参数",
        }

    seen_nonces: set[str] = set()
    for idx, r in enumerate(reqs, start=1):
        ts_val = int(r["ts_ms"])
        nonce = str(r["nonce"])
        if abs(SERVER_TS_MS - ts_val) > MAX_SKEW_MS:
            return {
                "passed": False,
                "expected": str(SERVER_TS_MS),
                "actual": str(ts_val),
                "error": None,
                "message": f"第 {idx} 次请求触发 HTTP 401 clock_skew（偏差 {ts_val - SERVER_TS_MS:+d}ms 超过 ±15000ms）",
            }
        if not nonce or nonce in seen_nonces:
            return {
                "passed": False,
                "expected": "unique_nonce_per_request",
                "actual": nonce,
                "error": None,
                "message": f"第 {idx} 次请求复用旧 X-Nonce ({nonce}) 触发 HTTP 409 replay_detected",
            }
        seen_nonces.add(nonce)

    return {
        "passed": True,
        "expected": "calibrated+unique",
        "actual": "calibrated+unique",
        "error": None,
        "message": "时钟校准 (+35,000ms) 与独立 X-Nonce 防重放 100% 通过",
    }
