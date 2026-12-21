"""
闯关 11：严格时间窗与本地时钟漂移自校准（+45s 偏差触发 clock_skew_exceeded）

【真实接单场景】
  本地电脑调试跑得好好的，部署到海外/云服务器一跑全报 `HTTP 401 timestamp_expired`！
  原因：服务器开启了 ±15 秒严格时间窗校验，并按 30 秒时间槽 `slot = ts_ms // 30000` 参与 HMAC 签名；
  你的机器时钟比服务端慢了 45 秒（`server_offset_ms = +45000`），没做时钟校准时既超窗又算错时间槽！

【你的任务】
  修复 `buggy_sign()`，用通过服务端 `Date` 头或 `/api/server-time` 测出的 `server_offset_ms`
  先校准时间戳 `calibrated_ts = local_ms + server_offset_ms`，再计算 `slot` 与 HMAC-SHA256 签名。
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Callable

CHALLENGE_ID = 11
TITLE = "严格时间窗与本地时钟漂移自校准 (+45s 偏移)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L33_time_window_clock_skew_lab/README.md"

SECRET_KEY = "time_window_hmac_secret_2026"
WINDOW_MS = 15_000
SLOT_MS = 30_000

SAMPLE_PAGE = 3
LOCAL_CLOCK_MS = 1_700_000_000_000
SERVER_OFFSET_MS = 45_000  # 服务端时钟比本机快 45 秒
SERVER_NOW_MS = LOCAL_CLOCK_MS + SERVER_OFFSET_MS

_EXPECTED_SLOT = SERVER_NOW_MS // SLOT_MS
_EXPECTED_SIGN = hmac.new(
    SECRET_KEY.encode("utf-8"),
    f"page={SAMPLE_PAGE}&slot={_EXPECTED_SLOT}&ts={SERVER_NOW_MS}".encode("utf-8"),
    hashlib.sha256,
).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "local_clock_ms": LOCAL_CLOCK_MS,
    "server_offset_ms": SERVER_OFFSET_MS,
    "server_now_ms": SERVER_NOW_MS,
    "max_skew_ms": WINDOW_MS,
    "expected_slot": _EXPECTED_SLOT,
    "expected_sign": _EXPECTED_SIGN,
    "rule": "用 calibrated_ts = local_ms + server_offset_ms 校准后再计算 slot = calibrated_ts // 30000 与 HMAC-SHA256。",
}

HINT = (
    "排查严格时间窗接口的 2 个关键点：\n"
    "  1. 先计算校准后的服务端时间戳：`ts = local_ms + server_offset_ms`（使 `abs(ts - server_now) <= 15000ms`）；\n"
    "  2. 用校准后的 `ts` 计算 30 秒时间槽 `slot = ts // 30000`，再对 `f'page={page}&slot={slot}&ts={ts}'` 做 HMAC-SHA256！"
)


def buggy_sign(page: int, local_ms: int, server_offset_ms: int) -> dict[str, Any]:
    """[含典型 Bug 的起手代码] 忽略 server_offset_ms，直接拿未校准的本机时间算签名！"""
    _ = server_offset_ms  # Bug: 忽略了已测出的 +45s 时钟偏移
    ts = local_ms
    slot = ts // SLOT_MS
    sign = hmac.new(
        SECRET_KEY.encode("utf-8"),
        f"page={page}&slot={slot}&ts={ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"ts": ts, "slot": slot, "sign": sign}


def fixed_sign(page: int, local_ms: int, server_offset_ms: int) -> dict[str, Any]:
    """[参考答案] 先用 server_offset_ms 校准时间戳，再算时间槽与签名。"""
    ts = local_ms + server_offset_ms
    slot = ts // SLOT_MS
    sign = hmac.new(
        SECRET_KEY.encode("utf-8"),
        f"page={page}&slot={slot}&ts={ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"ts": ts, "slot": slot, "sign": sign}


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_PAGE, LOCAL_CLOCK_MS, SERVER_OFFSET_MS)
    except Exception as exc:
        return {
            "passed": False,
            "expected": str(SERVER_NOW_MS),
            "actual": None,
            "diff_label": "calibrated_ts",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"函数执行报错: {type(exc).__name__}: {exc}",
        }

    if not isinstance(out, dict):
        return {
            "passed": False,
            "expected": "dict(ts, slot, sign)",
            "actual": str(type(out)),
            "diff_label": "clock_skew",
            "error": None,
            "message": "返回值必须包含 ts / slot / sign",
        }

    actual_ts = int(out.get("ts", 0))
    actual_slot = int(out.get("slot", -1))
    actual_sign = str(out.get("sign", ""))
    skew = abs(actual_ts - SERVER_NOW_MS)

    if skew > WINDOW_MS:
        return {
            "passed": False,
            "expected": f"ts={SERVER_NOW_MS},slot={_EXPECTED_SLOT}",
            "actual": f"ts={actual_ts},slot={actual_slot}",
            "diff_label": "clock_skew_window",
            "error": None,
            "message": f"HTTP 401 clock_skew_exceeded（时钟偏差 {skew}ms > 允许窗口 {WINDOW_MS}ms，slot={actual_slot} != {_EXPECTED_SLOT}）",
        }

    if actual_slot != _EXPECTED_SLOT or actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "diff_label": "window_sign",
            "error": None,
            "message": "时间槽或 HMAC-SHA256 签名与服务端预期不符",
        }

    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "window_sign",
        "error": None,
        "message": f"时钟偏移校准成功 (skew={skew}ms, slot={actual_slot}, sign={actual_sign[:16]}...)",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
