"""
闯关 28：Protobuf `sint32` ZigZag 有符号编码坑（把 `-42` 误读成无符号 `83`！）

【真实接单场景】
  行情涨跌、库存增减等 Protobuf 接口常用 `sint32`（ZigZag + Varint）表示负数：
    `0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ..., -42 -> 83, -1024 -> 2047`。
  新手解完 Varint 后忘记做 ZigZag 还原 `(u >> 1) ^ -(u & 1)`，导致价格跌幅 `-42` 全被错采成正数 `83`！

【你的任务】
  修复 `buggy_decode_sint32()`，在解出 Varint 后补上 ZigZag 还原公式 `(u >> 1) ^ -(u & 1)`。
"""

from __future__ import annotations

import json
from typing import Any, Callable

CHALLENGE_ID = 28
TITLE = "Protobuf sint32 ZigZag 有符号解码坑 (把 -42 错读成无符号 83)"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L54_protobuf_repeated_and_varint_signed_lab/README.md"


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    v = val
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _zigzag_encode_32(n: int) -> int:
    return ((n << 1) ^ (n >> 31)) & 0xFFFFFFFF


# 构造真实 Protobuf 二进制帧：field 1 (sint32) = -42 (ZigZag=83), field 2 (sint32) = -1024 (ZigZag=2047)
SAMPLE_PROTO_BYTES = (
    bytes([(1 << 3) | 0])
    + _encode_varint(_zigzag_encode_32(-42))
    + bytes([(2 << 3) | 0])
    + _encode_varint(_zigzag_encode_32(-1024))
)
EXPECTED_OBJ = {"delta_a": -42, "delta_b": -1024}
EXPECTED_JSON = json.dumps(EXPECTED_OBJ, separators=(",", ":"))

EXPECTED_SPEC: dict[str, Any] = {
    "expected": EXPECTED_OBJ,
    "wire_hex": SAMPLE_PROTO_BYTES.hex(),
    "rule": "Protobuf sint32 / sint64 经 Varint 解出无符号整数 u 后，必须执行 ZigZag 还原 `(u >> 1) ^ -(u & 1)`。",
}

HINT = (
    "ZigZag 把小负数映射到小正整数（`-42 -> 83`, `-1024 -> 2047`）以节省 Varint 字节数。\n"
    "  还原公式只有 1 行：`(u >> 1) ^ -(u & 1)`（偶数变正数 `u/2`，奇数变负数 `-(u+1)/2`）。"
)


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    shift = 0
    val = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def buggy_decode_sint32(proto_bytes: bytes) -> dict[str, int]:
    """[含典型 Bug 的起手代码] 直接把 Varint 当无符号整数返回（-42 变 83，-1024 变 2047）！"""
    pos = 0
    fields: dict[int, int] = {}
    while pos < len(proto_bytes):
        tag, pos = _read_varint(proto_bytes, pos)
        field_num = tag >> 3
        u, pos = _read_varint(proto_bytes, pos)
        # Bug: 漏了 ZigZag 有符号还原！
        fields[field_num] = u
    return {"delta_a": fields[1], "delta_b": fields[2]}


def fixed_decode_sint32(proto_bytes: bytes) -> dict[str, int]:
    """[参考答案] 解出 Varint 后执行标准 ZigZag 还原 `(u >> 1) ^ -(u & 1)`。"""
    pos = 0
    fields: dict[int, int] = {}
    while pos < len(proto_bytes):
        tag, pos = _read_varint(proto_bytes, pos)
        field_num = tag >> 3
        u, pos = _read_varint(proto_bytes, pos)
        fields[field_num] = (u >> 1) ^ -(u & 1)
    return {"delta_a": fields[1], "delta_b": fields[2]}


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual_obj = fn(SAMPLE_PROTO_BYTES)
        actual_json = json.dumps(actual_obj, separators=(",", ":"))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_JSON,
            "actual": None,
            "diff_label": "protobuf_sint32",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"Protobuf 解析异常: {type(exc).__name__}: {exc}",
        }

    passed = actual_obj == EXPECTED_OBJ
    return {
        "passed": passed,
        "expected": EXPECTED_JSON,
        "actual": actual_json,
        "diff_label": "protobuf_sint32",
        "error": None,
        "message": (
            f"Protobuf ZigZag sint32 还原成功 ({actual_json})"
            if passed
            else f"sint32 数值失真（收到无符号原始 Varint {actual_json}，预期有符号 {EXPECTED_JSON}）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decode_sint32:", verify(buggy_decode_sint32)["message"])
    print("fixed_decode_sint32:", verify(fixed_decode_sint32)["message"])
