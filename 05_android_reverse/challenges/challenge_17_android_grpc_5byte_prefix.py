"""
安卓闯关 AC17：移动端 `gRPC` 5 字节长度前缀帧头 (`[flags(1B)][msg_len(4B BE)]`) 忘记剥离陷阱

【真实大厂 App 高频坑】
  抓包遇到 `Content-Type: application/grpc` 或 `application/grpc-web+proto`，
  响应体前 5 个字节永远不是 Protobuf 字段，而是 gRPC 帧头：
    - 第 1 字节：`flags`（`0x00` 表示普通 Data 帧，`0x80` 表示 Trailer 元数据帧）；
    - 第 2–5 字节：`big-endian uint32` 消息长度（`struct.unpack(">BI", frame[:5])`）。

  新手直接把整段响应塞进 Protobuf 解析器，第 1 个字节 `0x00` 就会立刻把 `tag` 解析炸掉！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 17 --mode=buggy --show-hint
"""

from __future__ import annotations

import struct
from typing import Any, Callable

CHALLENGE_ID = 17
TITLE = "移动端 gRPC 5 字节帧头 ([flags 1B][len 4B BE]) 剥离陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A22_android_grpc_and_http2_mobile_api_lab/README.md"


def _encode_simple_proto(sku: str, price: int) -> bytes:
    sku_b = sku.encode("utf-8")
    # field 1 (string): tag=0x0a; field 2 (varint): tag=0x10
    p = bytearray([0x0A, len(sku_b)]) + sku_b + bytearray([0x10])
    v = price
    while True:
        b = v & 0x7F
        v >>= 7
        p.append(b | 0x80 if v else b)
        if not v:
            break
    return bytes(p)


def _decode_simple_proto(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    off = 0
    while off < len(buf):
        tag = buf[off]
        off += 1
        fn, wt = tag >> 3, tag & 0x7
        if fn == 0:
            raise ValueError("非法 Protobuf field_number=0（疑似忘记剥离 gRPC 5 字节帧头！）")
        if wt == 2:
            ln = buf[off]
            off += 1
            out["sku"] = buf[off : off + ln].decode("utf-8")
            off += ln
        elif wt == 0:
            val, shift = 0, 0
            while off < len(buf):
                b = buf[off]
                off += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            out["price"] = val
        else:
            raise ValueError(f"非法 Protobuf wire_type={wt}")
    return out


_INNER_PROTO = _encode_simple_proto("GRPC-8801", 299)
SAMPLE_GRPC_FRAME = struct.pack(">BI", 0x00, len(_INNER_PROTO)) + _INNER_PROTO
_EXPECTED = {"sku": "GRPC-8801", "price": 299}

HINT = (
    "排查要点：\n"
    "  1. gRPC / gRPC-Web 每条消息都带有 5 字节前缀：`flags, msg_len = struct.unpack('>BI', frame[:5])`；\n"
    "  2. 必须先切出真正的 Protobuf 负载：`proto_bytes = frame[5 : 5 + msg_len]`，再交给 Protobuf 解码器！"
)


def buggy_decode_grpc(frame: bytes) -> dict[str, Any]:
    """[含 Bug 起手代码] 忘记剥离前 5 字节 gRPC 帧头，直接把 0x00... 喂给 Protobuf 解码器！"""
    return _decode_simple_proto(frame)


def fixed_decode_grpc(frame: bytes) -> dict[str, Any]:
    """[参考答案] 解析大端 5 字节 gRPC 帧头后切片提取真实 Protobuf 负载。"""
    flags, msg_len = struct.unpack(">BI", frame[:5])
    if flags != 0x00:
        raise ValueError(f"非 Data 帧 flags={flags}")
    return _decode_simple_proto(frame[5 : 5 + msg_len])


def verify(fn: Callable[[bytes], dict[str, Any]]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_GRPC_FRAME)
    except Exception as exc:
        return {
            "passed": False,
            "expected": str(_EXPECTED),
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"gRPC 解包失败: {type(exc).__name__}: {exc}",
        }

    if actual != _EXPECTED:
        return {
            "passed": False,
            "expected": str(_EXPECTED),
            "actual": str(actual),
            "error": None,
            "message": "解码字段与预期不符",
        }
    return {
        "passed": True,
        "expected": str(_EXPECTED),
        "actual": str(actual),
        "error": None,
        "message": f"gRPC 5字节帧头剥离与 Protobuf 解码 100% 通过 ({actual})",
    }
