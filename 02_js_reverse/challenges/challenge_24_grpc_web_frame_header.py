"""
闯关 24：gRPC-Web (`application/grpc-web-text`) 漏剥 5 字节帧头直接喂给 Protobuf

【真实接单场景】
  现代中后台/云服务使用 `Content-Type: application/grpc-web-text` 传输 Base64 编码的二进制帧：
    - 帧 1（Data Frame）：`[0x00 (1B Flags)][4B 大端长度][Protobuf 载荷]`
    - 帧 2（Trailer Frame）：`[0x80 (1B Trailer Flag)][4B 大端长度][b"grpc-status: 0\\r\\n"]`
  新手 Base64 解码后直接丢给 Protobuf 解析器——首字节 `0x00` 根本不是合法 Protobuf Tag，瞬间报错！

【你的任务】
  修复 `buggy_decode()`，先按 `struct.unpack(">BI", raw[pos:pos+5])` 拆出 5 字节帧头，
  将 `flags == 0x00` 的数据帧交给 Protobuf 解析，并读取 `flags == 0x80` 的 Trailer 帧确认 `grpc-status: 0`。
"""

from __future__ import annotations

import base64
import struct
from typing import Any, Callable

CHALLENGE_ID = 24
TITLE = "gRPC-Web (grpc-web-text) 漏剥 5 字节帧头 [Flags 1B][Len 4B]"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L48_grpc_web_text_frame_lab/README.md"


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint")


def decode_simple_proto(payload: bytes) -> dict[str, Any]:
    """轻量 Protobuf 解码器（字段 1=varint id，字段 2=string name）。"""
    pos = 0
    res: dict[str, Any] = {}
    while pos < len(payload):
        tag, pos = _decode_varint(payload, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Invalid Protobuf field tag 0（疑似忘了先剥离 5 字节 gRPC-Web 帧头！）")
        if wire_type == 0:
            v, pos = _decode_varint(payload, pos)
            res["id" if field_num == 1 else f"f{field_num}"] = v
        elif wire_type == 2:
            ln, pos = _decode_varint(payload, pos)
            txt = payload[pos : pos + ln].decode("utf-8")
            pos += ln
            res["name" if field_num == 2 else f"f{field_num}"] = txt
        else:
            raise ValueError(f"Unsupported wire_type={wire_type}")
    return res


def _build_grpc_web_text_sample() -> str:
    # Field 1 (varint): id = 2026 | Field 2 (len-delimited): name = "gRPC商品样本"
    name_bytes = "gRPC商品样本".encode("utf-8")
    pb_msg = (
        bytes([(1 << 3) | 0])
        + _encode_varint(2026)
        + bytes([(2 << 3) | 2])
        + _encode_varint(len(name_bytes))
        + name_bytes
    )
    trailer = b"grpc-status: 0\r\ngrpc-message: ok\r\n"
    data_frame = struct.pack(">BI", 0x00, len(pb_msg)) + pb_msg
    trailer_frame = struct.pack(">BI", 0x80, len(trailer)) + trailer
    return base64.b64encode(data_frame + trailer_frame).decode("ascii")


SAMPLE_GRPC_WEB_TEXT = _build_grpc_web_text_sample()
EXPECTED_RESULT = {"id": 2026, "name": "gRPC商品样本", "grpc_status": "0"}

EXPECTED_SPEC: dict[str, Any] = {
    "sample_b64": SAMPLE_GRPC_WEB_TEXT,
    "expected": EXPECTED_RESULT,
    "rule": "Base64 解码后按 5 字节头 struct.unpack('>BI', raw[pos:pos+5]) 循环拆帧：flags=0x00 为 Protobuf 数据帧，flags=0x80 为 Trailer 帧。",
}

HINT = (
    "`application/grpc-web-text` 解开 Base64 后，每一帧前面都有 5 字节头 `[1B flags][4B big-endian length]`：\n"
    "    flags, length = struct.unpack('>BI', raw[pos:pos + 5])\n"
    "    body = raw[pos + 5 : pos + 5 + length]\n"
    "  `flags == 0x00` 时调用 `decode_simple_proto(body)`；`flags == 0x80` 时解码 UTF-8 提取 `grpc-status`！"
)


def buggy_decode(grpc_web_text_b64: str) -> dict[str, Any]:
    """[含典型 Bug 的起手代码] 跳过 5 字节帧头，直接把整段 Base64 解码字节喂给 Protobuf 解析器！"""
    raw = base64.b64decode(grpc_web_text_b64)
    # Bug: raw[0] 是 gRPC 帧标志 0x00，直接喂给 Protobuf 解析立刻触发 field_num == 0 报错！
    return decode_simple_proto(raw)


def fixed_decode(grpc_web_text_b64: str) -> dict[str, Any]:
    """[参考答案] 逐帧剥离 5 字节 gRPC-Web 帧头，分别解析 Data 帧与 Trailer 帧。"""
    raw = base64.b64decode(grpc_web_text_b64)
    pos = 0
    result: dict[str, Any] = {}
    while pos + 5 <= len(raw):
        flags, length = struct.unpack(">BI", raw[pos : pos + 5])
        body = raw[pos + 5 : pos + 5 + length]
        pos += 5 + length
        if flags == 0x00:
            result.update(decode_simple_proto(body))
        elif flags == 0x80:
            for line in body.decode("utf-8").splitlines():
                if line.lower().startswith("grpc-status:"):
                    result["grpc_status"] = line.split(":", 1)[1].strip()
    return result


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = fn(SAMPLE_GRPC_WEB_TEXT)
    except Exception as exc:
        return {
            "passed": False,
            "expected": str(EXPECTED_RESULT),
            "actual": None,
            "diff_label": "grpc_web_decoded",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"gRPC-Web 解包报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_RESULT
    return {
        "passed": passed,
        "expected": str(EXPECTED_RESULT),
        "actual": str(actual),
        "diff_label": "grpc_web_decoded",
        "error": None,
        "message": (
            f"gRPC-Web 5B 帧头剥离 + Protobuf + Trailer(status=0) 解码成功 ({actual['name']})"
            if passed
            else "解码结果与预期不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_decode:", verify(buggy_decode)["message"])
    print("fixed_decode:", verify(fixed_decode)["message"])
