"""
L12 实战案例：纯 Python 教学版 Protobuf Wire-Format 编解码器（零外部 protoc 依赖）

对应标准 .proto 定义（详见同目录 README.md）：
    message UserInfo {
      uint64 uid = 1;       // wire_type 0 (Varint)          -> tag 0x08
      string nickname = 2;  // wire_type 2 (Length-delimited)-> tag 0x12
      uint32 level = 3;     // wire_type 0 (Varint)          -> tag 0x18
    }

    message LiveEvent {
      uint64 msg_id = 1;     // wire_type 0 -> tag 0x08
      string event_type = 2; // wire_type 2 -> tag 0x12
      UserInfo sender = 3;   // wire_type 2 -> tag 0x1a (嵌套子消息!)
      string content = 4;    // wire_type 2 -> tag 0x22
      uint32 value = 5;      // wire_type 0 -> tag 0x28
      uint64 ts_ms = 6;      // wire_type 0 -> tag 0x30
    }

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L12_websocket_protobuf_lab/proto_codec.py
"""

from __future__ import annotations

from typing import Any

WIRE_VARINT = 0
WIRE_LEN_DELIM = 2


def encode_varint(value: int) -> bytes:
    """Protobuf Base-128 Varint 编码：每字节低 7 位存数据，最高位 0x80 表示后方还有字节"""
    if value < 0:
        raise ValueError("本教学编解码器仅演示无符号 uint32/uint64 Varint")
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """从 buf[pos:] 解码一个 Varint，返回 (整数值, 新偏移量)"""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Varint 字节流意外截断")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            raise ValueError("Varint 超过 64 位上限")


def encode_field_varint(field_num: int, value: int) -> bytes:
    if value == 0:
        return b""  # proto3 默认值 0 可省略以压缩体积
    tag = (field_num << 3) | WIRE_VARINT
    return encode_varint(tag) + encode_varint(value)


def encode_field_bytes(field_num: int, payload: bytes) -> bytes:
    if not payload:
        return b""
    tag = (field_num << 3) | WIRE_LEN_DELIM
    return encode_varint(tag) + encode_varint(len(payload)) + payload


def encode_field_string(field_num: int, text: str) -> bytes:
    return encode_field_bytes(field_num, text.encode("utf-8"))


def dissect_wire_fields(buf: bytes) -> list[dict[str, Any]]:
    """类似 `protoc --decode_raw`：无需 .proto 即可解剖任意 Protobuf 二进制帧的字段号与线型"""
    fields: list[dict[str, Any]] = []
    pos = 0
    while pos < len(buf):
        start_pos = pos
        tag, pos = decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == WIRE_VARINT:
            val, pos = decode_varint(buf, pos)
            fields.append(
                {
                    "field": field_num,
                    "wire_type": wire_type,
                    "tag_hex": f"0x{tag:02x}",
                    "value": val,
                    "raw_hex": buf[start_pos:pos].hex(),
                }
            )
        elif wire_type == WIRE_LEN_DELIM:
            length, pos = decode_varint(buf, pos)
            end = pos + length
            if end > len(buf):
                raise ValueError(f"字段 {field_num} 长度越界")
            raw_payload = buf[pos:end]
            pos = end
            fields.append(
                {
                    "field": field_num,
                    "wire_type": wire_type,
                    "tag_hex": f"0x{tag:02x}",
                    "length": length,
                    "payload": raw_payload,
                    "raw_hex": buf[start_pos:pos].hex(),
                }
            )
        else:
            raise ValueError(f"未支持的 wire_type={wire_type}")
    return fields


def encode_user_info(user: dict[str, Any]) -> bytes:
    return b"".join(
        [
            encode_field_varint(1, int(user.get("uid", 0))),
            encode_field_string(2, str(user.get("nickname", ""))),
            encode_field_varint(3, int(user.get("level", 0))),
        ]
    )


def decode_user_info(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"uid": 0, "nickname": "", "level": 0}
    for f in dissect_wire_fields(buf):
        if f["field"] == 1 and f["wire_type"] == WIRE_VARINT:
            out["uid"] = int(f["value"])
        elif f["field"] == 2 and f["wire_type"] == WIRE_LEN_DELIM:
            out["nickname"] = f["payload"].decode("utf-8")
        elif f["field"] == 3 and f["wire_type"] == WIRE_VARINT:
            out["level"] = int(f["value"])
    return out


def encode_live_event(event: dict[str, Any]) -> bytes:
    sender_bytes = encode_user_info(event.get("sender") or {})
    return b"".join(
        [
            encode_field_varint(1, int(event.get("msg_id", 0))),
            encode_field_string(2, str(event.get("event_type", ""))),
            encode_field_bytes(3, sender_bytes),
            encode_field_string(4, str(event.get("content", ""))),
            encode_field_varint(5, int(event.get("value", 0))),
            encode_field_varint(6, int(event.get("ts_ms", 0))),
        ]
    )


def decode_live_event(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "msg_id": 0,
        "event_type": "",
        "sender": {"uid": 0, "nickname": "", "level": 0},
        "content": "",
        "value": 0,
        "ts_ms": 0,
    }
    for f in dissect_wire_fields(buf):
        fno, wt = f["field"], f["wire_type"]
        if fno == 1 and wt == WIRE_VARINT:
            out["msg_id"] = int(f["value"])
        elif fno == 2 and wt == WIRE_LEN_DELIM:
            out["event_type"] = f["payload"].decode("utf-8")
        elif fno == 3 and wt == WIRE_LEN_DELIM:
            out["sender"] = decode_user_info(f["payload"])
        elif fno == 4 and wt == WIRE_LEN_DELIM:
            out["content"] = f["payload"].decode("utf-8")
        elif fno == 5 and wt == WIRE_VARINT:
            out["value"] = int(f["value"])
        elif fno == 6 and wt == WIRE_VARINT:
            out["ts_ms"] = int(f["value"])
    return out


if __name__ == "__main__":
    sample = {
        "msg_id": 1001,
        "event_type": "danmaku",
        "sender": {"uid": 9527, "nickname": "逆向小白", "level": 12},
        "content": "主播讲得太清楚了！",
        "value": 1,
        "ts_ms": 1700000000123,
    }
    wire = encode_live_event(sample)
    raw_fields = dissect_wire_fields(wire)
    decoded = decode_live_event(wire)
    assert decoded == sample, f"Protobuf 往返不一致: {decoded}"

    tags_summary = ", ".join(f"f{x['field']}({x['tag_hex']})" for x in raw_fields)
    print("[L12 Protobuf Wire-Format | Python] 二进制帧编解码与原始字段解剖 PASS")
    print(f"  编码字节数 : {len(wire)} bytes | 前 16 字节 Hex: {wire[:16].hex(' ')}")
    print(f"  线型标签   : {tags_summary}")
    print(f"  解码还原   : [{decoded['event_type']}] {decoded['sender']['nickname']}(Lv.{decoded['sender']['level']}): {decoded['content']}")
