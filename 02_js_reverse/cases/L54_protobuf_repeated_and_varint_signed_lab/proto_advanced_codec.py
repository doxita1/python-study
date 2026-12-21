"""
L54 实战编解码器（零依赖纯 Python 版）：Protobuf 进阶线型编码
覆盖全部 4 大现代 Wire Type：
  - WT=0 (Varint) + ZigZag 有符号编码 (`sint32` / `sint64`)：彻底避免负数变 10 字节超大数
  - WT=1 (64-bit little-endian IEEE 754 `double`)：`struct.pack("<d")`
  - WT=5 (32-bit little-endian IEEE 754 `float`) ：`struct.pack("<f")`
  - WT=2 (Length-delimited)：UTF-8 字符串 & `packed repeated uint32` 紧凑数组

与 `proto_advanced_codec.js` 达到 **100% 逐字节完全一致**！
直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/proto_advanced_codec.py
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import sys
from typing import Any

PROTO_SIGN_SECRET = b"L54_ADV_PROTO_SECRET_2026"
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF


def zigzag_encode_32(n: int) -> int:
    """将有符号 32 位整数通过 ZigZag 映射为小无符号整数（如 -1->1, 1->2, -42->83）。"""
    return ((n << 1) ^ (n >> 31)) & MASK32


def zigzag_decode_32(u: int) -> int:
    return (u >> 1) ^ -(u & 1)


def zigzag_encode_64(n: int) -> int:
    return ((n << 1) ^ (n >> 63)) & MASK64


def zigzag_decode_64(u: int) -> int:
    return (u >> 1) ^ -(u & 1)


def encode_varint(val: int) -> bytes:
    if val < 0:
        raise ValueError("encode_varint expects non-negative integer (apply ZigZag first for signed!)")
    out = bytearray()
    v = val
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res, pos
        shift += 7
    raise ValueError("Truncated Protobuf varint")


def _tag(field_num: int, wire_type: int) -> bytes:
    return encode_varint((field_num << 3) | wire_type)


def encode_geo_quote(msg: dict[str, Any]) -> bytes:
    """
    编码 GeoQuotePacket：
      1: sint32   price_delta   (WT=0, ZigZag32)
      2: double   latitude      (WT=1, <d)
      3: double   longitude     (WT=1, <d)
      4: float    rating        (WT=5, <f)
      5: string   station_name  (WT=2, UTF-8)
      6: repeated uint32 sensor_ids [packed=true] (WT=2)
      7: sint64   balance_delta (WT=0, ZigZag64)
    """
    out = bytearray()

    out.extend(_tag(1, 0))
    out.extend(encode_varint(zigzag_encode_32(int(msg["price_delta"]))))

    out.extend(_tag(2, 1))
    out.extend(struct.pack("<d", float(msg["latitude"])))

    out.extend(_tag(3, 1))
    out.extend(struct.pack("<d", float(msg["longitude"])))

    out.extend(_tag(4, 5))
    out.extend(struct.pack("<f", float(msg["rating"])))

    name_bytes = str(msg["station_name"]).encode("utf-8")
    out.extend(_tag(5, 2))
    out.extend(encode_varint(len(name_bytes)))
    out.extend(name_bytes)

    packed = bytearray()
    for sid in msg.get("sensor_ids", []):
        packed.extend(encode_varint(int(sid)))
    out.extend(_tag(6, 2))
    out.extend(encode_varint(len(packed)))
    out.extend(packed)

    out.extend(_tag(7, 0))
    out.extend(encode_varint(zigzag_encode_64(int(msg["balance_delta"]))))

    return bytes(out)


def decode_geo_quote(raw: bytes) -> dict[str, Any]:
    """完整解码 GeoQuotePacket 的全部 4 类 Wire Type。"""
    pos = 0
    result: dict[str, Any] = {
        "price_delta": 0,
        "latitude": 0.0,
        "longitude": 0.0,
        "rating": 0.0,
        "station_name": "",
        "sensor_ids": [],
        "balance_delta": 0,
    }
    while pos < len(raw):
        tag_val, pos = decode_varint(raw, pos)
        field_num = tag_val >> 3
        wire_type = tag_val & 0x07

        if wire_type == 0:
            uval, pos = decode_varint(raw, pos)
            if field_num == 1:
                result["price_delta"] = zigzag_decode_32(uval)
            elif field_num == 7:
                result["balance_delta"] = zigzag_decode_64(uval)
        elif wire_type == 1:
            (val64,) = struct.unpack_from("<d", raw, pos)
            pos += 8
            if field_num == 2:
                result["latitude"] = val64
            elif field_num == 3:
                result["longitude"] = val64
        elif wire_type == 5:
            (val32,) = struct.unpack_from("<f", raw, pos)
            pos += 4
            if field_num == 4:
                result["rating"] = val32
        elif wire_type == 2:
            ln, pos = decode_varint(raw, pos)
            chunk = raw[pos : pos + ln]
            pos += ln
            if field_num == 5:
                result["station_name"] = chunk.decode("utf-8")
            elif field_num == 6:
                p_pos = 0
                ids: list[int] = []
                while p_pos < len(chunk):
                    v, p_pos = decode_varint(chunk, p_pos)
                    ids.append(v)
                result["sensor_ids"] = ids
        else:
            raise ValueError(f"Unsupported wire type: {wire_type}")
    return result


def read_field1_as_raw_unsigned_varint(raw: bytes) -> int:
    """教学演示：如果忘了 ZigZag 直接把 sint32 当普通 uint32 读，-42 会被误读成 83！"""
    tag_val, pos = decode_varint(raw, 0)
    assert (tag_val >> 3) == 1 and (tag_val & 0x07) == 0
    raw_u, _ = decode_varint(raw, pos)
    return raw_u


def sign_proto_bytes(raw: bytes, ts: int) -> str:
    return hmac.new(PROTO_SIGN_SECRET, raw + str(ts).encode("utf-8"), hashlib.sha256).hexdigest()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample = {
        "price_delta": -42,
        "latitude": 31.230416,
        "longitude": 121.473701,
        "rating": 4.75,
        "station_name": "上海陆家嘴监测站",
        "sensor_ids": [101, 205, 309, 412],
        "balance_delta": -1024,
    }
    raw = encode_geo_quote(sample)
    decoded = decode_geo_quote(raw)
    misread = read_field1_as_raw_unsigned_varint(raw)
    assert decoded == sample and misread == 83
    print("[L54 proto_advanced_codec.py] Protobuf 4类线型 (ZigZag/double/float/packed) 自测 PASS")
    print(f"  帧总长={len(raw)}B | ZigZag -42 无解码误读={misread} -> 正确还原={decoded['price_delta']} | packed={decoded['sensor_ids']}")
