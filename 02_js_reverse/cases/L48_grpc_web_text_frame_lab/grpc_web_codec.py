"""
L48 实战案例：现代企业后台 gRPC-Web (`application/grpc-web-text`) 编解码器
Python 零依赖版（struct.pack('>BI') 5 字节帧头 + Protobuf Wire-Format + Base64）

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L48_grpc_web_text_frame_lab/grpc_web_codec.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Any

GRPC_SIGN_SECRET = b"GRPC_WEB_LAB48_SECRET_2026"
FLAG_DATA = 0x00
FLAG_TRAILER = 0x80


def encode_varint(value: int) -> bytes:
    v = int(value)
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("Varint 字节流意外截断")


def _pb_varint(field_num: int, value: int) -> bytes:
    if not value:
        return b""
    return encode_varint((field_num << 3) | 0) + encode_varint(value)


def _pb_bytes(field_num: int, payload: bytes) -> bytes:
    if not payload:
        return b""
    return encode_varint((field_num << 3) | 2) + encode_varint(len(payload)) + payload


def _pb_str(field_num: int, text: str) -> bytes:
    return _pb_bytes(field_num, text.encode("utf-8"))


def encode_list_request_pb(page: int, page_size: int, keyword: str) -> bytes:
    return _pb_varint(1, page) + _pb_varint(2, page_size) + _pb_str(3, keyword)


def decode_list_request_pb(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"page": 0, "page_size": 0, "keyword": ""}
    pos = 0
    while pos < len(buf):
        tag, pos = decode_varint(buf, pos)
        field_num, wire_type = tag >> 3, tag & 0x07
        if field_num == 0:
            raise ValueError("非法 Protobuf 字段号 0（大概率忘记剥离 5 字节 gRPC-Web 帧头！）")
        if wire_type == 0:
            val, pos = decode_varint(buf, pos)
            if field_num == 1:
                out["page"] = val
            elif field_num == 2:
                out["page_size"] = val
        elif wire_type == 2:
            length, pos = decode_varint(buf, pos)
            chunk = buf[pos : pos + length]
            pos += length
            if field_num == 3:
                out["keyword"] = chunk.decode("utf-8")
        else:
            raise ValueError(f"未支持的 wire_type={wire_type}")
    return out


def encode_catalog_item_pb(item: dict[str, Any]) -> bytes:
    return _pb_varint(1, int(item["id"])) + _pb_str(2, str(item["name"])) + _pb_varint(3, int(item["price_fen"]))


def decode_catalog_item_pb(buf: bytes) -> dict[str, Any]:
    item: dict[str, Any] = {"id": 0, "name": "", "price_fen": 0}
    pos = 0
    while pos < len(buf):
        tag, pos = decode_varint(buf, pos)
        field_num, wire_type = tag >> 3, tag & 0x07
        if field_num == 0:
            raise ValueError("非法 Protobuf 字段号 0（疑似未剥离 5 字节帧头！）")
        if wire_type == 0:
            val, pos = decode_varint(buf, pos)
            if field_num == 1:
                item["id"] = val
            elif field_num == 3:
                item["price_fen"] = val
        elif wire_type == 2:
            length, pos = decode_varint(buf, pos)
            chunk = buf[pos : pos + length]
            pos += length
            if field_num == 2:
                item["name"] = chunk.decode("utf-8")
        else:
            raise ValueError(f"未支持的 wire_type={wire_type}")
    return item


def encode_list_response_pb(page: int, total: int, items: list[dict[str, Any]]) -> bytes:
    parts = [_pb_varint(1, page), _pb_varint(2, total)]
    for it in items:
        parts.append(_pb_bytes(3, encode_catalog_item_pb(it)))
    return b"".join(parts)


def decode_list_response_pb(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"page": 0, "total": 0, "items": []}
    pos = 0
    while pos < len(buf):
        tag, pos = decode_varint(buf, pos)
        field_num, wire_type = tag >> 3, tag & 0x07
        if field_num == 0:
            raise ValueError("非法 Protobuf 字段号 0（疑似忘记剥离 5 字节 gRPC-Web 帧头！）")
        if wire_type == 0:
            val, pos = decode_varint(buf, pos)
            if field_num == 1:
                out["page"] = val
            elif field_num == 2:
                out["total"] = val
        elif wire_type == 2:
            length, pos = decode_varint(buf, pos)
            chunk = buf[pos : pos + length]
            pos += length
            if field_num == 3:
                out["items"].append(decode_catalog_item_pb(chunk))
        else:
            raise ValueError(f"未支持的 wire_type={wire_type}")
    return out


def encode_grpc_frame(flags: int, payload: bytes) -> bytes:
    """标准 5 字节 gRPC-Web 帧头：[1B flags][4B big-endian length] + payload"""
    return struct.pack(">BI", flags & 0xFF, len(payload)) + payload


def encode_grpc_web_text(data_pb: bytes, trailers: dict[str, str] | None = None) -> str:
    frames = [encode_grpc_frame(FLAG_DATA, data_pb)]
    if trailers:
        trailer_str = "".join(f"{k}:{v}\r\n" for k, v in trailers.items())
        frames.append(encode_grpc_frame(FLAG_TRAILER, trailer_str.encode("ascii")))
    return base64.b64encode(b"".join(frames)).decode("ascii")


def decode_grpc_web_text(b64_text: str) -> tuple[list[bytes], dict[str, str]]:
    raw = base64.b64decode(b64_text.strip())
    data_frames: list[bytes] = []
    trailers: dict[str, str] = {}
    pos = 0
    while pos < len(raw):
        if pos + 5 > len(raw):
            raise ValueError("gRPC-Web 帧头不足 5 字节")
        flags, length = struct.unpack_from(">BI", raw, pos)
        pos += 5
        if pos + length > len(raw):
            raise ValueError("gRPC-Web 帧体被截断")
        body = raw[pos : pos + length]
        pos += length
        if flags == FLAG_DATA:
            data_frames.append(body)
        elif flags == FLAG_TRAILER:
            for line in body.decode("ascii").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    trailers[k.strip().lower()] = v.strip()
    return data_frames, trailers


def sign_grpc_raw_bytes(raw_frame_bytes: bytes, ts: int | str) -> str:
    return hmac.new(GRPC_SIGN_SECRET, raw_frame_bytes + f"|{ts}".encode("utf-8"), hashlib.sha256).hexdigest()


def build_signed_grpc_request(page: int, page_size: int, keyword: str, ts: int | str | None = None) -> dict[str, str]:
    ts_str = str(ts if ts is not None else int(time.time()))
    raw_frame = encode_grpc_frame(FLAG_DATA, encode_list_request_pb(page, page_size, keyword))
    return {
        "body_b64": base64.b64encode(raw_frame).decode("ascii"),
        "raw_hex": raw_frame.hex(),
        "ts": ts_str,
        "sign": sign_grpc_raw_bytes(raw_frame, ts_str),
    }


if __name__ == "__main__":
    req = build_signed_grpc_request(1, 3, "企业网关", ts=1700000000)
    raw_frame = bytes.fromhex(req["raw_hex"])

    # 反面教材：不剥离 5 字节头直接喂给 Protobuf 解析器 -> 立刻触发 field_num == 0 报错！
    unstripped_failed = False
    try:
        decode_list_request_pb(raw_frame)
    except ValueError:
        unstripped_failed = True
    assert unstripped_failed

    data_frames, _ = decode_grpc_web_text(req["body_b64"])
    decoded = decode_list_request_pb(data_frames[0])
    assert decoded == {"page": 1, "page_size": 3, "keyword": "企业网关"}

    print("[L48 gRPC-Web-Text (5B帧头+Protobuf) | Python] grpc_web_codec.py 自测 PASS")
    print(f"  5字节帧头+体Hex : {req['raw_hex']} (未剥离5B头报错验证=PASS)")
    print(f"  Base64 请求体   : {req['body_b64']}")
    print(f"  解码还原        : {decoded}")
