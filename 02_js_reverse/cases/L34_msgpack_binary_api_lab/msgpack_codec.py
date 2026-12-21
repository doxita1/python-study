"""
L34 实战编解码器（零第三方依赖纯 Python 版）：标准 MessagePack 编解码 + 原始二进制签名

支持类型：nil(None) / bool / int(fixint, uint8/16/32/64, int8/16/32) / str(fixstr, str8, str16) /
         list(fixarray, array16) / dict(fixmap, map16)
编码字节流与 `msgpack_codec.js` 及官方 MessagePack 规范 100% 逐字节一致！

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L34_msgpack_binary_api_lab/msgpack_codec.py
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import sys
from typing import Any

MSGPACK_SIGN_SECRET = b"L34_MSGPACK_SIGN_KEY_2026"


def encode_msgpack(obj: Any) -> bytes:
    """将 Python 对象编码为标准 MessagePack 二进制字节流。"""
    out = bytearray()
    _pack_into(obj, out)
    return bytes(out)


def _pack_into(obj: Any, out: bytearray) -> None:
    if obj is None:
        out.append(0xC0)
    elif isinstance(obj, bool):
        out.append(0xC3 if obj else 0xC2)
    elif isinstance(obj, int):
        if 0 <= obj <= 0x7F:
            out.append(obj)
        elif -32 <= obj < 0:
            out.append(obj & 0xFF)
        elif 0x80 <= obj <= 0xFF:
            out.append(0xCC)
            out.append(obj)
        elif 0x100 <= obj <= 0xFFFF:
            out.append(0xCD)
            out.extend(struct.pack(">H", obj))
        elif 0x10000 <= obj <= 0xFFFFFFFF:
            out.append(0xCE)
            out.extend(struct.pack(">I", obj))
        elif 0x100000000 <= obj <= 0xFFFFFFFFFFFFFFFF:
            out.append(0xCF)
            out.extend(struct.pack(">Q", obj))
        elif -128 <= obj < -32:
            out.append(0xD0)
            out.extend(struct.pack(">b", obj))
        elif -32768 <= obj < -128:
            out.append(0xD1)
            out.extend(struct.pack(">h", obj))
        elif -2147483648 <= obj < -32768:
            out.append(0xD2)
            out.extend(struct.pack(">i", obj))
        else:
            out.append(0xD3)
            out.extend(struct.pack(">q", obj))
    elif isinstance(obj, str):
        raw = obj.encode("utf-8")
        n = len(raw)
        if n <= 31:
            out.append(0xA0 | n)
        elif n <= 0xFF:
            out.append(0xD9)
            out.append(n)
        elif n <= 0xFFFF:
            out.append(0xDA)
            out.extend(struct.pack(">H", n))
        else:
            raise ValueError(f"String too long for teaching encoder: {n}")
        out.extend(raw)
    elif isinstance(obj, (list, tuple)):
        n = len(obj)
        if n <= 15:
            out.append(0x90 | n)
        elif n <= 0xFFFF:
            out.append(0xDC)
            out.extend(struct.pack(">H", n))
        else:
            raise ValueError(f"Array too long: {n}")
        for item in obj:
            _pack_into(item, out)
    elif isinstance(obj, dict):
        n = len(obj)
        if n <= 15:
            out.append(0x80 | n)
        elif n <= 0xFFFF:
            out.append(0xDE)
            out.extend(struct.pack(">H", n))
        else:
            raise ValueError(f"Map too large: {n}")
        for k, v in obj.items():
            _pack_into(str(k), out)
            _pack_into(v, out)
    else:
        raise TypeError(f"Unsupported MessagePack type: {type(obj).__name__}")


def decode_msgpack(data: bytes) -> Any:
    """将标准 MessagePack 二进制字节流解码为 Python 对象。"""
    val, next_pos = _unpack_at(memoryview(data), 0)
    if next_pos != len(data):
        raise ValueError(f"Trailing bytes after MessagePack root object: {len(data) - next_pos}B")
    return val


def _unpack_at(buf: memoryview, pos: int) -> tuple[Any, int]:
    b = buf[pos]
    pos += 1

    # positive fixint (0x00..0x7f)
    if b <= 0x7F:
        return b, pos
    # fixmap (0x80..0x8f)
    if 0x80 <= b <= 0x8F:
        return _unpack_map(buf, pos, b & 0x0F)
    # fixarray (0x90..0x9f)
    if 0x90 <= b <= 0x9F:
        return _unpack_array(buf, pos, b & 0x0F)
    # fixstr (0xa0..0xbf)
    if 0xA0 <= b <= 0xBF:
        n = b & 0x1F
        return bytes(buf[pos : pos + n]).decode("utf-8"), pos + n
    # negative fixint (0xe0..0xff)
    if b >= 0xE0:
        return b - 256, pos

    if b == 0xC0:
        return None, pos
    if b == 0xC2:
        return False, pos
    if b == 0xC3:
        return True, pos
    if b == 0xCC:
        return buf[pos], pos + 1
    if b == 0xCD:
        return struct.unpack_from(">H", buf, pos)[0], pos + 2
    if b == 0xCE:
        return struct.unpack_from(">I", buf, pos)[0], pos + 4
    if b == 0xCF:
        return struct.unpack_from(">Q", buf, pos)[0], pos + 8
    if b == 0xD0:
        return struct.unpack_from(">b", buf, pos)[0], pos + 1
    if b == 0xD1:
        return struct.unpack_from(">h", buf, pos)[0], pos + 2
    if b == 0xD2:
        return struct.unpack_from(">i", buf, pos)[0], pos + 4
    if b == 0xD3:
        return struct.unpack_from(">q", buf, pos)[0], pos + 8
    if b == 0xD9:
        n = buf[pos]
        pos += 1
        return bytes(buf[pos : pos + n]).decode("utf-8"), pos + n
    if b == 0xDA:
        n = struct.unpack_from(">H", buf, pos)[0]
        pos += 2
        return bytes(buf[pos : pos + n]).decode("utf-8"), pos + n
    if b == 0xDC:
        n = struct.unpack_from(">H", buf, pos)[0]
        return _unpack_array(buf, pos + 2, n)
    if b == 0xDE:
        n = struct.unpack_from(">H", buf, pos)[0]
        return _unpack_map(buf, pos + 2, n)

    raise ValueError(f"Unsupported MessagePack marker: 0x{b:02x}")


def _unpack_array(buf: memoryview, pos: int, count: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    for _ in range(count):
        v, pos = _unpack_at(buf, pos)
        items.append(v)
    return items, pos


def _unpack_map(buf: memoryview, pos: int, count: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    for _ in range(count):
        k, pos = _unpack_at(buf, pos)
        v, pos = _unpack_at(buf, pos)
        mapping[str(k)] = v
    return mapping, pos


def sign_binary_body(raw_msgpack: bytes, ts: int) -> str:
    """对实际发送的原始 MessagePack 字节流 + 时间戳计算 HMAC-SHA256 签名。"""
    return hmac.new(
        MSGPACK_SIGN_SECRET,
        raw_msgpack + str(ts).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample = {"action": "list", "page": 1, "ts": 1700000000, "tags": ["bin", "中文"], "ok": True, "meta": None}
    raw = encode_msgpack(sample)
    decoded = decode_msgpack(raw)
    assert decoded == sample
    print("[L34 msgpack_codec.py] 零依赖纯 Python MessagePack 编解码自测 PASS")
    print(f"  帧首字节 Hex : {raw[:12].hex(' ')} (总长 {len(raw)}B vs JSON {len(str(sample).encode())}B)")
