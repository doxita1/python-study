"""
闯关 15：二进制 MessagePack 接口签名错算 JSON 文本而非原始发送字节

【真实接单场景】
  高性能移动 Web / 游戏 / 行情后端使用 `Content-Type: application/msgpack` 发送紧凑二进制体，
  服务端校验规则：`X-Bin-Sign = HMAC-SHA256(http_raw_body_bytes, SECRET)`。
  新手把请求体编码成 MessagePack 发了出去，算签名时却习惯性写成
  `hmac.new(secret, json.dumps(payload).encode("utf-8"), sha256)`——结果签名永远 403！

【你的任务】
  修复 `buggy_sign()`，对最终发送的原始二进制 `msgpack_encode(payload)` 字节流计算 HMAC-SHA256！
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from typing import Any, Callable

CHALLENGE_ID = 15
TITLE = "二进制 MessagePack 接口：错对 JSON 文本加签而非原始二进制字节"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L34_msgpack_binary_api_lab/README.md"

SECRET_KEY = "msgpack_binary_hmac_2026"
SAMPLE_PAYLOAD: dict[str, Any] = {
    "item_id": 202601,
    "page": 1,
    "tag": "msgpack二进制",
}


def msgpack_encode(obj: Any) -> bytes:
    """零依赖轻量标准 MessagePack 编码器（支持 dict / str / int / bool / None）。"""
    if obj is None:
        return b"\xc0"
    if isinstance(obj, bool):
        return b"\xc3" if obj else b"\xc2"
    if isinstance(obj, int):
        if 0 <= obj <= 0x7F:
            return bytes([obj])
        if 0 <= obj <= 0xFF:
            return b"\xcc" + struct.pack(">B", obj)
        if 0 <= obj <= 0xFFFF:
            return b"\xcd" + struct.pack(">H", obj)
        if 0 <= obj <= 0xFFFFFFFF:
            return b"\xce" + struct.pack(">I", obj)
        raise ValueError(f"演示编码器不支持超大整数: {obj}")
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        if len(raw) <= 31:
            return bytes([0xA0 | len(raw)]) + raw
        return b"\xd9" + struct.pack(">B", len(raw)) + raw
    if isinstance(obj, dict):
        if len(obj) <= 15:
            header = bytes([0x80 | len(obj)])
        else:
            header = b"\xde" + struct.pack(">H", len(obj))
        return header + b"".join(msgpack_encode(k) + msgpack_encode(v) for k, v in obj.items())
    raise TypeError(f"演示编码器不支持类型: {type(obj).__name__}")


_RAW_WIRE_BYTES = msgpack_encode(SAMPLE_PAYLOAD)
_EXPECTED_SIGN = hmac.new(
    SECRET_KEY.encode("utf-8"),
    _RAW_WIRE_BYTES,
    hashlib.sha256,
).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "wire_hex_prefix": _RAW_WIRE_BYTES[:6].hex(),
    "wire_bytes_len": len(_RAW_WIRE_BYTES),
    "expected_sign": _EXPECTED_SIGN,
    "rule": "先将 payload 序列化为最终发出的 raw_bytes = msgpack_encode(payload)，再对 raw_bytes 原样计算 HMAC-SHA256。",
}

HINT = (
    "二进制协议（MessagePack / Protobuf）的核心铁律：**签名必须对 HTTP 实际发出的原始字节流计算**！\n"
    "  `json.dumps(payload)` 的文本字节与 `msgpack_encode(payload)` 的二进制字节（首字节 0x83）完全不同：\n"
    "    raw_body = msgpack_encode(payload)\n"
    "    sign = hmac.new(secret.encode('utf-8'), raw_body, hashlib.sha256).hexdigest()"
)


def buggy_sign(payload: dict[str, Any], secret: str) -> dict[str, Any]:
    """[含典型 Bug 的起手代码] 发的是 MessagePack 二进制，签名却错算了 json.dumps 文本！"""
    raw_body = msgpack_encode(payload)
    # Bug: 误对 JSON 文本而不是实际发送的 raw_body 计算 HMAC！
    wrong_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    sign = hmac.new(secret.encode("utf-8"), wrong_bytes, hashlib.sha256).hexdigest()
    return {"body_hex": raw_body.hex(), "sign": sign}


def fixed_sign(payload: dict[str, Any], secret: str) -> dict[str, Any]:
    """[参考答案] 对最终发送的 MessagePack 原始二进制字节流计算 HMAC-SHA256。"""
    raw_body = msgpack_encode(payload)
    sign = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return {"body_hex": raw_body.hex(), "sign": sign}


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_PAYLOAD, SECRET_KEY)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "diff_label": "msgpack_sign",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"函数执行报错: {type(exc).__name__}: {exc}",
        }

    actual_sign = str(out.get("sign", "")) if isinstance(out, dict) else str(out)
    passed = actual_sign == _EXPECTED_SIGN
    return {
        "passed": passed,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "msgpack_hmac_sign",
        "error": None,
        "message": (
            f"MessagePack ({len(_RAW_WIRE_BYTES)}B, head={_RAW_WIRE_BYTES[:2].hex()}) 原始字节 HMAC 匹配！"
            if passed
            else "HMAC 签名与服务端按原始 MessagePack 二进制字节验算结果不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
