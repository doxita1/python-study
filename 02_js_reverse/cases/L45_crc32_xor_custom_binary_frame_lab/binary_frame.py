"""
L45 实战核心（Python struct + zlib.crc32 版）：自定义二进制流协议封包与解包

与 `binary_frame.js`（浏览器 `DataView` 大端序）达到 **100% 逐字节完全一致**！
帧格式（Big-Endian `>HBBII`）：
    [2B Magic 0xABCD][1B Ver 0x01][1B MsgType][4B Seq][4B BodyLen][NB AES-128-CBC][4B CRC32]

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/binary_frame.py
"""

from __future__ import annotations

import json
import struct
import sys
import zlib
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

FRAME_MAGIC = 0xABCD
FRAME_VERSION = 0x01
HEADER_STRUCT = struct.Struct(">HBBII")  # 2 + 1 + 1 + 4 + 4 = 12 bytes
CRC_STRUCT = struct.Struct(">I")         # 4 bytes unsigned big-endian

FRAME_AES_KEY = b"L45_FRAME_KEY_26"
FRAME_AES_IV = b"L45_FRAME_IV__26"


class FrameIntegrityError(ValueError):
    """帧头/长度/CRC32 校验失败异常（携带具体错误码便于服务端回传）。"""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def crc32_unsigned(data: bytes) -> int:
    """强制无符号 32 位掩码，兼容所有平台与 JS `>>> 0`。"""
    return zlib.crc32(data) & 0xFFFFFFFF


def _aes_encrypt_json(obj: dict[str, Any]) -> bytes:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return AES.new(FRAME_AES_KEY, AES.MODE_CBC, FRAME_AES_IV).encrypt(pad(raw, 16))


def _aes_decrypt_json(raw: bytes) -> dict[str, Any]:
    plain = unpad(AES.new(FRAME_AES_KEY, AES.MODE_CBC, FRAME_AES_IV).decrypt(raw), 16)
    return json.loads(plain.decode("utf-8"))


def pack_binary_frame(msg_type: int, seq: int, payload_obj: dict[str, Any]) -> bytes:
    """使用 struct.pack('>HBBII') + zlib.crc32 封装完整大端二进制帧。"""
    body = _aes_encrypt_json(payload_obj)
    header = HEADER_STRUCT.pack(FRAME_MAGIC, FRAME_VERSION, msg_type & 0xFF, seq & 0xFFFFFFFF, len(body))
    head_and_body = header + body
    crc = crc32_unsigned(head_and_body)
    return head_and_body + CRC_STRUCT.pack(crc)


def unpack_binary_frame(raw: bytes) -> dict[str, Any]:
    """解包并严格校验 Magic / Version / BodyLen / CRC32。"""
    if len(raw) < HEADER_STRUCT.size + CRC_STRUCT.size:
        raise FrameIntegrityError("frame_too_short", "帧长度不足最小 16 字节")

    magic, version, msg_type, seq, body_len = HEADER_STRUCT.unpack_from(raw, 0)
    if magic != FRAME_MAGIC:
        raise FrameIntegrityError("bad_magic", f"非法魔数: 0x{magic:04x}")
    if version != FRAME_VERSION:
        raise FrameIntegrityError("bad_version", f"不支持的版本号: {version}")

    expected_total = HEADER_STRUCT.size + body_len + CRC_STRUCT.size
    if len(raw) != expected_total:
        raise FrameIntegrityError("bad_length", f"帧总长不符: expected={expected_total}, got={len(raw)}")

    body_end = HEADER_STRUCT.size + body_len
    expected_crc = crc32_unsigned(raw[:body_end])
    (got_crc,) = CRC_STRUCT.unpack_from(raw, body_end)
    if expected_crc != got_crc:
        raise FrameIntegrityError(
            "crc32_mismatch",
            f"CRC32 校验失败: expected=0x{expected_crc:08x}, got=0x{got_crc:08x}",
        )

    payload = _aes_decrypt_json(raw[HEADER_STRUCT.size : body_end])
    return {
        "magic": magic,
        "version": version,
        "msgType": msg_type,
        "seq": seq,
        "bodyLen": body_len,
        "crc32": got_crc,
        "payload": payload,
    }


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    frame = pack_binary_frame(1, 1001, {"symbol": "BTC-USDT", "channel": "ticks"})
    parsed = unpack_binary_frame(frame)
    assert parsed["seq"] == 1001 and parsed["payload"]["symbol"] == "BTC-USDT"
    print("[L45 binary_frame.py] Python struct(>HBBII) + AES-CBC + CRC32 自测 PASS")
    print(
        f"  header={frame[:12].hex()} | total={len(frame)}B | crc32=0x{parsed['crc32']:08x} | symbol={parsed['payload']['symbol']}"
    )
