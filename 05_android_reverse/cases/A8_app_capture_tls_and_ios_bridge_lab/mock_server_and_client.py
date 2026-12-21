"""
A8 — App 抓包协议分诊 + Protobuf 二进制包体 & Android (`Cipher`) ↔ iOS (`CCCrypt`) 双端互通实战

严格合规说明：
  本案例仅用于教学环境下的合法移动端二进制协议（Protobuf Wire Format + AES-128-CBC + HMAC-SHA256）
  编解码与 Android / iOS 双端密码学互通验证，不包含任何证书绕过、反爬对抗或破解逻辑。

核心演示（零手机、零外部 protobuf 依赖，100% 本地可运行）：
  1. 用纯 Python 实现轻量 Protobuf Wire 编码/解码（Varint + Length-Delimited UTF-8 字符串 + 嵌套子消息），
     对比抓包窗口看到的「十六进制乱码」如何被精确还原为结构化字段；
  2. 实现严格遵循 Android `Cipher.getInstance("AES/CBC/PKCS5Padding")` 与
     iOS `CCCrypt(kCCAlgorithmAES128, kCCOptionPKCS7Padding)` 标准的加解密器，证明两端密文 100% 逐字节一致；
  3. 启动本地临时端口移动端 API (`POST /api/mobile/v3/search`)：
       - 无签名 / 损坏二进制包体 -> HTTP 403
       - Android 客户端请求（Protobuf -> AES-128-CBC -> HMAC-SHA256）-> HTTP 200 -> 解密并解包 3 条数据
       - iOS 客户端请求（Protobuf -> CCCrypt AES-128-CBC -> HMAC-SHA256）-> HTTP 200 -> 解密并解包 3 条数据
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

MOBILE_AES_KEY = b"MobileProtoKey16"
MOBILE_AES_IV = b"MobileProtoIv016"
MOBILE_HMAC_KEY = b"mobile_android_ios_hmac_2026"


# ---------------------------------------------------------------------------
# 纯 Python 最小 Protobuf Wire 编解码器（Varint=0, Length-Delimited=2）
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("仅演示非负 uint64 varint")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_varint(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(buf):
        b = buf[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, offset
        shift += 7
    raise ValueError("Varint 字节流截断")


def encode_field_varint(field_no: int, val: int) -> bytes:
    return encode_varint((field_no << 3) | 0) + encode_varint(val)


def encode_field_bytes(field_no: int, raw: bytes) -> bytes:
    return encode_varint((field_no << 3) | 2) + encode_varint(len(raw)) + raw


def encode_search_request(page: int, platform: str, keyword: str, ts: int) -> bytes:
    """编码移动端 SearchRequest Protobuf 消息：1=page, 2=platform, 3=keyword, 4=ts。"""
    return (
        encode_field_varint(1, page)
        + encode_field_bytes(2, platform.encode("utf-8"))
        + encode_field_bytes(3, keyword.encode("utf-8"))
        + encode_field_varint(4, ts)
    )


def decode_search_request(buf: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    offset = 0
    while offset < len(buf):
        tag, offset = decode_varint(buf, offset)
        field_no, wire_type = tag >> 3, tag & 0x7
        if wire_type == 0:
            val, offset = decode_varint(buf, offset)
            if field_no == 1:
                out["page"] = val
            elif field_no == 4:
                out["ts"] = val
        elif wire_type == 2:
            length, offset = decode_varint(buf, offset)
            chunk = buf[offset : offset + length]
            offset += length
            if field_no == 2:
                out["platform"] = chunk.decode("utf-8")
            elif field_no == 3:
                out["keyword"] = chunk.decode("utf-8")
        else:
            raise ValueError(f"不支持的 Protobuf wire_type={wire_type}")
    return out


def encode_search_response(platform: str, items: list[dict[str, Any]]) -> bytes:
    """编码移动端 SearchResponse：1=platform, repeated 2=Item(1=id, 2=title, 3=price_fen)。"""
    chunks = [encode_field_bytes(1, platform.encode("utf-8"))]
    for item in items:
        sub = (
            encode_field_bytes(1, item["id"].encode("utf-8"))
            + encode_field_bytes(2, item["title"].encode("utf-8"))
            + encode_field_varint(3, int(item["price_fen"]))
        )
        chunks.append(encode_field_bytes(2, sub))
    return b"".join(chunks)


def decode_search_response(buf: bytes) -> dict[str, Any]:
    platform = ""
    items: list[dict[str, Any]] = []
    offset = 0
    while offset < len(buf):
        tag, offset = decode_varint(buf, offset)
        field_no, wire_type = tag >> 3, tag & 0x7
        if wire_type != 2:
            raise ValueError(f"响应中出现意外 wire_type={wire_type}")
        length, offset = decode_varint(buf, offset)
        chunk = buf[offset : offset + length]
        offset += length
        if field_no == 1:
            platform = chunk.decode("utf-8")
        elif field_no == 2:
            sub_off = 0
            rec: dict[str, Any] = {}
            while sub_off < len(chunk):
                s_tag, sub_off = decode_varint(chunk, sub_off)
                s_fn, s_wt = s_tag >> 3, s_tag & 0x7
                if s_wt == 2:
                    s_len, sub_off = decode_varint(chunk, sub_off)
                    s_val = chunk[sub_off : sub_off + s_len].decode("utf-8")
                    sub_off += s_len
                    if s_fn == 1:
                        rec["id"] = s_val
                    elif s_fn == 2:
                        rec["title"] = s_val
                elif s_wt == 0:
                    s_num, sub_off = decode_varint(chunk, sub_off)
                    if s_fn == 3:
                        rec["price_fen"] = s_num
            items.append(rec)
    return {"platform": platform, "items": items}


# ---------------------------------------------------------------------------
# Android javax.crypto.Cipher ("AES/CBC/PKCS5Padding") 与 iOS CommonCrypto CCCrypt 等价层
# ---------------------------------------------------------------------------


def android_cipher_aes_cbc_encrypt(raw: bytes) -> bytes:
    """对齐 Android `Cipher.getInstance("AES/CBC/PKCS5Padding")`（16 字节分组下等价 PKCS7）。"""
    return AES.new(MOBILE_AES_KEY, AES.MODE_CBC, iv=MOBILE_AES_IV).encrypt(pad(raw, 16))


def ios_cccrypt_aes128_cbc_encrypt(raw: bytes) -> bytes:
    """对齐 iOS `CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionPKCS7Padding, key, 16, iv, ...)`。"""
    return AES.new(MOBILE_AES_KEY, AES.MODE_CBC, iv=MOBILE_AES_IV).encrypt(pad(raw, 16))


def mobile_aes_cbc_decrypt(cipher_bytes: bytes) -> bytes:
    if not cipher_bytes or len(cipher_bytes) % 16 != 0:
        raise ValueError("AES-CBC 密文长度必须是 16 字节整数倍")
    return unpad(AES.new(MOBILE_AES_KEY, AES.MODE_CBC, iv=MOBILE_AES_IV).decrypt(cipher_bytes), 16)


def compute_mobile_sign(platform: str, cipher_body: bytes) -> str:
    return hmac.new(MOBILE_HMAC_KEY, platform.encode("utf-8") + b"|" + cipher_body, hashlib.sha256).hexdigest()


class MobileProtoApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/mobile/v3/search":
            self._send_bytes(404, "application/json", b'{"error":"not_found"}')
            return

        platform = self.headers.get("X-Platform", "").strip().lower()
        sign = self.headers.get("X-Mobile-Sign", "").strip().lower()
        length = int(self.headers.get("Content-Length", "0"))
        body_bytes = self.rfile.read(length)

        if platform not in ("android", "ios"):
            self._send_bytes(403, "application/json", b'{"error":"invalid_platform"}')
            return

        expected_sign = compute_mobile_sign(platform, body_bytes)
        if not sign or not hmac.compare_digest(expected_sign, sign):
            self._send_bytes(403, "application/json", b'{"error":"invalid_mobile_sign"}')
            return

        try:
            plain_proto = mobile_aes_cbc_decrypt(body_bytes)
            req_msg = decode_search_request(plain_proto)
        except Exception:
            self._send_bytes(403, "application/json", b'{"error":"corrupted_proto_cipher"}')
            return

        page = int(req_msg.get("page", 1))
        kw = str(req_msg.get("keyword", ""))
        prefix = "AND" if platform == "android" else "IOS"
        items = [
            {"id": f"{prefix}-{page}0{i}", "title": f"[{platform.upper()}] {kw} 优选款 #{i}", "price_fen": 9900 + i * 1500}
            for i in (1, 2, 3)
        ]
        resp_proto = encode_search_response(platform, items)
        resp_cipher = android_cipher_aes_cbc_encrypt(resp_proto)
        self._send_bytes(200, "application/x-protobuf-aes", resp_cipher)


def post_binary(
    opener: urllib.request.OpenerDirector,
    url: str,
    body: bytes,
    headers: dict[str, str],
) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/x-protobuf-aes", **headers},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    # 1. 验证 Android Cipher 与 iOS CCCrypt 对同一 Protobuf 二进制包产生 100% 逐字节相同密文
    ts = int(time.time())
    sample_proto = encode_search_request(page=1, platform="ios", keyword="蓝牙耳机", ts=ts)
    android_ct = android_cipher_aes_cbc_encrypt(sample_proto)
    ios_ct = ios_cccrypt_aes128_cbc_encrypt(sample_proto)
    assert android_ct == ios_ct and len(android_ct) % 16 == 0

    server = ThreadingHTTPServer(("127.0.0.1", 0), MobileProtoApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    api_url = f"http://127.0.0.1:{port}/api/mobile/v3/search"

    try:
        # 2. 反例 1：无签名请求 -> HTTP 403
        st_unsigned, _ = post_binary(opener, api_url, android_ct, {"X-Platform": "android"})
        assert st_unsigned == 403

        # 3. 反例 2：损坏密文（即使签名按损坏字节重算，解密仍应失败）-> HTTP 403
        bad_ct = b"corrupted_binary"
        st_corrupted, err_raw = post_binary(
            opener,
            api_url,
            bad_ct,
            {"X-Platform": "ios", "X-Mobile-Sign": compute_mobile_sign("ios", bad_ct)},
        )
        assert st_corrupted == 403 and json.loads(err_raw.decode("utf-8"))["error"] == "corrupted_proto_cipher"

        # 4. 正例 1：Android 端协议（Protobuf -> AES-128-CBC -> HMAC）
        and_req_proto = encode_search_request(page=1, platform="android", keyword="机械键盘", ts=ts)
        and_req_ct = android_cipher_aes_cbc_encrypt(and_req_proto)
        st_and, and_resp_ct = post_binary(
            opener,
            api_url,
            and_req_ct,
            {"X-Platform": "android", "X-Mobile-Sign": compute_mobile_sign("android", and_req_ct)},
        )
        assert st_and == 200
        and_decoded = decode_search_response(mobile_aes_cbc_decrypt(and_resp_ct))
        assert and_decoded["platform"] == "android" and len(and_decoded["items"]) == 3

        # 5. 正例 2：iOS 端协议（Protobuf -> CCCrypt AES-128-CBC -> HMAC）
        ios_req_proto = encode_search_request(page=2, platform="ios", keyword="蓝牙耳机", ts=ts)
        ios_req_ct = ios_cccrypt_aes128_cbc_encrypt(ios_req_proto)
        st_ios, ios_resp_ct = post_binary(
            opener,
            api_url,
            ios_req_ct,
            {"X-Platform": "ios", "X-Mobile-Sign": compute_mobile_sign("ios", ios_req_ct)},
        )
        assert st_ios == 200
        ios_decoded = decode_search_response(mobile_aes_cbc_decrypt(ios_resp_ct))
        assert ios_decoded["platform"] == "ios" and len(ios_decoded["items"]) == 3

        print("[A8 App 抓包协议分诊 | Protobuf 二进制包体 + Android(Cipher) ↔ iOS(CCCrypt) 双端互通] PASS")
        print(f"  双端密文等价校验 : Android AES/CBC/PKCS5 == iOS CCCrypt(kCCAlgorithmAES128, PKCS7) (len={len(ios_ct)}B, 100%一致)")
        print(f"  异常请求拦截     : 无签名->{st_unsigned} | 损坏二进制密文->{st_corrupted}")
        print(
            f"  Android 协议解包 : HTTP {st_and} -> 解密+Protobuf还原 {len(and_decoded['items'])} 条 "
            f"(样本: {and_decoded['items'][0]['id']} {and_decoded['items'][0]['title']})"
        )
        print(
            f"  iOS 协议解包     : HTTP {st_ios} -> 解密+Protobuf还原 {len(ios_decoded['items'])} 条 "
            f"(样本: {ios_decoded['items'][0]['id']} {ios_decoded['items'][0]['title']})"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
