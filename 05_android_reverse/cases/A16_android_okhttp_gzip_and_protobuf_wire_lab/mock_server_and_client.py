"""
A16: OkHttp Content-Encoding: gzip + Protobuf 二进制请求/响应双向还原实战（零额外依赖）。

协议定义（手写零依赖 Protobuf Wire 编解码，清晰透明）：
- FeedRequest  : field 1 (varint page), field 2 (string keyword), field 3 (varint ts)
- FeedItem     : field 1 (varint item_id), field 2 (string title), field 3 (varint price_cent)
- FeedResponse : field 1 (varint code), field 2 (varint page), field 3 (repeated length-delimited FeedItem)

传输规则（POST /api/v2/pb-feed）：
- 请求：Protobuf 编码 -> 对【未压缩】原始字节算 X-Proto-Sign = HMAC-SHA256(raw_proto + "|" + ts) -> Gzip 压缩发送
- 响应：Protobuf 编码 -> Gzip 压缩返回（Content-Encoding: gzip, Content-Type: application/x-protobuf）

本脚本依次验证：
1. 坑点 1（签名顺序颠倒）：拿 Gzip 压缩后的字节算 X-Proto-Sign -> HTTP 403 (proto_sign_mismatch)
2. 坑点 2（忘记 gunzip 直接解 Protobuf）：对 1f 8b 开头 Gzip 字节直接解 Protobuf 触发解析失败
3. 正例：严格按 proto -> sign(raw) -> gzip -> POST -> gunzip -> decode_proto 拉通 2 页（HTTP 200，6 条中文商品）
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTO_HMAC_SECRET = "A16#ProtoWireHmacSecret2026"

PB_FEED_PAGES = {
    1: [
        {"item_id": 1601, "title": "OkHttp Gzip 压缩前置签名实战", "price_cent": 5900},
        {"item_id": 1602, "title": "Protobuf Wire Varint 手写解码", "price_cent": 7900},
        {"item_id": 1603, "title": "1f 8b 魔数识别与 gunzip 解压", "price_cent": 3900},
    ],
    2: [
        {"item_id": 1604, "title": "移动端二进制省流量协议剖析", "price_cent": 6800},
        {"item_id": 1605, "title": "嵌套 repeated Message 解码演练", "price_cent": 8800},
        {"item_id": 1606, "title": "高并发 Protobuf 采集客户端封装", "price_cent": 9900},
    ],
}


# ---------------- 零依赖 Protobuf Wire 编解码（Varint WT=0 + Length-Delimited WT=2） ----------------
def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("unsigned varint requires non-negative int")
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
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def encode_field_varint(field_num: int, val: int) -> bytes:
    return encode_varint((field_num << 3) | 0) + encode_varint(val)


def encode_field_bytes(field_num: int, raw: bytes) -> bytes:
    return encode_varint((field_num << 3) | 2) + encode_varint(len(raw)) + raw


def decode_proto_fields(buf: bytes) -> list[tuple[int, int, int | bytes]]:
    pos = 0
    fields: list[tuple[int, int, int | bytes]] = []
    while pos < len(buf):
        tag, pos = decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or wire_type not in (0, 2):
            raise ValueError(f"unexpected protobuf tag field={field_num} wt={wire_type}")
        if wire_type == 0:
            val, pos = decode_varint(buf, pos)
            fields.append((field_num, 0, val))
        else:
            length, pos = decode_varint(buf, pos)
            if pos + length > len(buf):
                raise ValueError("truncated length-delimited field")
            fields.append((field_num, 2, buf[pos : pos + length]))
            pos += length
    return fields


def encode_feed_request(page: int, keyword: str, ts: int) -> bytes:
    return (
        encode_field_varint(1, page)
        + encode_field_bytes(2, keyword.encode("utf-8"))
        + encode_field_varint(3, ts)
    )


def decode_feed_request(raw: bytes) -> dict[str, int | str]:
    out: dict[str, int | str] = {"page": 1, "keyword": "", "ts": 0}
    for fnum, wt, val in decode_proto_fields(raw):
        if fnum == 1 and wt == 0:
            out["page"] = int(val)
        elif fnum == 2 and wt == 2:
            assert isinstance(val, bytes)
            out["keyword"] = val.decode("utf-8")
        elif fnum == 3 and wt == 0:
            out["ts"] = int(val)
    return out


def encode_feed_response(code: int, page: int, items: list[dict]) -> bytes:
    parts = [encode_field_varint(1, code), encode_field_varint(2, page)]
    for item in items:
        item_bytes = (
            encode_field_varint(1, int(item["item_id"]))
            + encode_field_bytes(2, str(item["title"]).encode("utf-8"))
            + encode_field_varint(3, int(item["price_cent"]))
        )
        parts.append(encode_field_bytes(3, item_bytes))
    return b"".join(parts)


def decode_feed_response(raw: bytes) -> dict:
    res: dict = {"code": -1, "page": 0, "items": []}
    for fnum, wt, val in decode_proto_fields(raw):
        if fnum == 1 and wt == 0:
            res["code"] = int(val)
        elif fnum == 2 and wt == 0:
            res["page"] = int(val)
        elif fnum == 3 and wt == 2:
            assert isinstance(val, bytes)
            item: dict[str, int | str] = {}
            for ifn, iwt, ival in decode_proto_fields(val):
                if ifn == 1 and iwt == 0:
                    item["item_id"] = int(ival)
                elif ifn == 2 and iwt == 2:
                    assert isinstance(ival, bytes)
                    item["title"] = ival.decode("utf-8")
                elif ifn == 3 and iwt == 0:
                    item["price_cent"] = int(ival)
            res["items"].append(item)
    return res


def sign_proto_bytes(raw_bytes: bytes, ts: str) -> str:
    msg = raw_bytes + b"|" + ts.encode("ascii")
    return hmac.new(PROTO_HMAC_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class ProtoGzipHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, raw: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/v2/pb-feed":
            self._send_bytes(404, "text/plain", b"not_found")
            return

        if self.headers.get("Content-Encoding", "").lower() != "gzip":
            self._send_bytes(400, "text/plain", b"gzip_encoding_required")
            return

        ts = self.headers.get("X-Ts", "")
        client_sig = self.headers.get("X-Proto-Sign", "")
        length = int(self.headers.get("Content-Length", "0"))
        gz_body = self.rfile.read(length)

        try:
            raw_proto = gzip.decompress(gz_body)
        except Exception:
            self._send_bytes(400, "text/plain", b"invalid_gzip_body")
            return

        # 服务端对解压后的【原始未压缩 Protobuf 字节】验签！
        expected_sig = sign_proto_bytes(raw_proto, ts)
        if not (ts and hmac.compare_digest(expected_sig, client_sig)):
            self._send_bytes(403, "text/plain", b"proto_sign_mismatch")
            return

        req = decode_feed_request(raw_proto)
        page = int(req["page"])
        items = PB_FEED_PAGES.get(page, PB_FEED_PAGES[1])
        resp_proto = encode_feed_response(0, page, items)
        resp_gz = gzip.compress(resp_proto)
        self._send_bytes(
            200,
            "application/x-protobuf",
            resp_gz,
            extra_headers={"Content-Encoding": "gzip"},
        )


def post_proto_gzip(
    opener: urllib.request.OpenerDirector,
    url: str,
    gz_body: bytes,
    ts: str,
    sign: str,
) -> tuple[int, bytes, str]:
    req = urllib.request.Request(
        url,
        data=gz_body,
        method="POST",
        headers={
            "Content-Type": "application/x-protobuf",
            "Content-Encoding": "gzip",
            "Accept-Encoding": "gzip",
            "X-Ts": ts,
            "X-Proto-Sign": sign,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Encoding", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), ""


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), ProtoGzipHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v2/pb-feed"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts_int = int(time.time())
        ts_str = str(ts_int)

        raw_req1 = encode_feed_request(page=1, keyword="移动端Protobuf协议", ts=ts_int)
        gz_req1 = gzip.compress(raw_req1)
        assert gz_req1[:2] == b"\x1f\x8b"

        # 1. 坑点 1：拿 Gzip 压缩后的字节去算签名（顺序搞反！）-> HTTP 403 proto_sign_mismatch
        wrong_sig_on_gz = sign_proto_bytes(gz_req1, ts_str)
        st_wrong, body_wrong, _ = post_proto_gzip(opener, api_url, gz_req1, ts_str, wrong_sig_on_gz)
        assert st_wrong == 403 and body_wrong == b"proto_sign_mismatch"

        # 2. 正例 Page 1 + 坑点 2 验证（忘记 gunzip 直接解 Protobuf 必然报错）
        good_sig1 = sign_proto_bytes(raw_req1, ts_str)
        st_p1, gz_resp1, enc1 = post_proto_gzip(opener, api_url, gz_req1, ts_str, good_sig1)
        assert st_p1 == 200 and enc1 == "gzip" and gz_resp1[:2] == b"\x1f\x8b"

        forgot_gunzip_failed = False
        try:
            decode_feed_response(gz_resp1)
        except ValueError:
            forgot_gunzip_failed = True
        assert forgot_gunzip_failed, "Direct Protobuf decode on raw Gzip bytes MUST fail!"

        resp1 = decode_feed_response(gzip.decompress(gz_resp1))
        assert resp1["code"] == 0 and len(resp1["items"]) == 3

        # 3. 正例 Page 2
        raw_req2 = encode_feed_request(page=2, keyword="二进制流解码", ts=ts_int)
        gz_req2 = gzip.compress(raw_req2)
        st_p2, gz_resp2, _ = post_proto_gzip(opener, api_url, gz_req2, ts_str, sign_proto_bytes(raw_req2, ts_str))
        assert st_p2 == 200
        resp2 = decode_feed_response(gzip.decompress(gz_resp2))
        assert resp2["code"] == 0 and len(resp2["items"]) == 3

        print("[A16 Android OkHttp Gzip + Protobuf Wire Lab] PASS")
        print(f"  1. Trap 1 (sign gzipped bytes instead of raw proto): HTTP {st_wrong} ({body_wrong.decode()})")
        print(f"  2. Trap 2 (decode gzip 1f8b without gunzip): trapped={forgot_gunzip_failed}")
        print(f"  3. Page 1 proto+gzip round-trip: HTTP {st_p1} | items={len(resp1['items'])} | first='{resp1['items'][0]['title']}'")
        print(f"  4. Page 2 proto+gzip round-trip: HTTP {st_p2} | items={len(resp2['items'])} | first='{resp2['items'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
