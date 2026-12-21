"""
A22: 移动端 gRPC / gRPC-Web 5 字节帧头 + Protobuf + 0x80 Trailer 元数据签名实战（零额外依赖）。

接口路径：POST /mobile.v1.FeedService/ListProducts
Content-Type：application/grpc-web+proto
帧格式（Big-Endian 5 字节前缀）：
  [flags: 1B] + [length: 4B uint32 >I] + [payload]
  - flags = 0x00 -> Protobuf 业务数据帧
  - flags = 0x80 -> gRPC-Web Trailer 元数据帧（"grpc-status: 0\\r\\ngrpc-message: OK\\r\\n"）

本脚本依次验证：
1. 坑点 1（无签名请求）-> HTTP 403 (invalid_grpc_sign)
2. 坑点 2（忘记剥离前 5 字节帧头直接解 Protobuf）-> 触发 Protobuf Tag 0 解析失败！
3. 正例：精确拆解 0x00 Data 帧（Protobuf）与 0x80 Trailer 帧（grpc-status=0），连拉 2 页（HTTP 200，6 条商品）
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE_PATH = "/mobile.v1.FeedService/ListProducts"
GRPC_CONTENT_TYPE = "application/grpc-web+proto"
GRPC_APP_SECRET = "A22#MobileGrpcSignSecret2026"

GRPC_PRODUCT_PAGES = {
    1: [
        {"pid": 2201, "name": "gRPC 5 字节大端帧头解析实战", "price": 8800},
        {"pid": 2202, "name": "0x00 数据帧与 0x80 Trailer 拆分", "price": 6600},
        {"pid": 2203, "name": "Protobuf Varint 移动端流式解码", "price": 7500},
    ],
    2: [
        {"pid": 2204, "name": "grpc-status 业务错误码核验指南", "price": 4900},
        {"pid": 2205, "name": "HTTP/2 与 gRPC-Web 抓包协议对照", "price": 9200},
        {"pid": 2206, "name": "零依赖 Python gRPC 帧构造器", "price": 10800},
    ],
}


# ---------------- gRPC 5 字节长度前缀帧编解码 ----------------
def pack_grpc_frame(flags: int, payload: bytes) -> bytes:
    return struct.pack(">BI", flags, len(payload)) + payload


def unpack_grpc_frames(stream: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(stream):
        if pos + 5 > len(stream):
            raise ValueError("truncated 5-byte gRPC frame header")
        flags, length = struct.unpack_from(">BI", stream, pos)
        pos += 5
        if pos + length > len(stream):
            raise ValueError("truncated gRPC frame payload")
        frames.append((flags, stream[pos : pos + length]))
        pos += length
    return frames


def parse_grpc_trailers(raw_trailer: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in raw_trailer.decode("ascii").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


# ---------------- 零依赖 Protobuf Wire 编解码 ----------------
def enc_varint(val: int) -> bytes:
    buf = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            break
    return bytes(buf)


def dec_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res, shift = 0, 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7
    raise ValueError("truncated varint")


def enc_f_varint(fnum: int, val: int) -> bytes:
    return enc_varint((fnum << 3) | 0) + enc_varint(val)


def enc_f_bytes(fnum: int, raw: bytes) -> bytes:
    return enc_varint((fnum << 3) | 2) + enc_varint(len(raw)) + raw


def dec_fields(buf: bytes) -> list[tuple[int, int, int | bytes]]:
    pos = 0
    out: list[tuple[int, int, int | bytes]] = []
    while pos < len(buf):
        tag, pos = dec_varint(buf, pos)
        fnum, wt = tag >> 3, tag & 0x07
        if fnum <= 0 or wt not in (0, 2):
            raise ValueError(f"invalid protobuf tag: field={fnum}, wt={wt}")
        if wt == 0:
            v, pos = dec_varint(buf, pos)
            out.append((fnum, 0, v))
        else:
            n, pos = dec_varint(buf, pos)
            if pos + n > len(buf):
                raise ValueError("truncated length-delimited field")
            out.append((fnum, 2, buf[pos : pos + n]))
            pos += n
    return out


def encode_list_req(page: int, category: str) -> bytes:
    return enc_f_varint(1, page) + enc_f_bytes(2, category.encode("utf-8"))


def decode_list_req(raw: bytes) -> dict[str, int | str]:
    req: dict[str, int | str] = {"page": 1, "category": ""}
    for fn, wt, val in dec_fields(raw):
        if fn == 1 and wt == 0:
            req["page"] = int(val)
        elif fn == 2 and wt == 2:
            assert isinstance(val, bytes)
            req["category"] = val.decode("utf-8")
    return req


def encode_list_resp(page: int, products: list[dict]) -> bytes:
    parts = [enc_f_varint(1, page)]
    for prod in products:
        item = (
            enc_f_varint(1, int(prod["pid"]))
            + enc_f_bytes(2, str(prod["name"]).encode("utf-8"))
            + enc_f_varint(3, int(prod["price"]))
        )
        parts.append(enc_f_bytes(2, item))
    return b"".join(parts)


def decode_list_resp(raw: bytes) -> dict:
    resp: dict = {"page": 0, "products": []}
    for fn, wt, val in dec_fields(raw):
        if fn == 1 and wt == 0:
            resp["page"] = int(val)
        elif fn == 2 and wt == 2:
            assert isinstance(val, bytes)
            prod: dict[str, int | str] = {}
            for pfn, pwt, pval in dec_fields(val):
                if pfn == 1 and pwt == 0:
                    prod["pid"] = int(pval)
                elif pfn == 2 and pwt == 2:
                    assert isinstance(pval, bytes)
                    prod["name"] = pval.decode("utf-8")
                elif pfn == 3 and pwt == 0:
                    prod["price"] = int(pval)
            resp["products"].append(prod)
    return resp


def sign_grpc_frame(raw_frame: bytes, ts: str) -> str:
    msg = raw_frame + b"|" + ts.encode("ascii")
    return hmac.new(GRPC_APP_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class MobileGrpcHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_raw(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        if self.path != SERVICE_PATH:
            self._send_raw(404, "text/plain", b"not_found")
            return

        ts = self.headers.get("X-Ts", "")
        client_sig = self.headers.get("X-Grpc-App-Sign", "")
        length = int(self.headers.get("Content-Length", "0"))
        raw_frame = self.rfile.read(length)

        expected_sig = sign_grpc_frame(raw_frame, ts)
        if not (ts and hmac.compare_digest(expected_sig, client_sig)):
            self._send_raw(403, "text/plain", b"invalid_grpc_sign")
            return

        frames = unpack_grpc_frames(raw_frame)
        if len(frames) != 1 or frames[0][0] != 0x00:
            self._send_raw(400, "text/plain", b"invalid_grpc_frame")
            return

        req = decode_list_req(frames[0][1])
        page = int(req["page"])
        products = GRPC_PRODUCT_PAGES.get(page, GRPC_PRODUCT_PAGES[1])
        data_frame = pack_grpc_frame(0x00, encode_list_resp(page, products))
        trailer_frame = pack_grpc_frame(0x80, b"grpc-status: 0\r\ngrpc-message: OK\r\n")
        self._send_raw(200, GRPC_CONTENT_TYPE, data_frame + trailer_frame)


def post_grpc(
    opener: urllib.request.OpenerDirector, url: str, frame: bytes, ts: str, sign: str
) -> tuple[int, bytes]:
    req = urllib.request.Request(
        url,
        data=frame,
        method="POST",
        headers={
            "Content-Type": GRPC_CONTENT_TYPE,
            "X-Ts": ts,
            "X-Grpc-App-Sign": sign,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), MobileGrpcHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}{SERVICE_PATH}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        req1_frame = pack_grpc_frame(0x00, encode_list_req(1, "移动端gRPC"))

        # 1. 反例 1：无签名请求 -> HTTP 403
        st_un, body_un = post_grpc(opener, api_url, req1_frame, ts, "")
        assert st_un == 403 and body_un == b"invalid_grpc_sign"

        # 2. 正例 Page 1 + 反例 2（不剥离 5 字节帧头直接解 Protobuf 必然崩溃！）
        st_p1, resp1_raw = post_grpc(opener, api_url, req1_frame, ts, sign_grpc_frame(req1_frame, ts))
        assert st_p1 == 200

        raw_proto_trapped = False
        try:
            decode_list_resp(resp1_raw)  # 开头是 0x00 -> field_num=0 非法！
        except ValueError:
            raw_proto_trapped = True
        assert raw_proto_trapped, "Decoding gRPC frame without stripping 5-byte prefix MUST fail!"

        frames1 = unpack_grpc_frames(resp1_raw)
        assert len(frames1) == 2 and frames1[0][0] == 0x00 and frames1[1][0] == 0x80
        data1 = decode_list_resp(frames1[0][1])
        trailers1 = parse_grpc_trailers(frames1[1][1])
        assert trailers1["grpc-status"] == "0" and len(data1["products"]) == 3

        # 3. 正例 Page 2
        req2_frame = pack_grpc_frame(0x00, encode_list_req(2, "移动端gRPC"))
        st_p2, resp2_raw = post_grpc(opener, api_url, req2_frame, ts, sign_grpc_frame(req2_frame, ts))
        assert st_p2 == 200
        frames2 = unpack_grpc_frames(resp2_raw)
        data2 = decode_list_resp(frames2[0][1])
        trailers2 = parse_grpc_trailers(frames2[1][1])
        assert trailers2["grpc-status"] == "0" and len(data2["products"]) == 3

        print("[A22 Android gRPC 5-Byte Frame + Protobuf + 0x80 Trailer Lab] PASS")
        print(f"  1. Traps: unsigned -> HTTP {st_un} ({body_un.decode()}); raw proto without stripping 5B prefix trapped={raw_proto_trapped}")
        print(f"  2. Page 1 gRPC: HTTP {st_p1} | grpc-status={trailers1['grpc-status']} | products={len(data1['products'])} | first='{data1['products'][0]['name']}'")
        print(f"  3. Page 2 gRPC: HTTP {st_p2} | grpc-status={trailers2['grpc-status']} | products={len(data2['products'])} | first='{data2['products'][0]['name']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
