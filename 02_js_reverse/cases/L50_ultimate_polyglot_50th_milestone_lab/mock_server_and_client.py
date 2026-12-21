"""
L50 第 50 关大满贯压轴综合实验室：多协议双通道 + PersistentNodeWorker + 全工具箱协同实战

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L50_ultimate_polyglot_50th_milestone_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（零外部网络、零残留进程、零仓库垃圾），一次性串联全仓库核心工具链：
    1. 启动双协议靶场服务：
       - Channel 1 (`POST /api/v50/grpc-query`): `application/grpc-web-text`（5B帧头 + Protobuf + `0x80` Trailer）+ `X-V50-Sign`；
       - Channel 2 (`POST /api/v50/legacy-rc4`): `RC4` + `CRC32` 校验请求 + `AES-256-GCM` 密文响应；
    2. 启动单个常驻 `PersistentNodeWorker`（toolkit/node_sign_server.py），发包前先跑跨语言 Golden Fixture 黄金对账；
    3. 联动 `toolkit/crypto_identifier.py` 自动识别 64 位签名指纹 + 联动 `toolkit/diff_debugger.py` 自动诊断故意构造的 403 签名分歧；
    4. 采集 Channel 1（2 页 6 条，验证 `grpc-status == "0"`）+ Channel 2（2 页 6 条，验证 AES-256-GCM 验签解密）= 12 条完整数据；
    5. 退出时回收常驻 Node Worker（断言 `worker.is_alive() is False`，零残留 Node PID）！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.crypto_identifier import identify_sample
from toolkit.diff_debugger import diagnose_diff
from toolkit.node_sign_server import PersistentNodeWorker

WORKER_JS = CASE_DIR / "polyglot_worker.js"

V50_HMAC_SECRET = b"L50_POLYGLOT_HMAC_2026"
V50_RC4_KEY = b"L50_LEGACY_RC4_KEY"
V50_GCM_KEY = hashlib.sha256(b"L50_POLYGLOT_GCM_KEY_2026").digest()

GRPC_TITLES: dict[int, list[str]] = {
    1: ["L50-G01: gRPC-Web 5B 帧头解析", "L50-G02: Protobuf Wire Varint", "L50-G03: 0x80 Trailer 校验"],
    2: ["L50-G04: 双通道跨语言黄金校验", "L50-G05: PersistentNodeWorker", "L50-G06: 50 关大满贯里程碑"],
}

LEGACY_DETAILS: dict[int, list[dict[str, Any]]] = {
    1: [
        {"id": "L50-R01", "name": "RC4 + CRC32 遗留网关模块", "score": 98},
        {"id": "L50-R02", "name": "AES-256-GCM 认证响应解密", "score": 99},
        {"id": "L50-R03", "name": "crypto_identifier 指纹诊断", "score": 97},
    ],
    2: [
        {"id": "L50-R04", "name": "diff_debugger 首分歧排错", "score": 98},
        {"id": "L50-R05", "name": "01_crawler_starter 商业交付", "score": 99},
        {"id": "L50-R06", "name": "50关全栈逆向圆满毕业", "score": 100},
    ],
}


# ---------------- Pure-Python Mirror (for Golden Fixture & Server) ----------------
def _encode_varint(val: int) -> bytes:
    out = bytearray()
    v = val & 0xFFFFFFFF
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res & 0xFFFFFFFF, pos
        shift += 7
    raise ValueError("Truncated varint")


def _encode_proto_query(page: int, tag: str) -> bytes:
    tb = tag.encode("utf-8")
    return b"\x08" + _encode_varint(page) + b"\x12" + _encode_varint(len(tb)) + tb


def _decode_proto_query(buf: bytes) -> tuple[int, str]:
    pos = 0
    page = 1
    tag = ""
    while pos < len(buf):
        key, pos = _decode_varint(buf, pos)
        fnum, wtype = key >> 3, key & 0x07
        if wtype == 0:
            val, pos = _decode_varint(buf, pos)
            if fnum == 1:
                page = val
        elif wtype == 2:
            ln, pos = _decode_varint(buf, pos)
            s = buf[pos : pos + ln].decode("utf-8")
            pos += ln
            if fnum == 2:
                tag = s
    return page, tag


def _encode_proto_response(page: int, titles: list[str]) -> bytes:
    out = bytearray(b"\x08" + _encode_varint(page))
    for t in titles:
        tb = t.encode("utf-8")
        out.extend(b"\x12" + _encode_varint(len(tb)) + tb)
    return bytes(out)


def _decode_proto_response(buf: bytes) -> dict[str, Any]:
    pos = 0
    page = 0
    titles: list[str] = []
    while pos < len(buf):
        key, pos = _decode_varint(buf, pos)
        fnum, wtype = key >> 3, key & 0x07
        if wtype == 0:
            val, pos = _decode_varint(buf, pos)
            if fnum == 1:
                page = val
        elif wtype == 2:
            ln, pos = _decode_varint(buf, pos)
            s = buf[pos : pos + ln].decode("utf-8")
            pos += ln
            if fnum == 2:
                titles.append(s)
    return {"page": page, "titles": titles}


def build_grpc_web_request_py(page: int, tag: str, ts: int) -> dict[str, Any]:
    msg = _encode_proto_query(page, tag)
    raw_frame = struct.pack(">BI", 0x00, len(msg)) + msg
    sign = hmac.new(V50_HMAC_SECRET, raw_frame + str(ts).encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "grpc_text_b64": base64.b64encode(raw_frame).decode("ascii"),
        "raw_frame_hex": raw_frame.hex(),
        "headers": {
            "Content-Type": "application/grpc-web-text",
            "X-Ts": str(ts),
            "X-V50-Sign": sign,
        },
    }


def parse_grpc_web_response_py(grpc_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(grpc_b64.strip())
    pos = 0
    data_obj = None
    trailers: dict[str, str] = {}
    while pos + 5 <= len(raw):
        flags, ln = struct.unpack_from(">BI", raw, pos)
        body = raw[pos + 5 : pos + 5 + ln]
        pos += 5 + ln
        if flags == 0x00:
            data_obj = _decode_proto_response(body)
        elif flags == 0x80:
            for line in body.decode("utf-8").splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    trailers[k.strip().lower()] = v.strip()
    return {"data": data_obj, "trailers": trailers}


def _rc4(data: bytes, key: bytes = V50_RC4_KEY) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def build_legacy_rc4_request_py(payload_obj: dict[str, Any], ts: int) -> dict[str, Any]:
    plain = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = _rc4(plain)
    cipher_hex = cipher.hex()
    crc = f"{zlib.crc32(cipher) & 0xFFFFFFFF:08x}"
    sign = hmac.new(V50_HMAC_SECRET, f"rc4|{cipher_hex}|{crc}|{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {"cipherHex": cipher_hex, "crc32": crc, "ts": ts, "sign": sign}


def decrypt_gcm_response_py(iv_b64: str, aad: str, cipher_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_b64)
    ct, tag = raw[:-16], raw[-16:]
    dec = AES.new(V50_GCM_KEY, AES.MODE_GCM, nonce=base64.b64decode(iv_b64))
    dec.update(aad.encode("utf-8"))
    return json.loads(dec.decrypt_and_verify(ct, tag).decode("utf-8"))


class _Polyglot50Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body_raw = self.rfile.read(length)

        # === Channel 1: gRPC-Web Text ===
        if self.path == "/api/v50/grpc-query":
            ts_raw = str(self.headers.get("X-Ts", "")).strip()
            got_sign = str(self.headers.get("X-V50-Sign", "")).strip()
            try:
                frame = base64.b64decode(body_raw.decode("ascii").strip())
                flags, msg_len = struct.unpack_from(">BI", frame, 0)
                if flags != 0x00 or len(frame) != 5 + msg_len:
                    raise ValueError("invalid grpc frame")
            except Exception:
                self._send_bytes(400, "application/json", b'{"error":"bad_grpc_frame"}')
                return

            expected = hmac.new(V50_HMAC_SECRET, frame + ts_raw.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(got_sign, expected):
                self._send_bytes(403, "application/json", b'{"error":"invalid_v50_grpc_sign"}')
                return

            page, _ = _decode_proto_query(frame[5:])
            resp_proto = _encode_proto_response(page, GRPC_TITLES.get(page, []))
            data_frame = struct.pack(">BI", 0x00, len(resp_proto)) + resp_proto
            trailer_bytes = b"grpc-status:0\r\ngrpc-message:OK\r\n"
            trailer_frame = struct.pack(">BI", 0x80, len(trailer_bytes)) + trailer_bytes
            out_b64 = base64.b64encode(data_frame + trailer_frame)
            self._send_bytes(200, "application/grpc-web-text", out_b64)
            return

        # === Channel 2: RC4 + CRC32 -> AES-256-GCM ===
        if self.path == "/api/v50/legacy-rc4":
            try:
                req = json.loads(body_raw.decode("utf-8"))
                cipher_hex = str(req["cipherHex"])
                got_crc = str(req["crc32"]).lower()
                ts = int(req["ts"])
                got_sign = str(req["sign"]).lower()
            except Exception:
                self._send_bytes(400, "application/json", b'{"error":"bad_rc4_envelope"}')
                return

            cipher_bytes = bytes.fromhex(cipher_hex)
            expected_crc = f"{zlib.crc32(cipher_bytes) & 0xFFFFFFFF:08x}"
            expected_sign = hmac.new(
                V50_HMAC_SECRET, f"rc4|{cipher_hex}|{expected_crc}|{ts}".encode("utf-8"), hashlib.sha256
            ).hexdigest()
            if got_crc != expected_crc or not hmac.compare_digest(got_sign, expected_sign):
                self._send_bytes(403, "application/json", b'{"error":"rc4_crc_or_sign_failed"}')
                return

            query = json.loads(_rc4(cipher_bytes).decode("utf-8"))
            page = int(query.get("page", 1))
            plain = json.dumps({"page": page, "items": LEGACY_DETAILS.get(page, [])}, ensure_ascii=False).encode("utf-8")
            iv = os.urandom(12)
            aad = f"L50|RC4_RESP|p={page}"
            enc = AES.new(V50_GCM_KEY, AES.MODE_GCM, nonce=iv)
            enc.update(aad.encode("utf-8"))
            ct, tag = enc.encrypt_and_digest(plain)
            resp_json = json.dumps(
                {
                    "code": 0,
                    "iv": base64.b64encode(iv).decode("ascii"),
                    "aad": aad,
                    "cipher": base64.b64encode(ct + tag).decode("ascii"),
                }
            ).encode("utf-8")
            self._send_bytes(200, "application/json; charset=utf-8", resp_json)
            return

        self._send_bytes(404, "application/json", b'{"error":"not_found"}')


def _post_raw(url: str, data: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Polyglot50Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    worker_ref: PersistentNodeWorker | None = None
    try:
        now_ts = int(time.time())
        grpc_items: list[str] = []
        rc4_items: list[dict[str, Any]] = []

        with PersistentNodeWorker(WORKER_JS) as worker:
            worker_ref = worker

            # 1) 发包前先跑跨语言 Golden Fixture 黄金校验（Python == PersistentNodeWorker）
            py_g1 = build_grpc_web_request_py(1, "v50_grpc", now_ts)
            js_g1 = worker.call("buildGrpcWebRequest", 1, "v50_grpc", now_ts)
            assert py_g1 == js_g1, "Channel 1 gRPC-Web Golden Fixture 不一致！"

            py_r1 = build_legacy_rc4_request_py({"page": 1, "mode": "legacy"}, now_ts)
            js_r1 = worker.call("buildLegacyRc4Request", {"page": 1, "mode": "legacy"}, now_ts)
            assert py_r1 == js_r1, "Channel 2 RC4+CRC32 Golden Fixture 不一致！"

            # 2) 联动 toolkit/crypto_identifier.py 自动指纹体检捕获到的 64 位签名
            good_sign = py_g1["headers"]["X-V50-Sign"]
            fp_diag = identify_sample(good_sign)
            top_algo = fp_diag["candidates"][0]["name"]

            # 3) 负向验证 + 联动 toolkit/diff_debugger.py 精准诊断大写签名 403 故障
            bad_sign = good_sign.upper()
            bad_hdrs = dict(py_g1["headers"], **{"X-V50-Sign": bad_sign})
            st_bad, _ = _post_raw(f"{base_url}/api/v50/grpc-query", py_g1["grpc_text_b64"].encode("ascii"), bad_hdrs)
            assert st_bad == 403
            diff_diag = diagnose_diff(expected=good_sign, actual=bad_sign, label="X-V50-Sign")
            assert not diff_diag["matched"] and diff_diag["issues"][0]["code"] == "case"

            # 4) 通道 1（gRPC-Web Text）：Page 1 纯 Python + Page 2 常驻 Node Worker
            st_g1, raw_g1 = _post_raw(
                f"{base_url}/api/v50/grpc-query", py_g1["grpc_text_b64"].encode("ascii"), py_g1["headers"]
            )
            assert st_g1 == 200
            dec_g1 = parse_grpc_web_response_py(raw_g1.decode("ascii"))
            assert dec_g1["trailers"].get("grpc-status") == "0"
            grpc_items.extend(dec_g1["data"]["titles"])

            js_g2 = worker.call("buildGrpcWebRequest", 2, "v50_grpc", now_ts + 1)
            st_g2, raw_g2 = _post_raw(
                f"{base_url}/api/v50/grpc-query", js_g2["grpc_text_b64"].encode("ascii"), js_g2["headers"]
            )
            assert st_g2 == 200
            dec_g2 = worker.call("parseGrpcWebResponse", raw_g2.decode("ascii"))
            assert dec_g2["trailers"].get("grpc-status") == "0"
            grpc_items.extend(dec_g2["data"]["titles"])

            # 5) 通道 2（RC4 + CRC32 -> AES-256-GCM）：Page 1 纯 Python + Page 2 常驻 Node Worker
            st_r1, raw_r1 = _post_raw(
                f"{base_url}/api/v50/legacy-rc4",
                json.dumps(py_r1).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            assert st_r1 == 200
            env_r1 = json.loads(raw_r1.decode("utf-8"))
            rc4_items.extend(decrypt_gcm_response_py(env_r1["iv"], env_r1["aad"], env_r1["cipher"])["items"])

            js_r2 = worker.call("buildLegacyRc4Request", {"page": 2, "mode": "legacy"}, now_ts + 2)
            st_r2, raw_r2 = _post_raw(
                f"{base_url}/api/v50/legacy-rc4",
                json.dumps(js_r2).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            assert st_r2 == 200
            env_r2 = json.loads(raw_r2.decode("utf-8"))
            rc4_items.extend(
                worker.call("decryptGcmResponse", env_r2["iv"], env_r2["aad"], env_r2["cipher"])["items"]
            )

        assert worker_ref is not None and not worker_ref.is_alive(), "PersistentNodeWorker 未回收！"
        assert len(grpc_items) == 6 and len(rc4_items) == 6

        print("[L50 第50关黄金大满贯压轴实验室 | 多协议双通道 + 全工具箱协同] PASS")
        print("  Golden Fixture : Python == PersistentNodeWorker (gRPC-Web & RC4+CRC32 100% 一致，已安全回收)")
        print(
            f"  工具箱智能联调 : crypto_identifier -> {top_algo} | 负向 HTTP {st_bad} -> diff_debugger 命中 '{diff_diag['issues'][0]['code']}'"
        )
        print(
            f"  双通道全量采回 : Channel 1 gRPC-Web(6条, grpc-status=0) + Channel 2 RC4/AES-GCM(6条) = 共 12 条"
        )
        print(f"  压轴样本       : {grpc_items[-1]} | [{rc4_items[-1]['id']}] {rc4_items[-1]['name']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
