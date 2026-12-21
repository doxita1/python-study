"""
A10: assets/*.der 二进制 X.509 公钥提取 + Java RSA/ECB/PKCS1Padding encryptLong 分段加密实战。

本地实战流程（零手机、零残留二进制文件）：
1. 运行时生成临时 1024-bit RSA 密钥对，把二进制 X.509 DER 公钥写入临时目录 assets/server_pub.der（退出自动销毁）
2. 演示新手坑 1：把二进制 .der 当 UTF-8 文本 .decode("utf-8") 直接抛 UnicodeDecodeError；
   正确做法：直接将原始 bytes 传给 Crypto.PublicKey.RSA.import_key(der_bytes)！
3. 演示新手坑 2：对超过 117 字节的中文 UTF-8 JSON 直接单块 PKCS1_v1_5.encrypt() 抛出 ValueError("Plaintext is too long.")！
4. 启动本地服务端（POST /api/v1/tenders）：分段解密（每块 128 字节）+ 校验内层 MD5 完整性；
   验证篡改密文被拒（HTTP 403），并用 encrypt_long_b64 连拉 2 页招标公告（HTTP 200，共 6 条）！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

INNER_SIGN_SALT = "A10#TenderInnerSalt2026"

TENDER_PAGES = {
    1: [
        {"bid_id": "BID-1001", "title": "2026 省级政务云数据平台采购公告", "budget_wan": 480.0},
        {"bid_id": "BID-1002", "title": "金融级 RSA-DER 分段加密网关招标", "budget_wan": 220.0},
        {"bid_id": "BID-1003", "title": "智慧交通视频监控扩容项目中标公示", "budget_wan": 315.5},
    ],
    2: [
        {"bid_id": "BID-2001", "title": "三甲医院移动端医疗数据中心建设项目", "budget_wan": 640.0},
        {"bid_id": "BID-2002", "title": "能源管网物联网巡检终端采购公告", "budget_wan": 195.0},
        {"bid_id": "BID-2003", "title": "国企供应链数字风控系统升级招标", "budget_wan": 520.0},
    ],
}


def compute_inner_md5(page: int, region: str, keyword: str, ts: str) -> str:
    raw = f"keyword={keyword}&page={page}&region={region}&ts={ts}&salt={INNER_SIGN_SALT}"
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def rsa_encrypt_long_b64(plain_utf8: str, rsa_pub: RSA.RsaKey) -> str:
    """对齐 Java RsaLongUtil.encryptLong（RSA/ECB/PKCS1Padding，按 key_bytes - 11 切块）。"""
    max_chunk = rsa_pub.size_in_bytes() - 11  # 1024-bit -> 117 字节
    cipher = PKCS1_v1_5.new(rsa_pub)
    raw = plain_utf8.encode("utf-8")
    out = bytearray()
    for offset in range(0, len(raw), max_chunk):
        out.extend(cipher.encrypt(raw[offset : offset + max_chunk]))
    return base64.b64encode(bytes(out)).decode("ascii")


def rsa_decrypt_long_b64(cipher_b64: str, rsa_priv: RSA.RsaKey) -> str:
    block_size = rsa_priv.size_in_bytes()  # 1024-bit -> 128 字节
    raw = base64.b64decode(cipher_b64, validate=True)
    if len(raw) == 0 or len(raw) % block_size != 0:
        raise ValueError("invalid RSA block alignment")

    cipher = PKCS1_v1_5.new(rsa_priv)
    out = bytearray()
    sentinel = object()
    for offset in range(0, len(raw), block_size):
        plain_chunk = cipher.decrypt(raw[offset : offset + block_size], sentinel)
        if plain_chunk is sentinel:
            raise ValueError("RSA PKCS1_v1_5 decrypt failed")
        out.extend(plain_chunk)
    return out.decode("utf-8")


def make_handler(rsa_priv: RSA.RsaKey):
    class TenderRsaHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/api/v1/tenders":
                self._send_json(404, {"error": "not_found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                envelope = json.loads(self.rfile.read(length).decode("utf-8"))
                cipher_b64 = str(envelope.get("cipher", ""))
                plain_json = rsa_decrypt_long_b64(cipher_b64, rsa_priv)
                req = json.loads(plain_json)
            except Exception:
                self._send_json(403, {"error": "rsa_decrypt_or_sign_failed"})
                return

            page = int(req.get("page", 1))
            region = str(req.get("region", ""))
            keyword = str(req.get("keyword", ""))
            ts = str(req.get("ts", ""))
            inner_sign = str(req.get("sign", ""))

            expected = compute_inner_md5(page, region, keyword, ts)
            if not hmac.compare_digest(expected, inner_sign):
                self._send_json(403, {"error": "rsa_decrypt_or_sign_failed"})
                return

            items = TENDER_PAGES.get(page, TENDER_PAGES[1])
            self._send_json(200, {"code": 0, "page": page, "count": len(items), "tenders": items})

    return TenderRsaHandler


def post_cipher(opener: urllib.request.OpenerDirector, url: str, cipher_b64: str) -> tuple[int, dict]:
    data = json.dumps({"cipher": cipher_b64}).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST", headers={"Content-Type": "application/json; charset=utf-8"}
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    rsa_priv = RSA.generate(1024)
    pub_der_bytes = rsa_priv.publickey().export_key(format="DER")

    # 1. 在临时目录模拟 assets/server_pub.der（零残留二进制文件）
    with tempfile.TemporaryDirectory(prefix="a10_assets_") as tmp_dir:
        der_path = Path(tmp_dir) / "assets" / "server_pub.der"
        der_path.parent.mkdir(parents=True, exist_ok=True)
        der_path.write_bytes(pub_der_bytes)
        loaded_der = der_path.read_bytes()

        # 反例 A：把二进制 DER 当 UTF-8 文本解码必然报 UnicodeDecodeError
        der_utf8_failed = False
        try:
            loaded_der.decode("utf-8")
        except UnicodeDecodeError:
            der_utf8_failed = True
        assert der_utf8_failed, "Binary DER should not decode as UTF-8 text"

        # 正确加载二进制 DER 公钥
        rsa_pub = RSA.import_key(loaded_der)
        assert rsa_pub.size_in_bits() == 1024 and loaded_der[0] == 0x30

    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(rsa_priv))
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v1/tenders"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        long_payload_1 = {
            "page": 1,
            "region": "华东地区-江浙沪招投标联合采集",
            "keyword": "政务云与金融级安全网关采购项目",
            "ts": ts,
            "extra_note": "确保UTF-8总字节数超过117字节触发RSA双块分段加密",
        }
        long_payload_1["sign"] = compute_inner_md5(1, long_payload_1["region"], long_payload_1["keyword"], ts)
        p1_json = json.dumps(long_payload_1, ensure_ascii=False, separators=(",", ":"))
        p1_bytes_len = len(p1_json.encode("utf-8"))
        assert p1_bytes_len > 117

        # 2. 反例 B：单块 PKCS1_v1_5 加密 >117 字节载荷必然报 ValueError("Plaintext is too long.")
        single_block_err = ""
        try:
            PKCS1_v1_5.new(rsa_pub).encrypt(p1_json.encode("utf-8"))
        except ValueError as exc:
            single_block_err = str(exc)
        assert "too long" in single_block_err.lower()

        # 3. 反例 C：篡改分段密文任意 1 字节 -> HTTP 403 rsa_decrypt_or_sign_failed
        p1_cipher_b64 = rsa_encrypt_long_b64(p1_json, rsa_pub)
        raw_ct = bytearray(base64.b64decode(p1_cipher_b64))
        expected_chunks = (p1_bytes_len + 116) // 117
        assert expected_chunks >= 2 and len(raw_ct) == expected_chunks * 128
        raw_ct[10] ^= 0xFF
        st_tamper, r_tamper = post_cipher(opener, api_url, base64.b64encode(bytes(raw_ct)).decode("ascii"))
        assert st_tamper == 403 and r_tamper["error"] == "rsa_decrypt_or_sign_failed"

        # 4. 正例：多块 encryptLong 拉取 Page 1 & Page 2 -> HTTP 200
        st_p1, r_p1 = post_cipher(opener, api_url, p1_cipher_b64)
        assert st_p1 == 200 and r_p1["count"] == 3

        long_payload_2 = {
            "page": 2,
            "region": "华南地区-粤港澳重点工程招标",
            "keyword": "智慧医疗与能源管网物联网终端",
            "ts": ts,
            "extra_note": "第二页同样超过117字节验证分段加密稳定性",
        }
        long_payload_2["sign"] = compute_inner_md5(2, long_payload_2["region"], long_payload_2["keyword"], ts)
        p2_json = json.dumps(long_payload_2, ensure_ascii=False, separators=(",", ":"))
        st_p2, r_p2 = post_cipher(opener, api_url, rsa_encrypt_long_b64(p2_json, rsa_pub))
        assert st_p2 == 200 and r_p2["count"] == 3

        print("[A10 Android assets/*.der PubKey & RSA encryptLong Lab] PASS")
        print(f"  1. Binary DER pubkey loaded: len={len(loaded_der)}B (prefix=0x30; naive UTF-8 decode trapped={der_utf8_failed})")
        print(f"  2. Traps: single-block ({p1_bytes_len}B > 117B) -> ValueError('{single_block_err}'); tampered CT -> HTTP {st_tamper}")
        print(f"  3. Page 1 multi-chunk RSA ({expected_chunks}x128B): HTTP {st_p1} | tenders={r_p1['count']} | first='{r_p1['tenders'][0]['title']}'")
        print(f"  4. Page 2 multi-chunk RSA: HTTP {st_p2} | tenders={r_p2['count']} | first='{r_p2['tenders'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
