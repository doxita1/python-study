"""
A3: Android AES-128-CBC 双向加解密 + Base64.NO_WRAP 排坑实战（对应课程第 15 讲算法助手开发）。

本地随机端口服务端（POST /api/v3/encrypted/feed）：
- 请求体格式：{"data": "<Base64.NO_WRAP(AES-128-CBC-PKCS7(json))>"}
- 严格校验 Base64.NO_WRAP：若密文包含 '\n' 或 '\r'（Android Base64.DEFAULT / Python base64.encodebytes 坑）直接返回 HTTP 400！
- 解密后校验业务参数，并用同算法加密返回 UTF-8 中文 JSON 响应。

本脚本依次验证：
1. 坑点 1（Base64.DEFAULT 自动插换行符）：用 base64.encodebytes() 模拟带 '\n' 密文 -> HTTP 400 (base64_contains_newline)
2. 坑点 2（密钥错误）：用错误 Key 加密 -> HTTP 403 (decrypt_failed)
3. 正例：用 Base64.NO_WRAP (base64.b64encode) 加密请求并解密 Page 1 与 Page 2 响应（HTTP 200，6 条商品）
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

DEMO_KEY = "A3DemoAesKey0016"
DEMO_IV = "A3DemoAesIv00016"

FEED_PAGES = {
    1: [
        {"id": "A3-101", "title": "Frida 算法助手 Hook Cipher 全记录", "price": 79.0},
        {"id": "A3-102", "title": "Java PKCS5Padding 与 Python PKCS7 对齐", "price": 49.0},
        {"id": "A3-103", "title": "Base64.NO_WRAP 消除 76 字符换行坑", "price": 39.0},
    ],
    2: [
        {"id": "A3-201", "title": "SecretKeySpec 动态抓取 Key 实战", "price": 69.0},
        {"id": "A3-202", "title": "IvParameterSpec 动态抓取 IV 实战", "price": 59.0},
        {"id": "A3-203", "title": "双向密文请求与响应解密闭环", "price": 89.0},
    ],
}


def aes_cbc_encrypt_bytes(plaintext: str, key: str = DEMO_KEY, iv: str = DEMO_IV) -> bytes:
    cipher = AES.new(key.encode("utf-8"), AES.MODE_CBC, iv=iv.encode("utf-8"))
    return cipher.encrypt(pad(plaintext.encode("utf-8"), 16, style="pkcs7"))


def encrypt_no_wrap(plaintext: str, key: str = DEMO_KEY, iv: str = DEMO_IV) -> str:
    """对齐 Android Base64.encodeToString(raw, Base64.NO_WRAP) —— 零换行符。"""
    return base64.b64encode(aes_cbc_encrypt_bytes(plaintext, key, iv)).decode("ascii")


def encrypt_bad_default_wrap(plaintext: str, key: str = DEMO_KEY, iv: str = DEMO_IV) -> str:
    """反例：模拟 Android Base64.DEFAULT / Python base64.encodebytes 每 76 字符插入 '\\n'。"""
    return base64.encodebytes(aes_cbc_encrypt_bytes(plaintext, key, iv)).decode("ascii")


def decrypt_no_wrap(cipher_b64: str, key: str = DEMO_KEY, iv: str = DEMO_IV) -> str:
    raw = base64.b64decode(cipher_b64, validate=True)
    cipher = AES.new(key.encode("utf-8"), AES.MODE_CBC, iv=iv.encode("utf-8"))
    plain = unpad(cipher.decrypt(raw), 16, style="pkcs7")
    return plain.decode("utf-8")


class AesFeedHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v3/encrypted/feed":
            self._send_json(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            cipher_b64 = str(envelope.get("data", ""))
        except Exception:
            self._send_json(400, {"error": "invalid_json"})
            return

        if not cipher_b64 or ("\n" in cipher_b64 or "\r" in cipher_b64):
            self._send_json(400, {"error": "base64_contains_newline"})
            return

        try:
            plain_json = decrypt_no_wrap(cipher_b64)
            req_obj = json.loads(plain_json)
        except Exception:
            self._send_json(403, {"error": "decrypt_failed"})
            return

        page = int(req_obj.get("page", 1))
        items = FEED_PAGES.get(page, FEED_PAGES[1])
        resp_plain = json.dumps(
            {"page": page, "keyword": req_obj.get("keyword", ""), "count": len(items), "items": items},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        self._send_json(200, {"code": 0, "data": encrypt_no_wrap(resp_plain)})


def post_encrypted(opener: urllib.request.OpenerDirector, url: str, cipher_b64: str) -> tuple[int, dict]:
    data = json.dumps({"data": cipher_b64}).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST", headers={"Content-Type": "application/json; charset=utf-8"}
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), AesFeedHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v3/encrypted/feed"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 构造 >57 字节明文（Base64 超过 76 字符，确保 Base64.DEFAULT 必插 '\n'）
        p1_plain = json.dumps(
            {"page": 1, "keyword": "算法助手-AES双向加解密长载荷演示", "device": "arm64-v8a-demo"},
            ensure_ascii=False,
            separators=(",", ":"),
        )

        # 1. 反例 1：带 '\n' 的 Base64.DEFAULT -> HTTP 400 base64_contains_newline
        bad_wrap = encrypt_bad_default_wrap(p1_plain)
        assert "\n" in bad_wrap
        st_wrap, r_wrap = post_encrypted(opener, api_url, bad_wrap)
        assert st_wrap == 400 and r_wrap["error"] == "base64_contains_newline"

        # 2. 反例 2：错误密钥 -> HTTP 403 decrypt_failed
        bad_key = encrypt_no_wrap(p1_plain, key="WrongAesKey00016")
        st_key, r_key = post_encrypted(opener, api_url, bad_key)
        assert st_key == 403 and r_key["error"] == "decrypt_failed"

        # 3. 正例：Base64.NO_WRAP 加密请求并解密 Page 1 & Page 2 响应 -> HTTP 200
        st_p1, r_p1 = post_encrypted(opener, api_url, encrypt_no_wrap(p1_plain))
        assert st_p1 == 200
        dec_p1 = json.loads(decrypt_no_wrap(r_p1["data"]))
        assert dec_p1["count"] == 3

        p2_plain = json.dumps(
            {"page": 2, "keyword": "SecretKeySpec与IvParameterSpec", "device": "arm64-v8a-demo"},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        st_p2, r_p2 = post_encrypted(opener, api_url, encrypt_no_wrap(p2_plain))
        assert st_p2 == 200
        dec_p2 = json.loads(decrypt_no_wrap(r_p2["data"]))
        assert dec_p2["count"] == 3

        print("[A3 Java AES-CBC + Algo Helper & Base64.NO_WRAP Lab] PASS")
        print(f"  1. Trap 1 (Base64.DEFAULT newline): HTTP {st_wrap} ({r_wrap['error']})")
        print(f"  2. Trap 2 (wrong AES key): HTTP {st_key} ({r_key['error']})")
        print(f"  3. Page 1 encrypted round-trip: HTTP {st_p1} | items={dec_p1['count']} | first='{dec_p1['items'][0]['title']}'")
        print(f"  4. Page 2 encrypted round-trip: HTTP {st_p2} | items={dec_p2['count']} | first='{dec_p2['items'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
