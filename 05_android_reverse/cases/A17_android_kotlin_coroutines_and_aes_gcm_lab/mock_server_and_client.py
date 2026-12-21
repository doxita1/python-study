"""
A17: 2026 现代 Kotlin App —— 协程状态机 (invokeSuspend) + AES/GCM/NoPadding + Gson null 省略实战。

本地随机端口服务端（POST /api/v3/kotlin/products）：
- 接收请求头 X-Req-Aad、X-Iv-B64、X-Payload-Hash 与密文体 {"cipher_b64": "<Base64(ciphertext || tag16)>"}
- 严格校验：
  1. AES-256-GCM 解密时拆分 Java 风格末尾 16 字节 AuthTag（raw[:-16], raw[-16:]）并绑定 X-Req-Aad！
  2. 校验明文 JSON 必须符合 Kotlin Gson 默认规则（省略值为 null 的字段）且 HMAC-SHA256 == X-Payload-Hash！
- 响应同样使用 Java 风格 AES-256-GCM（ciphertext || tag16）加密返回！

本脚本依次验证：
1. 坑点 1（篡改末尾 16B AuthTag 或篡改 X-Req-Aad）-> HTTP 403 (gcm_aad_or_tag_invalid)
2. 坑点 2（Python 保留 "remark":null 未按 Kotlin Gson 过滤）-> HTTP 403 (kotlin_json_hash_mismatch)
3. 正例：过滤 null 字段 + Java 兼容 AES-256-GCM (ct || tag16 + AAD) 双向拉取 2 页（HTTP 200，6 条商品）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from Crypto.Cipher import AES

AES_256_KEY = b"A17#KotlinCoroutinesAes256Key!32"  # 32 字节
PAYLOAD_HMAC_KEY = b"A17#KotlinGsonHashSecret2026"

KOTLIN_PAGES = {
    1: [
        {"pid": "KT-101", "title": "Kotlin 协程 invokeSuspend 状态机读解", "price": 89.0},
        {"pid": "KT-102", "title": "Android AES/GCM/NoPadding 尾部 Tag 切分", "price": 75.0},
        {"pid": "KT-103", "title": "Kotlin Gson 默认省略 null 字段排坑", "price": 59.0},
    ],
    2: [
        {"pid": "KT-201", "title": "GCMParameterSpec 128-bit Tag 与 AAD 绑定", "price": 95.0},
        {"pid": "KT-202", "title": "Intrinsics.checkNotNullParameter 快速降噪", "price": 45.0},
        {"pid": "KT-203", "title": "2026 现代 Kotlin App 高并发采集模板", "price": 119.0},
    ],
}


def kotlin_gson_dumps(obj: dict) -> str:
    """模拟 Kotlin/Java 默认 new Gson().toJson(obj)：过滤所有值为 None 的字段并保持紧凑 JSON。"""
    filtered = {k: v for k, v in obj.items() if v is not None}
    return json.dumps(filtered, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def compute_payload_hash(json_text: str) -> str:
    return hmac.new(PAYLOAD_HMAC_KEY, json_text.encode("utf-8"), hashlib.sha256).hexdigest()


def java_aes_gcm_encrypt_b64(plain_text: str, iv12: bytes, aad: str) -> str:
    """对齐 Java AES/GCM/NoPadding：将 16 字节 AuthTag 拼接在密文末尾 (ct || tag16) 后 Base64.NO_WRAP。"""
    cipher = AES.new(AES_256_KEY, AES.MODE_GCM, nonce=iv12)
    cipher.update(aad.encode("ascii"))
    ct, tag = cipher.encrypt_and_digest(plain_text.encode("utf-8"))
    return base64.b64encode(ct + tag).decode("ascii")


def java_aes_gcm_decrypt_b64(cipher_b64: str, iv12: bytes, aad: str) -> str:
    """对齐 Java AES/GCM/NoPadding：先拆分末尾 16 字节 AuthTag 再校验 AAD 并解密。"""
    raw = base64.b64decode(cipher_b64, validate=True)
    if len(raw) < 16:
        raise ValueError("truncated GCM ciphertext")
    ct, tag = raw[:-16], raw[-16:]
    cipher = AES.new(AES_256_KEY, AES.MODE_GCM, nonce=iv12)
    cipher.update(aad.encode("ascii"))
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


class KotlinGcmHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v3/kotlin/products":
            self._send_json(404, {"error": "not_found"})
            return

        aad = self.headers.get("X-Req-Aad", "")
        iv_b64 = self.headers.get("X-Iv-B64", "")
        client_hash = self.headers.get("X-Payload-Hash", "")

        length = int(self.headers.get("Content-Length", "0"))
        try:
            envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            cipher_b64 = str(envelope["cipher_b64"])
            iv12 = base64.b64decode(iv_b64, validate=True)
            if len(iv12) != 12 or not aad:
                raise ValueError("invalid iv or aad")
            plain_json = java_aes_gcm_decrypt_b64(cipher_b64, iv12, aad)
            req_obj = json.loads(plain_json)
        except Exception:
            self._send_json(403, {"error": "gcm_aad_or_tag_invalid"})
            return

        # 服务端按 Kotlin Gson 规范重新规范化（不含 null 字段）后核验 X-Payload-Hash
        expected_canonical = kotlin_gson_dumps(req_obj)
        expected_hash = compute_payload_hash(expected_canonical)
        if plain_json != expected_canonical or not hmac.compare_digest(expected_hash, client_hash):
            self._send_json(403, {"error": "kotlin_json_hash_mismatch"})
            return

        page = int(req_obj.get("page", 1))
        items = KOTLIN_PAGES.get(page, KOTLIN_PAGES[1])
        resp_plain = json.dumps(
            {"page": page, "count": len(items), "items": items},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        resp_iv = secrets.token_bytes(12)
        self._send_json(
            200,
            {
                "code": 0,
                "iv_b64": base64.b64encode(resp_iv).decode("ascii"),
                "cipher_b64": java_aes_gcm_encrypt_b64(resp_plain, resp_iv, aad),
            },
        )


def post_kotlin_gcm(
    opener: urllib.request.OpenerDirector,
    url: str,
    aad: str,
    iv12: bytes,
    payload_hash: str,
    cipher_b64: str,
) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps({"cipher_b64": cipher_b64}).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Req-Aad": aad,
            "X-Iv-B64": base64.b64encode(iv12).decode("ascii"),
            "X-Payload-Hash": payload_hash,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), KotlinGcmHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/v3/kotlin/products"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))
        raw_req_dict = {"page": 1, "keyword": "Kotlin协程加密", "remark": None}
        aad1 = f"v1:1:{ts}"
        iv1 = secrets.token_bytes(12)

        good_json1 = kotlin_gson_dumps(raw_req_dict)
        assert "remark" not in good_json1
        good_hash1 = compute_payload_hash(good_json1)
        good_cipher1 = java_aes_gcm_encrypt_b64(good_json1, iv1, aad1)

        # 1. 坑点 1A：篡改末尾 16 字节 AuthTag 任意 1 bit -> HTTP 403 gcm_aad_or_tag_invalid
        ct_bytes = bytearray(base64.b64decode(good_cipher1))
        ct_bytes[-1] ^= 0x01
        st_tag, r_tag = post_kotlin_gcm(
            opener, api_url, aad1, iv1, good_hash1, base64.b64encode(bytes(ct_bytes)).decode("ascii")
        )
        assert st_tag == 403 and r_tag["error"] == "gcm_aad_or_tag_invalid"

        # 2. 坑点 1B：修改 X-Req-Aad -> HTTP 403 gcm_aad_or_tag_invalid
        st_aad, r_aad = post_kotlin_gcm(opener, api_url, f"v1:9:{ts}", iv1, good_hash1, good_cipher1)
        assert st_aad == 403 and r_aad["error"] == "gcm_aad_or_tag_invalid"

        # 3. 坑点 2：Python json.dumps 保留了 "remark":null（忘记 Kotlin Gson 省略 null！）-> HTTP 403
        bad_null_json = json.dumps(raw_req_dict, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        assert '"remark":null' in bad_null_json
        bad_null_hash = compute_payload_hash(bad_null_json)
        bad_null_cipher = java_aes_gcm_encrypt_b64(bad_null_json, iv1, aad1)
        st_null, r_null = post_kotlin_gcm(opener, api_url, aad1, iv1, bad_null_hash, bad_null_cipher)
        assert st_null == 403 and r_null["error"] == "kotlin_json_hash_mismatch"

        # 4. 正例：Page 1 & Page 2（Kotlin null-omitted JSON + AES-256-GCM 双向加解密）-> HTTP 200
        pages_out = []
        for page, kw in ((1, "Kotlin协程加密"), (2, "AES_GCM_AAD验证")):
            aad = f"v1:{page}:{ts}"
            iv = secrets.token_bytes(12)
            req_json = kotlin_gson_dumps({"page": page, "keyword": kw, "remark": None})
            req_hash = compute_payload_hash(req_json)
            req_cipher = java_aes_gcm_encrypt_b64(req_json, iv, aad)

            st, resp = post_kotlin_gcm(opener, api_url, aad, iv, req_hash, req_cipher)
            assert st == 200
            resp_iv = base64.b64decode(resp["iv_b64"], validate=True)
            dec = json.loads(java_aes_gcm_decrypt_b64(resp["cipher_b64"], resp_iv, aad))
            assert dec["count"] == 3
            pages_out.append((page, st, dec["count"], dec["items"][0]["title"]))

        print("[A17 Kotlin Coroutines (invokeSuspend) & AES-256-GCM Lab] PASS")
        print(f"  1. GCM traps: tampered AuthTag -> HTTP {st_tag} ({r_tag['error']}); altered AAD -> HTTP {st_aad}")
        print(f"  2. Kotlin Gson null trap: keeping '\"remark\":null' -> HTTP {st_null} ({r_null['error']})")
        print(f"  3. Page 1 AES-256-GCM round-trip: HTTP {pages_out[0][1]} | items={pages_out[0][2]} | first='{pages_out[0][3]}'")
        print(f"  4. Page 2 AES-256-GCM round-trip: HTTP {pages_out[1][1]} | items={pages_out[1][2]} | first='{pages_out[1][3]}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
