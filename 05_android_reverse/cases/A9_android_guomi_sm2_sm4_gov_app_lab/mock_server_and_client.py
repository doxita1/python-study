"""
A9: 政务/民生 App Java 双国密混合加解密实战（SM3 签名 + SM2 04/C1C3C2 + SM4-CBC Base64.NO_WRAP）。

本地随机端口服务端提供：
1. GET  /api/gov/pubkey  -> 下发 Java BouncyCastle 风格的 130 位 Hex 未压缩 SM2 公钥（以 "04" 开头）
2. POST /api/gov/records -> 严格校验：
   - X-Sm3-Sign : SM3(sorted_meta + "&salt=" + SM3_SALT)
   - X-Enc-Key  : Base64.NO_WRAP(b"\\x04" + SM2_C1C3C2(sm4_key16))
   - body.data  : Base64.NO_WRAP(SM4-CBC-PKCS7(json))，并回传同会话 SM4 密钥加密的中文 JSON 响应！

本脚本依次验证：
1. 坑点 1（SM2 错用 C1C2C3 mode=0）：服务端按 C1C3C2 解包失败 -> HTTP 403 (invalid_sm2_c1c3c2_key)
2. 坑点 2（Android Base64.DEFAULT 自动插换行符 '\\n'）：-> HTTP 400 (base64_contains_newline)
3. 坑点 3（篡改 SM3 签名）：-> HTTP 403 (invalid_sm3_sign)
4. 正例：正确去除 04 前缀给 gmssl + C1C3C2 (mode=1) + Base64.NO_WRAP 拉取并解密 Page 1 & Page 2（HTTP 200，6 条政务记录）
"""

from __future__ import annotations

import base64
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from gmssl import func, sm2, sm3, sm4

SM3_SALT = "A9#GovSm3Salt2026"
SM4_IV = b"A9GovSm4Iv000016"

GOV_PAGES = {
    1: [
        {"doc_no": "GOV-901", "title": "政务 App 双国密 SM2+SM4 混合链路公告", "dept": "大数据局"},
        {"doc_no": "GOV-902", "title": "SM2 密文 C1C3C2 与 04 前缀规范说明", "dept": "密码管理处"},
        {"doc_no": "GOV-903", "title": "SM3 摘要与 Base64.NO_WRAP 对接指南", "dept": "信息中心"},
    ],
    2: [
        {"doc_no": "GOV-904", "title": "民生缴费接口国密改造验收通告", "dept": "公共服务处"},
        {"doc_no": "GOV-905", "title": "医保电子凭证 SM4-CBC 密文传输标准", "dept": "医保中心"},
        {"doc_no": "GOV-906", "title": "移动端合规采集与脱敏审计通知", "dept": "安全合规部"},
    ],
}


def generate_ephemeral_sm2_keypair() -> dict[str, str]:
    """运行时内存生成临时 SM2 密钥对（零硬编码私钥，对外暴露 Java 风格 04 开头 130 位公钥）。"""
    priv_hex = secrets.token_hex(32)
    helper = sm2.CryptSM2(public_key="", private_key=priv_hex, mode=1)
    pub_raw_128 = helper._kg(int(priv_hex, 16), sm2.default_ecc_table["g"]).lower()
    return {
        "private_hex": priv_hex,
        "public_raw_128": pub_raw_128,
        "public_java_04_130": "04" + pub_raw_128,
    }


def strip_04_hex(pub_hex: str) -> str:
    """将 Java BouncyCastle 常见的 130 位 04 开头公钥转成 gmssl 所需的 128 位纯 X||Y 公钥。"""
    cleaned = pub_hex.strip().lower()
    if len(cleaned) == 130 and cleaned.startswith("04"):
        return cleaned[2:]
    return cleaned


def sm3_sign_params(params: dict[str, str], salt: str = SM3_SALT) -> str:
    canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    raw = f"{canonical}&salt={salt}".encode("utf-8")
    return sm3.sm3_hash(func.bytes_to_list(raw))


def sm2_wrap_key_b64(sm4_key16: bytes, java_pub_hex_04: str, mode: int = 1) -> str:
    """mode=1 为标准 C1C3C2（正确）；mode=0 为老标准 C1C2C3（反例）。输出带 0x04 前缀并 Base64.NO_WRAP。"""
    pub_128 = strip_04_hex(java_pub_hex_04)
    crypt = sm2.CryptSM2(public_key=pub_128, private_key="", mode=mode)
    ct = crypt.encrypt(sm4_key16)
    return base64.b64encode(b"\x04" + ct).decode("ascii")


def sm2_unwrap_key_c1c3c2(wrapped_b64: str, priv_hex: str, pub_raw_128: str) -> bytes:
    raw = base64.b64decode(wrapped_b64, validate=True)
    if not raw.startswith(b"\x04") or len(raw) <= 97:
        raise ValueError("missing 0x04 uncompressed prefix or truncated SM2 ciphertext")
    body = raw[1:]  # C1(64B) || C3(32B) || C2(NB)
    c1_bytes, c3_bytes = body[:64], body[64:96]

    crypt = sm2.CryptSM2(public_key=pub_raw_128, private_key=priv_hex, mode=1)
    plain = crypt.decrypt(body)
    if not plain or len(plain) != 16:
        raise ValueError("invalid SM2 C1C3C2 unwrapped SM4 key")

    # 按国密 GM/T 0003.4 严格核验 C3 == SM3(x2 || M || y2)，确保 C1C2C3 密文在 SM2 层即刻被拒
    x2y2_hex = crypt._kg(int(priv_hex, 16), c1_bytes.hex())
    x2_bytes = bytes.fromhex(x2y2_hex[:64])
    y2_bytes = bytes.fromhex(x2y2_hex[64:])
    expected_c3 = bytes.fromhex(sm3.sm3_hash(func.bytes_to_list(x2_bytes + plain + y2_bytes)))
    if not hmac.compare_digest(expected_c3, c3_bytes):
        raise ValueError("SM2 C3 hash mismatch (expected C1C3C2)")
    return plain


def sm4_cbc_encrypt_bytes(plaintext: str, sm4_key16: bytes) -> bytes:
    cipher = sm4.CryptSM4()
    cipher.set_key(sm4_key16, sm4.SM4_ENCRYPT)
    return cipher.crypt_cbc(SM4_IV, plaintext.encode("utf-8"))


def sm4_cbc_encrypt_no_wrap(plaintext: str, sm4_key16: bytes) -> str:
    return base64.b64encode(sm4_cbc_encrypt_bytes(plaintext, sm4_key16)).decode("ascii")


def sm4_cbc_decrypt_no_wrap(cipher_b64: str, sm4_key16: bytes) -> str:
    raw = base64.b64decode(cipher_b64, validate=True)
    cipher = sm4.CryptSM4()
    cipher.set_key(sm4_key16, sm4.SM4_DECRYPT)
    return cipher.crypt_cbc(SM4_IV, raw).decode("utf-8")


def make_handler(kp: dict[str, str]):
    class GovGuomiHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/api/gov/pubkey":
                self._send_json(200, {"alg": "SM2", "mode": "C1C3C2", "pubkey_hex": kp["public_java_04_130"]})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/api/gov/records":
                self._send_json(404, {"error": "not_found"})
                return

            ts = self.headers.get("X-Ts", "")
            nonce = self.headers.get("X-Nonce", "")
            sm3_sig = self.headers.get("X-Sm3-Sign", "")
            enc_key_b64 = self.headers.get("X-Enc-Key", "")

            length = int(self.headers.get("Content-Length", "0"))
            try:
                envelope = json.loads(self.rfile.read(length).decode("utf-8"))
                data_b64 = str(envelope.get("data", ""))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            if ("\n" in data_b64 or "\r" in data_b64) or ("\n" in enc_key_b64 or "\r" in enc_key_b64):
                self._send_json(400, {"error": "base64_contains_newline"})
                return

            expected_sm3 = sm3_sign_params({"nonce": nonce, "path": self.path, "ts": ts})
            if not (ts and nonce and hmac.compare_digest(expected_sm3, sm3_sig)):
                self._send_json(403, {"error": "invalid_sm3_sign"})
                return

            try:
                sm4_key = sm2_unwrap_key_c1c3c2(enc_key_b64, kp["private_hex"], kp["public_raw_128"])
            except Exception:
                self._send_json(403, {"error": "invalid_sm2_c1c3c2_key"})
                return

            try:
                req_obj = json.loads(sm4_cbc_decrypt_no_wrap(data_b64, sm4_key))
            except Exception:
                self._send_json(403, {"error": "invalid_sm4_payload"})
                return

            page = int(req_obj.get("page", 1))
            items = GOV_PAGES.get(page, GOV_PAGES[1])
            resp_plain = json.dumps(
                {"page": page, "count": len(items), "records": items},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            self._send_json(200, {"code": 0, "data": sm4_cbc_encrypt_no_wrap(resp_plain, sm4_key)})

    return GovGuomiHandler


def http_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    kp = generate_ephemeral_sm2_keypair()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(kp))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 拉取服务端 Java 风格 04 开头 130 位 SM2 公钥
        st_pk, pk_resp = http_json(opener, "GET", f"{base_url}/api/gov/pubkey")
        assert st_pk == 200 and len(pk_resp["pubkey_hex"]) == 130 and pk_resp["pubkey_hex"].startswith("04")
        pub_04 = pk_resp["pubkey_hex"]

        ts = str(int(time.time()))
        nonce = secrets.token_hex(6)
        sm3_sig = sm3_sign_params({"nonce": nonce, "path": "/api/gov/records", "ts": ts})
        sm4_key = secrets.token_bytes(16)
        p1_plain = json.dumps(
            {"page": 1, "city": "上海市-双国密政务接口长载荷测试", "biz": "gov_notice"},
            ensure_ascii=False,
            separators=(",", ":"),
        )

        # 2. 反例 1：SM2 错用旧标准 C1C2C3 (mode=0) -> HTTP 403 invalid_sm2_c1c3c2_key
        bad_c1c2c3_key = sm2_wrap_key_b64(sm4_key, pub_04, mode=0)
        st_m0, r_m0 = http_json(
            opener,
            "POST",
            f"{base_url}/api/gov/records",
            body={"data": sm4_cbc_encrypt_no_wrap(p1_plain, sm4_key)},
            headers={"X-Ts": ts, "X-Nonce": nonce, "X-Sm3-Sign": sm3_sig, "X-Enc-Key": bad_c1c2c3_key},
        )
        assert st_m0 == 403 and r_m0["error"] == "invalid_sm2_c1c3c2_key"

        # 3. 反例 2：data 使用带换行符的 Base64.DEFAULT -> HTTP 400 base64_contains_newline
        good_enc_key = sm2_wrap_key_b64(sm4_key, pub_04, mode=1)
        bad_wrap_data = base64.encodebytes(sm4_cbc_encrypt_bytes(p1_plain, sm4_key)).decode("ascii")
        assert "\n" in bad_wrap_data
        st_nl, r_nl = http_json(
            opener,
            "POST",
            f"{base_url}/api/gov/records",
            body={"data": bad_wrap_data},
            headers={"X-Ts": ts, "X-Nonce": nonce, "X-Sm3-Sign": sm3_sig, "X-Enc-Key": good_enc_key},
        )
        assert st_nl == 400 and r_nl["error"] == "base64_contains_newline"

        # 4. 反例 3：篡改 X-Sm3-Sign -> HTTP 403 invalid_sm3_sign
        st_s3, r_s3 = http_json(
            opener,
            "POST",
            f"{base_url}/api/gov/records",
            body={"data": sm4_cbc_encrypt_no_wrap(p1_plain, sm4_key)},
            headers={"X-Ts": ts, "X-Nonce": nonce, "X-Sm3-Sign": "0" * 64, "X-Enc-Key": good_enc_key},
        )
        assert st_s3 == 403 and r_s3["error"] == "invalid_sm3_sign"

        # 5. 正例：SM3 + SM2 04/C1C3C2 + SM4-CBC Base64.NO_WRAP 拉取并解密 Page 1 & Page 2 -> HTTP 200
        pages_out = []
        for page in (1, 2):
            sess_key = secrets.token_bytes(16)
            p_nonce = secrets.token_hex(6)
            p_sig = sm3_sign_params({"nonce": p_nonce, "path": "/api/gov/records", "ts": ts})
            p_enc_key = sm2_wrap_key_b64(sess_key, pub_04, mode=1)
            req_plain = json.dumps({"page": page, "biz": "gov_notice"}, separators=(",", ":"))
            st, resp = http_json(
                opener,
                "POST",
                f"{base_url}/api/gov/records",
                body={"data": sm4_cbc_encrypt_no_wrap(req_plain, sess_key)},
                headers={"X-Ts": ts, "X-Nonce": p_nonce, "X-Sm3-Sign": p_sig, "X-Enc-Key": p_enc_key},
            )
            assert st == 200
            dec = json.loads(sm4_cbc_decrypt_no_wrap(resp["data"], sess_key))
            assert dec["count"] == 3
            pages_out.append((page, st, dec["count"], dec["records"][0]["title"]))

        print("[A9 Android Guomi SM3 + SM2 (04/C1C3C2) + SM4-CBC Lab] PASS")
        print(f"  1. Server SM2 pubkey fetched: len={len(pub_04)} (Java 04-prefixed -> stripped to 128 hex for gmssl)")
        print(f"  2. Trap checks: C1C2C3 mode=0 -> HTTP {st_m0} ({r_m0['error']}); Base64.DEFAULT -> HTTP {st_nl} ({r_nl['error']}); bad SM3 -> HTTP {st_s3}")
        print(f"  3. Page 1 encrypted round-trip: HTTP {pages_out[0][1]} | records={pages_out[0][2]} | first='{pages_out[0][3]}'")
        print(f"  4. Page 2 encrypted round-trip: HTTP {pages_out[1][1]} | records={pages_out[1][2]} | first='{pages_out[1][3]}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
