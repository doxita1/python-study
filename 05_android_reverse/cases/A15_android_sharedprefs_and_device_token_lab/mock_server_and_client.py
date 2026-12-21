"""
A15: 找不到硬编码密钥？App SharedPreferences + 动态 /api/device/register 初始化密钥链实战。

本地随机端口服务端提供两步有状态协议：
1. POST /api/device/register -> 下发每台设备动态生成的 device_id + enc_seed（模拟存入 app_sec_prefs.xml）
2. POST /api/v1/member/feed  -> 严格校验已注册的 X-Device-Id、动态派生的 X-Device-Sign 与 AES-128-CBC 密文载荷，
   并用同一动态会话 AES 密钥加密返回每页 3 条数据！

本脚本依次验证：
1. 反例 1：跳过 /api/device/register 直接拿伪造 device_id 请求 -> HTTP 403 (device_not_registered)
2. 正确调用 /api/device/register 拿回动态 device_id + enc_seed 并派生 16B 会话 AES 密钥
3. 反例 2：篡改 X-Device-Sign -> HTTP 403 (invalid_device_sign)
4. 正例：携带动态会话密钥与签名，连续加密拉取并解密 3 页数据（HTTP 200，3 页 × 3 条 = 9 条）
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
from Crypto.Util.Padding import pad, unpad

APP_PEPPER = "A15#AppPepper2026"
AES_IV = b"A15SessionIv0016"

FEED_PAGES = {
    1: [
        {"fid": "SP-101", "title": "SharedPreferences 动态种子追踪实战", "score": 9.8},
        {"fid": "SP-102", "title": "device/register 初始化密钥交换链", "score": 9.5},
        {"fid": "SP-103", "title": "从 getString 反查 putString 定位技巧", "score": 9.4},
    ],
    2: [
        {"fid": "SP-201", "title": "SHA256 派生 16 字节会话 AES 密钥", "score": 9.6},
        {"fid": "SP-202", "title": "设备态有状态翻页持久化管理", "score": 9.2},
        {"fid": "SP-203", "title": "脱敏打印密钥长度防日志泄露", "score": 9.7},
    ],
    3: [
        {"fid": "SP-301", "title": "动态种子的定时轮换与过期重注册", "score": 9.3},
        {"fid": "SP-302", "title": "多账号隔离 SharedPreferences 映射", "score": 9.5},
        {"fid": "SP-303", "title": "无硬编码密钥 App 逆向标准 SOP", "score": 9.9},
    ],
}


def derive_session_aes_key(device_id: str, enc_seed: str) -> bytes:
    material = f"{device_id}:{enc_seed}:{APP_PEPPER}".encode("utf-8")
    return hashlib.sha256(material).digest()[:16]


def compute_device_sign(device_id: str, enc_seed: str, ts: str, page: int, cipher_b64: str) -> str:
    cipher_hash = hashlib.sha256(cipher_b64.encode("utf-8")).hexdigest()
    signing_str = f"{device_id}|{ts}|{page}|{cipher_hash}".encode("utf-8")
    return hmac.new(enc_seed.encode("utf-8"), signing_str, hashlib.sha256).hexdigest()


def aes_encrypt_b64(plain_json: str, key16: bytes) -> str:
    cipher = AES.new(key16, AES.MODE_CBC, iv=AES_IV)
    return base64.b64encode(cipher.encrypt(pad(plain_json.encode("utf-8"), 16, style="pkcs7"))).decode("ascii")


def aes_decrypt_b64(cipher_b64: str, key16: bytes) -> str:
    cipher = AES.new(key16, AES.MODE_CBC, iv=AES_IV)
    return unpad(cipher.decrypt(base64.b64decode(cipher_b64, validate=True)), 16, style="pkcs7").decode("utf-8")


class DeviceRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._devices: dict[str, dict[str, bytes | str]] = {}

    def register(self, app_version: str) -> dict[str, str]:
        device_id = f"dev_{secrets.token_hex(8)}"
        enc_seed = secrets.token_hex(16)
        aes_key = derive_session_aes_key(device_id, enc_seed)
        with self._lock:
            self._devices[device_id] = {
                "enc_seed": enc_seed,
                "aes_key": aes_key,
                "app_version": app_version,
            }
        return {"device_id": device_id, "enc_seed": enc_seed}

    def get(self, device_id: str) -> dict[str, bytes | str] | None:
        with self._lock:
            return self._devices.get(device_id)


def make_handler(registry: DeviceRegistry):
    class DynamicKeyAppHandler(BaseHTTPRequestHandler):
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
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")

            if self.path == "/api/device/register":
                req = json.loads(raw)
                issued = registry.register(str(req.get("app_version", "1.0.0")))
                self._send_json(200, {"code": 0, **issued})
                return

            if self.path != "/api/v1/member/feed":
                self._send_json(404, {"error": "not_found"})
                return

            device_id = self.headers.get("X-Device-Id", "")
            ts = self.headers.get("X-Ts", "")
            page_hdr = self.headers.get("X-Page", "")
            client_sig = self.headers.get("X-Device-Sign", "")

            rec = registry.get(device_id)
            if rec is None:
                self._send_json(403, {"error": "device_not_registered"})
                return

            try:
                envelope = json.loads(raw)
                cipher_b64 = str(envelope["data"])
                page_int = int(page_hdr)
            except Exception:
                self._send_json(400, {"error": "invalid_request"})
                return

            expected_sig = compute_device_sign(device_id, str(rec["enc_seed"]), ts, page_int, cipher_b64)
            if not hmac.compare_digest(expected_sig, client_sig):
                self._send_json(403, {"error": "invalid_device_sign"})
                return

            key16 = bytes(rec["aes_key"])
            req_plain = json.loads(aes_decrypt_b64(cipher_b64, key16))
            page = int(req_plain.get("page", 1))
            items = FEED_PAGES.get(page, FEED_PAGES[1])
            resp_plain = json.dumps(
                {"page": page, "count": len(items), "items": items},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            self._send_json(200, {"code": 0, "data": aes_encrypt_b64(resp_plain, key16)})

    return DynamicKeyAppHandler


def http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    body: dict,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json; charset=utf-8", **(headers or {})}
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    registry = DeviceRegistry()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(registry))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        ts = str(int(time.time()))

        # 1. 反例 1：跳过 /api/device/register 直接请求 -> HTTP 403 device_not_registered
        st_unreg, r_unreg = http_json(
            opener,
            f"{base_url}/api/v1/member/feed",
            body={"data": "dummy"},
            headers={"X-Device-Id": "dev_unregistered", "X-Ts": ts, "X-Page": "1", "X-Device-Sign": "0" * 64},
        )
        assert st_unreg == 403 and r_unreg["error"] == "device_not_registered"

        # 2. 模拟 App 首次启动：POST /api/device/register 获取动态 device_id + enc_seed（模拟写入 SharedPreferences）
        st_reg, reg_resp = http_json(
            opener,
            f"{base_url}/api/device/register",
            body={"app_version": "5.2.0", "abi": "arm64-v8a"},
        )
        assert st_reg == 200 and reg_resp["device_id"] and reg_resp["enc_seed"]
        local_prefs = {"device_id": reg_resp["device_id"], "enc_seed": reg_resp["enc_seed"]}
        session_key = derive_session_aes_key(local_prefs["device_id"], local_prefs["enc_seed"])

        # 3. 反例 2：篡改 X-Device-Sign -> HTTP 403 invalid_device_sign
        p1_cipher = aes_encrypt_b64(json.dumps({"page": 1, "tab": "rec"}, separators=(",", ":")), session_key)
        st_bad_sig, r_bad_sig = http_json(
            opener,
            f"{base_url}/api/v1/member/feed",
            body={"data": p1_cipher},
            headers={
                "X-Device-Id": local_prefs["device_id"],
                "X-Ts": ts,
                "X-Page": "1",
                "X-Device-Sign": "f" * 64,
            },
        )
        assert st_bad_sig == 403 and r_bad_sig["error"] == "invalid_device_sign"

        # 4. 正例：使用动态派生密钥连拉 3 页加密数据并全部解密（HTTP 200，共 9 条）
        total_records = 0
        page_tags = []
        for page in (1, 2, 3):
            plain_req = json.dumps({"page": page, "tab": "rec"}, separators=(",", ":"))
            cipher_b64 = aes_encrypt_b64(plain_req, session_key)
            sig = compute_device_sign(local_prefs["device_id"], local_prefs["enc_seed"], ts, page, cipher_b64)
            st, resp = http_json(
                opener,
                f"{base_url}/api/v1/member/feed",
                body={"data": cipher_b64},
                headers={
                    "X-Device-Id": local_prefs["device_id"],
                    "X-Ts": ts,
                    "X-Page": str(page),
                    "X-Device-Sign": sig,
                },
            )
            assert st == 200
            dec = json.loads(aes_decrypt_b64(resp["data"], session_key))
            assert dec["count"] == 3
            total_records += dec["count"]
            page_tags.append(f"P{page}:{st}({dec['count']})")

        print("[A15 SharedPreferences & Dynamic /device/register Key Chain Lab] PASS")
        print(f"  1. Dynamic register: HTTP {st_reg} | device_id_len={len(local_prefs['device_id'])} | derived_aes_key=16B")
        print(f"  2. Trap checks: skip register -> HTTP {st_unreg} ({r_unreg['error']}); tampered sign -> HTTP {st_bad_sig} ({r_bad_sig['error']})")
        print(f"  3. Stateful encrypted crawl (3 pages): {' | '.join(page_tags)} | total_records={total_records}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
