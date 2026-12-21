"""
A26 — iOS 现代 Swift 进阶第 26 关：`CryptoKit` (`P256 ECDH` + `HKDF-SHA256` + `AES.GCM.SealedBox.combined`) + Keychain 动态会话链实战

零 iPhone、零额外依赖（使用 `.venv` 内置 `cryptography` SECP256R1/HKDF + `pycryptodome` AES-GCM）：
  1. 完整复现 Apple Swift `CryptoKit` 现代加密链路：
       - `POST /api/ios/ecdh-init`：客户端与服务端交换 X9.63 (65B 非压缩) P-256 公钥 -> 各自 ECDH 派生共享密钥 ->
         `HKDF-SHA256` 派生 32B 会话密钥并存入模拟 iOS Keychain (`service="com.demo.swiftapp", account="session_aes_key"`)；
       - `POST /api/ios/feed`：按 Apple `AES.GCM.SealedBox.combined` 规范打包 `Base64(nonce12 || ct || tag16)` + AAD 双向通信！
  2. 负向验证：
       - 错把 Swift `SealedBox.combined` 切分顺序写成 Android/Web 风格的 `ct || tag16 || nonce12` -> `HTTP 403 (sealedbox_auth_failed)`
       - 篡改尾部 16B AuthTag 任意 1 bit -> `HTTP 403 (sealedbox_auth_failed)`
  3. 正向验证：使用 Keychain 中持久化的 ECDH 会话密钥 + 正确 `nonce12 || ct || tag16` 采回 2 页共 6 条数据 (`HTTP 200`)！
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from Crypto.Cipher import AES
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HKDF_SALT = b"ios_cryptokit_hkdf_salt_2026"
HKDF_INFO = b"a26_swift_session_v1"

MOCK_IOS_SWIFT_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"id": "SWF-101", "sdk": "CryptoKit", "title": "P256 ECDH 握手演示单 A"},
        {"id": "SWF-102", "sdk": "CryptoKit", "title": "HKDF-SHA256 派生单 B"},
        {"id": "SWF-103", "sdk": "CryptoKit", "title": "SealedBox.combined 单 C"},
    ],
    2: [
        {"id": "SWF-201", "sdk": "CryptoKit", "title": "Keychain 会话复用单 D"},
        {"id": "SWF-202", "sdk": "CryptoKit", "title": "双向 GCM 认证加密单 E"},
        {"id": "SWF-203", "sdk": "CryptoKit", "title": "Swift 协议闭环验收单 F"},
    ],
}


def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_x963 = priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return priv, pub_x963


def derive_hkdf_key32(priv: ec.EllipticCurvePrivateKey, peer_pub_x963: bytes) -> bytes:
    peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub_x963)
    shared = priv.exchange(ec.ECDH(), peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=HKDF_INFO,
    ).derive(shared)


def swift_seal_combined_b64(obj: dict[str, Any], key32: bytes, aad: bytes, *, wrong_order_bug: bool = False) -> str:
    """
    对齐 Apple CryptoKit `AES.GCM.SealedBox.combined`:
      正确布局 = nonce(12B) || ciphertext(NB) || tag(16B)
      错误布局（演示 Android/Web 习惯错位）= ciphertext || tag || nonce12
    """
    nonce12 = secrets.token_bytes(12)
    cipher = AES.new(key32, AES.MODE_GCM, nonce=nonce12)
    cipher.update(aad)
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct, tag16 = cipher.encrypt_and_digest(plain)
    combined = (ct + tag16 + nonce12) if wrong_order_bug else (nonce12 + ct + tag16)
    return base64.b64encode(combined).decode("ascii")


def swift_open_combined_b64(b64_text: str, key32: bytes, aad: bytes) -> dict[str, Any]:
    """按 Swift `SealedBox.combined` 规范切分 `raw[:12], raw[12:-16], raw[-16:]` 并校验认证标签。"""
    raw = base64.b64decode(b64_text.encode("ascii"))
    if len(raw) < 28:
        raise ValueError("sealedbox_too_short")
    nonce12, ct, tag16 = raw[:12], raw[12:-16], raw[-16:]
    cipher = AES.new(key32, AES.MODE_GCM, nonce=nonce12)
    cipher.update(aad)
    plain = cipher.decrypt_and_verify(ct, tag16)
    return json.loads(plain.decode("utf-8"))


class MockIosKeychain:
    """教学用内存模拟 iOS Keychain，按 (service, account) 持久化 ECDH 会话密钥。"""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], bytes] = {}

    def sec_item_add(self, service: str, account: str, value: bytes) -> None:
        self._items[(service, account)] = value

    def sec_item_copy_matching(self, service: str, account: str) -> bytes:
        return self._items[(service, account)]


class SwiftCryptoServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.sessions: dict[str, bytes] = {}


class SwiftCryptoHandler(BaseHTTPRequestHandler):
    server: SwiftCryptoServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))

        if self.path == "/api/ios/ecdh-init":
            client_pub_x963 = base64.b64decode(body["client_pub_x963_b64"].encode("ascii"))
            srv_priv, srv_pub_x963 = generate_p256_keypair()
            session_key = derive_hkdf_key32(srv_priv, client_pub_x963)
            session_id = "sws_" + secrets.token_hex(6)
            self.server.sessions[session_id] = session_key
            self._send_json(
                200,
                {
                    "code": 200,
                    "session_id": session_id,
                    "server_pub_x963_b64": base64.b64encode(srv_pub_x963).decode("ascii"),
                },
            )
            return

        if self.path == "/api/ios/feed":
            session_id = self.headers.get("X-Session-Id", "")
            session_key = self.server.sessions.get(session_id)
            if session_key is None:
                self._send_json(403, {"code": 403, "error": "unknown_session"})
                return
            aad = f"{session_id}|ios_swift".encode("utf-8")
            try:
                req_obj = swift_open_combined_b64(str(body.get("sealed_b64", "")), session_key, aad)
            except Exception:
                self._send_json(403, {"code": 403, "error": "sealedbox_auth_failed"})
                return

            page = int(req_obj.get("page", 1))
            items = MOCK_IOS_SWIFT_PAGES.get(page, [])
            resp_sealed = swift_seal_combined_b64({"page": page, "items": items}, session_key, aad)
            self._send_json(200, {"code": 200, "sealed_b64": resp_sealed})
            return

        self._send_json(404, {"code": 404, "error": "not_found"})


def post_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json; charset=utf-8", **(headers or {})},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = SwiftCryptoServer(("127.0.0.1", 0), SwiftCryptoHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"
    keychain = MockIosKeychain()

    try:
        # 1. P-256 ECDH 握手 + HKDF-SHA256 派生 32B 密钥并写入模拟 Keychain
        cli_priv, cli_pub_x963 = generate_p256_keypair()
        st_init, init_resp = post_json(
            opener,
            f"{base_url}/api/ios/ecdh-init",
            {"client_pub_x963_b64": base64.b64encode(cli_pub_x963).decode("ascii")},
        )
        assert st_init == 200
        session_id = init_resp["session_id"]
        srv_pub_x963 = base64.b64decode(init_resp["server_pub_x963_b64"].encode("ascii"))
        derived_key32 = derive_hkdf_key32(cli_priv, srv_pub_x963)
        keychain.sec_item_add("com.demo.swiftapp", "session_aes_key", derived_key32)

        # 从模拟 Keychain 读回会话密钥
        kc_key32 = keychain.sec_item_copy_matching("com.demo.swiftapp", "session_aes_key")
        aad = f"{session_id}|ios_swift".encode("utf-8")

        # 2. 反例 1：错把 SealedBox 布局写成 ct||tag||nonce12 -> HTTP 403
        wrong_order_b64 = swift_seal_combined_b64({"page": 1}, kc_key32, aad, wrong_order_bug=True)
        st_wrong_slice, body_ws = post_json(
            opener,
            f"{base_url}/api/ios/feed",
            {"sealed_b64": wrong_order_b64},
            headers={"X-Session-Id": session_id},
        )
        assert st_wrong_slice == 403 and body_ws["error"] == "sealedbox_auth_failed"

        # 3. 反例 2：篡改尾部 16B AuthTag -> HTTP 403
        good_p1_b64 = swift_seal_combined_b64({"page": 1}, kc_key32, aad)
        tampered_raw = bytearray(base64.b64decode(good_p1_b64))
        tampered_raw[-1] ^= 0x01
        st_tamper, body_tp = post_json(
            opener,
            f"{base_url}/api/ios/feed",
            {"sealed_b64": base64.b64encode(bytes(tampered_raw)).decode("ascii")},
            headers={"X-Session-Id": session_id},
        )
        assert st_tamper == 403 and body_tp["error"] == "sealedbox_auth_failed"

        # 4. 正例：标准 Swift SealedBox.combined (nonce12 || ct || tag16) 双向加密采集 2 页共 6 条
        collected: list[dict[str, Any]] = []
        for page in (1, 2):
            sealed_req = swift_seal_combined_b64({"page": page, "kw": "swift"}, kc_key32, aad)
            st, resp = post_json(
                opener,
                f"{base_url}/api/ios/feed",
                {"sealed_b64": sealed_req},
                headers={"X-Session-Id": session_id},
            )
            assert st == 200
            plain = swift_open_combined_b64(resp["sealed_b64"], kc_key32, aad)
            assert plain["page"] == page and len(plain["items"]) == 3
            collected.extend(plain["items"])

        assert len(collected) == 6
        print("[A26 iOS Swift 进阶 | CryptoKit P256 ECDH + HKDF + SealedBox.combined + Keychain] PASS")
        print(f"  ECDH+Keychain握手 : /ecdh-init -> HTTP {st_init} | session={session_id} | Keychain写入32B密钥=True")
        print(f"  SealedBox异常拦截 : 错位切片(ct||tag||nonce)->HTTP {st_wrong_slice} | 篡改AuthTag->HTTP {st_tamper}")
        print(f"  双页双向加密采回  : nonce12||ct||tag16 -> 2 页共 {len(collected)} 条 ({collected[0]['id']}..{collected[-1]['id']})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
