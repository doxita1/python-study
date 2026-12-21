"""
L19 实战案例：现代 SPA 认证链路（JWT 解析 + Nonce 防重放 HTTP 409 + 401 过期自动续签）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L19_jwt_nonce_replay_lab/mock_server_and_client.py

本靶场完整还原真实 SaaS/SPA 站点的 3 个接口与完整生命周期：
    - POST /api/auth/guest    -> 签发 HS256 JWT（首个令牌限用 2 次后模拟过期）+ refresh_token
    - POST /api/auth/refresh  -> 用 refresh_token 换取全新 jti 的 JWT
    - GET  /api/protected/feed?page=N -> 校验 Bearer JWT + 唯一 X-Nonce（重放报 HTTP 409！）+ X-Sign
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
AUTH_SIGN_JS = CASE_DIR / "auth_sign.js"

JWT_HMAC_KEY = b"LOCAL_LAB19_JWT_HS256_KEY"
SIGN_SECRET = b"SPA_AUTH_SIGN_KEY_2026"

MOCK_FEED: list[dict[str, Any]] = [
    {"post_id": f"FEED-{i:03d}", "title": f"现代 SPA 认证实战资讯 #{i}", "views": 1200 + i * 73}
    for i in range(1, 13)
]


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def mint_hs256_jwt(payload: dict[str, Any]) -> str:
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = _b64url_encode(hmac.new(JWT_HMAC_KEY, signing_input, hashlib.sha256).digest())
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify_and_decode_jwt(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(JWT_HMAC_KEY, signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(parts[2], expected_sig):
        return None
    return json.loads(_b64url_decode(parts[1]).decode("utf-8"))


def decode_jwt_payload_no_verify(token: str) -> dict[str, Any]:
    """客户端侧零依赖解析 JWT Payload（爬虫无需服务端私钥也能读出 jti 和 exp！）"""
    return json.loads(_b64url_decode(token.split(".")[1]).decode("utf-8"))


def sign_protected_request_py(jti: str, nonce: str, ts: str, page: int) -> str:
    canonical = f"{jti}|{nonce}|{ts}|{page}".encode("utf-8")
    return hmac.new(SIGN_SECRET, canonical, hashlib.sha256).hexdigest()


class _SpaAuthState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.jti_quota: dict[str, int] = {}
        self.valid_refresh: set[str] = set()
        self.seen_nonces: set[str] = set()


def _make_handler(state: _SpaAuthState) -> type[BaseHTTPRequestHandler]:
    class _SpaAuthHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

            if self.path == "/api/auth/guest":
                now = int(time.time())
                jti = f"jti_init_{secrets.token_hex(4)}"
                refresh_tok = f"rt_{secrets.token_hex(8)}"
                jwt_tok = mint_hs256_jwt({"sub": "guest", "jti": jti, "iat": now, "exp": now + 300, "quota": 2})
                with state.lock:
                    state.jti_quota[jti] = 2  # 故意只给 2 次配额，在第 3 页触发 token_expired！
                    state.valid_refresh.add(refresh_tok)
                self._send_json(200, {"code": 0, "access_token": jwt_tok, "refresh_token": refresh_tok})
                return

            if self.path == "/api/auth/refresh":
                req = json.loads(raw_body)
                rt = str(req.get("refresh_token", ""))
                with state.lock:
                    if rt not in state.valid_refresh:
                        self._send_json(401, {"code": 401, "error": "invalid_refresh_token"})
                        return
                    now = int(time.time())
                    new_jti = f"jti_ref_{secrets.token_hex(4)}"
                    new_jwt = mint_hs256_jwt({"sub": "guest", "jti": new_jti, "iat": now, "exp": now + 600, "quota": 5})
                    state.jti_quota[new_jti] = 5
                self._send_json(200, {"code": 0, "access_token": new_jwt})
                return

            self._send_json(404, {"code": 404, "error": "not_found"})

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path != "/api/protected/feed":
                self._send_json(404, {"code": 404, "error": "not_found"})
                return

            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                self._send_json(401, {"code": 401, "error": "missing_bearer"})
                return

            jwt_payload = verify_and_decode_jwt(auth[7:].strip())
            if not jwt_payload:
                self._send_json(401, {"code": 401, "error": "invalid_jwt"})
                return

            jti = str(jwt_payload.get("jti", ""))
            nonce = self.headers.get("X-Nonce", "")
            ts_str = self.headers.get("X-Timestamp", "")
            recv_sign = self.headers.get("X-Sign", "")
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            page = max(1, int(qs.get("page", "1")))

            try:
                if abs(int(time.time()) - int(ts_str)) > 60:
                    self._send_json(401, {"code": 401, "error": "timestamp_expired"})
                    return
            except ValueError:
                self._send_json(401, {"code": 401, "error": "invalid_timestamp"})
                return

            with state.lock:
                # 1. 先检查 Nonce 防重放（重用旧 Nonce 直接 409！）
                if not nonce or nonce in state.seen_nonces:
                    self._send_json(409, {"code": 409, "error": "replay_detected", "msg": "nonce already used"})
                    return

                # 2. 检查当前 JWT 是否已达模拟过期阈值 -> 401 token_expired
                remaining = state.jti_quota.get(jti, 0)
                if remaining <= 0:
                    self._send_json(401, {"code": 401, "error": "token_expired", "msg": "jwt expired, please refresh"})
                    return

                # 3. 校验绑定 jti + nonce + ts + page 的 HMAC-SHA256 签名
                expected_sign = sign_protected_request_py(jti, nonce, ts_str, page)
                if recv_sign != expected_sign:
                    self._send_json(403, {"code": 403, "error": "invalid_sign"})
                    return

                # 4. 校验全部通过：记录已用 Nonce、扣减配额
                state.seen_nonces.add(nonce)
                state.jti_quota[jti] = remaining - 1

            start = (page - 1) * 3
            self._send_json(
                200,
                {
                    "code": 0,
                    "page": page,
                    "jti_used": jti,
                    "items": MOCK_FEED[start : start + 3],
                },
            )

    return _SpaAuthHandler


def _http_call(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class ResilientSpaClient:
    """接单实战范式：内置 JWT 解析、单次唯一 Nonce 与 401 token_expired 自动续签重试中间件"""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.access_token = ""
        self.refresh_token = ""
        self.current_jti = ""
        self.refresh_count = 0

    def login_guest(self) -> None:
        st, data = _http_call("POST", f"{self.base_url}/api/auth/guest", json_body={})
        assert st == 200
        self.access_token = data["access_token"]
        self.refresh_token = data["refresh_token"]
        self.current_jti = decode_jwt_payload_no_verify(self.access_token)["jti"]

    def refresh_jwt(self) -> None:
        st, data = _http_call(
            "POST",
            f"{self.base_url}/api/auth/refresh",
            json_body={"refresh_token": self.refresh_token},
        )
        assert st == 200
        self.access_token = data["access_token"]
        self.current_jti = decode_jwt_payload_no_verify(self.access_token)["jti"]
        self.refresh_count += 1

    def build_headers(self, page: int, *, nonce: str | None = None, ts: str | None = None) -> dict[str, str]:
        use_nonce = nonce or secrets.token_hex(8)
        use_ts = ts or str(int(time.time()))
        sign = sign_protected_request_py(self.current_jti, use_nonce, use_ts, page)
        return {
            "Authorization": f"Bearer {self.access_token}",
            "X-Nonce": use_nonce,
            "X-Timestamp": use_ts,
            "X-Sign": sign,
        }

    def fetch_page(self, page: int) -> tuple[dict[str, Any], dict[str, str]]:
        headers = self.build_headers(page)
        st, body = _http_call("GET", f"{self.base_url}/api/protected/feed?page={page}", headers=headers)
        if st == 401 and body.get("error") == "token_expired":
            # 自动续签 JWT -> 更换新 jti -> 生成全新 X-Nonce 与 X-Sign 重试！
            self.refresh_jwt()
            headers = self.build_headers(page)
            st, body = _http_call("GET", f"{self.base_url}/api/protected/feed?page={page}", headers=headers)
        assert st == 200, f"抓取第 {page} 页最终失败: HTTP {st} {body}"
        return body, headers


def main() -> None:
    state = _SpaAuthState()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        client = ResilientSpaClient(base_url)
        client.login_guest()
        initial_jti = client.current_jti

        # 1) 验证 Python == Node (NodeRunner -> auth_sign.js) 签名 100% 逐字节一致
        fixed_nonce = "cross_check_nonce_01"
        fixed_ts = str(int(time.time()))
        py_hdrs = client.build_headers(1, nonce=fixed_nonce, ts=fixed_ts)
        js_built = NodeRunner(AUTH_SIGN_JS).call("buildAuthHeaders", client.access_token, 1, fixed_nonce, fixed_ts)
        if py_hdrs["X-Sign"] != js_built["sign"] or js_built["jti"] != initial_jti:
            raise AssertionError("Python 与 Node 的 JWT 解析或 X-Sign 签名不一致！")

        # 2) 拉取第 1 页并刻意重放完全相同的请求头 -> 验证触发 HTTP 409 Replay Detected!
        p1_data, p1_hdrs = client.fetch_page(1)
        replay_st, replay_body = _http_call(
            "GET", f"{base_url}/api/protected/feed?page=1", headers=p1_hdrs
        )
        assert replay_st == 409, f"预期重放旧 Nonce 返回 409，实际返回 {replay_st}"

        # 3) 继续连抓第 2、3、4 页：第 3 页自动触发 401 token_expired -> 无感续签 JWT -> 4/4 页全部 200！
        all_items = list(p1_data["items"])
        for page in (2, 3, 4):
            pdata, _ = client.fetch_page(page)
            all_items.extend(pdata["items"])

        assert client.refresh_count == 1 and client.current_jti != initial_jti
        assert len(all_items) == 12

        print("[L19 现代SPA认证：JWT解析 + Nonce防重放 + 自动续签] 全链路验证 PASS")
        print(f"  跨端验签   : Python == Node(auth_sign.js) X-Sign 逐字节一致 PASS | 初始 jti={initial_jti}")
        print(f"  防重放测试 : 重放第 1 页旧请求头 -> HTTP {replay_st} ({replay_body.get('error')})")
        print(f"  过期自动续签: 第 3 页触发 401 token_expired -> 自动 /api/auth/refresh {client.refresh_count} 次 -> 新 jti={client.current_jti}")
        print(f"  连续采集   : 4/4 页全部 HTTP 200（共 {len(all_items)} 条资讯），代表样本:")
        print(f"    1. [{all_items[0]['post_id']}] {all_items[0]['title']} (首令牌)")
        print(f"    2. [{all_items[-1]['post_id']}] {all_items[-1]['title']} (续签新令牌)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
