"""
A29 — 高频 App 认证架构：`OkHttp CookieJar` + `Authenticator` (JWT 401 自动续签 + X-Nonce 防重放 409 + +35s 时钟漂移校准)

零外部依赖（仅用 Python 标准库 `http.cookiejar`、`http.server`、`hmac`、`hashlib`）：
  1. 本地服务端模拟远端时钟快 **+35,000 ms** (`GET /api/mobile/time`)、短效 HS256 JWT（每张仅限 2 页额度，第 3 页返回
     `HTTP 401 token_expired`）、会话 Cookie (`app_sid`) 与 `X-Nonce` 防重放集合（重复 Nonce 返回 `HTTP 409 replay_detected`）；
  2. 客户端依次验证：
       - 登录获取 JWT #1 + `refresh_token` + `CookieJar` 自动保存 `app_sid`；
       - 未校准直接用本地时间戳 -> 触发 `HTTP 401 (clock_skew)`；
       - 通过 `/api/mobile/time` + RTT 校准偏移 (`~+35,000ms`) 后成功采集 Page 1 (`HTTP 200`)；
       - 故意复用 Page 1 的 `X-Nonce` -> 触发 `HTTP 409 (replay_detected)`；
       - 连续拉取 Page 2–4：Page 3 自动命中 `401 token_expired` -> `Authenticator` 自动调 `/api/auth/refresh` 换 JWT #2
         并生成全新 `X-Nonce` 重试 -> 4/4 页全部 `HTTP 200`（共 12 条数据）！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookiejar
import json
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

REMOTE_CLOCK_OFFSET_MS = 35_000
MAX_CLOCK_SKEW_MS = 15_000
JWT_HMAC_SECRET = b"a29_jwt_hs256_secret_2026"
AUTH_HMAC_SECRET = b"a29_okhttp_auth_secret_2026"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def issue_hs256_jwt(payload: dict[str, Any]) -> str:
    hdr = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    body = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url(hmac.new(JWT_HMAC_SECRET, f"{hdr}.{body}".encode("ascii"), hashlib.sha256).digest())
    return f"{hdr}.{body}.{sig}"


def verify_hs256_jwt(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    expected_sig = _b64url(hmac.new(JWT_HMAC_SECRET, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(expected_sig, parts[2]):
        return None
    return json.loads(_b64url_decode(parts[1]).decode("utf-8"))


def compute_auth_sign(path: str, ts_ms: int, nonce: str) -> str:
    base = f"{path}|ts={ts_ms}|nonce={nonce}".encode("utf-8")
    return hmac.new(AUTH_HMAC_SECRET, base, hashlib.sha256).hexdigest()


class MobileAuthServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.lock = threading.Lock()
        self.sessions: dict[str, dict[str, Any]] = {}
        self.jwt_quota: dict[str, int] = {}
        self.used_nonces: set[str] = set()

    def remote_now_ms(self) -> int:
        return int(time.time() * 1000) + REMOTE_CLOCK_OFFSET_MS


class MobileAuthHandler(BaseHTTPRequestHandler):
    server: MobileAuthServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _get_cookie(self, name: str) -> str:
        raw_cookie = self.headers.get("Cookie", "")
        for part in raw_cookie.split(";"):
            kv = part.strip().split("=", 1)
            if len(kv) == 2 and kv[0].strip() == name:
                return kv[1].strip()
        return ""

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

        if self.path == "/api/auth/login":
            sid = "sid_" + secrets.token_hex(8)
            refresh_tok = "ref_" + secrets.token_hex(12)
            jti = "jti_" + secrets.token_hex(6)
            jwt_tok = issue_hs256_jwt({"sub": str(body.get("user", "mobile_demo")), "jti": jti, "gen": 1})
            with self.server.lock:
                self.server.sessions[sid] = {"refresh_token": refresh_tok, "gen": 1}
                self.server.jwt_quota[jti] = 2  # 每张 JWT 仅允许拉取 2 页，第 3 页触发 401 token_expired
            self._send_json(
                200,
                {"code": 200, "access_token": jwt_tok, "refresh_token": refresh_tok},
                extra_headers={"Set-Cookie": f"app_sid={sid}; Path=/; HttpOnly"},
            )
            return

        if self.path == "/api/auth/refresh":
            sid = self._get_cookie("app_sid")
            ref_in = str(body.get("refresh_token", ""))
            with self.server.lock:
                sess = self.server.sessions.get(sid)
                if not sess or not hmac.compare_digest(sess["refresh_token"], ref_in):
                    self._send_json(401, {"code": 401, "error": "invalid_refresh_or_cookie"})
                    return
                sess["gen"] += 1
                jti = "jti_" + secrets.token_hex(6)
                new_jwt = issue_hs256_jwt({"sub": "mobile_demo", "jti": jti, "gen": sess["gen"]})
                self.server.jwt_quota[jti] = 4
            self._send_json(200, {"code": 200, "access_token": new_jwt, "gen": sess["gen"]})
            return

        self._send_json(404, {"code": 404, "error": "not_found"})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/mobile/time":
            self._send_json(200, {"code": 200, "server_ts_ms": self.server.remote_now_ms()})
            return

        if parsed.path != "/api/auth/orders":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        sid = self._get_cookie("app_sid")
        if sid not in self.server.sessions:
            self._send_json(403, {"code": 403, "error": "missing_session_cookie"})
            return

        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_json(401, {"code": 401, "error": "missing_bearer"})
            return
        claims = verify_hs256_jwt(auth[len("Bearer ") :].strip())
        if not claims:
            self._send_json(401, {"code": 401, "error": "invalid_jwt"})
            return

        ts_raw = self.headers.get("X-App-Ts", "")
        nonce = self.headers.get("X-Nonce", "")
        sign = self.headers.get("X-Auth-Sign", "")
        try:
            client_ts_ms = int(ts_raw)
        except ValueError:
            self._send_json(401, {"code": 401, "error": "invalid_timestamp"})
            return

        # 1. 时钟偏移校验（超过 ±15s 返回 HTTP 401 clock_skew）
        if abs(self.server.remote_now_ms() - client_ts_ms) > MAX_CLOCK_SKEW_MS:
            self._send_json(401, {"code": 401, "error": "clock_skew"})
            return

        # 2. HMAC 签名校验
        expected_sign = compute_auth_sign(parsed.path, client_ts_ms, nonce)
        if not sign or not hmac.compare_digest(expected_sign, sign):
            self._send_json(403, {"code": 403, "error": "invalid_auth_sign"})
            return

        with self.server.lock:
            # 3. X-Nonce 防重放校验（重复 Nonce 返回 HTTP 409 replay_detected）
            if nonce in self.server.used_nonces:
                self._send_json(409, {"code": 409, "error": "replay_detected"})
                return

            # 4. JWT 短效额度校验（耗尽后返回 HTTP 401 token_expired，触发客户端 Authenticator 续签）
            jti = claims["jti"]
            remaining = self.server.jwt_quota.get(jti, 0)
            if remaining <= 0:
                self._send_json(401, {"code": 401, "error": "token_expired"})
                return

            self.server.used_nonces.add(nonce)
            self.server.jwt_quota[jti] = remaining - 1

        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        items = [
            {"order_id": f"OK-{page}0{i}", "page": page, "jwt_gen": claims["gen"], "amount": 100.0 * page + i * 15}
            for i in (1, 2, 3)
        ]
        self._send_json(200, {"code": 200, "page": page, "jwt_gen": claims["gen"], "items": items})


class ResilientOkHttpMirrorClient:
    """复刻 Android OkHttp CookieJar + Authenticator + 时钟漂移校准的 Python 弹性采集客户端。"""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.cookie_jar = http.cookiejar.CookieJar()
        # 同时绕过系统代理 + 挂载自动 CookieJar
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
        )
        self.access_token = ""
        self.refresh_token = ""
        self.clock_offset_ms = 0
        self.refresh_count = 0

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        req_hdrs = dict(headers or {})
        if data is not None:
            req_hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, headers=req_hdrs, method=method)
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def login(self) -> None:
        st, body = self._raw_request("POST", "/api/auth/login", payload={"user": "mobile_demo"})
        assert st == 200 and len(self.cookie_jar) >= 1
        self.access_token = body["access_token"]
        self.refresh_token = body["refresh_token"]

    def calibrate_clock(self) -> int:
        t0 = int(time.time() * 1000)
        st, body = self._raw_request("GET", "/api/mobile/time")
        t1 = int(time.time() * 1000)
        assert st == 200
        mid = (t0 + t1) // 2
        self.clock_offset_ms = int(body["server_ts_ms"]) - mid
        return self.clock_offset_ms

    def refresh_jwt(self) -> None:
        st, body = self._raw_request("POST", "/api/auth/refresh", payload={"refresh_token": self.refresh_token})
        assert st == 200, f"续签失败: {st} {body}"
        self.access_token = body["access_token"]
        self.refresh_count += 1

    def fetch_page(
        self,
        page: int,
        *,
        use_local_clock_bug: bool = False,
        forced_nonce: str | None = None,
        auto_refresh: bool = True,
    ) -> tuple[int, dict[str, Any], str]:
        path_only = "/api/auth/orders"
        full_path = f"{path_only}?page={page}"
        for attempt in range(2):
            ts_ms = int(time.time() * 1000) if use_local_clock_bug else (int(time.time() * 1000) + self.clock_offset_ms)
            nonce = forced_nonce if (forced_nonce and attempt == 0) else secrets.token_hex(8)
            sign = compute_auth_sign(path_only, ts_ms, nonce)
            st, body = self._raw_request(
                "GET",
                full_path,
                headers={
                    "Authorization": f"Bearer {self.access_token}",
                    "X-App-Ts": str(ts_ms),
                    "X-Nonce": nonce,
                    "X-Auth-Sign": sign,
                },
            )
            if st == 401 and body.get("error") == "token_expired" and auto_refresh and attempt == 0:
                self.refresh_jwt()
                continue
            return st, body, nonce
        raise RuntimeError("重试上限仍失败")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = MobileAuthServer(("127.0.0.1", 0), MobileAuthHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        client = ResilientOkHttpMirrorClient(f"http://127.0.0.1:{port}")
        client.login()

        # 1. 反例 1：未校准时钟直接发请求 -> HTTP 401 (clock_skew)
        st_skew, body_skew, _ = client.fetch_page(1, use_local_clock_bug=True, auto_refresh=False)
        assert st_skew == 401 and body_skew["error"] == "clock_skew"

        # 2. RTT 校准远端 +35s 时钟后采集 Page 1 -> HTTP 200
        offset_ms = client.calibrate_clock()
        assert abs(offset_ms - REMOTE_CLOCK_OFFSET_MS) < 2000

        st_p1, body_p1, p1_nonce = client.fetch_page(1)
        assert st_p1 == 200 and body_p1["jwt_gen"] == 1 and len(body_p1["items"]) == 3

        # 3. 反例 2：故意重放 Page 1 的 X-Nonce -> HTTP 409 (replay_detected)
        st_replay, body_replay, _ = client.fetch_page(1, forced_nonce=p1_nonce, auto_refresh=False)
        assert st_replay == 409 and body_replay["error"] == "replay_detected"

        # 4. 连续拉取 Page 2–4（Page 3 触发 401 token_expired -> Authenticator 自动续签换 JWT gen=2 -> 200）
        all_items = list(body_p1["items"])
        jwt_gens = [body_p1["jwt_gen"]]
        for page in (2, 3, 4):
            st, body, _ = client.fetch_page(page)
            assert st == 200 and len(body["items"]) == 3
            all_items.extend(body["items"])
            jwt_gens.append(body["jwt_gen"])

        assert len(all_items) == 12
        assert client.refresh_count == 1
        assert jwt_gens == [1, 1, 2, 2]

        print("[A29 OkHttp CookieJar + Authenticator | JWT 401 自动续签 + Nonce 409 防重放 + +35s 时钟校准] PASS")
        print(f"  时钟与重放拦截 : 未校准本地时钟 -> HTTP {st_skew} ({body_skew['error']}) | 重复 Nonce -> HTTP {st_replay} ({body_replay['error']})")
        print(f"  RTT 时钟校准   : 测得远端偏移 {offset_ms:+d} ms | CookieJar 自动管理 app_sid=True")
        print(f"  无感续签采集   : Page 1..4 全部 HTTP 200 (JWT 代次={jwt_gens}, 自动续签={client.refresh_count}次, 共 {len(all_items)} 条)")
        print(f"  首尾样本确认   : {all_items[0]['order_id']} .. {all_items[-1]['order_id']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
