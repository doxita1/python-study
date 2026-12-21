"""
L51: OAuth2 + PKCE (S256) 无填充 Base64URL 校验 + state 授权全链路实战。

本地随机端口模拟完整的三步 SPA 授权链路：
1. GET  /oauth/authorize -> 接收 client_id / code_challenge / code_challenge_method=S256 / state，签发一次性 code 并回显 state
2. POST /oauth/token     -> 用 code + code_verifier 换取 access_token，严格校验 base64url_nopad(SHA256(code_verifier)) == stored_code_challenge
3. GET  /api/me/orders   -> 携带 Authorization: Bearer <access_token> 拉取业务订单数据

本脚本依次验证：
- RFC 7636 Appendix B 官方测试向量 & Python == Node (NodeRunner) 100% 字节一致
- 反例 1：误用标准带 '=' 填充的 Base64 -> /oauth/token 拒绝（HTTP 400 invalid_grant）
- 反例 2：错误的 code_verifier 或重复使用一次性 code -> /oauth/token 拒绝（HTTP 400 invalid_grant）
- 正例 1：纯 Python 完成三步全链路授权并拉取第 1 页订单（HTTP 200）
- 正例 2：Node (NodeRunner) 生成 PKCE 会话完成三步全链路授权并拉取第 2 页订单（HTTP 200）
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner  # noqa: E402

CLIENT_ID = "spa_web_demo"
REDIRECT_URI = "http://127.0.0.1/callback"
RFC_7636_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC_7636_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

MOCK_ORDERS = {
    1: [
        {"order_id": "ORD-5101", "title": "OAuth2 PKCE 授权指南", "amount": 68.0, "status": "PAID"},
        {"order_id": "ORD-5102", "title": "Base64URL 无填充排坑笔记", "amount": 39.0, "status": "PAID"},
        {"order_id": "ORD-5103", "title": "SPA 单页应用抓包实战", "amount": 99.0, "status": "SHIPPED"},
    ],
    2: [
        {"order_id": "ORD-5104", "title": "CSRF State 校验原理图解", "amount": 49.0, "status": "PAID"},
        {"order_id": "ORD-5105", "title": "Token 生命周期与刷新机制", "amount": 88.0, "status": "PAID"},
        {"order_id": "ORD-5106", "title": "Bearer 鉴权链路自动化", "amount": 118.0, "status": "DONE"},
    ],
}


def to_base64url_nopad(raw: bytes) -> str:
    """将字节串编码为无填充 Base64URL（去掉末尾 '='）。"""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def generate_code_verifier(byte_length: int = 32) -> str:
    """生成符合 RFC 7636 规范的高熵 code_verifier（43 字符）。"""
    return to_base64url_nopad(secrets.token_bytes(byte_length))


def compute_code_challenge_s256(code_verifier: str) -> str:
    """正确算法：BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))，无 '=' 填充。"""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return to_base64url_nopad(digest)


def compute_bad_padded_challenge(code_verifier: str) -> str:
    """反例算法：标准 Base64（保留 '+' '/' 以及末尾 '='），会触发服务端 invalid_grant。"""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class OAuthStateStore:
    """内存态授权码与访问令牌存储（线程安全）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.auth_codes: dict[str, dict[str, str | bool]] = {}
        self.access_tokens: dict[str, dict[str, str]] = {}

    def issue_code(self, client_id: str, code_challenge: str, state: str) -> str:
        code = f"ac_{secrets.token_urlsafe(18)}"
        with self._lock:
            self.auth_codes[code] = {
                "client_id": client_id,
                "code_challenge": code_challenge,
                "state": state,
                "used": False,
            }
        return code

    def exchange_token(self, client_id: str, code: str, code_verifier: str) -> tuple[bool, str]:
        with self._lock:
            record = self.auth_codes.get(code)
            if record is None:
                return False, "unknown authorization code"
            if record["used"]:
                return False, "authorization code already consumed (one-time use)"
            if record["client_id"] != client_id:
                return False, "client_id mismatch"

            # 无论校验成功与否，一次性授权码立即失效防重放
            record["used"] = True
            stored_challenge = str(record["code_challenge"])

        if not (43 <= len(code_verifier) <= 128):
            return False, "code_verifier length must be 43..128 per RFC 7636"

        if any(ch in stored_challenge for ch in ("=", "+", "/")):
            return False, "code_challenge must be unpadded Base64URL (no '=', '+', '/')"

        expected_challenge = compute_code_challenge_s256(code_verifier)
        if not hmac.compare_digest(expected_challenge, stored_challenge):
            return False, "PKCE S256 verification failed (code_verifier mismatch)"

        token = f"at_{secrets.token_urlsafe(24)}"
        with self._lock:
            self.access_tokens[token] = {"client_id": client_id, "user": "demo_buyer"}
        return True, token

    def verify_bearer(self, token: str) -> dict[str, str] | None:
        with self._lock:
            return self.access_tokens.get(token)


def make_handler(store: OAuthStateStore):
    class OAuthPkceHandler(BaseHTTPRequestHandler):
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
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/oauth/authorize":
                client_id = qs.get("client_id", [""])[0]
                method = qs.get("code_challenge_method", [""])[0]
                challenge = qs.get("code_challenge", [""])[0]
                state = qs.get("state", [""])[0]
                response_type = qs.get("response_type", ["code"])[0]

                if client_id != CLIENT_ID or response_type != "code":
                    self._send_json(400, {"error": "invalid_request", "error_description": "invalid client_id or response_type"})
                    return
                if method != "S256" or not challenge or not state:
                    self._send_json(400, {"error": "invalid_request", "error_description": "S256 code_challenge and state required"})
                    return

                code = store.issue_code(client_id, challenge, state)
                self._send_json(
                    200,
                    {
                        "code": code,
                        "state": state,
                        "redirect_uri": REDIRECT_URI,
                    },
                )
                return

            if parsed.path == "/api/me/orders":
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    self._send_json(401, {"error": "unauthorized", "error_description": "missing Bearer token"})
                    return
                token = auth[len("Bearer ") :].strip()
                principal = store.verify_bearer(token)
                if principal is None:
                    self._send_json(401, {"error": "invalid_token", "error_description": "unknown or expired access_token"})
                    return

                page = int(qs.get("page", ["1"])[0])
                items = MOCK_ORDERS.get(page, MOCK_ORDERS[1])
                self._send_json(
                    200,
                    {
                        "code": 0,
                        "user": principal["user"],
                        "page": page,
                        "total": len(items),
                        "orders": items,
                    },
                )
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/oauth/token":
                self._send_json(404, {"error": "not_found"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid_request", "error_description": "invalid JSON body"})
                return

            client_id = str(data.get("client_id", ""))
            code = str(data.get("code", ""))
            code_verifier = str(data.get("code_verifier", ""))

            ok, result = store.exchange_token(client_id, code, code_verifier)
            if not ok:
                self._send_json(400, {"error": "invalid_grant", "error_description": result})
                return

            self._send_json(
                200,
                {
                    "access_token": result,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "orders:read",
                },
            )

    return OAuthPkceHandler


def http_json(opener: urllib.request.OpenerDirector, method: str, url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_pkce_flow(
    opener: urllib.request.OpenerDirector,
    base_url: str,
    code_verifier: str,
    code_challenge: str,
    state: str,
    page: int,
) -> tuple[int, int, str]:
    """执行完整 OAuth2+PKCE 3 步流程，返回 (http_status, order_count, first_order_title)。"""
    query = urllib.parse.urlencode(
        {
            "client_id": CLIENT_ID,
            "response_type": "code",
            "redirect_uri": REDIRECT_URI,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
    )
    st1, auth_resp = http_json(opener, "GET", f"{base_url}/oauth/authorize?{query}")
    assert st1 == 200, f"authorize failed: {st1} {auth_resp}"
    assert auth_resp["state"] == state, "CSRF state mismatch!"
    auth_code = auth_resp["code"]

    st2, token_resp = http_json(
        opener,
        "POST",
        f"{base_url}/oauth/token",
        body={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": auth_code,
            "code_verifier": code_verifier,
        },
    )
    assert st2 == 200 and token_resp.get("token_type") == "Bearer", f"token exchange failed: {st2}"
    access_token = token_resp["access_token"]

    # 验证一次性 code 重放会被拦截
    st_replay, replay_resp = http_json(
        opener,
        "POST",
        f"{base_url}/oauth/token",
        body={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": auth_code,
            "code_verifier": code_verifier,
        },
    )
    assert st_replay == 400 and replay_resp.get("error") == "invalid_grant", "code replay must fail!"

    st3, orders_resp = http_json(
        opener,
        "GET",
        f"{base_url}/api/me/orders?page={page}",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert st3 == 200, f"orders fetch failed: {st3}"
    orders = orders_resp["orders"]
    return st3, len(orders), orders[0]["title"]


def main() -> None:
    runner = NodeRunner(CASE_DIR / "pkce_flow.js")
    store = OAuthStateStore()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # 强制绕过系统 HTTP 代理直连 127.0.0.1
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. RFC 7636 Appendix B 与 Python == Node 一致性验证
        py_rfc = compute_code_challenge_s256(RFC_7636_VERIFIER)
        js_rfc = runner.call("computeCodeChallengeS256", RFC_7636_VERIFIER)
        assert py_rfc == js_rfc == RFC_7636_CHALLENGE, "RFC 7636 S256 mismatch!"

        live_verifier = generate_code_verifier(32)
        py_challenge = compute_code_challenge_s256(live_verifier)
        js_challenge = runner.call("computeCodeChallengeS256", live_verifier)
        assert py_challenge == js_challenge and len(py_challenge) == 43 and "=" not in py_challenge

        # 2. 反例 1：误传带 '=' 填充的标准 Base64 -> HTTP 400 invalid_grant
        bad_challenge = compute_bad_padded_challenge(live_verifier)
        assert bad_challenge.endswith("=")
        q_bad = urllib.parse.urlencode(
            {
                "client_id": CLIENT_ID,
                "response_type": "code",
                "code_challenge": bad_challenge,
                "code_challenge_method": "S256",
                "state": "state_bad_pad",
            }
        )
        st_auth_bad, r_auth_bad = http_json(opener, "GET", f"{base_url}/oauth/authorize?{q_bad}")
        assert st_auth_bad == 200
        st_tok_bad, r_tok_bad = http_json(
            opener,
            "POST",
            f"{base_url}/oauth/token",
            body={"client_id": CLIENT_ID, "code": r_auth_bad["code"], "code_verifier": live_verifier},
        )
        assert st_tok_bad == 400 and r_tok_bad.get("error") == "invalid_grant"

        # 3. 反例 2：错误的 code_verifier -> HTTP 400 invalid_grant
        q_wrong = urllib.parse.urlencode(
            {
                "client_id": CLIENT_ID,
                "response_type": "code",
                "code_challenge": py_challenge,
                "code_challenge_method": "S256",
                "state": "state_wrong_ver",
            }
        )
        _, r_auth_wrong = http_json(opener, "GET", f"{base_url}/oauth/authorize?{q_wrong}")
        st_tok_wrong, r_tok_wrong = http_json(
            opener,
            "POST",
            f"{base_url}/oauth/token",
            body={"client_id": CLIENT_ID, "code": r_auth_wrong["code"], "code_verifier": generate_code_verifier(32)},
        )
        assert st_tok_wrong == 400 and r_tok_wrong.get("error") == "invalid_grant"

        # 4. 正例 1：纯 Python 走通 3 步 OAuth2+PKCE 并获取 Page 1 订单
        st_py, cnt_py, first_py = run_pkce_flow(
            opener, base_url, live_verifier, py_challenge, f"st_py_{secrets.token_hex(6)}", page=1
        )

        # 5. 正例 2：Node (NodeRunner) 生成 PKCE 参数走通 3 步并获取 Page 2 订单
        js_session = runner.call("buildPkceSession")
        assert compute_code_challenge_s256(js_session["code_verifier"]) == js_session["code_challenge"]
        st_js, cnt_js, first_js = run_pkce_flow(
            opener,
            base_url,
            js_session["code_verifier"],
            js_session["code_challenge"],
            js_session["state"],
            page=2,
        )

        print("[L51 OAuth2 + PKCE (S256) Lab] PASS")
        print(f"  1. Python == Node S256 parity: MATCH (RFC 7636 vector & live len={len(py_challenge)}, no '=')")
        print(f"  2. Trap checks: padded Base64 '=' -> HTTP {st_tok_bad} ({r_tok_bad['error']}); wrong verifier -> HTTP {st_tok_wrong} ({r_tok_wrong['error']})")
        print(f"  3. Python 3-step flow (Page 1): HTTP {st_py} | orders={cnt_py} | first='{first_py}' (code replay blocked)")
        print(f"  4. NodeRunner 3-step flow (Page 2): HTTP {st_js} | orders={cnt_js} | first='{first_js}' (state echoed OK)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
