"""
L64 — 质询-应答认证头：HTTP 401 WWW-Authenticate: Digest (RFC 7616 SHA-256) + nc 递增防重放实战

完整本地闭环演示（零外部依赖，仅用 Python 标准库 + 项目内置 NodeRunner）：
  1. 启动本地临时端口 HTTP 服务端（RFC 7616 SHA-256 + qop="auth" + 严格单调递增 nc 防重放）。
  2. 首次无认证请求 -> 收到 HTTP 401 与 WWW-Authenticate: Digest 质询头。
  3. 用 Python (digest_auth.py) 与 Node (digest_auth.js via NodeRunner) 对同一质询计算 Authorization，
     验证 100% 逐字节完全一致。
  4. 用 nc=00000001 拉取第 1 页成功 (HTTP 200) -> 故意重放 nc=00000001 被服务端拒绝 (HTTP 401 stale_nc)。
  5. 按 nc=00000002 (Python) 与 nc=00000003 (NodeRunner) 连续拉取第 2、3 页，共采回 9 条订单数据。
"""

from __future__ import annotations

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
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = CASE_DIR.parents[1]
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from digest_auth import (  # noqa: E402
    build_digest_from_challenge,
    parse_authorization_digest,
    parse_www_authenticate,
    sha256_hex,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

REALM = "data-portal"
ALGORITHM = "SHA-256"
QOP = "auth"
DEMO_USER = "analyst_demo"
DEMO_PASS = "DigestLab#2026"

MOCK_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {"order_id": "DG-101", "region": "华东", "amount": 1280.0},
        {"order_id": "DG-102", "region": "华北", "amount": 2560.5},
        {"order_id": "DG-103", "region": "华南", "amount": 890.0},
    ],
    2: [
        {"order_id": "DG-201", "region": "西南", "amount": 3120.0},
        {"order_id": "DG-202", "region": "华中", "amount": 1750.0},
        {"order_id": "DG-203", "region": "西北", "amount": 640.0},
    ],
    3: [
        {"order_id": "DG-301", "region": "东北", "amount": 4200.0},
        {"order_id": "DG-302", "region": "华东", "amount": 1590.5},
        {"order_id": "DG-303", "region": "华南", "amount": 2980.0},
    ],
}


class DigestChallengeStore:
    """服务端维护已签发的 nonce 及其最近一次接受的 nc 值（严格单调递增防重放）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._nonces: dict[str, dict[str, Any]] = {}

    def issue(self) -> tuple[str, str]:
        nonce = secrets.token_hex(16)
        opaque = secrets.token_hex(8)
        with self._lock:
            self._nonces[nonce] = {"opaque": opaque, "last_nc": 0}
        return nonce, opaque

    def build_challenge_header(self, nonce: str, opaque: str, stale: bool = False) -> str:
        header = (
            f'Digest realm="{REALM}", qop="{QOP}", '
            f'nonce="{nonce}", opaque="{opaque}", algorithm={ALGORITHM}'
        )
        if stale:
            header += ", stale=true"
        return header

    def verify_and_advance(self, method: str, request_uri: str, auth_header: str) -> tuple[bool, str, bool]:
        """校验 Authorization: Digest 头；通过时推进 last_nc。返回 (ok, error_code, is_stale)。"""
        try:
            params = parse_authorization_digest(auth_header)
        except ValueError:
            return False, "malformed_digest_header", False

        required = ("username", "realm", "nonce", "uri", "qop", "nc", "cnonce", "response")
        if any(not params.get(k) for k in required):
            return False, "missing_digest_field", False

        nonce = params["nonce"]
        with self._lock:
            state = self._nonces.get(nonce)
            if state is None:
                return False, "unknown_nonce", True

            if params["realm"] != REALM:
                return False, "invalid_realm", False
            if params.get("algorithm", ALGORITHM).upper() != ALGORITHM:
                return False, "unsupported_algorithm", False
            if params["qop"] != QOP:
                return False, "invalid_qop", False
            if params.get("opaque", "") != state["opaque"]:
                return False, "invalid_opaque", False
            if params["uri"] != request_uri:
                return False, "uri_mismatch", False
            if params["username"] != DEMO_USER:
                return False, "invalid_credentials", False

            nc_str = params["nc"].lower()
            if len(nc_str) != 8:
                return False, "invalid_nc_format", False
            try:
                nc_int = int(nc_str, 16)
            except ValueError:
                return False, "invalid_nc_format", False

            # RFC 7616 核心防重放校验：同一个 nonce 下 nc 必须严格大于上次已用值
            if nc_int <= state["last_nc"]:
                return False, "stale_nc", True

            ha1 = sha256_hex(f"{DEMO_USER}:{REALM}:{DEMO_PASS}")
            ha2 = sha256_hex(f"{method.upper()}:{request_uri}")
            expected = sha256_hex(
                f"{ha1}:{nonce}:{nc_str}:{params['cnonce']}:{QOP}:{ha2}"
            )
            if not hmac.compare_digest(expected, params["response"].lower()):
                return False, "invalid_digest_response", False

            state["last_nc"] = nc_int
            return True, "ok", False


def make_handler(store: DigestChallengeStore):
    class DigestApiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, body: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed_url = urllib.parse.urlparse(self.path)
            if parsed_url.path != "/api/digest/orders":
                self._send_json(404, {"code": 404, "error": "not_found"})
                return

            auth_header = self.headers.get("Authorization", "")
            if not auth_header:
                nonce, opaque = store.issue()
                www_auth = store.build_challenge_header(nonce, opaque, stale=False)
                self._send_json(
                    401,
                    {"code": 401, "error": "auth_required"},
                    extra_headers={"WWW-Authenticate": www_auth},
                )
                return

            ok, err_code, is_stale = store.verify_and_advance("GET", self.path, auth_header)
            if not ok:
                nonce, opaque = store.issue()
                www_auth = store.build_challenge_header(nonce, opaque, stale=is_stale)
                self._send_json(
                    401,
                    {"code": 401, "error": err_code, "stale": is_stale},
                    extra_headers={"WWW-Authenticate": www_auth},
                )
                return

            qs = urllib.parse.parse_qs(parsed_url.query)
            page = int(qs.get("page", ["1"])[0])
            items = MOCK_PAGES.get(page, [])
            auth_params = parse_authorization_digest(auth_header)
            self._send_json(
                200,
                {
                    "code": 200,
                    "page": page,
                    "nc_accepted": auth_params["nc"],
                    "items": items,
                },
            )

    return DigestApiHandler


def http_get(opener: urllib.request.OpenerDirector, url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, body
    except urllib.error.HTTPError as exc:
        body = json.loads(exc.read().decode("utf-8"))
        hdrs = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, hdrs, body


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    store = DigestChallengeStore()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # 强制绕过本机系统代理，避免 localhost 流量被转发导致 502
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    node_runner = NodeRunner(CASE_DIR / "digest_auth.js")

    try:
        base_url = f"http://127.0.0.1:{port}"

        # 1. 无认证首包 -> 触发 HTTP 401 质询并拿到 WWW-Authenticate: Digest
        uri_p1 = "/api/digest/orders?page=1"
        status_401, hdrs_401, body_401 = http_get(opener, base_url + uri_p1)
        assert status_401 == 401 and body_401["error"] == "auth_required", f"预期 401 质询，实际: {status_401} {body_401}"
        www_auth = hdrs_401.get("www-authenticate", "")
        challenge = parse_www_authenticate(www_auth)
        assert challenge["realm"] == REALM and challenge["algorithm"].upper() == ALGORITHM

        # 2. Python vs Node (NodeRunner) 逐字节等价验证（同一质询 + 同一 cnonce + nc=1）
        fixed_cnonce = "c0ffee1234567890"
        py_p1 = build_digest_from_challenge(www_auth, DEMO_USER, DEMO_PASS, "GET", uri_p1, 1, fixed_cnonce)
        js_p1 = node_runner.call("buildDigestFromChallenge", www_auth, DEMO_USER, DEMO_PASS, "GET", uri_p1, 1, fixed_cnonce)
        assert py_p1["header"] == js_p1["header"], "Python 与 Node 生成的 Authorization: Digest 头不一致"
        assert py_p1["response"] == js_p1["response"]

        # 3. 携带 nc=00000001 拉取第 1 页（Python）-> 预期 HTTP 200
        st_p1, _, data_p1 = http_get(opener, base_url + uri_p1, headers={"Authorization": py_p1["header"]})
        assert st_p1 == 200 and data_p1["nc_accepted"] == "00000001" and len(data_p1["items"]) == 3

        # 4. 故意重放 nc=00000001 -> 预期服务端拦截 HTTP 401 (stale_nc)
        st_replay, _, body_replay = http_get(opener, base_url + uri_p1, headers={"Authorization": py_p1["header"]})
        assert st_replay == 401 and body_replay["error"] == "stale_nc" and body_replay["stale"] is True

        # 5. 按 nc=00000002 (Python) + nc=00000003 (NodeRunner) 复用同一 nonce 拉取第 2、3 页
        uri_p2 = "/api/digest/orders?page=2"
        py_p2 = build_digest_from_challenge(www_auth, DEMO_USER, DEMO_PASS, "GET", uri_p2, 2, secrets.token_hex(8))
        st_p2, _, data_p2 = http_get(opener, base_url + uri_p2, headers={"Authorization": py_p2["header"]})
        assert st_p2 == 200 and data_p2["nc_accepted"] == "00000002" and len(data_p2["items"]) == 3

        uri_p3 = "/api/digest/orders?page=3"
        js_p3 = node_runner.call("buildDigestFromChallenge", www_auth, DEMO_USER, DEMO_PASS, "GET", uri_p3, 3, secrets.token_hex(8))
        st_p3, _, data_p3 = http_get(opener, base_url + uri_p3, headers={"Authorization": js_p3["header"]})
        assert st_p3 == 200 and data_p3["nc_accepted"] == "00000003" and len(data_p3["items"]) == 3

        all_items = data_p1["items"] + data_p2["items"] + data_p3["items"]
        assert len(all_items) == 9

        print("[L64 质询-应答认证 | HTTP 401 WWW-Authenticate: Digest (RFC 7616 SHA-256) + nc 防重放] PASS")
        print(f"  质询发现校验   : 无认证 -> HTTP {status_401} (realm={challenge['realm']}, algo={challenge['algorithm']}, qop={challenge['qop']})")
        print(f"  双语言逐字节一致 : Python == NodeRunner (Digest response 64-hex & 完整 Header 100% 相同)")
        print(f"  重放攻击拦截   : 重复提交 nc=00000001 -> HTTP {st_replay} ({body_replay['error']}, stale={body_replay['stale']})")
        print(f"  三页递增采回   : P1(nc=00000001, Py) + P2(nc=00000002, Py) + P3(nc=00000003, Node) = 共 {len(all_items)} 条")
        print(f"  首尾样本确认   : {all_items[0]['order_id']}({all_items[0]['region']}) .. {all_items[-1]['order_id']}({all_items[-1]['region']})")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
